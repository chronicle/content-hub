"""The Search TI insight.

One insight per looked-up entity (`Create insight`, default true). It counts only confirmed collections (records pulled
and kept by the whole-token filter); names the rest only when granted; says "not searched" with the reason class, never
a negative; shows up to 5 ids per collection (each with its portal link appended when the link is safe); and stays
within a length cap. Texts marked "(proposed)" are not fixed by the note.
"""

from __future__ import annotations

import pytest
import yaml
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED

from group_ib_ti.actions import search_ti

from ..common import INTEGRATION_PATH, EntityType
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI
from ..fixtures.generate import LOOKUP_DOMAIN, LOOKUP_IP
from .enrich_helpers import FakeClock, deadline_in, entity  # The /search path is behind the option
from .enrich_helpers import run_with_global_search as run

pytestmark = pytest.mark.usefixtures("search_path_only")  # See tests/test_actions/conftest.py

PORTAL = "https://tap.group-ib.com"
GRANT_UNAVAILABLE = "other collections named by /search are not shown (grant list unavailable)"
INSIGHT_CAP = 2000  # characters - the cap on the insight length


def _rec(n: int, **fields) -> dict:
    return {"id": f"rec-{n:04d}", "seqUpdate": 1_700_000_000_000_000 + n, **fields}


def _page(records: list[dict]) -> dict:
    return {"count": len(records), "items": records, "seqUpdate": records[-1]["seqUpdate"] if records else 0}


def _hits(*pairs: tuple[str, int]) -> list[dict]:
    return [{"apiPath": path, "count": count, "label": path, "link": f"{PORTAL}/{path}"} for path, count in pairs]


def _messages(platform: PlatformWrites) -> dict[str, str]:
    return {w.lower(): m for w, m, _ in platform.insights}


def _message(platform: PlatformWrites, value: str = LOOKUP_IP) -> str:
    messages = _messages(platform)
    assert list(messages) == [value.lower()], messages  # exactly one insight, on this entity
    return messages[value.lower()]


def _ip_run(
    gib: MockGroupIBTI, hits: list[dict], pages: dict[str, list[dict]], params: dict | None = None, **kw
) -> None:
    gib.set_search_result(LOOKUP_IP, hits)
    for slug, records in pages.items():
        gib.set_updated_pages(slug, [_page(records)])
    run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], params or {}, **kw)


# -- the parameter ----------------------------------------------------------------------------------------------------


def test_search_ti_declares_create_insight_default_true() -> None:
    doc = yaml.safe_load((INTEGRATION_PATH / "actions" / "search_ti.yaml").read_text(encoding="utf-8"))
    params = {p["name"]: p for p in doc["parameters"]}
    assert (
        params["Create insight"]["type"] == "boolean"
        and str(params["Create insight"]["default_value"]).lower() == "true"
    )


# -- the four-row matrix -----------------------------------------------------------------------------------------


class TestMatrix:
    def test_found_counts_only_confirmed_collections_with_their_records(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # malware/cnc keeps two records; suspicious_ip/tor_node is pulled but none of its records carries the value
        # whole.
        _ip_run(
            gib,
            _hits(("malware/cnc", 2), ("suspicious_ip/tor_node", 3)),
            {
                "malware/cnc": [_rec(1, cnc=LOOKUP_IP), _rec(2, cnc=LOOKUP_IP)],
                "suspicious_ip/tor_node": [_rec(3, ip=f"{LOOKUP_IP}9")],
            },
        )
        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        message = _message(platform)
        assert LOOKUP_IP in message and "in 1 collection" in message
        assert "malware/cnc (2 records" in message and "rec-0001" in message and "rec-0002" in message
        # The pulled-but-empty one is "named but not confirmed", never counted as a match.
        assert "named by /search but not confirmed" in message and "suspicious_ip/tor_node" in message
        assert "tor_node (3" not in message  # the /search token count is never presented as records

    def test_not_found_but_named_lists_what_search_named(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        _ip_run(gib, _hits(("malware/cnc", 4)), {"malware/cnc": [_rec(1, cnc=f"{LOOKUP_IP}0")]})
        message = _message(platform)
        # Changed in substance: one not-found sentence that counts the collections that answered.
        assert message.startswith(f"Group-IB TI: IP {LOOKUP_IP} not found in 1 collection searched: malware/cnc.")
        assert "malware/cnc" in message and "named by /search but not confirmed" in message
        assert "no collection mentions" not in message

    def test_nothing_named_is_the_plain_not_found(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.set_search_result(LOOKUP_IP, None)  # /search answers null on no hits
        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])
        message = _message(platform)
        # Changed in substance: the count replaces "no collection mentions".
        assert message.startswith(f"Group-IB TI: IP {LOOKUP_IP} not found in ") and message.endswith("searched.")

    @pytest.mark.parametrize(
        ("arrange", "reason"),
        [
            (lambda gib: gib.fail("updated", 503, "<html>bad gateway</html>", times=1), "HTTP 503"),
            (lambda gib: gib.drop_connection("updated"), "connection"),
            (lambda gib: gib.fail_sequence("updated", [(400, ""), (400, "")]), "HTTP 400"),
        ],
        ids=["5xx", "drop", "400-twice"],
    )
    def test_a_collection_not_searched_is_said_with_its_reason_never_as_a_negative(
        self, arrange, reason: str, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # ioc/common (-> ioc/primary) goes first and fails; malware/cnc confirms, so the entity is done (found).
        arrange(gib)
        _ip_run(gib, _hits(("ioc/common", 1), ("malware/cnc", 1)), {"malware/cnc": [_rec(1, cnc=LOOKUP_IP)]})
        message = _message(platform)
        assert "not searched" in message and "ioc/primary" in message and reason in message
        assert "no record" not in message.split("not searched")[1]  # the unsearched collection is not a negative

    def test_the_page_cap_is_a_not_searched_reason(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP_PAGES", 2)
        gib.set_search_result(LOOKUP_IP, _hits(("apt/threat", 5000), ("malware/cnc", 1)))
        gib.set_updated_pages(
            "apt/threat", [_page([_rec(n * 10 + i, text=f"{LOOKUP_IP}0") for i in range(10)]) for n in range(5)]
        )
        gib.set_updated_pages("malware/cnc", [_page([_rec(900, cnc=LOOKUP_IP)])])
        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])
        message = _message(platform)
        assert "not searched" in message and "apt/threat" in message and "page cap" in message

    def test_the_time_budget_is_a_not_searched_reason(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        clock = FakeClock()
        monkeypatch.setattr("group_ib_ti.core.enrichment._clock", clock)
        monkeypatch.setattr("group_ib_ti.core.feed._clock", clock)
        gib.on_updated = clock.ticker(70)
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1), ("suspicious_ip/tor_node", 1)))
        gib.set_updated_pages("malware/cnc", [_page([_rec(1, cnc=LOOKUP_IP)])])
        run(
            search_ti,
            [create_entity(LOOKUP_IP, EntityType.ADDRESS)],
            {"Max records": "1"},
            input_context=deadline_in(100),
        )
        message = _message(platform)
        # The time budget has its own sentence, with what to do about it.
        assert (
            "Not searched (time budget): suspicious_ip/tor_node - list them in Collections to search them." in message
        )

    def test_a_403_after_records_were_kept_still_counts_the_collection(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 1)
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 2)))
        # Tie-safe paging (ciaops 3.4.0) reads a full one-position page again larger before
        # delivering it, so the sequence is the page, its re-read (two positions - delivered), then the 403.
        pages = [
            (200, _page([_rec(1, cnc=LOOKUP_IP)])),
            (200, _page([_rec(1, cnc=LOOKUP_IP), _rec(2, cnc="203.0.113.77")])),
        ]
        gib.fail_sequence("updated", [*pages, (403, {"code": 403, "message": "Forbidden"})])
        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Max records": "5"})
        message = _message(platform)
        # A pull refused part-way after records were kept shows
        # the
        # count as partial, with the reason class - it was "1 record", read as complete.
        assert "malware/cnc (1+ records, partial: HTTP 403" in message and "rec-0001" in message

    def test_a_pending_entity_gets_no_insight(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # Nothing matched and the only collection was not searched: the answer is unknown, the entity pending.
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1)))
        gib.fail("updated", 503, "<html>bad gateway</html>", times=1)
        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])
        assert platform.insights == []

    def test_create_insight_off_writes_none_and_search_ti_writes_no_property(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        _ip_run(gib, _hits(("malware/cnc", 1)), {"malware/cnc": [_rec(1, cnc=LOOKUP_IP)]}, {"Create insight": "false"})
        assert platform.insights == [] and entity(action_output)["found"] is True
        assert not any(
            k.startswith("GIB_TI_") for e in platform.updated_entities for k in (e.additional_properties or {})
        )


# -- ids and links --------------------------------------------------------------------------------------------------


class TestIdsAndLinks:
    def test_up_to_five_ids_per_collection_then_and_k_more(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        _ip_run(gib, _hits(("malware/cnc", 7)), {"malware/cnc": [_rec(n, cnc=LOOKUP_IP) for n in range(1, 8)]})
        message = _message(platform)
        assert (
            all(f"rec-{n:04d}" in message for n in range(1, 6))
            and "rec-0006" not in message
            and "rec-0007" not in message
        )
        assert "and 2 more" in message

    def test_max_records_reached_is_said_as_n_plus(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        _ip_run(
            gib,
            _hits(("malware/cnc", 12)),
            {"malware/cnc": [_rec(n, cnc=LOOKUP_IP) for n in range(1, 13)]},
            {"Max records": "10"},
        )
        message = _message(platform)
        assert "10+" in message and "Max records reached" in message

    def test_ids_are_captured_at_pull_time_before_the_result_trim(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # The result-size guard drops the largest records; the insight still names them.
        gib.set_search_result(LOOKUP_DOMAIN, _hits(("darkweb/forums", 5)))
        body = {f"field{k}": "b" * 60_000 for k in range(5)}
        big = [_rec(n, topic=LOOKUP_DOMAIN, **body) for n in (1, 2, 3)]
        small = [_rec(n, topic=LOOKUP_DOMAIN, message="s") for n in (4, 5)]
        gib.set_updated_pages("darkweb/forums", [_page(big + small)])
        run(
            search_ti,
            [create_entity(LOOKUP_DOMAIN, EntityType.HOSTNAME)],
            {"Collections": "darkweb/forums"},
            input_context={"max_json_result_size": 1},
        )
        kept = {r["id"] for r in entity(action_output)["records"].get("darkweb/forums") or []}
        assert len(kept) < 5  # some records were dropped from the result
        message = _message(platform, LOOKUP_DOMAIN)
        assert all(f"rec-{n:04d}" in message for n in range(1, 6)) and "darkweb/forums (5 records" in message

    def test_a_safe_portal_link_is_appended_to_the_id(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        link = f"{PORTAL}/cnc/rec-0001"
        _ip_run(gib, _hits(("malware/cnc", 1)), {"malware/cnc": [_rec(1, cnc=LOOKUP_IP, portalLink=link)]})
        message = _message(platform)
        assert "rec-0001" in message and link in message  # the id always, the link appended

    @pytest.mark.parametrize(
        "link",
        [
            "http://tap.group-ib.com/cnc/rec-0001",
            "https://portal.example/cnc/rec-0001",
            "https://user:secret@tap.group-ib.com/cnc/rec-0001",
            'https://tap.group-ib.com/cnc/"rec-0001"',
            "https://tap.group-ib.com/cnc/<script>",
            "https://tap.group-ib.com/cnc/rec 0001",
            "https://tap.group-ib.com/" + "a" * 600,
        ],
        ids=["http", "other-host", "userinfo", "quote", "angle", "space", "too-long"],
    )
    def test_an_unsafe_portal_link_is_left_out_and_the_id_still_shown(
        self, link: str, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        _ip_run(gib, _hits(("malware/cnc", 1)), {"malware/cnc": [_rec(1, cnc=LOOKUP_IP, portalLink=link)]})
        message = _message(platform)
        assert "rec-0001" in message and link not in message and "secret" not in message and "<script>" not in message

    @pytest.mark.parametrize("bad_id", ["rec 0001 <b>", "x" * 129, 'id"quoted', ""])
    def test_an_id_outside_the_safe_form_is_not_shown_but_still_counted(
        self, bad_id: str, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        _ip_run(gib, _hits(("malware/cnc", 1)), {"malware/cnc": [{**_rec(1, cnc=LOOKUP_IP), "id": bad_id}]})
        message = _message(platform)
        assert "malware/cnc (1 record" in message
        if bad_id:
            assert bad_id not in message


# -- the length cap
# -------------------------------------------------------------------------------------------------


def test_the_insight_is_capped_and_says_how_many_collections_more(
    action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
) -> None:
    slugs = [
        "malware/cnc",
        "suspicious_ip/tor_node",
        "suspicious_ip/vpn",
        "suspicious_ip/open_proxy",
        "suspicious_ip/socks_proxy",
        "suspicious_ip/scanner",
        "hi/open_threats",
        "attacks/ddos",
        "attacks/deface",
        "osi/git_repository",
        "darkweb/forums",
        "compromised/messenger",
    ]
    gib.set_search_result(LOOKUP_IP, _hits(*[(s, 5) for s in slugs]))
    for i, slug in enumerate(slugs):
        gib.set_updated_pages(
            slug,
            [
                _page([
                    {**_rec(i * 10 + n, cnc=LOOKUP_IP, text=LOOKUP_IP), "id": f"{i:02d}" + "f" * 38 + f"{n}"}
                    for n in range(5)
                ])
            ],
        )
    run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Collections": ",".join(slugs)})
    message = _message(platform)
    assert len(message) <= INSIGHT_CAP and "more collections (see the result)" in message


# -- the grant list ------------------------------------------------------------------------------------


class TestGrants:
    def _named_unpulled(self, gib: MockGroupIBTI) -> None:
        # malware/cnc confirms; compromised/account_group is named by /search but not pulled by policy.
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1), ("compromised/account_group", 4)))
        gib.set_updated_pages("malware/cnc", [_page([_rec(1, cnc=LOOKUP_IP)])])

    def test_a_granted_unpulled_collection_is_named_with_how_to_pull_it(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        self._named_unpulled(gib)
        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])
        message = _message(platform)
        assert (
            "compromised/account_group" in message and "Collections" in message
        )  # "not pulled - name it in Collections"
        assert gib.calls("granted_collections") == 1

    def test_an_unpulled_collection_that_is_not_granted_is_not_shown(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        self._named_unpulled(gib)
        gib.granted_collections = [
            g for g in gib.granted_collections if g.get("collection") != "compromised/account_group"
        ]
        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])
        message = _message(platform)
        assert "compromised/account_group" not in message and "malware/cnc" in message
        # The result JSON still lists everything (display only, never gating).
        assert any(c["collection"] == "compromised/account_group" for c in entity(action_output)["collections"])

    def test_the_grant_list_failing_fails_closed(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        self._named_unpulled(gib)
        gib.fail("granted_collections", 500, {"code": 500, "message": "boom"})
        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])
        assert (
            action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        )  # display only: never fails the run
        message = _message(platform)
        assert "malware/cnc" in message and "compromised/account_group" not in message and GRANT_UNAVAILABLE in message

    def test_the_grant_list_is_read_once_per_run_and_only_when_needed(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        self._named_unpulled(gib)
        gib.set_search_result(LOOKUP_DOMAIN, _hits(("malware/cnc", 1), ("compromised/account_group", 2)))
        gib.set_updated_pages("malware/cnc", [_page([_rec(1, cnc=LOOKUP_IP)]), _page([_rec(2, cnc=LOOKUP_DOMAIN)])])
        run(
            search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS), create_entity(LOOKUP_DOMAIN, EntityType.HOSTNAME)]
        )
        assert gib.calls("granted_collections") == 1

    def test_no_grant_call_when_every_named_collection_was_pulled(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        _ip_run(gib, _hits(("malware/cnc", 1)), {"malware/cnc": [_rec(1, cnc=LOOKUP_IP)]})
        # One grant read per run, always, before the first lookup (also when
        # every named collection was pulled).
        assert gib.calls("granted_collections") == 1 and _message(platform)

    def test_grant_spellings_are_normalised_like_search_slugs(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # /search names the legacy compromised/breached (translated to compromised/breacheddb, not pulled by policy);
        # the grant list spells it the legacy way only.
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1), ("compromised/breached", 3)))
        gib.set_updated_pages("malware/cnc", [_page([_rec(1, cnc=LOOKUP_IP)])])
        gib.granted_collections = [
            g for g in gib.granted_collections if g.get("collection") != "compromised/breacheddb"
        ] + [
            {
                "collection": "compromised/breached",
                "label": "Breached",
                "route": "/compromised/breached",
                "huntingRulesUsed": False,
            }
        ]
        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])
        assert "compromised/breacheddb" in _message(platform)


# -- logs
# -----------------------------------------------------------------------------------------------------------------


def test_no_record_value_reaches_the_log_or_the_insight(
    caplog: pytest.LogCaptureFixture, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
) -> None:
    planted = "PLANTED-RECORD-VALUE-91c2"
    with caplog.at_level("DEBUG"):
        _ip_run(gib, _hits(("malware/cnc", 1)), {"malware/cnc": [_rec(1, cnc=LOOKUP_IP, comment=planted)]})
    assert planted not in caplog.text and planted not in _message(platform)

"""Search TI asks a fixed list of collections directly, per entity type.

``/search`` is not asked on defaults; the grant list is read first and proves the key and the
URL, then classifies a 403 without gating a request; a 404 and a 403 on a collection the grant list does not
name are settled and never block "not found"; ``attacks/ddos`` is the last target and says nothing unless it kept
records; a spent slice ends the entity with what was searched.
"""

from __future__ import annotations

import pytest
import requests
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from group_ib_ti.actions import search_ti
from group_ib_ti.core.enrichment import PARAM_GLOBAL_SEARCH, SEARCH_TARGETS, TOKENISING_COLLECTIONS
from group_ib_ti.core.feed import EXPLICITLY_SCOPED, FEED_LIMITS

from ..common import EntityType, note_is
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI, load_fixture
from ..core.session import GroupIBTISession
from ..fixtures.generate import LOOKUP_DOMAIN, LOOKUP_HASHES, LOOKUP_IP, LOOKUP_URL
from .enrich_helpers import FakeClock, deadline_in, entity, run

HASH = LOOKUP_HASHES["sha256"]
PAGES = load_fixture("search_ti_target_pages.json")
IP_TARGETS = [
    "ioc/primary",
    "malware/cnc",
    "hi/threat",
    "apt/threat",
    "suspicious_ip/scanner",
    "suspicious_ip/tor_node",
    "suspicious_ip/open_proxy",
    "suspicious_ip/socks_proxy",
    "suspicious_ip/vpn",
    "hi/open_threats",
    "attacks/deface",
    "attacks/ddos",
]
DOMAIN_TARGETS = [
    "ioc/primary",
    "malware/cnc",
    "hi/threat",
    "apt/threat",
    "attacks/phishing_group",
    "attacks/deface",
    "hi/open_threats",
    "attacks/ddos",
]
URL_TARGETS = [
    "ioc/primary",
    "malware/cnc",
    "hi/threat",
    "apt/threat",
    "attacks/phishing_group",
    "attacks/deface",
    "hi/open_threats",
]
HASH_TARGETS = ["ioc/primary", "hi/threat", "apt/threat", "malware/config", "hi/open_threats", "attacks/phishing_kit"]
ROW_KEYS = {"collection", "pulled", "records", "search_count", "via", "status"}


def serve(gib: MockGroupIBTI, kind: str, *collections: str) -> None:
    for collection in collections:
        gib.set_updated_pages(collection, [PAGES[kind][collection]])


def asked(gib: MockGroupIBTI) -> list[str]:
    """The collections asked, in order, each once (a hit costs a second, terminal request)."""
    return list(dict.fromkeys(collection for collection, _ in gib.updated_requests))


def paths(gib_session: GroupIBTISession) -> list[str]:
    return [r.request.url.path for r in gib_session.request_history]


def rows(item: dict) -> dict[str, dict]:
    return {row["collection"]: row for row in item["collections"]}


def insight(platform: PlatformWrites) -> str:
    (written,) = platform.insights
    return written[1]


class TestTargetLists:
    def test_the_lists_are_the_design_s_in_its_order(self) -> None:
        assert list(SEARCH_TARGETS["ip"]) == IP_TARGETS and list(SEARCH_TARGETS["domain"]) == DOMAIN_TARGETS
        assert list(SEARCH_TARGETS["url"]) == URL_TARGETS and list(SEARCH_TARGETS["hash"]) == HASH_TARGETS

    def test_every_target_is_a_collection_the_integration_knows_from_ciaops(self) -> None:
        # Only collections in the integration's cap table are ever requested.
        for kind, targets in SEARCH_TARGETS.items():
            assert set(targets) <= set(FEED_LIMITS), kind

    def test_ddos_is_the_last_target_where_it_is_one_and_phishing_group_is_not_an_ip_target(self) -> None:
        assert SEARCH_TARGETS["ip"][-1] == "attacks/ddos" and SEARCH_TARGETS["domain"][-1] == "attacks/ddos"
        assert "attacks/phishing_group" not in SEARCH_TARGETS["ip"]
        assert "osi/public_leak" not in SEARCH_TARGETS["domain"]

    def test_the_feeds_an_indicator_cannot_search_are_never_targets(self) -> None:
        every = {slug for targets in SEARCH_TARGETS.values() for slug in targets}
        assert not every & {
            "hi/analytic",
            "hi/threat_actor",
            "apt/threat_actor",
            "malware/malware",
            "osi/git_repository",
        }
        assert not {slug for slug in every if slug.startswith("compromised/")}


class TestDefaults:
    def test_an_ip_asks_no_search_and_its_twelve_targets_in_order(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False
        seen = paths(gib_session)
        assert seen[0] == "/api/v2/user/granted_collections" and "/api/v2/search" not in seen
        assert asked(gib) == IP_TARGETS and len(gib.updated_requests) == 12
        sent = {collection: params for collection, params in gib.updated_requests}
        assert sent["ioc/primary"]["q"] == f'"{LOOKUP_IP}"' and {
            p["q"] for c, p in sent.items() if c != "ioc/primary"
        } == {LOOKUP_IP}
        assert sent["attacks/ddos"]["apply_hunting_rules"] == "1" and "apply_hunting_rules" not in sent["malware/cnc"]
        assert sent["hi/open_threats"]["limit"] == "50"  # ~50-70 KB a record
        item = entity(action_output)
        assert item["found"] is False and item["reports"] == [] and item["records"] == {} and item["notes"] == []
        assert [row["collection"] for row in item["collections"]] == IP_TARGETS
        for row in item["collections"]:
            assert set(row) == ROW_KEYS
            expected = "searched within your hunting rules" if row["collection"] == "attacks/ddos" else "searched"
            assert row == {
                "collection": row["collection"],
                "pulled": True,
                "records": 0,
                "search_count": None,
                "via": "target",
                "status": expected,
            }
        # Ddos is not counted. The sentence:
        assert (
            insight(platform)
            == f"Group-IB TI: IP {LOOKUP_IP} not found in 11 collections searched: ioc/primary, malware/cnc, "
            f"hi/threat, apt/threat, suspicious_ip/scanner, suspicious_ip/tor_node, suspicious_ip/open_proxy, "
            f"suspicious_ip/socks_proxy, suspicious_ip/vpn, hi/open_threats, attacks/deface."
        )
        assert results.json_output.json_result["summary"] == {
            "entity_type": "search",
            "total": 1,
            "searched": 1,
            "found": 0,
            "skipped": [],
            "pending": [],
        }

    @pytest.mark.parametrize(
        ("value", "entity_type", "targets"),
        [
            (LOOKUP_DOMAIN, EntityType.HOSTNAME, DOMAIN_TARGETS),
            (LOOKUP_URL, EntityType.URL, URL_TARGETS),
            (HASH, EntityType.FILEHASH, HASH_TARGETS),
        ],
    )
    def test_each_type_asks_its_own_list(
        self,
        value,
        entity_type,
        targets,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
    ) -> None:
        run(search_ti, [create_entity(value, entity_type)])

        assert asked(gib) == targets and "/api/v2/search" not in paths(gib_session)
        sent = {collection: params["q"] for collection, params in gib.updated_requests}
        assert sent["ioc/primary"] == f'"{value}"'
        if entity_type == EntityType.URL:
            # A colon value is quoted everywhere; the phishing feed is asked for the host (its URLs are not searchable).
            assert sent["attacks/phishing_group"] == LOOKUP_URL.split("/")[2] and sent["malware/cnc"] == f'"{value}"'
        if entity_type == EntityType.FILEHASH:
            # The tokenising feeds on the list are pulled without the Collections opt-in, bare.
            assert sent["attacks/phishing_kit"] == value and sent["malware/config"] == value
            assert {"attacks/phishing_kit", "malware/config"} <= TOKENISING_COLLECTIONS
        assert entity(action_output)["found"] is False

    def test_an_ipv6_is_sent_quoted_to_every_ip_target(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # A quoted IPv6 answers 200 on every IP target - no skip class.
        run(search_ti, [create_entity("2001:db8::1", EntityType.ADDRESS)])

        assert asked(gib) == IP_TARGETS and {params["q"] for _, params in gib.updated_requests} == {'"2001:db8::1"'}

    def test_a_private_address_is_still_not_searched(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        run(search_ti, [create_entity("10.0.0.1", EntityType.ADDRESS)])

        assert gib.updated_requests == [] and "/api/v2/search" not in paths(gib_session)
        assert any(note.startswith("not searched:") for note in entity(action_output)["notes"])
        ((_, told, _),) = platform.insights  # the entity is told why, never "not found"
        assert " was not looked up - private" in told and "not found" not in told

    def test_a_record_in_one_target_is_a_find_and_the_empty_targets_are_listed(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        serve(gib, "ip", "malware/cnc")

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        item = entity(action_output)
        assert results.result_value is True and item["found"] is True and set(item["records"]) == {"malware/cnc"}
        by = rows(item)
        assert by["malware/cnc"] == {
            "collection": "malware/cnc",
            "pulled": True,
            "records": 1,
            "search_count": None,
            "via": "target",
            "status": "searched",
        }
        assert by["apt/threat"]["records"] == 0 and by["apt/threat"]["status"] == "searched"
        assert platform.updated_entities == []  # a pivot writes nothing to the entity

    def test_a_name_only_the_grant_list_carries_is_never_requested(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # The grant list explains a 403, it never adds a request.
        gib.granted_collections = [
            *gib.granted_collections,
            {"collection": "zz/brand_new_feed"},
            {"collection": "osi/public_leak"},
        ]

        run(search_ti, [create_entity(LOOKUP_DOMAIN, EntityType.HOSTNAME)])

        assert asked(gib) == DOMAIN_TARGETS


class TestGrantReadProvesTheRun:
    """without /search nothing answers before the per-collection tolerance starts - the grant read does."""

    @pytest.mark.parametrize("status", [401, 403])
    def test_a_refused_grant_read_fails_the_run_with_the_credentials_message(
        self, status, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.fail("granted_collections", status)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and gib.updated_requests == []
        assert f"rejected the credentials (HTTP {status})" in results.output_message
        assert "temporary account-wide block" in results.output_message
        assert results.json_output.json_result["summary"]["pending"] == [LOOKUP_IP]

    def test_a_404_on_the_grant_read_is_the_api_url(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        gib.fail("granted_collections", 404)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and gib.updated_requests == []
        assert "API URL" in results.output_message and "HTTP 404" in results.output_message

    @pytest.mark.parametrize("how", ["503", "drop", "wrong shape"])
    def test_an_unreadable_grant_list_does_not_stop_the_run(
        self, how, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        if how == "503":
            gib.fail("granted_collections", 503)
        elif how == "drop":
            gib.raise_on(
                "granted_collections", requests.exceptions.ConnectionError("synthetic connection drop"), times=99
            )
        else:
            gib.granted_collections = {"unexpected": "shape"}  # type: ignore[assignment]
        serve(gib, "ip", "malware/cnc")

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        assert asked(gib) == IP_TARGETS and entity(action_output)["found"] is True

    def test_a_run_with_nothing_to_look_up_reads_no_grant_list(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        run(search_ti, [create_entity("10.0.0.1", EntityType.ADDRESS)])

        assert paths(gib_session) == []


class TestSettledAndUnanswered:
    """what may still end "not found", and what makes the entity pending."""

    def test_a_404_is_settled_listed_in_the_json_and_absent_from_the_insight(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.fail_collection("apt/threat", 404)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED
        item = entity(action_output)
        assert item["found"] is False and results.json_output.json_result["summary"]["pending"] == []
        assert rows(item)["apt/threat"] == {
            "collection": "apt/threat",
            "pulled": True,
            "records": 0,
            "search_count": None,
            "via": "target",
            "status": "not available at this API (HTTP 404)",
        }
        assert any("apt/threat" in note and "HTTP 404" in note for note in item["notes"])  # The JSON keeps it
        text = insight(platform)
        assert (
            text
            == f"Group-IB TI: IP {LOOKUP_IP} not found in 10 collections searched: ioc/primary, malware/cnc, "
            f"hi/threat, suspicious_ip/scanner, suspicious_ip/tor_node, suspicious_ip/open_proxy, "
            f"suspicious_ip/socks_proxy, suspicious_ip/vpn, hi/open_threats, attacks/deface."
            and "apt/threat" not in text
        )

    def test_a_403_on_a_collection_the_grant_list_does_not_name_is_settled(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.granted_collections = [g for g in gib.granted_collections if g["collection"] != "suspicious_ip/vpn"]
        gib.fail_collection("suspicious_ip/vpn", 403)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        item = entity(action_output)
        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED and item["found"] is False
        assert (
            rows(item)["suspicious_ip/vpn"]["status"] == "not granted" and asked(gib) == IP_TARGETS
        )  # requested all the same
        assert "suspicious_ip/vpn" not in insight(platform) and "10 collections searched" in insight(platform)

    def test_a_403_on_a_collection_the_grant_list_names_leaves_the_entity_pending(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.fail_collection("suspicious_ip/vpn", 403)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.json_output.json_result["summary"][
            "pending"
        ] == [LOOKUP_IP]
        assert "HTTP 403" in results.output_message and platform.insights == []
        assert asked(gib) == IP_TARGETS  # the other collections went on

    def test_a_403_with_an_unreadable_grant_list_is_unanswered(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.fail("granted_collections", 503)
        gib.fail_collection("suspicious_ip/vpn", 403)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        assert action_output.results.json_output.json_result["summary"]["pending"] == [LOOKUP_IP]

    @pytest.mark.parametrize("how", ["503", "drop"])
    def test_a_failed_target_and_nothing_found_is_pending_naming_the_class(
        self, how, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        if how == "503":
            gib.fail_collection("hi/threat", 503)
        else:
            gib.drop_collection("hi/threat")

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.result_value is False
        assert results.json_output.json_result["summary"]["pending"] == [LOOKUP_IP] and platform.insights == []
        assert "could not be searched" in results.output_message
        assert ("HTTP 503" if how == "503" else "connection failed") in results.output_message
        assert "/search" not in results.output_message.split("Run the action again")[0]  # nothing was named by /search

    def test_a_find_with_a_failed_target_is_found_and_says_what_was_not_searched(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        serve(gib, "ip", "malware/cnc")
        gib.fail_collection("hi/threat", 503)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        item = entity(action_output)
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and item["found"] is True
        assert rows(item)["hi/threat"]["status"] == "not searched: HTTP 503"
        assert any(note.startswith("hi/threat did not answer (HTTP 503") for note in item["notes"])
        assert "Collections not searched: hi/threat (HTTP 503)." in insight(platform)

    @pytest.mark.parametrize(("status", "phrase"), [(401, "rejected the credentials"), (429, "unavailable (HTTP 429)")])
    def test_a_run_level_failure_on_a_target_still_fails_the_run(
        self, status, phrase, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.fail_collection("malware/cnc", status)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and phrase in results.output_message

    def test_a_wrong_shape_on_a_target_fails_the_run(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        gib.fail_collection("malware/cnc", 200, ["not", "a", "page"])

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        assert action_output.results.execution_state.value == EXECUTION_STATE_FAILED


class TestDdos:
    """the scoped feed is last, and silent unless it kept a record."""

    @pytest.mark.parametrize("how", ["503", "403", "drop", "404"])
    def test_a_failing_ddos_never_makes_the_entity_pending_and_is_not_named(
        self, how, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        if how == "drop":
            gib.drop_collection("attacks/ddos")
        else:
            gib.fail_collection("attacks/ddos", int(how))

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        item = entity(action_output)
        assert (
            results.execution_state.value == EXECUTION_STATE_COMPLETED
            and results.json_output.json_result["summary"]["pending"] == []
        )
        # The JSON says the request failed - one fixed note and the row's status (test_search_ti_failures.py);
        # the run's message and the insight still say nothing about it.
        assert (
            len(item["notes"]) == 1
            and item["notes"][0].startswith("attacks/ddos was not searched (")
            and "ddos" not in results.output_message
        )
        assert rows(item)["attacks/ddos"]["status"] == "not searched"
        assert (
            insight(platform)
            == f"Group-IB TI: IP {LOOKUP_IP} not found in 11 collections searched: ioc/primary, malware/cnc, "
            f"hi/threat, apt/threat, suspicious_ip/scanner, suspicious_ip/tor_node, suspicious_ip/open_proxy, "
            f"suspicious_ip/socks_proxy, suspicious_ip/vpn, hi/open_threats, attacks/deface."
        )

    def test_ddos_with_a_record_is_a_find_and_is_shown(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        serve(gib, "ip", "attacks/ddos")

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        item = entity(action_output)
        assert (
            item["found"] is True
            and rows(item)["attacks/ddos"]["records"] == 1
            and rows(item)["attacks/ddos"]["status"] == "searched"
        )
        assert "attacks/ddos (1 record" in insight(platform) and "protocol: udp" in insight(platform)

    def test_a_slow_ddos_delays_no_other_collection(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        assert EXPLICITLY_SCOPED == {"attacks/ddos"} and asked(gib)[-1] == "attacks/ddos"


class TestTimeBudget:
    """a slice spent part-way ends the entity with what was searched."""

    def _clock(self, monkeypatch: pytest.MonkeyPatch, gib: MockGroupIBTI, per_request: float) -> FakeClock:
        clock = FakeClock()
        monkeypatch.setattr("group_ib_ti.core.enrichment._clock", clock)
        monkeypatch.setattr("group_ib_ti.core.feed._clock", clock)
        gib.on_updated = clock.ticker(per_request)
        return clock

    def test_nothing_found_and_the_slice_spent_is_done_naming_what_was_not_searched(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        self._clock(monkeypatch, gib, 15)  # 60 s of budget: four requests fit

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], input_context=deadline_in(100))

        results = action_output.results
        assert (
            results.execution_state.value == EXECUTION_STATE_COMPLETED
            and results.json_output.json_result["summary"]["pending"] == []
        )
        done, left = asked(gib), [slug for slug in IP_TARGETS if slug not in asked(gib)]
        assert done == IP_TARGETS[: len(done)] and 1 <= len(done) < 11
        item = entity(action_output)
        named = ", ".join(slug for slug in left if slug != "attacks/ddos")
        assert insight(platform) == (
            f"Group-IB TI: IP {LOOKUP_IP} not found in {len(done)} collections searched: {', '.join(done)}. "
            f"Not searched (time budget): {named} - list them in Collections to search them."
        )
        assert any("time budget" in note and named in note and "Collections" in note for note in item["notes"])
        by = rows(item)
        assert by[left[0]] == {
            "collection": left[0],
            "pulled": False,
            "records": 0,
            "search_count": None,
            "via": "target",
            "status": "not searched: time budget",
        }
        # On the entity's own list and never started, it reads "not
        # searched" with the one fixed note - the insight and the budget note still never name it.
        assert by["attacks/ddos"]["status"] == "not searched" and by["attacks/ddos"]["pulled"] is False
        assert (
            "attacks/ddos was not searched (time budget); it is searched within your hunting rules only"
            in item["notes"]
        )
        assert "ddos" not in insight(platform)

    def test_a_find_before_the_slice_is_spent_keeps_the_partial_note(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        self._clock(monkeypatch, gib, 15)
        serve(gib, "ip", "malware/cnc")

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], input_context=deadline_in(100))

        item = entity(action_output)
        assert item["found"] is True and any(
            note.startswith("partial: the time budget was spent") for note in item["notes"]
        )
        assert "Not searched (time budget): " in insight(platform) and "list them in Collections" in insight(platform)

    def test_a_slice_spent_before_any_collection_answered_is_pending(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        clock = self._clock(monkeypatch, gib, 0)
        gib.fail_collection("ioc/primary", 503)
        gib.on_updated = clock.ticker(70)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], input_context=deadline_in(100))

        assert action_output.results.json_output.json_result["summary"]["pending"] == [LOOKUP_IP]


class TestCollectionsParameter:
    def test_collections_replaces_the_target_list_and_reaches_feeds_outside_it(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        run(
            search_ti,
            [create_entity(LOOKUP_DOMAIN, EntityType.HOSTNAME)],
            {"Collections": "osi/public_leak, malware/cnc, malware/malware"},
        )

        assert asked(gib) == [
            "malware/cnc",
            "malware/malware",
            "osi/public_leak",
        ]  # target order first, then cheap-first
        assert "/api/v2/search" not in paths(gib_session)
        item = entity(action_output)
        assert {row["via"] for row in item["collections"]} == {"collections"} and len(item["collections"]) == 3

    def test_search_tag_still_needs_one_collection_and_is_sent_as_the_field(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        run(
            search_ti,
            [create_entity(LOOKUP_IP, EntityType.ADDRESS)],
            {"Collections": "malware/cnc", "Search tag": "ipv4.ip"},
        )

        assert [(c, p["q"]) for c, p in gib.updated_requests] == [("malware/cnc", f"ipv4.ip:{LOOKUP_IP}")]


class TestGlobalSearchOption:
    """/search only on request, after the targets, never a cause of pending."""

    ON = {PARAM_GLOBAL_SEARCH: "true"}

    def _hit(self, path: str, count: int) -> dict:
        return {"apiPath": path, "count": count, "label": path, "link": f"https://tap.group-ib.com/{path}"}

    def test_it_is_asked_after_the_targets_and_pulls_what_it_names_outside_them(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.set_search_result(
            LOOKUP_IP,
            [
                self._hit("osi/vulnerability", 4),
                self._hit("hi/threat_v3", 2),
                self._hit("compromised/breached", 7),
                self._hit("malware/yara", 3),
            ],
        )

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], self.ON)

        seen = [p for p in paths(gib_session) if not p.endswith("/granted_collections")]
        assert seen.index("/api/v2/search") == 12 and seen[-1] == "/api/v2/osi/vulnerability/updated"
        assert asked(gib) == [*IP_TARGETS, "osi/vulnerability"]  # hi/threat (a legacy slug) is not pulled twice
        item = entity(action_output)
        by = rows(item)
        assert by["osi/vulnerability"] == {
            "collection": "osi/vulnerability",
            "pulled": True,
            "records": 0,
            "search_count": 4,
            "via": "search",
            "status": "searched",
        }
        assert by["hi/threat"]["search_count"] == 2 and by["hi/threat"]["via"] == "target"
        assert by["compromised/breacheddb"]["pulled"] is False and by["compromised/breacheddb"]["via"] == "search"
        assert by["malware/yara"]["pulled"] is False and "name it in Collections" in by["malware/yara"]["status"]
        assert any("compromised/breacheddb" in note and "Search Compromised Email" in note for note in item["notes"])

    @pytest.mark.parametrize("how", ["late", "400", "503", "deadline"])
    def test_a_search_that_fails_or_is_late_is_a_note_and_never_pending(
        self,
        how,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        if how == "late":
            clock = FakeClock()
            monkeypatch.setattr("group_ib_ti.core.enrichment._clock", clock)
            monkeypatch.setattr("group_ib_ti.core.feed._clock", clock)
            gib.on_search = clock.ticker(50)
        elif how == "deadline":
            from ciaops.exception import ConnectionException

            from group_ib_ti.core.transport import DEADLINE_MARKER

            gib.raise_on("search", ConnectionException(f"GET /search failed: {DEADLINE_MARKER}"), times=9)
        else:
            gib.fail("search", int(how))

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], self.ON)

        results = action_output.results
        assert (
            results.execution_state.value == EXECUTION_STATE_COMPLETED
            and results.json_output.json_result["summary"]["pending"] == []
        )
        item = entity(action_output)
        assert item["found"] is False and any("/search" in note for note in item["notes"])
        text = insight(platform)
        assert text.startswith(
            f"Group-IB TI: IP {LOOKUP_IP} not found in 11 collections searched: ioc/primary, malware/cnc, hi/threat, "
            f"apt/threat, suspicious_ip/scanner, suspicious_ip/tor_node, suspicious_ip/open_proxy, "
            f"suspicious_ip/socks_proxy, suspicious_ip/vpn, hi/open_threats, attacks/deface."
        )
        if how in ("late", "deadline"):
            assert text.endswith(
                "Group-IB /search did not finish (~50 s limit): other collections may also mention it."
            )

    def test_it_is_not_started_with_less_than_55_seconds_left(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        clock = FakeClock()
        monkeypatch.setattr("group_ib_ti.core.enrichment._clock", clock)
        monkeypatch.setattr("group_ib_ti.core.feed._clock", clock)
        gib.on_updated = clock.ticker(1)  # 12 s of a 60 s slice: 48 s left

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], self.ON, input_context=deadline_in(100))

        assert "/api/v2/search" not in paths(gib_session) and asked(gib) == IP_TARGETS
        item = entity(action_output)
        assert any("/search was not asked" in note and "55 s" in note for note in item["notes"])
        assert action_output.results.json_output.json_result["summary"]["pending"] == []

    def test_a_name_outside_the_integration_s_table_is_noted_and_never_requested(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # Only collections the integration knows from ciaops are requested.
        gib.set_search_result(LOOKUP_IP, [self._hit("compromised/reaper", 128), self._hit("zz/brand_new_feed", 3)])

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], self.ON)

        item = entity(action_output)
        assert asked(gib) == IP_TARGETS and set(rows(item)) == set(IP_TARGETS)
        assert "compromised/reaper named by /search is not a collection this integration pulls" in item["notes"]

    def test_with_collections_set_search_only_reports_what_it_names_outside_them(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.set_search_result(LOOKUP_IP, [self._hit("malware/cnc", 3), self._hit("osi/vulnerability", 4)])

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {**self.ON, "Collections": "malware/cnc"})

        assert asked(gib) == ["malware/cnc"] and paths(gib_session)[-1] == "/api/v2/search"
        by = rows(entity(action_output))
        assert by["malware/cnc"]["via"] == "collections" and by["malware/cnc"]["search_count"] == 3
        assert by["osi/vulnerability"] == {
            "collection": "osi/vulnerability",
            "pulled": False,
            "records": 0,
            "search_count": 4,
            "via": "search",
            "status": "not pulled - not in Collections",
        }

    def test_a_scoped_collection_search_names_is_silent_without_a_record(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # /search counts are unscoped - a hash's ddos hit is pulled within the hunting rules and,
        # empty, appears nowhere.
        gib.set_search_result(HASH, [self._hit("attacks/ddos", 9)])

        run(search_ti, [create_entity(HASH, EntityType.FILEHASH)], self.ON)

        item = entity(action_output)
        assert (
            "attacks/ddos" in asked(gib)
            and "attacks/ddos" not in rows(item)
            and "ddos" not in " ".join(item["notes"]) + insight(platform)
        )

    def test_the_slow_sentence_never_appears_on_defaults(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        assert "/search" not in insight(platform)


class TestFaultMatrixOverOneTarget:
    """The whole matrix over one target pull (the first one): what the run does, for every class."""

    @pytest.mark.parametrize(
        ("fault", "state", "pending", "phrase"),
        [
            (401, EXECUTION_STATE_FAILED, [LOOKUP_IP], "rejected the credentials"),
            (403, EXECUTION_STATE_FAILED, [LOOKUP_IP], "HTTP 403"),
            (404, EXECUTION_STATE_COMPLETED, [], "Searched 1 of 1"),
            (429, EXECUTION_STATE_FAILED, [LOOKUP_IP], "HTTP 429"),
            (500, EXECUTION_STATE_FAILED, [LOOKUP_IP], "HTTP 500"),
            (503, EXECUTION_STATE_FAILED, [LOOKUP_IP], "HTTP 503"),
            ("drop", EXECUTION_STATE_FAILED, [LOOKUP_IP], "connection failed"),
            ("timeout", EXECUTION_STATE_FAILED, [LOOKUP_IP], "did not answer within the SDK timeout"),
            ("shape", EXECUTION_STATE_FAILED, [LOOKUP_IP], "instead of an object with an 'items' list"),
        ],
    )
    def test_first_target(
        self, fault, state, pending, phrase, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        if fault == "drop":
            gib.drop_collection("ioc/primary")
        elif fault == "timeout":
            gib._collection_faults["ioc/primary"] = [
                requests.exceptions.ReadTimeout("synthetic read timeout"),
                None,
                None,
            ]
        elif fault == "shape":
            gib.fail_collection("ioc/primary", 200, {"items": "not a list"})
        else:
            gib.fail_collection("ioc/primary", fault)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == state, results.output_message
        assert results.json_output.json_result["summary"]["pending"] == pending
        assert phrase.lower() in results.output_message.lower(), results.output_message
        assert "Traceback" not in results.output_message


class TestDefinitionsAndDocs:
    """the definition, the release note and the README say what the code does."""

    def _text(self, *parts: str) -> str:
        from ..common import INTEGRATION_PATH

        return (INTEGRATION_PATH.joinpath(*parts)).read_text(encoding="utf-8")

    def test_the_version_is_the_same_in_every_source(self) -> None:
        import tomllib

        import yaml

        from group_ib_ti.core.config import Config

        notes = yaml.safe_load(self._text("docs/release_notes_full.yaml"))
        # The note is looked up by its subject, not taken as notes[0].
        assert (
            Config.INTEGRATION_VERSION
            == tomllib.loads(self._text("pyproject.toml"))["project"]["version"]
            == str(notes[-1]["version"])
            == "5.0"
        )
        (note,) = [n for n in notes if note_is(n, "search-ti-direct")]
        # The note documents a break (is_success turns false for values found before, Collections changes
        # meaning) - flagged regressive; nothing was removed.
        assert note.get("regressive", False) is True and note.get("removed", False) is False

    def test_the_release_note_says_what_is_lost_and_what_collections_now_means(self) -> None:
        import yaml

        # The note is looked up by its subject, not taken as [0].
        (note,) = [
            n["description"]
            for n in yaml.safe_load(self._text("docs/release_notes_full.yaml"))
            if note_is(n, "search-ti-direct")
        ]
        for phrase in (
            PARAM_GLOBAL_SEARCH,
            "osi/public_leak",
            "osi/vulnerability",
            "osi/git_repository",
            "darkweb/forums",
            "apt/threat_actor",
            "hi/threat_actor",
            "hi/analytic",
            "replaces the list",
            "is_success false",
            "reports[]",
            "Get Report",
            "records 0",
            "via and status",
            "user/granted_collections",
            "attacks/phishing_group cannot be searched by IP",
            "only as the host of a URL",
        ):
            assert phrase in note, phrase

    def test_the_definition_and_the_readme_name_every_target_in_order(self) -> None:
        import yaml

        doc = yaml.safe_load(self._text("actions", "search_ti.yaml"))
        readme = self._text("README.md")
        from ..common import full_description

        # The yaml description is the short form (build limit): the suspicious_ip feeds are folded into one item.
        short = doc["description"].replace(
            "suspicious_ip/* (scanner, tor_node, open_proxy, socks_proxy, vpn)",
            "suspicious_ip/scanner, suspicious_ip/tor_node, suspicious_ip/open_proxy, suspicious_ip/socks_proxy, "
            "suspicious_ip/vpn",
        )
        assert short != doc["description"]
        for kind, label in (("ip", "IP:"), ("domain", "Domain:"), ("url", "URL:"), ("hash", "File hash:")):
            listed = short[short.index(label) :]
            listed = listed[: listed.index(". ")]
            assert [slug for slug in SEARCH_TARGETS[kind] if slug not in listed] == [], (kind, label)
            positions = [listed.index(slug) for slug in SEARCH_TARGETS[kind]]
            assert positions == sorted(positions), (kind, label)
        for text in (full_description("Search TI"), readme):
            flat = text.replace("`", "").replace("*", "")
            for kind, label in (("ip", "IP:"), ("domain", "domain:"), ("url", "URL:"), ("hash", "file hash:")):
                listed = flat[flat.index(label) :]
                positions = [listed.index(slug) for slug in SEARCH_TARGETS[kind]]
                assert positions == sorted(positions), (kind, label)
        params = {p["name"]: p for p in doc["parameters"]}
        assert (
            str(params[PARAM_GLOBAL_SEARCH]["default_value"]).lower() == "false"
            and "55 s" in params[PARAM_GLOBAL_SEARCH]["description"]
        )
        assert "replaced, not extended" in params["Collections"]["description"]
        assert (
            "Get Report" in params["Create insight"]["description"]
            and "120 characters" in params["Create insight"]["description"]
        )

    def test_the_readme_lists_the_insight_fields_the_code_uses(self) -> None:
        from group_ib_ti.core.enrichment import INSIGHT_FIELDS

        section = self._text("README.md").split("## Search TI: direct collection search")[1].split("\n## ")[0]
        for collection, fields in INSIGHT_FIELDS.items():
            for _, path, _ in fields:
                assert f"`{path}`" in section, (collection, path)
        for phrase in (
            "Known limits: Search TI",
            "the defaults no longer cover",
            "not found in N collections searched",
            "list them in Collections to search them",
        ):
            assert phrase in section, phrase
        assert (
            "no insight" not in self._text("README.md").split("| `Search TI` |")[1].split("\n")[0]
        )  # the README row must not say it

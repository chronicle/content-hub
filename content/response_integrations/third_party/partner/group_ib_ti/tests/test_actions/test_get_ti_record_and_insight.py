"""`Get TI Record by ID` and the Search TI insight."""

from __future__ import annotations

import pytest
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from group_ib_ti.actions import get_ti_record, search_ti

from ..common import EntityType
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI
from ..core.session import GroupIBTISession
from ..fixtures.generate import LOOKUP_IP, sha1
from .enrich_helpers import FakeClock, deadline_in  # The /search path is behind the option
from .enrich_helpers import run_with_global_search as run

pytestmark = pytest.mark.usefixtures("search_path_only")  # See tests/test_actions/conftest.py

IP_ID = "198.51.100.7"  # TEST-NET-2


def params(collection: str, ids: str, **extra: str) -> dict:
    return {"Collection": collection, "Record IDs": ids, **extra}


def rows(action_output: MockActionOutput) -> list[dict]:
    return action_output.results.json_output.json_result["records"]


def paths(gib_session: GroupIBTISession) -> list[str]:
    return [r.request.url.path for r in gib_session.request_history]


def _rec(rid, **fields) -> dict:
    return {"id": rid, "seqUpdate": 1_700_000_000_000_001, **fields}


def _page(items: list[dict]) -> dict:
    return {"count": len(items), "items": items, "seqUpdate": items[-1]["seqUpdate"] if items else 0}


def core():
    from group_ib_ti.core import ti_record

    return ti_record


# -- The insight path never lets a record's error escape -----------------------------------------------------


def test_a_title_error_on_the_default_path_keeps_every_row_and_writes_found(
    monkeypatch,
    caplog: pytest.LogCaptureFixture,
    action_output: MockActionOutput,
    gib: MockGroupIBTI,
    platform: PlatformWrites,
) -> None:
    # Switch off (default), Create insight on (default) - `maybe_mask` never calls
    # `mask_record`, so a record that breaks `title_record` escaped from the insight builder: no result, a traceback.
    a, b = sha1("t1"), sha1("t2")
    gib.set_record("malware/cnc", a, _rec(a))
    gib.set_record("malware/cnc", b, _rec(b))

    def broken(record, collection):
        raise RuntimeError("PLANT-TITLE-TEXT")

    monkeypatch.setattr(core(), "title_record", broken)
    with caplog.at_level("DEBUG"):
        run(get_ti_record, [], params("malware/cnc", f"{a},{b}"))
    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
    assert [r["found"] for r in rows(action_output)] == [True, True]
    ((_title, content),) = platform.case_insights
    assert content.split("\n") == [f"{a}: found", f"{b}: found"]
    assert "RuntimeError" in caplog.text
    assert (
        "PLANT-TITLE-TEXT" not in caplog.text
        and "PLANT-TITLE-TEXT" not in results.output_message
        and "PLANT-TITLE-TEXT" not in content
    )


# -- Ids not read are counted in the output message -----------------------------------------------------------


def test_ids_not_read_are_counted_in_the_output_message(action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
    # "Nothing exists" and "nothing was read" must not look the same: with one id answered, the ones that
    # failed (5xx) are counted as not read. (Every id failing ends the run FAILED - test_get_ti_record_failures.)
    found = sha1("u0")
    gib.set_record("malware/cnc", found, _rec(found))
    gib.fail("by_id", 502, "<html>bad gateway</html>", after=1)
    run(get_ti_record, [], params("malware/cnc", f"{found},{sha1('u1')},{sha1('u2')}"))
    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_COMPLETED
    assert "Found 1 of 3" in results.output_message and "2 not read (see the result)" in results.output_message


def test_a_not_found_id_is_not_counted_as_not_read(action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
    a, b = sha1("n1"), sha1("n2")
    gib.set_record("malware/cnc", a, _rec(a))
    run(get_ti_record, [], params("malware/cnc", f"{a},{b}"))  # b: 404 -> not found, read
    assert "not read" not in action_output.results.output_message


# -- An unexpected error on the fetch is that id's failure ----------------------------------------------------


def test_an_unexpected_error_on_the_fetch_is_that_ids_note(
    monkeypatch, action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    # The fetch branch: `classify` returns None -> `unexpected error (<Class>)`.
    a, b, c = sha1("f1"), sha1("f2"), sha1("f3")
    for rid in (a, b, c):
        gib.set_record("malware/cnc", rid, _rec(rid))
    real = core()._fetch_by_id

    def flaky(poller, collection, rid, state):
        if rid == b:
            raise KeyError("PLANT-KEY")
        return real(poller, collection, rid, state)

    monkeypatch.setattr(core(), "_fetch_by_id", flaky)
    run(get_ti_record, [], params("malware/cnc", f"{a},{b},{c}"))
    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_COMPLETED
    first, second, third = rows(action_output)
    assert first["found"] is True and third["found"] is True
    assert second["found"] is False and second["note"] == "unexpected error (KeyError)"
    assert "PLANT-KEY" not in results.output_message


# -- A feed-view 404 is told apart with the grant probe ------------------------------------------------------


class TestFeedView404:
    def test_granted_collection_404_names_the_collection(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.fail("updated", 404, {"message": "not found"})
        run(get_ti_record, [], params("compromised/discord", "1100000000000000001"))
        message = action_output.results.output_message
        assert action_output.results.execution_state.value == EXECUTION_STATE_FAILED
        assert "not available at this API" in message and "compromised/discord" in message
        assert paths(gib_session).count("/api/v2/user/granted_collections") == 1  # The probe ran

    def test_a_404_from_the_probe_too_blames_the_api_url(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # A wrong API URL (or a proxy stripping the path) 404s every route - the probe
        # tells it apart from a collection missing at this API.
        gib.fail("updated", 404, {"message": "not found"})
        gib.fail("granted_collections", 404, {"message": "not found"})
        run(get_ti_record, [], params("compromised/discord", "1100000000000000001"))
        message = action_output.results.output_message
        assert action_output.results.execution_state.value == EXECUTION_STATE_FAILED
        assert "API URL is wrong" in message and "not available at this API" not in message

    def test_a_collection_not_granted_says_so(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        gib.fail("updated", 404, {"message": "not found"})
        gib.granted_collections = [g for g in gib.granted_collections if g.get("collection") != "compromised/discord"]
        run(get_ti_record, [], params("compromised/discord", "1100000000000000001"))
        message = action_output.results.output_message
        assert action_output.results.execution_state.value == EXECUTION_STATE_FAILED
        assert "not among this account's granted entries" in message and "API URL is wrong" not in message


# -- Ids are de-duplicated on their normalised form -----------------------------------------------------------


class TestDedupAfterNormalising:
    def test_the_same_hex_id_in_two_cases_is_one_request(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        rid = sha1("dup")
        gib.set_record("malware/cnc", rid, _rec(rid))
        run(get_ti_record, [], params("malware/cnc", f"{rid.upper()},{rid}"))
        assert [p for p in paths(gib_session) if p.startswith("/api/v2/malware/cnc/")] == [f"/api/v2/malware/cnc/{rid}"]
        assert len(rows(action_output)) == 1

    def test_an_ipv4_mapped_form_and_its_ipv4_are_one_request(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.set_record("suspicious_ip/tor_node", IP_ID, _rec(IP_ID))
        run(get_ti_record, [], params("suspicious_ip/tor_node", f"::ffff:{IP_ID},{IP_ID}"))
        assert paths(gib_session).count(f"/api/v2/suspicious_ip/tor_node/{IP_ID}") == 1
        assert len(rows(action_output)) == 1

    def test_duplicates_after_normalising_do_not_count_toward_the_limit(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        ids = [sha1(f"lim{i}") for i in range(10)]
        for rid in ids:
            gib.set_record("malware/cnc", rid, _rec(rid))
        run(get_ti_record, [], params("malware/cnc", ",".join(ids + [ids[0].upper()])))  # 11 written, 10 distinct
        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        assert len(rows(action_output)) == 10


# -- Hex ids compare case-insensitively on both sides --------------------------------------------------------


class TestServerCase:
    def test_an_upper_case_id_from_the_by_id_route_matches(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        rid = sha1("srv-upper")
        gib.set_record("malware/cnc", rid, _rec(rid.upper()))
        run(get_ti_record, [], params("malware/cnc", rid))
        (row,) = rows(action_output)
        assert row["found"] is True and row["note"] is None

    def test_an_upper_case_id_from_the_feed_view_matches(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        rid = sha1("srv-upper-leak")
        gib.set_updated_pages("osi/public_leak", [_page([_rec(rid.upper())])])
        run(get_ti_record, [], params("osi/public_leak", rid))
        (row,) = rows(action_output)
        assert row["found"] is True


# -- The page-cap and time-budget partial markers ------------------------------------------------------------


def _ip_rec(n: int, **fields) -> dict:
    return {"id": f"rec-{n:04d}", "seqUpdate": 1_700_000_000_000_000 + n, **fields}


def _hits(*pairs: tuple[str, int]) -> list[dict]:
    return [
        {"apiPath": path, "count": count, "label": path, "link": f"https://tap.group-ib.com/{path}"}
        for path, count in pairs
    ]


def _insight(platform: PlatformWrites) -> str:
    (message,) = [m for w, m, _ in platform.insights if w.lower() == LOOKUP_IP.lower()]
    return message


class TestPartialMarkers:
    def test_a_page_cap_after_kept_records_is_partial(
        self, monkeypatch, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP_PAGES", 2)
        monkeypatch.setattr(
            "group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 10
        )  # full pages of 10: the feed is not exhausted
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 5000)))
        first = _page([_ip_rec(1, cnc=LOOKUP_IP)] + [_ip_rec(10 + i, cnc=f"{LOOKUP_IP}0") for i in range(9)])
        rest = [_page([_ip_rec(100 * n + i, cnc=f"{LOOKUP_IP}0") for i in range(10)]) for n in range(1, 5)]
        gib.set_updated_pages("malware/cnc", [first] + rest)
        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Max records": "50"})
        assert "malware/cnc (1+ records, partial: page cap" in _insight(platform)

    def test_a_time_budget_cut_after_kept_records_is_partial(
        self, monkeypatch, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        clock = FakeClock()
        monkeypatch.setattr("group_ib_ti.core.enrichment._clock", clock)
        monkeypatch.setattr("group_ib_ti.core.feed._clock", clock)
        gib.on_updated = clock.ticker(70)
        monkeypatch.setattr(
            "group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 10
        )  # full pages of 10: the feed is not exhausted
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 50)))
        page1 = _page([_ip_rec(1, cnc=LOOKUP_IP)] + [_ip_rec(10 + i, cnc=f"{LOOKUP_IP}0") for i in range(9)])
        page2 = _page([_ip_rec(200 + i, cnc=LOOKUP_IP) for i in range(10)])
        gib.set_updated_pages("malware/cnc", [page1, page2])
        run(
            search_ti,
            [create_entity(LOOKUP_IP, EntityType.ADDRESS)],
            {"Max records": "50"},
            input_context=deadline_in(100),
        )
        assert "malware/cnc (1+ records, partial: time budget" in _insight(platform)

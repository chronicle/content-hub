"""`Get TI Record by ID`: id forms, the feed-view 404, per-id failures."""

from __future__ import annotations

import time

import pytest
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from group_ib_ti.actions import get_ti_record

from ..core.product import MockGroupIBTI
from ..core.session import GroupIBTISession, query_params
from ..fixtures.generate import sha1
from .enrich_helpers import FakeClock, run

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


# -- Suspicious_ip/* takes IPv4 only ------------------------------------------------------------------------


class TestSuspiciousIpIsIpv4Only:
    @pytest.mark.parametrize("bad", ["2001:db8::1", "fe80::1%eth0", "::1", "2001:DB8::7"])
    def test_an_ipv6_or_scoped_form_is_refused_by_position_before_any_request(
        self, bad: str, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        # The feeds hold IPv4; tor_node answers a malformed IP with 500 (~1 min of
        # retries).
        run(get_ti_record, [], params("suspicious_ip/tor_node", bad))
        assert [p for p in paths(gib_session) if p.startswith("/api/v2/suspicious_ip/")] == []
        (row,) = rows(action_output)
        assert row["id"] is None and row["position"] == 1 and "IPv4" in row["note"]

    def test_an_ipv4_mapped_ipv6_form_is_sent_as_its_ipv4(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.set_record("suspicious_ip/tor_node", IP_ID, _rec(IP_ID))
        run(get_ti_record, [], params("suspicious_ip/tor_node", f"::ffff:{IP_ID}"))
        assert f"/api/v2/suspicious_ip/tor_node/{IP_ID}" in paths(gib_session)
        (row,) = rows(action_output)
        assert row["found"] is True and row["id"] == IP_ID


# -- Hex ids are lower-cased before sending and comparing ---------------------------------------------------


class TestHexIdsAreLowerCased:
    def test_an_upper_case_public_leak_id_is_sent_and_matched_in_lower_case(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        rid = sha1("leak-upper")
        gib.set_updated_pages("osi/public_leak", [_page([_rec(rid)])])
        run(get_ti_record, [], params("osi/public_leak", rid.upper()))
        (asked,) = [
            query_params(r.request)
            for r in gib_session.request_history
            if r.request.url.path.endswith("/osi/public_leak/updated")
        ]
        assert asked["q"] == f"id:{rid}"
        (row,) = rows(action_output)
        assert row["found"] is True and row["id"] == rid

    def test_an_upper_case_messenger_id_is_matched(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        rid = sha1("msg-upper")[:32]
        gib.set_updated_pages("compromised/messenger", [_page([_rec(rid)])])
        run(get_ti_record, [], params("compromised/messenger", rid.upper()))
        (row,) = rows(action_output)
        assert row["found"] is True

    def test_an_upper_case_forty_hex_by_id_is_matched(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        rid = sha1("cnc-upper")
        gib.set_record("malware/cnc", rid, _rec(rid))
        run(get_ti_record, [], params("malware/cnc", rid.upper()))
        assert f"/api/v2/malware/cnc/{rid}" in paths(gib_session)
        (row,) = rows(action_output)
        assert row["found"] is True


# -- A 404 on the feed-view route names the collection ------------------------------------------------------


def test_a_404_on_the_feed_view_says_the_collection_is_not_available(
    action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    # It was "the API URL is wrong" - a per-collection condition, like Search TI's
    # wording.
    gib.fail("updated", 404, {"message": "not found"})
    run(get_ti_record, [], params("compromised/discord", "1100000000000000001"))
    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_FAILED
    assert "compromised/discord" in results.output_message and "not available at this API" in results.output_message
    assert "API URL is wrong" not in results.output_message


# -- Branches no test pinned ---------------------------------------------------------------------------------


class TestPinnedBranches:
    def test_a_by_id_answer_with_another_id_is_a_mismatch(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        rid = sha1("asked")
        gib.set_record("malware/cnc", rid, _rec(sha1("answered")))
        run(get_ti_record, [], params("malware/cnc", rid))
        (row,) = rows(action_output)
        assert row["found"] is False and row["record"] is None and "differs" in row["note"]

    def test_a_204_is_not_found_after_exactly_one_grant_probe(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.fail("by_id", 204, "")
        run(get_ti_record, [], params("malware/cnc", f"{sha1('a')},{sha1('b')}"))
        assert paths(gib_session).count("/api/v2/user/granted_collections") == 1
        assert [r["note"] for r in rows(action_output)] == [get_ti_record_core().NOT_FOUND_204_NOTE] * 2

    def test_a_suspicious_ip_400_without_not_found_is_a_per_id_failure(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.fail("by_id", 400, {"code": 3, "message": "bad request"})
        run(get_ti_record, [], params("suspicious_ip/vpn", IP_ID))
        (row,) = rows(action_output)
        assert row["found"] is False and row["note"] != get_ti_record_core().NOT_FOUND_IP_NOTE and "400" in row["note"]

    def test_the_400_not_found_reading_applies_only_to_suspicious_ip(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.fail("by_id", 400, {"code": 3, "message": "not found"})
        run(get_ti_record, [], params("malware/cnc", sha1("x")))
        (row,) = rows(action_output)
        assert row["note"] != get_ti_record_core().NOT_FOUND_IP_NOTE and "400" in row["note"]

    def test_the_budget_is_checked_before_each_id_after_the_first(
        self, monkeypatch, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        core = get_ti_record_core()
        clock = FakeClock()
        monkeypatch.setattr(core, "_clock", clock)
        monkeypatch.setattr(core, "action_deadline", lambda _s: clock.now + 5)
        real_fetch = core._fetch_by_id

        def slow_fetch(*args, **kwargs):  # every by-id answer takes 10 s
            clock.now += 10
            return real_fetch(*args, **kwargs)

        monkeypatch.setattr(core, "_fetch_by_id", slow_fetch)
        a, b = sha1("first"), sha1("second")
        gib.set_record("malware/cnc", a, _rec(a))
        gib.set_record("malware/cnc", b, _rec(b))
        run(get_ti_record, [], params("malware/cnc", f"{a},{b}"))
        assert [p for p in paths(gib_session) if p.startswith("/api/v2/malware/cnc/")] == [f"/api/v2/malware/cnc/{a}"]
        assert [r["note"] for r in rows(action_output)] == [None, core.BUDGET_NOTE]
        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED

    def test_requests_are_paced_between_ids(
        self, monkeypatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        sleeps: list[float] = []
        monkeypatch.setattr(time, "sleep", lambda s: sleeps.append(s))
        ids = [sha1(f"p{i}") for i in range(3)]
        for rid in ids:
            gib.set_record("malware/cnc", rid, _rec(rid))
        run(get_ti_record, [], params("malware/cnc", ",".join(ids)))
        assert sleeps.count(get_ti_record_core().PACE_SECONDS) == 2  # between ids, not before the first

    def test_the_feed_view_asks_for_one_record(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        rid = "1100000000000000001"
        gib.set_updated_pages("compromised/discord", [_page([_rec(rid)])])
        run(get_ti_record, [], params("compromised/discord", rid))
        (asked,) = [
            query_params(r.request) for r in gib_session.request_history if r.request.url.path.endswith("/updated")
        ]
        assert asked["limit"] == "1"


# -- An unexpected error is that id's failure, never the run's ---------------------------------------------


def test_an_unexpected_error_on_one_id_keeps_the_others_and_names_the_class_only(
    monkeypatch, caplog: pytest.LogCaptureFixture, action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    core = get_ti_record_core()
    a, b = sha1("ok"), sha1("boom")
    gib.set_record("malware/cnc", a, _rec(a))
    gib.set_record("malware/cnc", b, _rec(b))
    real = core.maybe_mask
    calls = {"n": 0}

    def flaky(record, collection, mask):
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("PLANT-SECRET-TEXT")
        return real(record, collection, mask)

    monkeypatch.setattr(core, "maybe_mask", flaky)
    with caplog.at_level("DEBUG"):
        run(get_ti_record, [], params("malware/cnc", f"{a},{b}"))
    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
    first, second = rows(action_output)
    assert first["found"] is True and second["found"] is False and second["note"] == "unexpected error (RuntimeError)"
    assert "PLANT-SECRET-TEXT" not in caplog.text and "PLANT-SECRET-TEXT" not in results.output_message


def get_ti_record_core():
    from group_ib_ti.core import ti_record

    return ti_record


class TestNothingReadIsNotNothingFound:
    """An id the API could not answer for is not "not found". When that is true of every id that was asked, the
    run did not establish anything and ends FAILED; one id that was read or answered "no such record" is enough
    for the run to complete, with the others noted."""

    def test_every_id_failing_on_the_server_ends_failed(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        a, b = sha1("down-1"), sha1("down-2")
        gib.set_record("malware/cnc", a, _rec(a))
        gib.set_record("malware/cnc", b, _rec(b))
        gib.fail("by_id", 503)

        run(get_ti_record, [], params("malware/cnc", f"{a},{b}"))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.result_value is False
        assert "No record could be read from malware/cnc" in results.output_message
        assert "2 record ID(s)" in results.output_message and "synthetic fault" not in results.output_message
        assert [row["found"] for row in rows(action_output)] == [False, False]  # the rows are kept

    def test_one_id_read_keeps_the_run_completed(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        a, b = sha1("up"), sha1("down")
        gib.set_record("malware/cnc", a, _rec(a))
        gib.set_record("malware/cnc", b, _rec(b))
        gib.fail("by_id", 503, after=1)

        run(get_ti_record, [], params("malware/cnc", f"{a},{b}"))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
        assert "1 not read" in results.output_message

    def test_an_id_that_does_not_exist_is_a_completed_run(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        run(get_ti_record, [], params("malware/cnc", sha1("nobody")))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False


class TestOnlyAFailureWorthRetryingFailsTheRun:
    """The FAILED ending tells the user to run the action again, so it is for server and connection errors only.
    A failure that would repeat - an id the server cannot parse, a route that answers 500 for an unknown id - stays
    that id's note in a completed run."""

    def test_an_unknown_phishing_group_id_is_a_completed_run(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.fail("by_id", 500)

        run(get_ti_record, [], params("attacks/phishing_group", sha1("unknown-group")))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False
        assert "Run the action again" not in results.output_message

    def test_an_id_the_server_cannot_parse_is_a_completed_run(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.fail("by_id", 400)

        run(get_ti_record, [], params("malware/cnc", sha1("unparsed")))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False

    def test_one_id_not_found_and_one_server_error_is_a_completed_run(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.fail("by_id", 503, after=1)  # the first id answers 404 (no such record), the second 503

        run(get_ti_record, [], params("malware/cnc", f"{sha1('absent')},{sha1('down')}"))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False
        assert "1 not read" in results.output_message

    def test_the_failed_message_keeps_the_ids_refused_before_any_request(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.fail("by_id", 503)

        run(get_ti_record, [], params("suspicious_ip/tor_node", f"notanip,{IP_ID}"))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert "1 record ID(s) got a server or connection error" in results.output_message
        assert "1 record ID(s) refused before any request" in results.output_message


def test_the_definition_and_the_readme_say_when_the_run_fails() -> None:
    import yaml

    from ..common import INTEGRATION_PATH

    description = yaml.safe_load((INTEGRATION_PATH / "actions" / "get_ti_record.yaml").read_text(encoding="utf-8"))[
        "description"
    ]
    readme = " ".join((INTEGRATION_PATH / "README.md").read_text(encoding="utf-8").split())
    for text in (" ".join(description.split()), readme):
        assert "when no ID got an answer and one of them met a server or connection error, the run ends FAILED" in text
    assert len(description) <= 2050

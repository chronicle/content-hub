"""Get Report: one report record by id from a report feed, trimmed, masked, bounded, summarised.

The by-id route answers the bare record (the same keys as the ``/updated`` item); an unknown id is a 404 -
trusted as "no such report" only once ``user/granted_collections`` proved the API URL and the grant.
"""

from __future__ import annotations

import json

import pytest
import requests
import yaml
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from group_ib_ti.actions import get_report
from group_ib_ti.core.case_feeds import LIST_BOUND
from group_ib_ti.core.masking import SECRET_PLACEHOLDER
from group_ib_ti.core.report import REPORT_COLLECTIONS, REPORT_KEYS, trim_report

from ..common import INTEGRATION_PATH, result_example
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI, load_fixture
from ..core.session import GroupIBTISession
from ..fixtures.generate import REPORT_IDS
from .enrich_helpers import run

FIXTURE = {c: f"report_{c.replace('/', '_')}.json" for c in REPORT_COLLECTIONS}
TITLES = {
    "apt/threat": "Synthetic APT campaign report",
    "hi/threat": "Synthetic cybercrime campaign report",
    "apt/threat_actor": "Synthetic Actor",
    "hi/threat_actor": "Synthetic Actor",
    "malware/malware": "SynthStealer",
    "hi/analytic": "Synthetic intelligence insights - January 2026",
}


def params(collection: str = "apt/threat", report_id: str | None = None) -> dict:
    return {"Report collection": collection, "Report ID": REPORT_IDS[collection] if report_id is None else report_id}


def paths(gib_session: GroupIBTISession) -> list[str]:
    return [r.request.url.path for r in gib_session.request_history]


def result(action_output: MockActionOutput) -> dict:
    return action_output.results.json_output.json_result


class TestGetReport:
    @pytest.mark.parametrize("collection", REPORT_COLLECTIONS)
    def test_each_report_collection_is_fetched_by_id_and_summarised(
        self,
        collection: str,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        record = load_fixture(FIXTURE[collection])
        gib.set_record(collection, REPORT_IDS[collection], record)

        run(get_report, [], params(collection))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
        # One GET by id, nothing else (a found report needs no probe).
        assert paths(gib_session) == [f"/api/v2/{collection}/{REPORT_IDS[collection]}"]
        out = result(action_output)
        assert set(out) == REPORT_KEYS, set(out)
        assert out["collection"] == collection and out["id"] == REPORT_IDS[collection] and out["found"] is True
        assert out["title"] == TITLES[collection]  # `title` on reports, `name` on actors and malware
        assert out["report"]["id"] == REPORT_IDS[collection]
        assert out["notes"] == []
        # The case insight carries the title and the dates, never the description body.
        ((title, content),) = platform.case_insights
        assert title == TITLES[collection] and collection in content and REPORT_IDS[collection] in content
        assert "Nothing here is real" not in content
        for key, value in out["dates"].items():
            assert value in content, key
        assert f"{collection} report" in results.output_message and TITLES[collection] in results.output_message

    def test_an_empty_or_absent_portal_link_is_null_not_invented(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # apt/hi threat and actor records carry no portalLink and malware/malware an empty one: the result then says
        # null rather than inventing a portal URL pattern.
        gib.set_record("malware/malware", REPORT_IDS["malware/malware"], load_fixture("report_malware_malware.json"))
        run(get_report, [], params("malware/malware"))
        assert result(action_output)["portal_link"] is None

    def test_the_records_own_portal_link_is_carried_when_it_has_one(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        record = {**load_fixture("report_apt_threat.json"), "portalLink": "https://tap.group-ib.com/threats/example"}
        gib.set_record("apt/threat", REPORT_IDS["apt/threat"], record)
        run(get_report, [], params("apt/threat"))
        assert result(action_output)["portal_link"] == "https://tap.group-ib.com/threats/example"
        assert "https://tap.group-ib.com/threats/example" in action_output.results.output_message

    def test_the_dates_are_the_records_report_dates(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        record = load_fixture("report_apt_threat.json")
        gib.set_record("apt/threat", REPORT_IDS["apt/threat"], record)

        run(get_report, [], params("apt/threat"))

        assert result(action_output)["dates"] == {
            "published": record["datePublished"],
            "first_seen": record["dateFirstSeen"],
            "last_seen": record["dateLastSeen"],
            "created": record["createdAt"],
            "updated": record["updatedAt"],
        }

    def test_an_unknown_id_is_not_found_after_one_probe(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        # A wrong id is an answer, not a failure - once the one probe proved the API URL and the grant.
        run(get_report, [], params("hi/threat", "f" * 40))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False
        assert paths(gib_session) == [f"/api/v2/hi/threat/{'f' * 40}", "/api/v2/user/granted_collections"]
        out = result(action_output)
        assert out["found"] is False and out["report"] == {} and out["title"] is None
        assert out["notes"] == ["no such report (HTTP 404)"]
        assert platform.case_insights == []
        assert "no such report" in results.output_message and "HTTP 404" in results.output_message

    def test_a_404_on_the_probe_is_the_api_url(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        gib.fail("granted_collections", 404, {"code": 404, "message": "Not Found"})

        run(get_report, [], params("hi/threat", "f" * 40))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert "API URL" in results.output_message and "/api/v2/" in results.output_message
        assert result(action_output)["found"] is False and "no such report" not in json.dumps(result(action_output))

    def test_a_404_on_a_collection_the_account_is_not_granted_names_the_grant(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.granted_collections = [g for g in gib.granted_collections if g.get("collection") != "hi/threat"]

        run(get_report, [], params("hi/threat", "f" * 40))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert (
            "hi/threat is not among this account's granted entries" in results.output_message
            and "Ping" in results.output_message
        )
        assert "Not Found" not in results.output_message  # the server's text is not repeated

    @pytest.mark.parametrize("status", [401, 403])
    def test_credentials_failures_end_failed(
        self, status: int, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.fail("by_id", status, {"code": 1, "message": "Forbidden"})

        run(get_report, [], params("apt/threat_actor"))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert "rejected the credentials" in results.output_message
        if status == 403:
            assert "apt/threat_actor is not granted" in results.output_message and "Ping" in results.output_message
        else:
            assert "not granted" not in results.output_message
        assert len(gib_session.request_history) == 1  # no probe on a credentials failure

    @pytest.mark.parametrize(("status", "phrase"), [(429, "HTTP 429"), (503, "HTTP 503")])
    def test_unavailable_ends_failed(
        self, status: int, phrase: str, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.fail("by_id", status, {"code": 9, "message": "slow down"})
        run(get_report, [], params("hi/threat_actor"))
        results = action_output.results
        assert (
            results.execution_state.value == EXECUTION_STATE_FAILED
            and "unavailable" in results.output_message
            and phrase in results.output_message
        )

    @pytest.mark.parametrize(
        ("body", "fragment"),
        [
            ([], "list[0] instead of an object"),
            ({"count": 0, "items": []}, "dict{count, items} instead of an object with a string 'id'"),
            ({"id": 42, "title": "x"}, "instead of an object with a string 'id'"),
            (None, "null instead of an object"),
        ],
    )
    def test_a_body_of_the_wrong_shape_is_named_by_type_and_keys(
        self, body, fragment: str, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.fail("by_id", 200, body)

        run(get_report, [], params("apt/threat"))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert fragment in results.output_message, results.output_message
        assert (
            "Traceback" not in results.output_message
            and "42" not in results.output_message.split("instead of")[0].split("answered")[-1]
        )

    @pytest.mark.parametrize(
        ("overrides", "fragment"),
        [
            ({"Report collection": "compromised/account_group"}, "Report collection must be one of"),
            ({"Report collection": ""}, "Report collection must be one of"),
            ({"Report ID": ""}, "Report ID is required"),
            ({"Report ID": '"abc"'}, "no quotes, slashes or spaces"),
            ({"Report ID": "abc/def"}, "no quotes, slashes or spaces"),
            ({"Report ID": "abc def"}, "no quotes, slashes or spaces"),
            ({"Report ID": "x" * 129}, "no quotes, slashes or spaces"),
            # `updated` is the feed route - `apt/threat/updated` answers a page
            # envelope (`{count, items, seqUpdate}`) that passed the /updated shape rule and read as a found report.
            ({"Report ID": "updated"}, "not a reserved path segment (updated)"),
            ({"Report ID": "Updated"}, "not a reserved path segment (updated)"),
            ({"Report ID": "UPDATED"}, "not a reserved path segment (updated)"),
        ],
    )
    def test_bad_parameters_fail_before_any_request(
        self, overrides: dict, fragment: str, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        run(get_report, [], {**params("apt/threat"), **overrides})

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and fragment in results.output_message
        assert "Traceback" not in results.output_message
        assert result(action_output)["found"] is False  # the result JSON is written on every path
        assert gib_session.request_history == []

    def test_a_report_id_is_trimmed_and_the_collection_matched_case_insensitively(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.set_record("apt/threat", REPORT_IDS["apt/threat"], load_fixture("report_apt_threat.json"))
        run(get_report, [], {"Report collection": " APT/Threat ", "Report ID": f"  {REPORT_IDS['apt/threat']} "})
        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        assert paths(gib_session) == [f"/api/v2/apt/threat/{REPORT_IDS['apt/threat']}"]

    def test_an_oversized_report_is_dropped_from_the_result_with_a_note(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # The platform fails a run whose JSON output exceeds max_json_result_size and returns nothing at all:
        # the report body goes first, the summary (title, dates, link) stays.
        record = {
            **load_fixture("report_hi_threat.json"),
            **{f"description{k}": "x" * 50_000 for k in range(20)},
        }  # One string is capped at 65,536 chars, so the bulk is many strings under the cap
        gib.set_record("hi/threat", REPORT_IDS["hi/threat"], record)

        run(get_report, [], params("hi/threat"), input_context={"max_json_result_size": 1})

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
        out = result(action_output)
        assert out["found"] is True and out["title"] == TITLES["hi/threat"] and out["report"] == {}
        assert out["notes"] == ["report body omitted: the result would exceed the platform's JSON size limit"]
        assert len(platform.case_insights) == 1

    def test_a_long_report_body_arrives_whole(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        # Get Report does not apply the 65,536-char string cap (malware/malware and hi/threat descriptions can be
        # longer) - a report body stays whole; the result-size guard (next test) is its only bound.
        body = "d" * 150_000
        gib.set_record(
            "hi/threat", REPORT_IDS["hi/threat"], {**load_fixture("report_hi_threat.json"), "description": body}
        )
        run(get_report, [], params("hi/threat"))
        assert result(action_output)["report"]["description"] == body

    def test_one_body_over_the_result_budget_is_still_omitted(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # With the string cap gone from Get Report, a single huge body must still trip the size guard.
        gib.set_record(
            "hi/threat",
            REPORT_IDS["hi/threat"],
            {**load_fixture("report_hi_threat.json"), "description": "x" * 1_200_000},
        )
        run(get_report, [], params("hi/threat"), input_context={"max_json_result_size": 1})
        out = result(action_output)
        assert out["report"] == {} and out["notes"] == [
            "report body omitted: the result would exceed the platform's JSON size limit"
        ]

    def test_the_log_carries_counts_and_ids_never_the_report_text(
        self, caplog: pytest.LogCaptureFixture, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        record = load_fixture("report_apt_threat.json")
        gib.set_record("apt/threat", REPORT_IDS["apt/threat"], record)

        with caplog.at_level("INFO"):
            run(get_report, [], params("apt/threat"))

        assert "Nothing here is real" not in caplog.text and record["description"] not in caplog.text


class TestGetReportEdgeCases:
    # The record read and the probe never saw a transport fault in a test.
    @pytest.mark.parametrize(
        "exc",
        [
            requests.exceptions.Timeout("synthetic read timeout"),
            requests.exceptions.ConnectionError("synthetic connection drop"),
        ],
        ids=["timeout", "drop"],
    )
    @pytest.mark.parametrize("route", ["by_id", "granted_collections"])
    def test_a_transport_fault_on_the_record_read_or_the_probe_ends_failed_with_a_classified_message(
        self, route: str, exc: Exception, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        report_id = REPORT_IDS["hi/threat"] if route == "by_id" else "f" * 40  # an unknown id makes the probe fire
        gib.set_record("hi/threat", REPORT_IDS["hi/threat"], load_fixture("report_hi_threat.json"))
        gib.raise_on(route, exc, times=1)

        run(get_report, [], params("hi/threat", report_id))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.result_value is False
        assert "Group-IB API" in results.output_message and "Traceback" not in results.output_message
        assert "synthetic" not in results.output_message  # the classified sentence, not the transport text
        assert action_output.results.json_output.json_result["found"] is False and platform.case_insights == []

    @pytest.mark.parametrize("dots", [".", "..", "..."])
    def test_a_report_id_made_of_dots_fails_before_any_request_with_result_json(
        self, dots: str, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        # `.` and `..` passed the id regex; ciaops then raised InputException,
        # which nothing classified - a traceback in run history and no result JSON.
        run(get_report, [], params("apt/threat", dots))
        results = action_output.results
        assert (
            results.execution_state.value == EXECUTION_STATE_FAILED
            and "Report ID must be a single identifier" in results.output_message
        )
        assert "Traceback" not in results.output_message
        assert result(action_output)["found"] is False
        assert gib_session.request_history == []

    def test_the_result_carries_the_masked_record_and_the_threat_intel_content(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, caplog: pytest.LogCaptureFixture
    ) -> None:
        # Masking was pinned at the unit level only - replacing `trim_report` by
        # the raw record kept the suite green. A planted secret-shaped key must reach the result as the placeholder,
        # while the record's actor handles and victims (threat-intel content, by design) do reach it.
        record = load_fixture("report_hi_threat.json")
        planted = {
            **record,
            "password": "Synthetic-Secret-9!",
            "files": [{"name": "dump.txt", "password": "Synthetic-Secret-10!"}],
        }
        gib.set_record("hi/threat", REPORT_IDS["hi/threat"], planted)

        with caplog.at_level("DEBUG"):
            run(get_report, [], {**params("hi/threat"), "Mask sensitive data": "true"})  # Masking is opt-in

        out = result(action_output)
        assert out["found"] is True
        text = json.dumps(out)
        assert (
            "Synthetic-Secret-9!" not in text
            and "Synthetic-Secret-10!" not in text
            and "Synthetic-Secret" not in caplog.text
        )
        assert (
            out["report"]["password"] == SECRET_PLACEHOLDER
            and out["report"]["files"][0]["password"] == SECRET_PLACEHOLDER
        )
        # The fixture is not empty on the targeting fields the API populates on hi/threat.
        assert out["report"]["contacts"] and out["report"]["forumsAccounts"] and out["report"]["targetedCompany"]
        assert out["report"]["targetDomain"] and out["report"]["targetedPartnersAndClients"]
        assert any("user-" in json.dumps(a) for a in out["report"]["forumsAccounts"])


def test_trim_report_masks_secret_shaped_keys_and_bounds_long_lists() -> None:
    record = {
        "id": "r1",
        "title": "t",
        "password": "hunter2",
        "indicators": [{"n": i} for i in range(LIST_BOUND + 50)],
        "nested": {"token": "abc"},
    }
    trimmed = trim_report(record, "apt/threat", mask=True)  # The switch is explicit
    assert trimmed["password"] == SECRET_PLACEHOLDER
    assert len(trimmed["indicators"]) <= LIST_BOUND + 1  # bound_lists keeps a marker element at most
    assert "hunter2" not in json.dumps(trimmed)
    assert record["password"] == "hunter2"  # the input is not mutated


def test_the_get_report_definition_matches_the_code() -> None:
    doc = yaml.safe_load((INTEGRATION_PATH / "actions" / "get_report.yaml").read_text(encoding="utf-8"))
    params_ = {p["name"]: p for p in doc["parameters"]}
    assert set(params_) == {"Report collection", "Report ID", "Mask sensitive data"}  # The switch
    assert params_["Report ID"]["is_mandatory"] is True and params_["Report collection"]["is_mandatory"] is True
    # No dropdown (a test pins that no action offers a `Collection` DDL again): the allowed names are in the
    # description.
    assert params_["Report collection"]["type"] == "string" and all(
        c in params_["Report collection"]["description"] for c in REPORT_COLLECTIONS
    )
    assert doc["script_result_name"] == "is_success" and doc["name"] == "Get Report"
    example = json.loads(result_example(doc))
    assert set(example) == REPORT_KEYS
    assert example["collection"] in REPORT_COLLECTIONS and example["found"] is True

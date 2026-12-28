"""Behaviour of Google SecOps that its documentation leaves open, covered both ways.

The case merge API answers with ``newCaseId`` and does not say whether the
merged cases continue under the destination's id or under a new one, nor
whether a merged-away case can still be read. The integration must end in
the same place in every combination: one case, one live incident, every
comment and insight once.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest
from TIPCommon.data_models import CaseDetails

from vega.core import secops_cases
from vega.tests.sim.modules import constants
from vega.tests.sim.platform import OnePlatformSoarApi, use_client

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

    from vega.tests.sim.world import World

JOB_ID = "Vega - Sync Cases_job-1"


def _index(world: World) -> SingleJson:
    return json.loads(world.secops.job_context[(JOB_ID, constants.JOB_INDEX_CONTEXT_KEY)])


def _two_cases(world: World) -> tuple[object, object, object, object]:
    first = world.vega.add_incident("Okta takeover", signals=3)
    world.wait(1)
    second = world.vega.add_incident("Mailbox rule", signals=2)
    world.settle()
    return first, second, world.secops.case_of(first.id), world.secops.case_of(second.id)


def _signal_ids(case: object) -> list[str]:
    return sorted(alert.ticket_id.rsplit(":", 1)[1] for alert in case.alerts if ":signal:" in alert.ticket_id)


def _incident_alert_tickets(case: object) -> object:
    return sorted(alert.ticket_id for alert in case.alerts if ":signal:" not in alert.ticket_id)


VARIANTS = pytest.mark.parametrize(
    ("new_case_id", "merged_readable"),
    [(False, True), (True, True), (False, False), (True, False)],
    ids=["same case, readable", "new case, readable", "same case, unreadable", "new case, unreadable"],
)


@VARIANTS
def test_a_merge_in_vega_ends_in_one_case_with_everything_once(
    world: World, new_case_id: bool, merged_readable: bool
) -> None:
    world.secops.merge_creates_new_case = new_case_id
    world.secops.merged_cases_readable = merged_readable
    source, target, source_case, target_case = _two_cases(world)
    world.vega.add_comment(source, "Checked the sign-in logs")
    world.secops.analyst_comment(target_case, "Blocked the IP")
    world.cycle(15)
    world.vega.merge([source], target)
    world.cycle(20)
    live = world.secops.live_cases()
    assert len(live) == 1
    case = live[0]
    assert (case.id not in (source_case.id, target_case.id)) == new_case_id
    assert len(_signal_ids(case)) == len(set(_signal_ids(case))) == 5
    assert len(case.alerts) == 5
    assert len([text for text in world.secops.comment_texts(case) if "Checked the sign-in logs" in text]) == 1
    assert len([row for row in target.comments if "Blocked the IP" in row["text"]]) == 1
    contents = [row["content"] for row in case.insights]
    assert len(contents) == len(set(contents))
    assert target.user_status == "OPEN" and source.user_status == "MERGED"
    assert not [1 for _at, operation in world.vega.calls if operation == "mergeIncidents"]
    index = _index(world)
    assert set(index["cases"]) == {str(case.id)} and not index["pending"]
    assert not world.job_failures


@VARIANTS
def test_a_merge_in_secops_merges_the_incidents_in_vega_once(
    world: World, new_case_id: bool, merged_readable: bool
) -> None:
    world.secops.merge_creates_new_case = new_case_id
    world.secops.merged_cases_readable = merged_readable
    # A platform that keeps no record of the merge: the status of the merged case is the only evidence.
    world.secops.merges_recorded = False
    world.job_params["merge_vega_incidents"] = True
    first, second, first_case, second_case = _two_cases(world)
    world.secops.analyst_comment(second_case, "Blocked the IP")
    world.settle()
    merged_case = world.secops.analyst_merge(first_case, second_case)
    world.cycle(20)
    merges = [1 for _at, operation in world.vega.calls if operation == "mergeIncidents"]
    assert [case.id for case in world.secops.open_cases()] == [merged_case.id]
    if not merged_readable:
        # SecOps no longer returns the merged cases: the case continues them, and nothing is merged in Vega.
        assert not merges and (first.user_status, second.user_status) == ("OPEN", "OPEN")
        assert len([text for text in world.secops.comment_texts(merged_case) if "separate incidents" in text]) == 1
        assert len([text for text in world.secops.comment_texts(merged_case) if "Blocked the IP" in text]) == 1
        assert not world.job_failures
        return
    assert len(merges) == 1
    assert (first.user_status, second.user_status) == ("OPEN", "MERGED")
    contents = [row["content"] for row in merged_case.insights]
    assert len(contents) == len(set(contents))
    assert len([row for row in first.comments if "Blocked the IP" in row["text"]]) == 1
    assert len([text for text in world.secops.comment_texts(merged_case) if "Blocked the IP" in text]) == 1
    index = _index(world)
    assert set(index["cases"]) == {str(merged_case.id)} and not index["pending"]
    assert not world.job_failures


def test_two_incidents_sharing_a_case_without_a_case_merge_are_never_merged_in_vega(world: World) -> None:
    """What a rule that groups Vega alerts by entities would produce: alerts of several incidents in one case."""
    first = world.vega.add_incident("Okta takeover", signals=2)
    second = world.vega.add_incident("Mailbox rule", signals=2)
    world.run_connector()
    cases = list(world.secops.cases.values())
    # Put every alert into the first case, the way entity-based grouping would.
    for case in cases[1:]:
        for alert in case.alerts:
            alert.case_id = cases[0].id
        cases[0].alerts.extend(case.alerts)
        case.alerts = []
        del world.secops.cases[case.id]
    world.cycle(10)
    assert not [1 for _at, operation in world.vega.calls if operation == "mergeIncidents"]
    assert first.user_status == second.user_status == "OPEN"
    assert any("check the alert grouping rule" in line for line in world.logger.messages("info"))


# ------------------------------------------------------------------ the two calls TIPCommon 2.4.1 has no function for


class _Response:
    def __init__(self, body: SingleJson | None = None, fails: bool = False, status: int = 200) -> None:
        self._body, self._fails, self.status_code = body or {}, fails, status

    def raise_for_status(self) -> None:
        if self._fails:
            raise RuntimeError("404 Not Found")

    def json(self) -> SingleJson:
        return self._body


def test_a_merge_in_secops_is_proven_by_the_record_secops_writes_on_the_surviving_case(world: World) -> None:
    """As a real instance behaves: the merged-away case is gone, and the surviving case's wall names it."""
    world.job_params["merge_vega_incidents"] = True
    first, second, first_case, second_case = _two_cases(world)
    world.settle()
    merged_case = world.secops.analyst_merge(first_case, second_case)
    world.cycle(20)
    assert [1 for _at, operation in world.vega.calls if operation == "mergeIncidents"] == [1]
    assert (first.user_status, second.user_status) == ("OPEN", "MERGED")
    assert [case.id for case in world.secops.open_cases()] == [merged_case.id]
    assert not world.job_failures


def test_with_the_switch_off_the_recorded_merge_leaves_both_incidents_and_tells_both_sides_once(world: World) -> None:
    first, second, first_case, second_case = _two_cases(world)
    world.settle()
    merged_case = world.secops.analyst_merge(first_case, second_case)
    world.cycle(20)
    assert not [1 for _at, operation in world.vega.calls if operation == "mergeIncidents"]
    assert (first.user_status, second.user_status) == ("OPEN", "OPEN")
    assert len([text for text in world.secops.comment_texts(merged_case) if "separate incidents" in text]) == 1
    assert not world.job_failures


class _Session:
    def __init__(self, responses: tuple[_Response] | tuple[object, ...]) -> None:
        self.posts, self._responses = [], list(responses)

    def post(self, url: str, json: SingleJson | None = None, timeout: tuple[int, int] | None = None) -> _Response:
        assert timeout, "a request to SecOps without a time limit can hold the job"
        self.posts.append((url, json))
        return self._responses.pop(0)


class _Soar:
    API_ROOT = "https://soar.test/api"

    def __init__(self, *responses: object) -> None:
        self.session = _Session(responses)


@pytest.mark.parametrize(
    ("body", "expected"),
    [({"newCaseId": 2044, "isRequestValid": True}, 2044), ({"isRequestValid": True}, 1001), ({}, 1001)],
    ids=["a new id", "no id", "an empty answer"],
)
def test_a_case_merge_reports_the_case_that_holds_the_alerts_afterwards(body: SingleJson, expected: int) -> None:
    soar = _Soar(_Response(body))
    assert secops_cases.merge_cases(soar, "https://chronicle.test/v1beta/cases:merge", 1001, 1002) == expected
    assert soar.session.posts == [
        ("https://chronicle.test/v1beta/cases:merge", {"casesIds": [1002, 1001], "caseToMergeWith": 1001})
    ]


def test_a_case_merge_secops_refuses_is_an_error() -> None:
    soar = _Soar(_Response({"isRequestValid": False, "errors": ["case 1002 is closed"]}))
    with pytest.raises(RuntimeError, match="case 1002 is closed"):
        secops_cases.merge_cases(soar, "https://chronicle.test/v1beta/cases:merge", 1001, 1002)


class _UnifiedApi(OnePlatformSoarApi):
    def __init__(self, response: _Response) -> None:
        self.requests, self._response = [], response

    def _make_request(
        self,
        method: object,
        endpoint: str,
        params: object = None,
        json_payload: SingleJson | None = None,
        headers: object = None,
    ) -> _Response:
        self.requests.append((method.value, endpoint, json_payload))
        return self._response


def test_reopen_uses_the_chronicle_api_on_the_unified_platform(monkeypatch: pytest.MonkeyPatch) -> None:
    api = _UnifiedApi(_Response())
    use_client(monkeypatch, api)
    soar = _Soar()
    secops_cases.reopen_case(soar, 1001, "[Vega] INC-1 was reopened in Vega.")
    assert api.requests == [
        (
            "POST",
            "/cases:executeBulkReopen",
            {"casesIds": [1001], "reopenComment": "[Vega] INC-1 was reopened in Vega."},
        )
    ]
    assert not soar.session.posts


def test_reopen_falls_back_to_the_route_earlier_versions_used(monkeypatch: pytest.MonkeyPatch) -> None:
    use_client(monkeypatch, _UnifiedApi(_Response(fails=True)))
    soar = _Soar(_Response())
    secops_cases.reopen_case(soar, 1001, "reopened")
    assert soar.session.posts == [
        (
            "https://soar.test/api/external/v1/cases/ExecuteBulkReopenCase",
            {"casesIds": [1001], "reopenComment": "reopened"},
        )
    ]


def test_reopen_reports_the_first_error_when_both_routes_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    use_client(monkeypatch, _UnifiedApi(_Response(fails=True)))
    with pytest.raises(Exception, match="404"):
        secops_cases.reopen_case(_Soar(_Response(fails=True)), 1001, "reopened")


class _Paged(OnePlatformSoarApi):
    def __init__(self, pages: list[SingleJson] | list[_Response]) -> None:
        self.requests, self._pages = [], list(pages)

    def _make_request(
        self,
        method: object,
        endpoint: str,
        params: SingleJson | None = None,
        json_payload: object = None,
        headers: object = None,
    ) -> _Response:
        self.requests.append((method.value, endpoint, dict(params or {})))
        page = self._pages.pop(0)
        return page if isinstance(page, _Response) else _Response(page)


class _SdkComments:
    def __init__(self, rows: list[SingleJson] | None = None, fails: bool = False) -> None:
        self.calls, self._rows, self._fails = 0, rows or [], fails

    def fetch_case_comments(self, case_id: int) -> list[SingleJson] | None:
        self.calls += 1
        if self._fails:
            raise RuntimeError("410 Gone: /external/v1/cases/comments")
        return self._rows


def test_comments_are_read_from_the_chronicle_api_on_the_unified_platform(monkeypatch: pytest.MonkeyPatch) -> None:
    api = _Paged([
        {
            "caseComments": [{"comment": "first", "userOwnerFullName": "Dana Levi", "createTime": "1797000000000"}],
            "nextPageToken": "t2",
        },
        {"caseComments": [{"comment": "gone", "isDeleted": True, "createTime": "2026-12-11T14:44:00Z"}]},
    ])
    use_client(monkeypatch, api)
    sdk = _SdkComments()
    rows = secops_cases.read_case_comments(sdk, 1001)
    assert [(row["comment"], row["is_deleted"], row["creator_full_name"]) for row in rows] == [
        ("first", False, "Dana Levi"),
        ("gone", True, None),
    ]
    assert rows[0]["creation_time_unix_time_in_ms"] == 1797000000000
    assert api.requests == [
        ("GET", "/cases/1001/caseComments", {"pageSize": 1000}),
        ("GET", "/cases/1001/caseComments", {"pageSize": 1000, "pageToken": "t2"}),
    ]
    # The legacy route, which Google retires on 2027-03-31, is not called.
    assert sdk.calls == 0


def test_a_case_without_comments_reads_as_empty_without_the_legacy_route(monkeypatch: pytest.MonkeyPatch) -> None:
    use_client(monkeypatch, _Paged([{}]))
    sdk = _SdkComments()
    assert secops_cases.read_case_comments(sdk, 1001) == []
    assert sdk.calls == 0


@pytest.mark.parametrize(
    "answer", [_Response(fails=True), {"caseComments": [{"text": "other shape"}]}, {"caseComments": "x"}]
)
def test_comments_fall_back_to_the_sdk_route_when_the_chronicle_api_cannot_be_used(
    monkeypatch: pytest.MonkeyPatch, answer: SingleJson | _Response
) -> None:
    use_client(monkeypatch, _Paged([answer]))
    sdk = _SdkComments(rows=[{"comment": "from the SDK"}])
    assert secops_cases.read_case_comments(sdk, 1001) == [{"comment": "from the SDK"}]
    assert sdk.calls == 1


def test_comments_report_the_chronicle_error_when_both_routes_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    use_client(monkeypatch, _Paged([_Response(fails=True)]))
    with pytest.raises(Exception, match="404"):
        secops_cases.read_case_comments(_SdkComments(fails=True), 1001)


def test_a_soar_only_platform_reads_comments_through_the_sdk(monkeypatch: pytest.MonkeyPatch) -> None:
    use_client(monkeypatch, object())
    sdk = _SdkComments(rows=[{"comment": "x"}])
    assert secops_cases.read_case_comments(sdk, 1001) == [{"comment": "x"}]


_CASE = {"id": 1001, "displayName": "INC-1 - Case", "status": "OPENED", "alertCount": 91}


class _CaseApi(_Paged):
    """The unified platform's client as ``read_case`` uses it: the case, then the pages of its alert list."""

    def _build_expand_params(self, expand: object) -> object:
        return {"expand": ",".join(expand)} if expand else {}


def _alert_rows(start: int, count: int) -> list[SingleJson]:
    return [
        {"identifier": f"A{index}", "displayName": f"Alert {index}", "ticketId": f"T{index}"}
        for index in range(start, start + count)
    ]


def test_a_case_with_more_alerts_than_one_page_is_read_to_its_end(monkeypatch: pytest.MonkeyPatch) -> None:
    api = _CaseApi([
        dict(_CASE),
        {"caseAlerts": _alert_rows(0, 60), "nextPageToken": "t2"},
        {"caseAlerts": _alert_rows(60, 31)},
    ])
    use_client(monkeypatch, api)
    detail = secops_cases.read_case(object(), 1001, case_expand=["tags"], alert_expand=["ClosureDetails"])
    assert len(detail.alerts) == 91 and detail.alert_count == 91
    assert [request[1] for request in api.requests] == [
        "/cases/1001",
        "/cases/1001/caseAlerts",
        "/cases/1001/caseAlerts",
    ]
    assert api.requests[0][2] == {"expand": "tags"}
    assert api.requests[1][2] == {"expand": "ClosureDetails", "pageSize": 200}
    assert api.requests[2][2]["pageToken"] == "t2"


def test_a_case_that_was_merged_away_is_reported_as_not_found(monkeypatch: pytest.MonkeyPatch) -> None:
    """Seen on a real instance: SecOps deletes the merged-away case and answers 404."""
    api = _CaseApi([_Response(status=404)])
    use_client(monkeypatch, api)
    with pytest.raises(LookupError, match="404"):
        secops_cases.read_case(object(), 1027, case_expand=["tags"], alert_expand=[])


def _tipcommon_answers(monkeypatch: pytest.MonkeyPatch, body: SingleJson) -> None:
    """The Chronicle read fails, and TIPCommon parses this body, whatever it is, as the case."""
    use_client(monkeypatch, _CaseApi([_Response(fails=True)]))
    monkeypatch.setattr(
        secops_cases, "get_case_overview_details", lambda soar, case_id, **kwargs: CaseDetails.from_json(dict(body))
    )


def test_when_the_chronicle_read_fails_the_case_comes_back_as_tipcommon_reads_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _tipcommon_answers(monkeypatch, {**_CASE, "alertCount": 3, "alertCards": _alert_rows(0, 3)})
    detail = secops_cases.read_case(object(), 1001, case_expand=["tags"], alert_expand=[])
    assert (detail.id_, len(detail.alerts), detail.alert_count) == (1001, 3, 3)


def test_on_the_unified_platform_a_case_with_part_of_its_alerts_is_a_failed_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TIPCommon returns the first 50 alerts. A sync or a merge decision on those would be a decision on half a case."""
    _tipcommon_answers(monkeypatch, {**_CASE, "alertCards": _alert_rows(0, 50)})
    with pytest.raises(ValueError, match="50 of the 91 alerts"):
        secops_cases.read_case(object(), 1001, case_expand=["tags"], alert_expand=[])


def test_a_comment_that_quotes_a_merge_record_is_not_evidence_of_a_merge(monkeypatch: pytest.MonkeyPatch) -> None:
    quoted = '{"kind": 19, "newValueJson": "{\\"sourcesCasesIds\\":[4935],\\"destinationCaseId\\":4936}"}'
    records = [
        {"activityType": "COMMENT", "activityKind": "COMMENT", "activityDataJson": json.dumps({"comment": quoted})},
        {"activityKind": "COMMENT", "comment": quoted},
    ]
    api = _CaseApi([{"caseWallRecords": records}])
    use_client(monkeypatch, api)
    assert secops_cases.merged_sources(object(), 4936) == set()


@pytest.mark.parametrize(
    "body",
    [
        {**_CASE, "id": 1002, "alertCards": _alert_rows(0, 50)},
        {**_CASE, "alertCards": []},
        {"error": {"code": 503, "message": "The service is currently unavailable.", "status": "UNAVAILABLE"}},
    ],
    ids=["another case", "no alerts although the case counts 91", "an error body"],
)
def test_what_tipcommon_reads_is_a_failed_read_when_it_is_not_the_case_with_its_alerts(
    monkeypatch: pytest.MonkeyPatch, body: SingleJson
) -> None:
    _tipcommon_answers(monkeypatch, body)
    with pytest.raises(ValueError, match="case 1001"):
        secops_cases.read_case(object(), 1001, case_expand=["tags"], alert_expand=[])


def test_a_case_that_holds_no_alert_is_not_a_failed_read(monkeypatch: pytest.MonkeyPatch) -> None:
    _tipcommon_answers(monkeypatch, {**_CASE, "alertCount": 0, "alertCards": []})
    detail = secops_cases.read_case(object(), 1001, case_expand=["tags"], alert_expand=[])
    assert (detail.id_, detail.alerts) == (1001, [])


def test_the_merge_record_on_the_surviving_case_names_the_merged_cases(monkeypatch: pytest.MonkeyPatch) -> None:
    """The record a real instance wrote when case 1027 was merged into case 1026."""
    record = {
        "activityType": "CASE_LINK",
        "activityKind": "MERGE_CASES",
        "activityDataJson": '{"kind": 19, "comment": "Cases [1027] were merged into Case [1026]", '
        '"newValueJson": "{\\"sourcesCasesIds\\":[1027],\\"destinationCaseId\\":1026}"}',
    }
    api = _CaseApi([{"caseWallRecords": [{"activityKind": "CASE_STAGE_CHANGED", "activityDataJson": "{}"}, record]}])
    use_client(monkeypatch, api)
    assert secops_cases.merged_sources(object(), 1026) == {"1027"}


def test_the_merge_record_is_found_whatever_the_api_calls_its_kind(monkeypatch: pytest.MonkeyPatch) -> None:
    """Inside the platform a job gets the same record with numeric kinds and unescaped data."""
    record = {
        "activityKind": 19,
        "activityData": {"newValue": {"sourcesCasesIds": [1026, 1027], "destinationCaseId": 4925}},
    }
    api = _CaseApi([{"caseWallRecords": [record]}])
    use_client(monkeypatch, api)
    assert secops_cases.merged_sources(object(), 4925) == {"1026", "1027"}


@pytest.mark.parametrize("kind", ["MERGE_CASES", "MergeCases", "Merge Cases", 19, "19"])
def test_the_merge_record_is_found_however_secops_spells_its_kind(
    monkeypatch: pytest.MonkeyPatch, kind: int | str
) -> None:
    record = {
        "activityKind": kind,
        "activityData": {"newValue": {"sourcesCasesIds": [1027], "destinationCaseId": 1026}},
    }
    use_client(monkeypatch, _CaseApi([{"caseWallRecords": [record]}]))
    assert secops_cases.merged_sources(object(), 1026) == {"1027"}


def test_the_merge_record_is_unknown_not_empty_when_the_wall_cannot_be_read(monkeypatch: pytest.MonkeyPatch) -> None:
    api = _CaseApi([_Response(fails=True)])
    use_client(monkeypatch, api)
    assert secops_cases.merged_sources(object(), 1026) is None


def test_a_wall_without_a_merge_record_reads_as_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    api = _CaseApi([{"caseWallRecords": [{"activityKind": "CASE_STAGE_CHANGED", "activityDataJson": "{}"}]}])
    use_client(monkeypatch, api)
    assert secops_cases.merged_sources(object(), 1026) == set()

"""What happens when Vega or SecOps fails halfway, or answers with something that cannot be used."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import TYPE_CHECKING

import pytest
import requests

from vega.core import case_content, connection, constants, secops_cases
from vega.core.AlertPackager import _signal_link
from vega.core.case_content import INSIGHT_MAX_CHARS, build_incident_insight, incident_link
from vega.core.checkpoint import ConnectorState
from vega.core.comment_sync import comment_fingerprint, vega_comments_for_case
from vega.core.exceptions import (
    VegaConnectionException,
    VegaException,
    VegaRateLimitException,
    VegaUnavailableException,
    VegaValidationException,
)
from vega.core.feed import FeedPosition, read_changes
from vega.core.IngestionPipeline import IngestionPipeline
from vega.core.rate_limit import RateLimitController, parse_retry_after_seconds
from vega.core.utils import parse_backfill_days, parse_lookback_minutes
from vega.core.vega_events import read_alerts_events
from vega.core.VegaManager import VegaClientConfig, VegaManager
from vega.tests.sim.modules import job_step_modules
from vega.tests.sim.secops import OPEN
from vega.tests.sim.vega import _error

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.types import SingleJson

    from vega.core.feed import FetchPage
    from vega.tests.sim.world import World

KEY_ID, KEY = "key-id-3f2a", "key-value-9c1b"
OLD = "2026-12-01T00:00:00Z"
CLOSE_ENDING = " \nAll attached playbooks and playbook blocks have been terminated.\nAll Alerts were closed."


def _uuid(index: int) -> str:
    return f"019e1b27-5119-7822-bde3-{index:012d}"


class _Session:
    """Answers every request with the same status, or raises the same error."""

    def __init__(self, answer: int | Exception) -> None:
        self.answer, self.sent = answer, 0

    def request(self, method: str, url: str, **kwargs: object) -> SimpleNamespace:
        self.sent += 1
        if isinstance(self.answer, Exception):
            raise self.answer
        body = {"message": "upstream"}
        return SimpleNamespace(status_code=self.answer, text="", headers={}, json=lambda: body)


def _client(answer: int | Exception) -> tuple[VegaManager, _Session]:
    session = _Session(answer)
    config = VegaClientConfig(api_root="https://api.vega.io", access_key_id=KEY_ID, access_key=KEY)
    manager = VegaManager(config, session=session, sleeper=lambda _seconds: None)
    manager._jwt = "token"
    return manager, session


# ------------------------------------------------------------------ requests to Vega


@pytest.mark.parametrize(
    "write",
    [
        lambda client: client.merge_incidents(["a"], "b"),
        lambda client: client.create_label("Phishing"),
        lambda client: client.update_incidents({"incidentIds": ["a"], "comment": "Confirmed"}),
        lambda client: client.update_incidents({"incidentIds": ["a"], "verdict": {"value": "BENIGN"}}),
        lambda client: client.update_alerts({"alertIds": ["a"], "comment": "Confirmed"}),
    ],
)
def test_a_write_that_would_count_twice_is_sent_once_when_vega_answers_with_a_server_error(
    write: Callable[[VegaManager], object],
) -> None:
    client, session = _client(502)
    with pytest.raises(VegaUnavailableException):
        write(client)
    assert session.sent == 1


@pytest.mark.parametrize(
    "call",
    [
        lambda client: client.graphql("query { x }"),
        lambda client: client.update_incidents({"incidentIds": ["a"], "userStatus": "RESOLVED"}),
        lambda client: client.modify_incident_labels("a", ["b"], attach=True),
    ],
)
def test_a_request_with_the_same_result_every_time_is_repeated_after_a_server_error(
    call: Callable[[VegaManager], object],
) -> None:
    client, session = _client(502)
    with pytest.raises(VegaUnavailableException):
        call(client)
    assert session.sent > 1


@pytest.mark.parametrize(("sources", "target"), [([], "b"), (["a"], "")])
def test_a_merge_without_a_source_or_a_target_is_not_sent(sources: list[str], target: str) -> None:
    client, session = _client(200)
    with pytest.raises(VegaValidationException):
        client.merge_incidents(sources, target)
    assert session.sent == 0


def test_a_key_that_cannot_be_a_header_is_not_quoted_in_the_error() -> None:
    client, _session = _client(requests.exceptions.InvalidHeader(f"Invalid header value: '{KEY_ID}\\n'"))
    with pytest.raises(VegaConnectionException) as raised:
        client.graphql("query { x }")
    assert KEY_ID not in str(raised.value)
    assert raised.value.__cause__ is None and raised.value.__suppress_context__


def test_no_settings_object_shows_the_access_key() -> None:
    config = VegaClientConfig(api_root="https://api.vega.io", access_key_id=KEY_ID, access_key=KEY)
    resolved = connection.VegaConnection("https://api.vega.io", KEY_ID, KEY, True, "own")
    for shown in (repr(config), repr(resolved)):
        assert KEY not in shown and KEY_ID not in shown


@pytest.mark.parametrize(
    ("value", "seconds"),
    [("inf", None), ("nan", None), ("1e999", None), ("-3", None), ("0", None), ("0.4", 1), ("12.2", 13), (24, 24)],
)
def test_a_retry_after_value_becomes_whole_seconds_or_nothing(value: int | str, seconds: int | None) -> None:
    assert parse_retry_after_seconds(value) == seconds


def test_without_a_time_limit_of_its_own_a_script_does_not_wait_longer_than_a_minute() -> None:
    waits: list[float] = []
    limiter = RateLimitController(sleeper=waits.append)
    assert limiter.on_429(60) == 60
    with pytest.raises(VegaRateLimitException):
        limiter.on_429(3600)
    limiter.on_success()
    assert limiter.on_429(120, remaining_seconds=600) == 120
    assert waits == [60, 120]


def test_vega_throttling_inside_a_good_answer_ends_a_script_without_a_time_limit() -> None:
    """The request itself goes well each time, so the count of refused requests alone never ends the wait."""
    client, _session = _client(200)
    asked: list[str] = []

    def answer(key: str) -> SimpleNamespace:
        asked.append(key)
        assert len(asked) < 50, "the script waits forever"
        body = {"data": {key: {"error": {"code": "TOO_MANY_REQUESTS", "message": "Rate limit exceeded"}}}}
        return SimpleNamespace(status_code=200, text="", headers={}, json=lambda: body)

    client._jwt = "session"
    client.session = SimpleNamespace(request=lambda *_args, **_kwargs: answer("getIncidentTimeline"))
    with pytest.raises(VegaRateLimitException):
        client.get_all_incident_timeline("incident-1")
    client.session = SimpleNamespace(request=lambda *_args, **_kwargs: answer("getAlerts"))
    with pytest.raises(VegaRateLimitException):
        client.get_alerts({}, max_records=5)


def test_a_timeline_vega_stopped_answering_is_not_returned_as_the_whole_timeline() -> None:
    client, _session = _client(200)

    def page(_incident_id: str, limit: int, offset: int) -> SingleJson:
        if offset:
            raise VegaUnavailableException("down")
        return {"events": [{"title": "Sign-in"}] * limit, "total": limit * 3}

    client.get_incident_timeline = page
    with pytest.raises(VegaUnavailableException):
        client.get_all_incident_timeline("incident-1")


# ------------------------------------------------------------------ raw events


class _Events:
    """getAlertsEvents: signal 1 has two pages of rows; the second request fails."""

    def __init__(self, error: Exception) -> None:
        self.error, self.lines, self.asked = error, [], 0

    def log(self, level: str, message: str, *args: object) -> None:
        self.lines.append(message % args)

    def graphql(self, _query: str, variables: SingleJson) -> SingleJson:
        self.asked += 1
        if self.asked > 1:
            raise self.error
        rows = [{"name": f"row-{index}", "alertId": _uuid(1)} for index in range(variables["limit"])]
        return {"getAlertsEvents": {"alerts": [{"alertId": _uuid(1), "total": 9, "returned": 2, "results": rows}]}}


def test_an_outage_between_two_pages_of_events_is_not_taken_for_the_end() -> None:
    with pytest.raises(VegaUnavailableException):
        read_alerts_events(_Events(VegaUnavailableException("down")), [_uuid(1)], page_size=2, tolerant=False)


def test_an_incident_that_goes_on_without_all_its_events_keeps_the_ones_read_before_the_outage() -> None:
    client = _Events(VegaUnavailableException("down"))
    assert len(read_alerts_events(client, [_uuid(1)], page_size=2)[_uuid(1)]) == 2


@pytest.mark.parametrize("inside_the_answer", [False, True])
def test_part_of_a_signals_events_is_never_returned_as_all_of_them(inside_the_answer: bool) -> None:
    """Vega refuses the second page, for a reason that says nothing about its own health."""
    client = _Events(VegaException("alert events could not be retrieved"))
    if inside_the_answer:
        first_page = client.graphql

        def graphql(query: str, variables: SingleJson) -> SingleJson:
            try:
                return first_page(query, variables)
            except VegaException as error:
                refused = {"alertId": _uuid(1), "results": [], "error": {"message": str(error)}}
                return {"getAlertsEvents": {"alerts": [refused]}}

        client.graphql = graphql
    with pytest.raises(VegaException, match="could not read the events of 1 signal"):
        read_alerts_events(client, [_uuid(1)], page_size=2, tolerant=False)
    client.asked = 0
    assert len(read_alerts_events(client, [_uuid(1)], page_size=2)[_uuid(1)]) == 2


def test_an_address_in_vegas_error_is_masked_in_the_log() -> None:
    client = _Events(VegaException("unused"))
    client.graphql = lambda _query, _variables: {
        "getAlertsEvents": {"alerts": [{"alertId": _uuid(1), "error": {"message": "no access for dana@example.com"}}]}
    }
    read_alerts_events(client, [_uuid(1)])
    assert client.lines and "dana@example.com" not in " ".join(client.lines)


# ------------------------------------------------------------------ the change feed


def _pages(*pages: list[SingleJson]) -> tuple[list[tuple[str, int, int]], FetchPage]:
    asked: list[tuple[str, int, int]] = []

    def fetch(updated_from: str, offset: int, limit: int) -> list[SingleJson]:
        asked.append((updated_from, offset, limit))
        assert len(asked) < 20, "the feed does not end"
        return pages[min(len(asked), len(pages)) - 1]

    return asked, fetch


def _changes(*rows: tuple[str, str]) -> list[SingleJson]:
    return [{"id": key, "lastUpdated": time if time == "soon" else f"2026-12-10T{time}:00Z"} for key, time in rows]


def _read(fetch: FetchPage, start: str, page_size: int) -> tuple[list[tuple[str, str]], str]:
    """What was read, each with the time saved after it, and the error that ended the reading."""
    read: list[tuple[str, str]] = []
    try:
        for incident, after in read_changes(fetch, FeedPosition(f"2026-12-10T{start}:00Z"), page_size):
            read.append((incident["id"], after.updated_from[11:16]))
    except VegaException as error:
        return read, str(error)
    return read, ""


def test_a_page_that_ends_before_it_was_asked_from_is_an_error_and_not_the_end() -> None:
    asked, fetch = _pages(_changes(("a", "10:00"), ("b", "08:00")))
    read, error = _read(fetch, "10:00", 2)
    assert read == [("a", "10:00"), ("b", "10:00")]
    assert "when asked for changes from" in error
    assert len(asked) == 1


def test_the_same_page_again_and_again_ends_with_an_error() -> None:
    """A server that does not follow the offset."""
    burst = _changes(*((f"i{index}", "10:00") for index in range(9)))
    asked: list[int] = []

    def fetch(_updated_from: str, offset: int, limit: int) -> list[SingleJson]:
        asked.append(offset)
        assert len(asked) < 20, "the feed does not end"
        return burst[:limit]

    read, error = _read(fetch, "10:00", 2)
    assert read and "the same changed incidents again" in error


def test_the_saved_time_never_passes_an_incident_that_is_still_to_come() -> None:
    _asked, fetch = _pages(_changes(("a", "11:00"), ("b", "13:00"), ("c", "12:00")))
    read, _error = _read(fetch, "10:00", 5)
    assert read == [("a", "11:00"), ("b", "12:00"), ("c", "12:00")]


def test_an_incident_without_a_readable_time_at_the_end_of_a_page_does_not_hold_up_the_next_page() -> None:
    first = _changes(("a", "11:00"), ("b", "soon"))
    asked, fetch = _pages(first, _changes(("a", "11:00"), ("c", "12:00")), _changes(("c", "12:00")))
    read, error = _read(fetch, "10:00", 2)
    assert read == [("a", "11:00"), ("b", "11:00"), ("c", "12:00")]
    assert not error
    assert [updated_from[11:16] for updated_from, _offset, _limit in asked] == ["10:00", "11:00", "12:00"]


def test_two_incidents_without_a_readable_time_are_both_read_when_a_run_stops_between_them() -> None:
    _asked, fetch = _pages(_changes(("a", "11:00"), ("b", "soon"), ("c", "soon"), ("d", "12:00")))
    read, _error = _read(fetch, "10:00", 5)
    assert read == [("a", "11:00"), ("b", "11:00"), ("c", "11:00"), ("d", "12:00")]


def test_a_feed_that_cannot_be_followed_is_reported_and_costs_no_incident(world: World) -> None:
    incident = world.vega.add_incident("Account takeover", signals=1)
    pipeline = IngestionPipeline(manager=SimpleNamespace(), lookback_minutes="10", backfill_days="1")
    pipeline.logger = world.logger
    pipeline._fetch_feed_page = lambda *_args: [{"id": incident.id, "userStatus": "MERGED", "lastUpdated": OLD}] * 50
    state = ConnectorState()
    state.position = FeedPosition("2026-12-10T10:00:00Z")
    summary = pipeline.run(checkpoint=state.dump())
    assert summary["incomplete"]
    assert summary["checkpoint"]["position"]["updated_from"] == "2026-12-10T10:00:00Z"
    assert any("when asked for changes from" in line for line in world.logger.messages("error"))


def _run_from(position: str, changes: list[SingleJson], failing: str, world: World) -> str:
    """The position a run with a lookback of five minutes saves when one incident fails."""
    pipeline = IngestionPipeline(manager=SimpleNamespace(), lookback_minutes="5", backfill_days="1")
    pipeline.logger = world.logger

    def page(updated_from: str, offset: int, limit: int) -> list[SingleJson]:
        return [item for item in changes if item["lastUpdated"] >= updated_from][offset : offset + limit]

    def handle(incident: SingleJson, **_options: object) -> bool:
        if incident["id"] == failing:
            raise RuntimeError("503")
        return False

    pipeline._fetch_feed_page = page
    pipeline._handle_incident = handle
    state = ConnectorState()
    state.position = FeedPosition(position)
    return pipeline.run(checkpoint=state.dump())["checkpoint"]["position"]["updated_from"]


def test_a_run_that_stops_within_the_lookback_does_not_move_the_position_back(world: World) -> None:
    changes = _changes(("a", "10:06"), ("b", "10:08"), ("c", "10:12"))
    assert _run_from("2026-12-10T10:10:00Z", changes, "b", world) == "2026-12-10T10:10:00Z"
    assert _run_from("2026-12-10T10:10:00Z", changes, "c", world) == "2026-12-10T10:10:00Z"
    assert _run_from("2026-12-10T10:10:00Z", changes, "", world) == "2026-12-10T10:12:00Z"


def test_the_same_moment_written_in_another_way_does_not_replace_the_position(world: World) -> None:
    changes = [{"id": "a", "lastUpdated": "2026-12-10T10:10:00.000Z"}]
    assert _run_from("2026-12-10T10:10:00.000000Z", changes, "", world) == "2026-12-10T10:10:00.000000Z"


def test_a_time_that_cannot_be_read_is_never_the_position_to_continue_from() -> None:
    _asked, fetch = _pages([{"id": "a", "lastUpdated": "soon"}])
    [(_incident, after)] = read_changes(fetch, FeedPosition("2026-12-10T10:00:00Z"), 5)
    assert after.updated_from == "2026-12-10T10:00:00Z"


def test_two_incidents_without_an_id_are_not_taken_for_one() -> None:
    same = "2026-12-10T10:00:00Z"
    _asked, fetch = _pages([{"name": "one", "lastUpdated": same}, {"name": "two", "lastUpdated": same}])
    assert len(list(read_changes(fetch, FeedPosition(same), 5))) == 2


# ------------------------------------------------------------------ what the connector saved


@pytest.mark.parametrize(
    "damage",
    [
        {"incidents": ["a"]},
        {"incidents": {"a": {"t": "2026-12-10T10:00:00Z", "s": "abc", "m": 3, "l": "x", "n": None}}},
        {"failures": [1], "forgotten": 7, "legacy_signals": {"a": 1}, "ingested_ids": 5},
        {"v": "two", "hold": [], "related_backfill": "yes"},
    ],
)
def test_a_damaged_field_of_the_saved_state_does_not_stop_the_connector(damage: SingleJson) -> None:
    whole = ConnectorState()
    whole.position = FeedPosition("2026-12-10T10:00:00Z")
    state = ConnectorState.load({**whole.dump(), **damage})
    assert state.position is not None and state.position.updated_from == "2026-12-10T10:00:00Z"
    json.dumps(state.dump())


def test_the_incident_changed_longest_ago_is_dropped_first_whatever_its_fraction_of_a_second() -> None:
    """As text "10:00:00Z" comes after "10:00:00.5Z"."""
    state = ConnectorState()
    state.remember("earlier", "2026-12-10T10:00:00Z")
    state.remember("later", "2026-12-10T10:00:00.5Z")
    state.prune(limit=1)
    assert state.knows("later") and not state.knows("earlier")


def test_an_empty_lookback_or_backfill_means_the_default_the_form_shows() -> None:
    assert parse_lookback_minutes("") == constants.LOOKBACK_DEFAULT == 5
    assert parse_backfill_days(None) == constants.BACKFILL_DEFAULT == 1


# ------------------------------------------------------------------ SecOps answers


class _Answer:
    def __init__(self, body: object, status: int = 200) -> None:
        self.body, self.status_code, self.text = body, status, "body"

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code} for https://internal.example/v1", response=self)

    def json(self) -> object:
        return self.body


def _unified(monkeypatch: pytest.MonkeyPatch, answer: object) -> list[str]:
    asked: list[str] = []

    def request(soar: object, method: str, path: str, *, params: object = None, json: object = None) -> object:
        asked.append(path)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(secops_cases, "is_unified_platform", lambda: True)
    monkeypatch.setattr(secops_cases, "_request", request)
    return asked


def test_a_wall_with_more_pages_than_are_read_is_not_taken_for_the_whole_wall(monkeypatch: pytest.MonkeyPatch) -> None:
    _unified(monkeypatch, _Answer({"caseWallRecords": [], "nextPageToken": "more"}))
    with pytest.raises(ValueError, match="more wall pages"):
        secops_cases.priority_changes(object(), 7)
    assert secops_cases.merged_sources(object(), 7) is None


def test_a_case_read_that_timed_out_is_not_repeated_through_another_route(monkeypatch: pytest.MonkeyPatch) -> None:
    _unified(monkeypatch, requests.Timeout("slow"))
    monkeypatch.setattr(secops_cases, "get_case_overview_details", lambda *a, **k: pytest.fail("asked again"))
    with pytest.raises(requests.Timeout):
        secops_cases.read_case(object(), 7, case_expand=[], alert_expand=[])


@pytest.mark.parametrize(("unified", "requests_sent"), [(True, 1), (False, 2)])
def test_the_user_list_is_asked_for_once_where_every_answer_is_the_whole_list(
    monkeypatch: pytest.MonkeyPatch, unified: bool, requests_sent: int
) -> None:
    asked: list[int] = []

    def cards(chronicle_soar: object, requested_page: int, page_size: int) -> SingleJson:
        asked.append(requested_page)
        return {"objectsList": [{"userName": f"u-{index}"} for index in range(page_size)]}

    monkeypatch.setattr(secops_cases, "is_unified_platform", lambda: unified)
    monkeypatch.setattr(secops_cases, "get_user_profile_cards", cards)
    assert len(secops_cases.list_secops_users(object())) == 100
    assert len(asked) == requests_sent


@pytest.mark.parametrize("recorded", ["{not json", '["a"]'])
def test_a_closing_comment_that_cannot_be_read_is_not_an_empty_one(
    monkeypatch: pytest.MonkeyPatch, recorded: str
) -> None:
    answer = _Answer({"caseWallRecords": [{"activityDataJson": recorded}]})
    client = SimpleNamespace(get_case_close_comment=lambda case_id: answer)
    monkeypatch.setattr(secops_cases, "get_soar_client", lambda soar: client)
    with pytest.raises(ValueError):
        secops_cases.read_closing_comment(object(), 7)
    answer.body = {"caseWallRecords": [{"activityDataJson": "null"}]}
    assert secops_cases.read_closing_comment(object(), 7) == ""


def test_on_a_soar_only_platform_the_instance_is_this_integrations_own(monkeypatch: pytest.MonkeyPatch) -> None:
    """That platform answers with the instances of every integration in the environment."""
    installed = [
        SimpleNamespace(identifier="other-1", integration_identifier="VirusTotal"),
        SimpleNamespace(identifier="vega-1", integration_identifier="Vega"),
    ]
    monkeypatch.setattr(secops_cases, "is_unified_platform", lambda: False)
    monkeypatch.setattr(secops_cases, "get_installed_integrations_of_environment", lambda *a, **k: installed)
    assert secops_cases.integration_instance_identifier(object(), "Vega", "Default Environment") == "vega-1"
    installed.pop()
    assert secops_cases.integration_instance_identifier(object(), "Vega", "Default Environment") == ""


def test_an_instance_that_cannot_be_read_is_reported_without_the_address_asked(monkeypatch: pytest.MonkeyPatch) -> None:
    error = requests.HTTPError("403 for https://internal.example/v1", response=_Answer({}, 403))
    monkeypatch.setattr(connection, "integration_instance_settings", lambda *a: (_ for _ in ()).throw(error))
    with pytest.raises(VegaValidationException) as raised:
        connection.resolve_connection(object(), {}, "Default Environment", "connector")
    assert "SecOps answered 403" in str(raised.value) and "internal.example" not in str(raised.value)


@pytest.mark.parametrize(
    ("recorded", "read"),
    [
        ("\nReset by the service desk." + CLOSE_ENDING, "Reset by the service desk."),
        ("All alerts were closed by the vendor.\nConfirmed." + CLOSE_ENDING, None),
        ("Confirmed.\nAll alerts were closed by the vendor." + CLOSE_ENDING, None),
        ("Confirmed.\nAll attached playbooks and playbook blocks have been terminated by hand.", None),
    ],
)
@pytest.mark.parametrize("unified", [True, False])
def test_every_line_the_analyst_wrote_on_the_close_is_kept(
    monkeypatch: pytest.MonkeyPatch, unified: bool, recorded: str, read: str | None
) -> None:
    legacy = {"activityKind": 9, "description": f"Reason: Malicious\nComment: {recorded}"}
    body = (
        {"caseWallRecords": [{"activityDataJson": json.dumps({"comment": recorded})}]}
        if unified
        else {"objectsList": [None, legacy]}
    )
    client = SimpleNamespace(get_case_close_comment=lambda case_id: _Answer(body))
    monkeypatch.setattr(secops_cases, "get_soar_client", lambda soar: client)
    expected = recorded.removesuffix(CLOSE_ENDING) if read is None else read
    if not recorded.endswith(CLOSE_ENDING):
        # Without what SecOps writes below it, its own sentence cannot be told from the analyst's.
        expected = "Confirmed."
    assert secops_cases.read_closing_comment(object(), 7) == expected


def test_a_user_list_that_is_cut_short_is_not_taken_for_every_user(monkeypatch: pytest.MonkeyPatch) -> None:
    def cards(chronicle_soar: object, requested_page: int, page_size: int) -> SingleJson:
        return {"objectsList": [{"userName": f"u-{requested_page}-{index}"} for index in range(page_size)]}

    monkeypatch.setattr(secops_cases, "is_unified_platform", lambda: False)
    monkeypatch.setattr(secops_cases, "get_user_profile_cards", cards)
    with pytest.raises(ValueError, match="more users"):
        secops_cases.list_secops_users(object())


def test_a_case_without_new_field_values_is_not_written(monkeypatch: pytest.MonkeyPatch) -> None:
    asked = _unified(monkeypatch, _Answer({}))
    secops_cases.set_case_custom_fields(object(), 7, {})
    assert not asked


# ------------------------------------------------------------------ what an analyst sees


@pytest.mark.parametrize("link", ["javascript:alert(1)", "https:///incidents/1", "//evil.example/x", "https://[x"])
def test_only_a_whole_web_address_becomes_a_link(link: str) -> None:
    assert incident_link({"link": link}) == ""
    assert _signal_link({"link": link}, "https://app.vega.io/incidents/1") == ""


def test_a_signal_path_is_opened_on_the_incidents_host() -> None:
    assert _signal_link({"link": "/s/1"}, "https://app.vega.io/incidents/1") == "https://app.vega.io/s/1"
    assert _signal_link({"link": "/s/1"}, "javascript:alert(1)") == ""


_SECTIONS = (
    "Open INC-1 in Vega",
    "Key findings",
    "Recommended response",
    "Suggested next steps",
    "Attack timeline",
)


def _long_investigation() -> tuple[SingleJson, list[SingleJson]]:
    long = "<&> " * 3000
    incident = {
        "vegaUniqueIncidentId": "INC-1",
        "link": "https://app.vega.io/incidents/1",
        "verdictReasoning": long,
        "incidentFindings": [f"{index} {long}" for index in range(40)],
        "recommendedActions": [
            {"name": f"{index} {long}", "description": long, "actionKey": "isolate" if index % 2 else ""}
            for index in range(40)
        ],
    }
    timeline = [{"timestamp": "2026-12-10T10:00:00Z", "summary": f"{index} {long}"} for index in range(40)]
    return incident, timeline


def test_a_long_investigation_is_shortened_in_every_section_of_the_insight() -> None:
    insight = build_incident_insight(*_long_investigation())
    assert len(insight) <= INSIGHT_MAX_CHARS
    assert insight.startswith("<div>") and insight.endswith(" more events in Vega.</i></div>")
    for section in _SECTIONS:
        assert section in insight


def test_an_insight_that_is_still_too_long_loses_its_last_section_first(monkeypatch: pytest.MonkeyPatch) -> None:
    incident, timeline = _long_investigation()
    monkeypatch.setattr(case_content, "_INSIGHT_SIZES", ((100, 3),))
    limit = len(build_incident_insight(incident, timeline)) - 1
    monkeypatch.setattr(case_content, "INSIGHT_MAX_CHARS", limit)
    insight = build_incident_insight(incident, timeline)
    assert len(insight) <= limit
    assert insight.startswith("<div>") and insight.endswith("</div>")
    assert [section in insight for section in _SECTIONS] == [True, True, True, True, False]


# ------------------------------------------------------------------ comments


@pytest.mark.parametrize("text", ["[Vega] [Vega] Escalated", "[Vega] Escalated", "Escalated | see ticket", "Escalated"])
def test_a_copied_comment_is_recognised_as_its_original(text: str) -> None:
    [(_fingerprint, copy)] = vega_comments_for_case([{"text": text}], [], [])
    assert comment_fingerprint(copy) == comment_fingerprint(text)


@pytest.mark.parametrize("author", ["Dana | SOC", "Dana |", "Dana|SOC", "| Dana"])
def test_an_author_name_with_the_separator_in_it_does_not_hide_the_comment(author: str) -> None:
    [(_fingerprint, copy)] = vega_comments_for_case([{"text": "Escalated", "addedBy": author}], [], [])
    assert comment_fingerprint(copy) == comment_fingerprint("Escalated")


# ------------------------------------------------------------------ the Sync Cases job


def _one_case(world: World, **fields: object) -> tuple[object, object]:
    incident = world.vega.add_incident("Account takeover", signals=2, **fields)
    world.settle()
    return incident, world.secops.case_of(incident.id)


def test_one_label_vega_refuses_does_not_hold_back_the_others(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    incident, case = _one_case(world)
    accept = world.vega._modifyObjectLabels

    def refuse_one(query: str, variables: SingleJson) -> SingleJson:
        if world.vega.label_id("Refused") in variables["input"]["labelIds"]:
            return _error("Invalid request fields", error_code_name="INVALID_REQUEST_FIELDS")
        return accept(query, variables)

    monkeypatch.setattr(world.vega, "_modifyObjectLabels", refuse_one)
    for tag in ("Phishing", "Refused", "Payroll"):
        world.secops.analyst_add_tag(case, tag)
    world.cycle(90)
    assert sorted(incident.labels) == ["Payroll", "Phishing"]
    assert "Refused" in case.tags


@pytest.mark.parametrize("call", ["set_title", "set_description"])
def test_a_title_or_description_secops_did_not_take_is_written_on_the_next_run(world: World, call: str) -> None:
    incident, case = _one_case(world)
    world.secops.failing.add(call)
    world.vega.edit(incident, name="Payroll fraud", summary="A new summary of what happened.")
    world.cycle(1)
    if call == "set_title":
        assert "Payroll fraud" not in case.name
    else:
        assert "A new summary of what happened." not in case.description
    world.secops.failing.clear()
    world.cycle(3)
    assert "Payroll fraud" in case.name
    assert "A new summary of what happened." in case.description


def test_a_run_that_could_not_read_its_memory_leaves_the_saved_case_list_and_watermark(world: World) -> None:
    _one_case(world)
    saved = dict(world.secops.job_context)
    read = world._soar_job.get_job_context_property

    def refuse_index(identifier: str, property_key: str) -> str | None:
        if property_key == constants.JOB_INDEX_CONTEXT_KEY:
            raise RuntimeError("503")
        return read(identifier, property_key)

    world._soar_job.get_job_context_property = refuse_index
    world.wait(60)
    world.run_job()
    assert world.job_failures
    assert world.secops.job_context == saved


def test_a_refused_lease_release_does_not_fail_the_run(world: World) -> None:
    _incident, case = _one_case(world)
    write = world._soar_job.set_job_context_property

    def refuse_release(identifier: str, property_key: str, property_value: str) -> None:
        if property_value == "0":
            raise RuntimeError("503")
        return write(identifier, property_key, property_value)

    world._soar_job.set_job_context_property = refuse_release
    world.run_job()
    assert not world.job_failures and case.status == OPEN


def test_the_job_forgets_a_closed_case_that_owes_a_write_after_those_that_owe_nothing(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    _one_case(world)
    run = world.last_job.run
    closed_at = int(run.now_ms) - 1000
    for number in range(40):
        run.index["cases"][str(5000 + number)] = {"i": f"incident-{number}", "c": closed_at + number}
    run.index["pending"] = ["5000", "5001"]
    run.index["retry"] = {"5000": {"n": 1}, "5001": {"n": 1}}
    monkeypatch.setattr(job_step_modules["run"], "_INDEX_MAX_CHARS", len(json.dumps(run.index)) - 800)
    run.save_index()
    kept = run.index["cases"]
    assert "5000" in kept and "5001" in kept and "5002" not in kept
    monkeypatch.setattr(job_step_modules["run"], "_INDEX_MAX_CHARS", 300)
    run.save_index()
    assert "5000" not in run.index["cases"]
    assert not run.index["pending"] and not run.index["retry"]


def test_a_tag_sweep_that_runs_out_of_time_continues_with_the_cases_it_did_not_read(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    discovery = job_step_modules["discovery"]
    _one_case(world)
    run = world.last_job.run
    run.index["cases"] = {str(number): {"i": f"incident-{number}"} for number in range(1, 9)}
    run.index["tag_sweep"] = 0
    read: list[list[int]] = []
    monkeypatch.setattr(discovery, "_TAG_SWEEP_BATCH", 2)
    monkeypatch.setattr(discovery, "get_cases_by_timestamp_filter", lambda **kwargs: read.append(kwargs["case_ids"]))
    monkeypatch.setattr(run, "out_of_time", lambda: len(read) == 1)
    discovery.sweep_tags(run)
    assert read == [[1, 2]]
    monkeypatch.setattr(run, "out_of_time", lambda: False)
    discovery.sweep_tags(run)
    assert read[:3] == [[1, 2], [3, 4], [5, 6]]


@pytest.mark.parametrize("name", ["userName", "displayName", "userFullName", "userEmail"])
def test_the_owner_of_a_case_is_found_by_every_name_secops_may_give(
    world: World, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    two_way = job_step_modules["two_way"]
    user = {"email": "dana@example.com", name: "Dana Levi"}
    monkeypatch.setattr(two_way, "secops_users", lambda run: [user])
    case = SimpleNamespace(case_detail=SimpleNamespace(assigned_user="dana levi"))
    assert two_way.case_owner(None, case) == "dana@example.com"


def test_a_merge_that_continues_under_the_absorbed_cases_id_keeps_what_both_cases_know(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, first_case = _one_case(world)
    second, second_case = _one_case(world)
    world.vega.add_comment(first, "Comment of the first")
    world.vega.add_comment(second, "Comment of the second")
    world.settle()
    for name in ("merges", "case"):
        module = job_step_modules[name]
        if hasattr(module, "merge_cases"):
            monkeypatch.setattr(
                module, "merge_cases", lambda soar, url, into, absorbed: world.secops._merge(absorbed, into)
            )
    # The analyst deleted both copies: only the job's memory says that they were made.
    first_case.comments.clear()
    second_case.comments.clear()
    world.vega.merge([second], first)
    world.cycle(5)
    case = world.secops.case_of(first.id)
    assert not [text for text in world.secops.comment_texts(case) if "Comment of the" in text]

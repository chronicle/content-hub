"""Unit rules of IMC: the shape guard on the IMC routes, the masking rules, the priority table, the re-sync position,
the filter fingerprint, the paced limiter, the retries-off poller for compromised/breached, and the hygiene of what
ships."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

import pytest
import yaml
from ciaops import IMCPoller
from ciaops.exception import InvalidCursorException

from group_ib_ti.core import feed, imc
from group_ib_ti.core.errors import UnexpectedResponseError, validate_response
from group_ib_ti.core.imc import (
    CTX_LAST_UPDATED,
    CTX_SYNC_TOKEN,
    PRIORITY_TABLE,
    GroupIBIMCPoller,
    build_imc_poller,
    case_priority,
    dedupe_incidents,
    filter_fingerprint,
    resync_position,
    window_times,
)
from group_ib_ti.core.masking import SECRET_PLACEHOLDER, mask_record

from ..common import INTEGRATION_PATH, note_is, result_example
from ..core.product import load_fixture
from ..fixtures.generate import (
    IMC_ASSIGNEE_EMAIL,
    IMC_INCIDENT_IDS,
    IMC_PAGE_TOKEN,
    IMC_RULE_AUTHOR_EMAIL,
    IMC_RULE_QUERY_EMAIL,
    IMC_SUMMARY_EMAIL,
    breached,
    imc_incident,
)

INCIDENT_ID = IMC_INCIDENT_IDS[1]
MATCHES_ROUTE = f"imc/incidents/{INCIDENT_ID}/matches/compromised-accounts"


# -- the shape guard on every IMC body ------------------------------------------------------------------


class TestImcShapeRules:
    @pytest.mark.parametrize(
        "body",
        [
            load_fixture("imc_incidents_page.json"),
            load_fixture("imc_incidents_empty_delta.json"),
            load_fixture(
                "imc_incidents_nothing_matches.json"
            ),  # an empty page with "" is the documented nothing-matches answer
            {"incidents": [], "nextSyncToken": IMC_PAGE_TOKEN, "brandNew": 1},  # a new key never fails
        ],
    )
    def test_documented_incident_pages_pass(self, body) -> None:
        validate_response("imc/incidents/updated", body)

    @pytest.mark.parametrize(
        ("body", "fragment"),
        [
            (None, "null instead of an object"),
            ([], "list[0] instead of an object"),
            (
                {"items": [], "nextSyncToken": ""},
                "instead of an object with an 'incidents' list",
            ),  # renamed key: never "caught up"
            ({"incidents": None, "nextSyncToken": ""}, "instead of an object with an 'incidents' list"),
            ({"incidents": ["x"], "nextSyncToken": IMC_PAGE_TOKEN}, "'incidents' containing str instead of objects"),
            ({"incidents": [{"number": 1}], "nextSyncToken": IMC_PAGE_TOKEN}, "without a string 'id'"),
            # The seqUpdate rule's twin: a non-empty page needs a non-empty string token, or the walk re-delivers it for
            # ever.
            ({"incidents": [imc_incident(1)], "nextSyncToken": ""}, "non-empty page"),
            ({"incidents": [imc_incident(1)]}, "non-empty page"),
            ({"incidents": [imc_incident(1)], "nextSyncToken": 42}, "non-empty page"),
            ({"incidents": [], "nextSyncToken": 42}, "'nextSyncToken' is int instead of a string"),
        ],
    )
    def test_incident_pages_of_the_wrong_shape_are_named_by_type_and_keys(self, body, fragment: str) -> None:
        with pytest.raises(UnexpectedResponseError) as info:
            validate_response("imc/incidents/updated", body)
        assert fragment in str(info.value), str(info.value)
        assert IMC_PAGE_TOKEN not in str(info.value) and "Synthetic" not in str(info.value)

    def test_an_incident_by_id_must_be_an_object_with_a_string_id(self) -> None:
        validate_response(f"imc/incidents/{INCIDENT_ID}", load_fixture("imc_incident_by_id.json"))
        for body, fragment in (
            ([], "list[0] instead of an object"),
            ({"incidents": []}, "with a string 'id'"),
            ({"id": 7}, "with a string 'id'"),
        ):
            with pytest.raises(UnexpectedResponseError, match=re.escape(fragment)):
                validate_response(f"imc/incidents/{INCIDENT_ID}", body)

    @pytest.mark.parametrize(
        "body",
        [
            load_fixture("imc_matches_compromisedAccount_page1.json"),
            load_fixture("imc_matches_vulnerability_page1.json"),
            {"matches": []},
        ],
    )
    def test_documented_match_pages_pass(self, body) -> None:
        validate_response(MATCHES_ROUTE, body)

    @pytest.mark.parametrize(
        ("body", "fragment"),
        [
            ({"items": []}, "instead of an object with a 'matches' list"),  # renamed: never "evidence unavailable"
            ({"matches": None}, "instead of an object with a 'matches' list"),
            ({"matches": [1]}, "'matches' containing int instead of objects"),
            ({"matches": [{"info": {}}]}, "without a 'matchInfo' object"),
            ({"matches": [{"matchInfo": {"idInIncident": "x"}}]}, "without a string 'collectionItemId'"),
            ({"matches": [], "nextPageToken": 5}, "'nextPageToken' is int instead of a string"),
        ],
    )
    def test_match_pages_of_the_wrong_shape_are_named(self, body, fragment: str) -> None:
        with pytest.raises(UnexpectedResponseError, match=re.escape(fragment)):
            validate_response(MATCHES_ROUTE, body)

    def test_a_resolved_record_is_an_object_with_an_id_string_or_list(self) -> None:
        validate_response(f"compromised/breached/{'a' * 32}", breached(1))  # `id` is a list on this route
        validate_response(f"compromised/account_group/{'a' * 40}", {"id": "a" * 40, "login": "x"})
        for route in ("compromised/breached", "compromised/account_group", "darkweb/forums", "osi/vulnerability"):
            with pytest.raises(UnexpectedResponseError, match=re.escape("instead of an object with an 'id'")):
                validate_response(f"{route}/{'a' * 32}", {"items": []})
        # hi/threat is a report feed: its by-id body is checked by the report rule (wording pinned there).
        with pytest.raises(UnexpectedResponseError, match=re.escape("instead of an object with a string 'id'")):
            validate_response(f"hi/threat/{'a' * 32}", {"items": []})
        for route in (
            "compromised/breached",
            "compromised/account_group",
            "darkweb/forums",
            "osi/vulnerability",
            "hi/threat",
        ):
            with pytest.raises(UnexpectedResponseError, match=re.escape("instead of an object")):
                validate_response(f"{route}/{'a' * 32}", [])

    def test_the_poller_subclass_runs_the_guard_and_carries_user_agent_and_verify(self, gib, gib_session) -> None:
        poller = build_imc_poller("analyst@example.com", "key", "https://tap.group-ib.com/api/v2/", verify_ssl=False)
        assert isinstance(poller, GroupIBIMCPoller) and isinstance(poller, IMCPoller)
        assert gib_session.verify is False
        assert "Group-IB_TI_Chronicle" in gib_session.headers["User-Agent"]
        gib.fail("imc_updated", 200, {"items": [], "nextSyncToken": ""})
        with pytest.raises(UnexpectedResponseError, match="'incidents' list"):
            poller.send_request(endpoint="imc/incidents/updated", params={})


# -- the retries-off poller for compromised/breached ----------------------------------------------------


class TestBreachedPoller:
    def test_the_retry_free_poller_is_available(self) -> None:
        # The poller is built with the public RetryPolicy.none(), so the flag does not depend on a private mount
        # method.
        from ciaops.transport import RetryPolicy

        assert imc.BREACHED_RETRIES_SUPPORTED is True
        assert (
            build_imc_poller("analyst@example.com", "key", "https://tap.group-ib.com/api/v2/", retries=0).retry_policy
            == RetryPolicy.none()
        )

    def test_the_breached_poller_mounts_an_adapter_without_retries(self, gib_session) -> None:
        poller = build_imc_poller(
            "analyst@example.com", "key", "https://tap.group-ib.com/api/v2/", verify_ssl=True, retries=0
        )
        adapter = gib_session.adapters.get("https://") if hasattr(gib_session, "adapters") else None
        assert poller.retries == 0
        if adapter is not None:  # the mock session may not keep adapters; the poller's own record is the contract
            assert adapter.max_retries.total == 0

    def test_the_envelope_arithmetic_is_documented(self) -> None:
        assert "63 s" in imc.__doc__ and "120 s" in imc.__doc__ and "130" in imc.BREACHED_BUDGET_NOTE


# -- masking rules -----------------------------------------------------------------------------


class TestMasking:
    def test_the_incident_rule_masks_every_planted_personal_value(self) -> None:
        incident = imc_incident(1, assignee=True)
        masked = mask_record(incident, "imc/incidents")
        text = json.dumps(masked)
        for planted in (
            IMC_RULE_AUTHOR_EMAIL,
            IMC_RULE_QUERY_EMAIL,
            IMC_SUMMARY_EMAIL,
            IMC_ASSIGNEE_EMAIL,
            "Nothing here is real",
        ):
            assert planted not in text, planted
        rule = masked["incidentRuleRevision"]["incidentRule"]
        assert rule["author"]["email"] == SECRET_PLACEHOLDER and rule["assignee"]["email"] == SECRET_PLACEHOLDER
        assert masked["assignee"]["email"] == SECRET_PLACEHOLDER
        assert masked["incidentRuleRevision"]["collectionRules"]["breachedDb"]["query"].startswith("[masked query, ")
        assert masked["incidentRuleRevision"]["collectionRules"]["compromisedAccount"]["query"].startswith(
            "[masked query, "
        )
        assert masked["aiSummary"]["title"].startswith("[masked title, ") and masked["aiSummary"][
            "description"
        ].startswith("[masked description, ")
        # Identifiers, counts, enums and dates are kept.
        assert masked["id"] == incident["id"] and masked["number"] == 1 and masked["status"] == incident["status"]
        assert (
            masked["aiSummary"]["level"] == "LEVEL_HIGH"
            and rule["id"] == incident["incidentRuleRevision"]["incidentRule"]["id"]
        )
        assert masked["matchCounts"] == incident["matchCounts"] and rule["author"]["id"] == "100050"
        assert incident["aiSummary"]["title"] != masked["aiSummary"]["title"]  # the input is not mutated

    def test_a_null_summary_and_a_null_assignee_survive_the_rule(self) -> None:
        masked = mask_record(imc_incident(2, ai_summary=False), "imc/incidents")
        assert masked["aiSummary"] is None and masked["incidentRuleRevision"]["incidentRule"]["assignee"] is None

    def test_the_breached_record_rule_masks_password_and_addinfo_as_lists_and_objects(self) -> None:
        record = breached(1)
        masked = mask_record(record, "compromised/breached")
        text = json.dumps(masked)
        assert "Synthetic-Pass-B1!" not in text and "Synthetic PII blob" not in text and "+1-555-0100" not in text
        assert masked["password"] == [SECRET_PLACEHOLDER] and masked["addInfo"] == [SECRET_PLACEHOLDER]
        assert (
            masked["email"] == record["email"] and masked["id"] == record["id"]
        )  # the pointer's own identity is kept deliberately
        as_object = {**record, "addInfo": {"phone": "+1-555-0100", "dob": "1990-01-01"}, "token": "abc"}
        masked = mask_record(as_object, "compromised/breached")
        assert masked["addInfo"] == {"phone": SECRET_PLACEHOLDER, "dob": SECRET_PLACEHOLDER}
        assert masked["token"] == SECRET_PLACEHOLDER  # the case-collection sweep runs on this route too


# -- priority table and incident edge cases -----------------------------------------------------


class TestPriorityAndEdges:
    @pytest.mark.parametrize(
        ("priority", "expected"),
        [(1, 100), (2, 100), (3, 80), (4, 80), (5, 60), (6, 60), (7, 40), (8, 40), (9, -1), (10, -1)],
    )
    def test_every_row_of_the_priority_table(self, priority: int, expected: int) -> None:
        assert case_priority(priority, 60) == (expected, None)
        assert PRIORITY_TABLE[priority] == expected

    @pytest.mark.parametrize("priority", [None, 0, 11, True, "5", 5.5])
    def test_out_of_range_or_non_integer_priority_takes_the_default_with_a_note(self, priority) -> None:
        value, note = case_priority(priority, 40)
        assert value == 40 and note == "out of range or not an integer"

    def test_two_copies_of_one_incident_in_one_run_keep_the_last(self) -> None:
        older = imc_incident(1)
        newer = {**imc_incident(1), "updatedAt": "2026-01-11T14:00:00Z", "status": "INCIDENT_STATUS_RESOLVED"}
        kept = dedupe_incidents([older, imc_incident(2), newer])
        assert [i["id"] for i in kept] == [IMC_INCIDENT_IDS[1], IMC_INCIDENT_IDS[2]]
        assert kept[0]["status"] == "INCIDENT_STATUS_RESOLVED"
        # Order of arrival wins when the stamps cannot be compared.
        kept = dedupe_incidents([
            {**older, "updatedAt": None},
            {**older, "updatedAt": "x", "status": "INCIDENT_STATUS_ON_HOLD"},
        ])
        assert kept[0]["status"] == "INCIDENT_STATUS_ON_HOLD"

    def test_window_times_fall_back_to_created_and_updated_with_a_note(self) -> None:
        incident = imc_incident(1)
        start, end, note = window_times(incident, 0)
        assert start == 1768089600000 and end == 1768132800000 and note is None  # 2026-01-11T00:00Z / T12:00Z
        for broken in ({"windowStart": None, "windowEnd": None}, {"windowStart": "not a date", "windowEnd": ""}):
            start, end, note = window_times({**incident, **broken}, 0)
            assert start == 1768136400000 and end == 1768136410000  # createdAt 13:00:00Z, updatedAt 13:00:10Z
            assert note == "window missing or unparseable: createdAt/updatedAt used"
        start, end, note = window_times(
            {**incident, "windowStart": None, "windowEnd": None, "createdAt": None, "updatedAt": None}, 777
        )
        assert start == end == 777


# -- re-sync position and the filter fingerprint -------------------------------------------------


class TestResync:
    NOW = datetime(2026, 1, 20, 12, 0, tzinfo=timezone.utc)

    def test_a_stored_position_older_than_the_window_wins_minus_the_margin(self) -> None:
        stored = "2026-01-17T12:00:00Z"  # 3 days old, window 1 day
        assert resync_position(stored, 1, self.NOW) == datetime(2026, 1, 17, 11, 55, tzinfo=timezone.utc)

    def test_a_recent_position_yields_now_minus_the_window(self) -> None:
        assert resync_position("2026-01-20T11:00:00Z", 1, self.NOW) == self.NOW - timedelta(days=1)

    @pytest.mark.parametrize("stored", [None, "", "not a date"])
    def test_no_usable_position_yields_now_minus_the_window(self, stored) -> None:
        assert resync_position(stored, 2, self.NOW) == self.NOW - timedelta(days=2)

    def test_the_fingerprint_depends_on_the_filter_only_and_is_stable(self) -> None:
        a = filter_fingerprint({
            "statuses": ["INCIDENT_STATUS_TO_DO", "INCIDENT_STATUS_ON_HOLD"],
            "scoring_from": 70,
            "collections": ["threat"],
        })
        b = filter_fingerprint({
            "collections": ["threat"],
            "scoring_from": 70,
            "statuses": ["INCIDENT_STATUS_ON_HOLD", "INCIDENT_STATUS_TO_DO"],
        })
        assert a == b and len(a) == 64
        assert (
            filter_fingerprint({"statuses": ["INCIDENT_STATUS_TO_DO"], "scoring_from": 70, "collections": ["threat"]})
            != a
        )
        assert filter_fingerprint({}) == filter_fingerprint({"statuses": [], "scoring_from": None, "collections": []})

    def test_the_context_property_names_are_the_documented_ones(self) -> None:
        assert CTX_SYNC_TOKEN == "imc_sync_token" and CTX_LAST_UPDATED == "imc_last_updated_at"


# -- the shared drain takes a cursor_of callable, default unchanged ------------------------------------


class _Portion:
    def __init__(self, sequpdate=None, token=None, items=()):
        self.sequpdate = sequpdate
        self.next_sync_token = token
        self.raw_dict = {"items": list(items)}


def test_drain_default_cursor_is_still_sequpdate() -> None:
    records, cursor = feed.drain(iter([_Portion(5, items=[1]), _Portion(6, items=[2])]))
    assert records == [1, 2] and cursor == 6


def test_drain_cursor_of_reads_another_attribute() -> None:
    portions = [_Portion(token="t1", items=[1]), _Portion(token="t2", items=[2])]
    records, cursor = feed.drain(iter(portions), cursor_of=lambda p: p.next_sync_token)
    assert records == [1, 2] and cursor == "t2"


def test_drain_hands_a_rejected_cursor_to_the_caller_as_the_cause() -> None:
    def walk():
        yield _Portion(token="t1", items=[1])
        raise InvalidCursorException(cursor_param="syncToken", cursor="t1", server_message="decode sync token")

    with pytest.raises(feed.DrainInterrupted) as info:
        feed.drain(walk(), cursor_of=lambda p: p.next_sync_token)
    assert info.value.records == [1] and info.value.last_cursor == "t1" and info.value.portions == 1
    assert isinstance(info.value.error.cause, InvalidCursorException)


# -- one limiter, one and a half seconds, before every request -----------------------------------------


def test_the_limiter_spaces_request_starts_by_its_delay(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = {"now": 100.0}
    slept: list[float] = []

    def sleep(seconds: float) -> None:
        slept.append(seconds)
        clock["now"] += seconds

    monkeypatch.setattr(imc, "_clock", lambda: clock["now"])
    monkeypatch.setattr(imc, "_sleep", sleep)
    limiter = imc.Limiter(1.5)
    starts = []
    for _ in range(4):
        limiter.wait()
        starts.append(clock["now"])
        clock["now"] += 0.4  # the request itself took 0.4 s
    assert slept == pytest.approx([1.1, 1.1, 1.1])  # the first call never waits; afterwards start-to-start is 1.5 s
    assert all(b - a >= 1.5 for a, b in zip(starts, starts[1:]))


# -- contract and what ships ----------------------------------------------------------------


IMC_YAMLS = (
    "actions/get_imc_incident.yaml",
    "actions/list_imc_incident_matches.yaml",
    "actions/resolve_imc_matches.yaml",
    "connectors/ti_imc_incidents_connector.yaml",
)
# Dates that may not reach a result, a note, a YAML, the README or the release note.
BLOCKED_DATES = ("2026-07-16", "2026-07-17", "2026-07-21", "2026-07-22", "2026-06-04", "2026-09-28", "2026-03-31")


def test_no_blocked_date_ships() -> None:
    files = [
        INTEGRATION_PATH / "core" / "imc.py",
        INTEGRATION_PATH / "core" / "masking.py",
        INTEGRATION_PATH / "README.md",
        INTEGRATION_PATH / "docs/release_notes_full.yaml",
        *(INTEGRATION_PATH / p for p in IMC_YAMLS),
        *(INTEGRATION_PATH / "resources").glob("*.json"),  # the JSON result examples ship
    ]
    # The full notes stay in the development repository: swept where they exist. Any other file has to exist.
    files = [path for path in files if path.name != "release_notes_full.yaml" or path.exists()]
    offenders = [f"{p.name}: {d}" for p in files for d in BLOCKED_DATES if d in p.read_text(encoding="utf-8")]
    # The shipped notes too. A `publish_time` of a release already in the content hub (up to 4.0) is public history,
    # whatever day it fell on: only those are left out, every description and every later date is swept.
    shipped = yaml.safe_load((INTEGRATION_PATH / "release_notes.yaml").read_text(encoding="utf-8"))
    swept = "\n".join(
        str(note["description"]) + ("" if float(note["version"]) <= 4.0 else " " + str(note["publish_time"]))
        for note in shipped
    )
    offenders += [f"release_notes.yaml: {d}" for d in BLOCKED_DATES if d in swept]
    assert offenders == [], offenders


def test_the_version_is_the_same_in_the_three_places() -> None:
    import tomllib

    from group_ib_ti.core.config import Config

    pyproject = tomllib.loads((INTEGRATION_PATH / "pyproject.toml").read_text(encoding="utf-8"))
    notes = yaml.safe_load((INTEGRATION_PATH / "docs/release_notes_full.yaml").read_text(encoding="utf-8"))
    assert Config.INTEGRATION_VERSION == pyproject["project"]["version"] == "5.0"
    (latest,) = [n for n in notes if note_is(n, "imc")]
    assert latest["new"] is True and latest.get("removed", False) is False
    for name in (
        "TI IMC Incidents Connector",
        "Get IMC Incident",
        "List IMC Incident Matches",
        "Resolve IMC Matches",
        "TI Collection Connector",
    ):
        assert name in latest["description"], name
    assert (
        "double" in latest["description"].lower() or "twice" in latest["description"].lower()
    )  # the double-ingest warning


def test_the_imc_definitions_match_the_code() -> None:
    from group_ib_ti.core.config import Config

    docs = {name: yaml.safe_load((INTEGRATION_PATH / name).read_text(encoding="utf-8")) for name in IMC_YAMLS}
    connector = docs["connectors/ti_imc_incidents_connector.yaml"]
    assert connector["name"] == Config.GC_IMC_CONNECTOR_SCRIPT_NAME
    params = {p["name"]: p for p in connector["parameters"]}
    assert (
        params["Max incidents per run"]["default_value"] == "100"
        and "100" in params["Max incidents per run"]["description"]
    )
    assert params["First Run Window Days"]["default_value"] == "1"
    assert params["Full re-sync every N runs"]["default_value"] == "0"
    assert {
        "API login",
        "API key",
        "API URL",
        "Verify SSL",
        "Statuses",
        "Minimum scoring",
        "Collections",
        "Default case severity",
        "PythonProcessTimeout",
    } <= set(params)
    assert "Apply hunting rules" not in params and "Collection" not in params
    for name, script_name, expected in (
        (
            "actions/get_imc_incident.yaml",
            Config.GC_GET_IMC_INCIDENT_SCRIPT_NAME,
            {"Incident ID", "Mask sensitive data"},
        ),  # The switch
        (
            "actions/list_imc_incident_matches.yaml",
            Config.GC_LIST_IMC_MATCHES_SCRIPT_NAME,
            {"Incident ID", "Collections", "Max matches per collection"},
        ),
        (
            "actions/resolve_imc_matches.yaml",
            Config.GC_RESOLVE_IMC_MATCHES_SCRIPT_NAME,
            {"Incident ID", "Collections", "Max records", "Mask sensitive data"},
        ),
    ):
        doc = docs[name]
        assert doc["name"] == script_name and doc["script_result_name"] == "is_success"
        names = {p["name"] for p in doc["parameters"]}
        assert names == expected, (name, names)
        assert {p["name"] for p in doc["parameters"] if p["is_mandatory"]} == {"Incident ID"}
        example = json.loads(result_example(doc))
        assert example["found"] is True and "notes" in example
    resolve = docs["actions/resolve_imc_matches.yaml"]
    assert next(p for p in resolve["parameters"] if p["name"] == "Max records")["default_value"] == "10"
    example = json.loads(result_example(resolve))
    assert set(example) == imc.RESOLVE_KEYS and example["summary"]["cap"] == 10
    assert set(json.loads(result_example(docs["actions/list_imc_incident_matches.yaml"]))) == imc.LIST_KEYS
    assert set(json.loads(result_example(docs["actions/get_imc_incident.yaml"]))) == imc.INCIDENT_KEYS
    assert "idInIncident" not in json.dumps([
        json.loads(result_example(d)) for n, d in docs.items() if n.startswith("actions/")
    ])
    # Masking is a switch, default off, on Get IMC Incident, Resolve IMC Matches and the
    # connector - and only there (List IMC Incident Matches returns pointers, nothing to mask).
    switched = {
        n for n, d in docs.items() if any(p["name"] == "Mask sensitive data" for p in d.get("parameters") or [])
    }
    assert switched == {
        "actions/get_imc_incident.yaml",
        "actions/resolve_imc_matches.yaml",
        "connectors/ti_imc_incidents_connector.yaml",
    }, switched


# -- no token and no server text in a ciaops log line ---------------------------------------------------


@pytest.mark.parametrize(
    "logger_name", ["ciaops.pollers.base", "ciaops.pollers.imc", "ciaops.generators.base", "ciaops.generators.imc"]
)
def test_ciaops_log_lines_on_imc_paths_carry_no_token_and_no_cursor_detail(
    logger_name: str, caplog: pytest.LogCaptureFixture
) -> None:
    import logging

    logger = logging.getLogger(logger_name)
    with caplog.at_level("DEBUG"):
        logger.error(
            "Request to "
            "https://tap.group-ib.com/api/v2/imc/incidents/updated?syncToken=SYNTHTOKEN0123456789abcdefghijklmnopqrstuv&x=1 "  # noqa: E501
            "failed: boom"
        )
        logger.warning("IMC match page 2 (pageToken=SYNTHPAGE0123456789): dropped 1 duplicate")
        logger.warning(
            "IMC rejected the syncToken: decode sync token: keyset: invalid token: length 12, want 31. The stored "
            "checkpoint is unusable; start a new sync without one."
        )
    text = caplog.text
    assert "SYNTHTOKEN0123456789" not in text and "SYNTHPAGE0123456789" not in text
    assert "syncToken=<redacted>" in text and "pageToken=<redacted>" in text
    assert "decode sync token" not in text and "keyset" not in text
    assert "IMC rejected the stored cursor (HTTP 400)" in text


def test_urllib3_retry_warnings_on_imc_urls_carry_no_token(caplog: pytest.LogCaptureFixture) -> None:
    # Urllib3 logs "Retrying (...) after connection broken by ...: <path?query>" on
    # its
    # own logger - the feed's syncToken and a match page's pageToken rode along unredacted.
    import logging

    logger = logging.getLogger("urllib3.connectionpool")
    with caplog.at_level("DEBUG"):
        logger.warning(
            "Retrying (%r) after connection broken by '%r': %s",
            "Retry(total=5)",
            "ProtocolError('Connection aborted.')",
            "/api/v2/imc/incidents/updated?syncToken=SYNTHTOKEN0123456789abcdefghijklmnopqrstuv",
        )
        logger.warning(
            "Retrying after connection broken: "
            "/api/v2/imc/incidents/x/matches/darkweb?pageToken=SYNTHPAGE0123456789&sortOrder=SORT_ORDER_DESC"
        )
    text = caplog.text
    assert "SYNTHTOKEN0123456789" not in text and "SYNTHPAGE0123456789" not in text, text
    assert "syncToken=<redacted>" in text and "pageToken=<redacted>" in text


def test_urllib3_retry_debug_lines_on_imc_urls_carry_no_token(caplog: pytest.LogCaptureFixture) -> None:
    # Urllib3.util.retry logs "Incremented Retry for (url='%s')" at DEBUG with the
    # request path and its query - silent by default (the SDK sets no root handler), redacted all the same.
    import logging

    logger = logging.getLogger("urllib3.util.retry")
    with caplog.at_level("DEBUG"):
        logger.debug(
            "Incremented Retry for (url='%s'): %r",
            "/api/v2/imc/incidents/updated?syncToken=SYNTHRETRY0123456789abcdef",
            "Retry(total=4)",
        )
    assert "SYNTHRETRY0123456789" not in caplog.text and "syncToken=<redacted>" in caplog.text, caplog.text


# -- ciaops exceptions that are not ConnectionException ----------------------------------------------


class _Raising:
    def __init__(self, exc: BaseException) -> None:
        self.exc = exc

    def fetch_incident(self, *_a, **_k):
        raise self.exc

    def create_incidents_walk(self, *_a, **_k):
        def pages():  # ciaops raises while the walk is iterated, inside the drain
            raise self.exc
            yield  # pragma: no cover

        return pages()


def test_a_parser_exception_on_the_incident_read_is_a_named_wrong_shape_not_a_traceback() -> None:
    from ciaops.exception import ParserException

    with pytest.raises(UnexpectedResponseError, match="not the incident object"):
        imc.fetch_incident(
            _Raising(ParserException("synthetic parser failure")),
            "a" * 8 + "-aaaa-aaaa-aaaa-" + "a" * 12,
            {"proven": False},
        )


def test_a_parser_exception_on_the_incident_feed_is_a_named_wrong_shape() -> None:
    from ciaops.exception import ParserException

    with pytest.raises(UnexpectedResponseError, match="could not parse as an object"):
        imc._walk_incidents(
            _Raising(ParserException("synthetic parser failure")), imc.IMCIncidentFilter(), None, 100, None, mask=True
        )


# -- a server close is named as the connection closing ------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "('Connection aborted.', RemoteDisconnected('Remote end closed connection without response'))",
        "('Connection broken: IncompleteRead(0 bytes read)', IncompleteRead(0 bytes read))",
        # The SSL EOF case moved to its own test below - it is worded as the TLS
        # close
        # core/errors.classify names (the API or a proxy on the way), not as a server close.
    ],
)
def test_a_server_close_is_named_as_the_connection_closing_not_dns(text: str) -> None:
    import requests
    from ciaops.exception import ConnectionException

    exc = ConnectionException(
        f"Request to https://tap.group-ib.com/api/v2/imc/incidents/x failed: "
        f"{requests.exceptions.ConnectionError(text)}"
    )
    message = imc._failure_message(exc)
    assert message is not None and "connection closed" in message and "re-run" in message, message
    assert "DNS" not in message and "certificate" not in message.lower() and "imc/incidents/x" not in message
    note, error = imc._per_collection_failure(exc)
    assert error is None and note is not None and "connection closed" in note and "DNS" not in note
    assert (
        "after the SDK's retries" not in message and "after the SDK's retries" not in note
    )  # Not true for a body read


@pytest.mark.parametrize(
    "text",
    [
        # the ciaops handshake form a TLS-inspecting proxy produces, and urllib3's mid-body close
        "Max retries exceeded with url: /api/v2/imc/incidents/x (Caused by SSLError(SSLEOFError(8, '[SSL: "
        "UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol (_ssl.c:1006)')))",
        "[SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol",
    ],
)
def test_a_tls_eof_is_worded_like_classify_with_the_proxy_pointer(text: str) -> None:
    # The IMC surfaces said "closed by the server, after the SDK's retries" for a TLS
    # EOF, while the TI connectors on the same host point at a TLS-inspecting proxy.
    import requests
    from ciaops.exception import ConnectionException

    exc = ConnectionException(
        f"Request to https://tap.group-ib.com/api/v2/imc/incidents/x failed: {requests.exceptions.SSLError(text)}"
    )
    message = imc._failure_message(exc)
    note, error = imc._per_collection_failure(exc)
    assert error is None and note is not None
    for said in (message, note):
        assert said is not None and "proxy" in said and "closed the TLS connection" in said, said
        assert (
            "by the server" not in said and "after the SDK's retries" not in said and "certificate" not in said.lower()
        )
        assert "imc/incidents/x" not in said


def test_a_connection_failure_note_makes_no_retry_claim() -> None:
    # "after the SDK's retries" is not true for a connection lost while the body is
    # read (urllib3's Retry covers the connect phase only); the per-collection note says what happened, no more.
    import requests
    from ciaops.exception import ConnectionException

    exc = ConnectionException(
        f"Request to https://tap.group-ib.com/api/v2/imc/incidents/x/compromisedAccount failed: "
        f"{requests.exceptions.ConnectionError('Name or service not known')}"
    )
    note, error = imc._per_collection_failure(exc)
    assert error is None and note is not None and "connection failed" in note and "after the SDK's retries" not in note

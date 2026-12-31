"""Sync Alerts job: dedup reuses known incident ids, and the time budget saves a partial watermark."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

# The job uses package-relative imports, so load it as ``vega.jobs.SyncAlerts``.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from vega.jobs import SyncAlerts as job_module  # noqa: E402


class _Logger:
    def __init__(self) -> None:
        self.errors: list[str] = []

    def info(self, *_a, **_k) -> None: ...
    def warn(self, *_a, **_k) -> None: ...
    def error(self, msg, *_a, **_k) -> None:
        self.errors.append(str(msg))
    def exception(self, *_a, **_k) -> None: ...


def _alert(incident_id: str) -> SimpleNamespace:
    return SimpleNamespace(
        ticket_id=None,
        display_id=None,
        identifier="soar-alert",
        alert_group_identifier=f"Vega:incident:{incident_id}",
        source_grouping_identifier=None,
        device_vendor="Vega",
        device_product="Vega",
        additional_properties=None,
    )


def _case(case_id: str, incident_id: str, created: int) -> SimpleNamespace:
    return SimpleNamespace(
        id_=case_id,
        alerts=[_alert(incident_id)],
        is_closed=False,
        creation_time_unix_time_ms=created,
    )


def _job() -> job_module.SyncAlerts:
    job = job_module.SyncAlerts.__new__(job_module.SyncAlerts)
    job._logger = _Logger()
    job._soar_job = SimpleNamespace()
    job._params = SimpleNamespace(max_alerts_in_case=30)
    job.processed_items = {}
    job._case_overview_cache = {}
    job._case_vega_cache = {}
    job._vega_incident_by_id = {}
    job._insight_ms_by_case = {}
    job._top_signal_records = []
    job._deadline = None
    job.sync_limit = 50
    return job


def test_dedup_loads_only_new_or_duplicate_cases_and_merges_oldest_wins(monkeypatch) -> None:
    cases = {
        "1": _case("1", "inc-A", created=100),  # synced before, duplicate of case 2
        "2": _case("2", "inc-A", created=200),  # new
        "4": _case("4", "inc-C", created=400),  # synced before, no duplicate
    }
    loaded: list[str] = []

    def fake_overview(_soar, case_id, **_kwargs):
        loaded.append(str(case_id))
        return cases[str(case_id)]

    monkeypatch.setattr(job_module, "get_case_overview_details", fake_overview)
    monkeypatch.setattr(job_module, "_resolve_cases_merge_url", lambda _s: ("https://x/cases:merge", "test"))
    job = _job()
    job.processed_items = {"1": ["inc-A"], "4": ["inc-C"]}
    merges: list[tuple[str, str]] = []
    job._merge_cases = lambda _url, primary, dup: merges.append((primary, dup)) or True

    merged_away = job._dedupe_vega_cases([("1", 10), ("2", 20), ("4", 40)])

    assert "4" not in loaded
    assert sorted(loaded) == ["1", "2"]
    assert merges == [("1", "2")]
    assert merged_away == {"2"}
    assert "2" not in job.processed_items
    # Primary gained alerts, so its cached overview is dropped and reloaded for sync.
    assert "1" not in job._case_overview_cache


def test_cases_to_sync_list_once_and_reuse_dedup_overviews(monkeypatch) -> None:
    cases = {"2": _case("2", "inc-A", created=200), "3": _case("3", "inc-B", created=300)}
    loaded: list[str] = []

    def fake_overview(_soar, case_id, **_kwargs):
        loaded.append(str(case_id))
        return cases[str(case_id)]

    monkeypatch.setattr(job_module, "get_case_overview_details", fake_overview)
    monkeypatch.setattr(job_module, "_resolve_cases_merge_url", lambda _s: ("https://x/cases:merge", "test"))
    job = _job()
    job.manager = None
    listings: list[object] = []
    job._get_case_ids_by_timestamp = lambda ids=None: listings.append(ids) or [("2", 20), ("3", 30)]

    prepared = job._get_cases_to_sync()

    assert listings == [None]
    assert loaded == ["2", "3"]
    assert [c.case_detail.id_ for c in prepared] == ["2", "3"]
    assert job.sorted_modified_ids == [("2", 20), ("3", 30)]
    assert job.processed_items == {"2": ["inc-A"], "3": ["inc-B"]}


def test_top_signal_links_one_call_only_for_insights_to_write() -> None:
    uuid = "11111111-1111-1111-1111-{:012d}"
    changed = {"lastUpdated": "2026-12-09T10:00:00Z", "alerts": [{"alertId": uuid.format(i)} for i in range(12)]}
    current = {"lastUpdated": "2026-12-09T09:00:00Z", "alerts": [{"alertId": uuid.format(99)}]}
    job = _job()
    job._case_vega_cache = {"1": {"incident": changed}, "2": {"incident": current}}
    current_ms = job_module._incident_updated_ms(current)
    job._insight_watermark_ms = lambda case_id: current_ms if case_id == "2" else 0
    calls: list[dict] = []

    class _Manager:
        def get_alert_links(self, variables, **_kwargs):
            calls.append(variables)
            return [{"id": alert_id, "href": f"https://vega/{alert_id}"} for alert_id in variables["alertIds"]]

    job.manager = _Manager()
    cases = [SimpleNamespace(case_detail=SimpleNamespace(id_=cid, is_closed=False)) for cid in ("1", "2")]

    job._preload_top_signal_hrefs(cases)

    assert len(calls) == 1
    assert len(calls[0]["alertIds"]) == 10
    assert uuid.format(99) not in calls[0]["alertIds"]
    assert len(job._top_signal_records) == 10
    assert job._insight_ms_by_case == {"1": 0, "2": current_ms}


def test_alert_links_query_selects_only_link_fields() -> None:
    from vega.core.constants import GET_ALERT_LINKS_QUERY

    selection = GET_ALERT_LINKS_QUERY.split("alerts {")[1].split("}")[0].split()
    assert selection == ["id", "vegaAlertId", "href"]


def test_time_budget_saves_watermark_at_last_finished_case() -> None:
    job = _job()
    job._read_ids = lambda: {}
    job.get_last_run_time = lambda: 0
    job.soar_job.fetch_case_comments = lambda **_k: []
    job_cases = [
        SimpleNamespace(case_detail=SimpleNamespace(id_=str(i)), modification_time=i * 10) for i in (1, 2, 3)
    ]
    job._get_cases_to_sync = lambda: job_cases
    synced: list[str] = []
    job.map_product_data_to_case = lambda job_case: synced.append(job_case.case_detail.id_)
    job.sync_labels = job.sync_comments = job.sync_severity = job.sync_assignee = job.sync_status = lambda _c: None
    # Budget runs out after two cases finish.
    job._time_up = lambda: len(synced) >= 2
    saved: dict = {}
    job._finalize_job = lambda: saved.update(ids=list(job.sorted_modified_ids), ok=job.job_completed_successfully)

    job._perform_job()

    assert synced == ["1", "2"]
    assert saved == {"ids": [("1", 10), ("2", 20)], "ok": True}


class _LabelManager:
    def __init__(self) -> None:
        self.calls: list[tuple] = []

    def list_labels(self) -> list[dict]:
        self.calls.append(("list_labels",))
        return [{"id": "lbl-existing", "name": "Existing"}]

    def list_label_categories(self) -> list[dict]:
        self.calls.append(("list_label_categories",))
        return []

    def create_label_category(self, name: str) -> dict:
        self.calls.append(("create_label_category", name))
        return {"id": "cat-1", "name": name}

    def create_label(self, name: str, color: str, category_id: str) -> dict:
        self.calls.append(("create_label", name, color, category_id))
        return {"id": f"lbl-{name}"}

    def modify_incident_labels(self, incident_id: str, label_ids: list[str], action: str) -> dict:
        self.calls.append(("modify", incident_id, sorted(label_ids), action))
        return {}


def test_sync_labels_both_ways_with_removals(monkeypatch) -> None:
    job = _job()
    job.manager = _LabelManager()
    job._params = SimpleNamespace(**{"labels(_bidirectional)": True})
    job._vega_label_ids = None
    job._label_category_id = None
    store = {"vega_case_labels_synced": '["Kept", "GoneInVega", "GoneInSecOps"]'}
    job._soar_job = SimpleNamespace(
        get_context_property=lambda **k: store.get(k["property_key"]),
        set_context_property=lambda **k: store.__setitem__(k["property_key"], k["property_value"]),
    )
    secops_calls: list[tuple] = []
    monkeypatch.setattr(job_module, "add_tags_to_case_in_bulk", lambda _s, ids, tags: secops_calls.append(("add", tags)))
    monkeypatch.setattr(job_module, "remove_case_tag", lambda **k: secops_calls.append(("remove", k["tag"])))
    incident = {
        "id": "inc-1",
        "labels": [
            {"id": "lbl-kept", "name": "Kept"},
            {"id": "lbl-secops-gone", "name": "GoneInSecOps"},
            {"id": "lbl-new-vega", "name": "NewInVega"},
        ],
    }
    job._case_vega_cache = {"7": {"incident": incident, "incident_id": "inc-1"}}
    tags = ["Vega", "Vega Verdict: BENIGN", "Kept", "GoneInVega", "NewInSecOps", "Existing"]
    job_case = SimpleNamespace(
        case_detail=SimpleNamespace(id_="7", name="Incident X", is_closed=False, tags=[{"name": t} for t in tags])
    )

    job.sync_labels(job_case)

    assert secops_calls == [("add", ["NewInVega"]), ("remove", "GoneInVega")]
    assert job.manager.calls == [
        ("list_labels",),
        ("list_label_categories",),
        ("create_label_category", "Google SecOps"),
        ("create_label", "NewInSecOps", "BLUE", "cat-1"),
        ("modify", "inc-1", ["lbl-NewInSecOps", "lbl-existing"], "ATTACH"),
        ("modify", "inc-1", ["lbl-secops-gone"], "REMOVE"),
    ]
    assert sorted(json.loads(store["vega_case_labels_synced"])) == ["Existing", "Kept", "NewInSecOps", "NewInVega"]


def test_sync_labels_off_does_nothing() -> None:
    job = _job()
    job.manager = _LabelManager()
    job._params = SimpleNamespace(**{"labels(_bidirectional)": False})
    job.sync_labels(SimpleNamespace(case_detail=SimpleNamespace(id_="7", name="X", is_closed=False)))
    assert job.manager.calls == []


def test_validate_params_collects_and_logs_all_invalid_fields() -> None:
    import pytest
    from vega.core.exceptions import VegaValidationException

    job = _job()
    job.manager = None
    job._params = SimpleNamespace(
        environment_name="",
        api_root="http://insecure.example",
        access_key_id="",
        access_key="   ",
        verify_ssl=True,
        max_hours_backwards=-5,
        max_alertsin_case=999,
        vega_close_reason_mapping="{not-json",
    )

    with pytest.raises(VegaValidationException) as exc_info:
        job._validate_params()

    msg = str(exc_info.value)
    for field in (
        "Environment Name",
        "API Root",
        "Access Key ID",
        "Access Key",
        "Max Hours Backwards",
        "Max Alerts in Case",
        "Vega Close Reason Mapping",
    ):
        assert field in msg
    assert len(job.logger.errors) == 7


def test_validate_params_fails_and_logs_on_invalid_credentials() -> None:
    import pytest
    from vega.core.constants import MSG_INVALID_ACCESS_KEY_ID
    from vega.core.exceptions import VegaUnauthorizedException, VegaValidationException

    class _BadAuthManager:
        def test_connection(self) -> bool:
            raise VegaUnauthorizedException(MSG_INVALID_ACCESS_KEY_ID)

    job = _job()
    job.manager = _BadAuthManager()
    job._params = SimpleNamespace(
        environment_name="Default Environment",
        api_root="https://api.vega.io",
        access_key_id="bad-kid",
        access_key="secret",
        verify_ssl=True,
        max_hours_backwards=12,
        max_alertsin_case=30,
        vega_close_reason_mapping='{"MALICIOUS":"Malicious","*":"Inconclusive"}',
    )

    with pytest.raises(VegaValidationException, match=MSG_INVALID_ACCESS_KEY_ID):
        job._validate_params()

    assert job.logger.errors == [MSG_INVALID_ACCESS_KEY_ID]


def test_validate_params_succeeds_with_valid_config_and_login() -> None:
    checked: list[bool] = []

    class _GoodAuthManager:
        def test_connection(self) -> bool:
            checked.append(True)
            return True

    job = _job()
    job.manager = _GoodAuthManager()
    job._params = SimpleNamespace(
        environment_name="Default Environment",
        api_root="https://api.vega.io",
        access_key_id="kid",
        access_key="good-secret",
        verify_ssl=True,
        max_hours_backwards=0,
        max_alertsin_case=30,
        vega_close_reason_mapping="",
    )

    job._validate_params()

    assert checked == [True]
    assert job.logger.errors == []

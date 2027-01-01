"""Vega, SecOps and the real integration scripts between them, on one virtual clock.

The connector script and the Sync Cases job run unmodified: only their
network and clock are replaced. Sleeping moves the clock instead of waiting,
so a test covers hours of rate limits, outages and schedules in milliseconds.
"""

from __future__ import annotations

import importlib
import json
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from .modules import (
    connector_module,
    constants,
    job_module,
    manager_module,
    patch_job,
    pipeline_module,
    rate_limit_module,
    secops_cases_module,
    session_module,
)
from .secops import ConnectorExecution, SecOps, SoarJob
from .vega import API_KEY, API_KEY_ID, Vega

if TYPE_CHECKING:
    import pytest
    from TIPCommon.types import SingleJson

API_ROOT = "https://api.vega.io"
JOB_PATCHES = (
    "get_cases_by_timestamp_filter",
    "read_case",
    "add_tags_to_case_in_bulk",
    "remove_case_tag",
    "priority_changes",
    "custom_field_ids",
    "create_custom_field",
    "set_case_custom_fields",
    "ensure_grouping_rule",
    "ensure_product_tag_rule",
    "alert_grouping_limit",
    "reopens_closed_cases",
    "read_closing_comment",
    "set_case_description",
    "set_case_title",
    "list_secops_users",
    "cases_merge_url",
    "merge_cases",
    "merged_sources",
    "read_case_comments",
    "reopen_case",
    "integration_instance_identifier",
)


class Response:
    def __init__(self, status: int, body: SingleJson, headers: dict[str, str]) -> None:
        self.status_code = status
        self._body = body
        self.headers = headers
        self.text = json.dumps(body)

    def json(self) -> SingleJson:
        return self._body


class Session:
    """A requests-like session that hands every request straight to the fake Vega."""

    def __init__(self, vega: Vega) -> None:
        self._vega = vega
        self.trust_env = True
        self.verify = True

    def request(self, method: str, url: str, **kwargs: Any) -> Response:
        return Response(*self._vega.handle(urlsplit(url).path, kwargs.get("headers") or {}, kwargs.get("json") or {}))


class Requests:
    """Stands in for the ``requests`` module inside the Vega client."""

    class RequestException(Exception):
        pass

    class Timeout(RequestException):
        pass

    class ConnectionError(RequestException):  # noqa: A001
        pass

    class exceptions:  # noqa: N801
        class SSLError(Exception):
            pass

    def __init__(self, vega: Vega) -> None:
        self._vega = vega

    def Session(self) -> Session:  # noqa: N802
        return Session(self._vega)


class Time:
    """Stands in for the ``time`` module: monotonic time and sleep on the virtual clock."""

    def __init__(self, vega: Vega) -> None:
        self._vega = vega

    def monotonic(self) -> float:
        return self._vega.now_ms / 1000

    def time(self) -> float:
        return self._vega.now_ms / 1000

    def sleep(self, seconds: float) -> None:
        self._vega.advance(max(float(seconds), 0.0))


class Logger:
    def __init__(self) -> None:
        self.lines: list[tuple[str, str]] = []

    def _add(self, level: str, message: Any) -> None:
        self.lines.append((level, str(message)))

    def info(self, message: Any, *args: Any, **kwargs: Any) -> None:
        self._add("info", message)

    def debug(self, message: Any, *args: Any, **kwargs: Any) -> None:
        self._add("debug", message)

    def warn(self, message: Any, *args: Any, **kwargs: Any) -> None:
        self._add("warn", message)

    warning = warn

    def error(self, message: Any, *args: Any, **kwargs: Any) -> None:
        self._add("error", message)

    def exception(self, message: Any, *args: Any, **kwargs: Any) -> None:
        self._add("error", message)

    def messages(self, level: str) -> list[str]:
        return [text for kind, text in self.lines if kind == level]


CONNECTOR_DEFAULTS = {
    "api_root": API_ROOT,
    "access_key_id": API_KEY_ID,
    "access_key": API_KEY,
    "verify_ssl": "true",
    "lookback_minutes": "5",
    "backfill_days": "1",
    # The product default: as many signals as SecOps groups into a case, which is 30 in the simulator.
    "max_alerts_in_case": "90",
    "max_events_in_alert": "50",
    "grouping_verified": "false",
    "incident_severities": "LOW,MEDIUM,HIGH,CRITICAL",
    "incident_user_statuses": "OPEN,IN REVIEW,ON HOLD",
    "incident_investigation_statuses": "NEW,INVESTIGATING,COMPLETED,FAILED",
    "incident_verdicts": "MALICIOUS,SUSPICIOUS,INCONCLUSIVE,NA",
    "python_timeout": "930",
    "is_test_run": False,
}

JOB_DEFAULTS = {
    "environment_name": "Default Environment",
    "api_root": API_ROOT,
    "access_key_id": API_KEY_ID,
    "access_key": API_KEY,
    "verify_ssl": True,
    "max_hours_backwards": 24,
}


def copies(texts: list[str], origin: str, author: str, body: str) -> list[str]:
    """The synced copies of one comment among ``texts``: ``[Vega] Dana Levi, 2026-12-11 14:44 UTC | <body>``."""
    return [text for text in texts if text.startswith(f"[{origin}] {author}, ") and text.endswith(f" UTC | {body}")]


class World:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.vega = Vega()
        self.secops = SecOps(self.vega)
        self.logger = Logger()
        self.time = Time(self.vega)
        self.connector_params = dict(CONNECTOR_DEFAULTS)
        self.job_params: SingleJson = dict(JOB_DEFAULTS)
        self.last_job: Any = None
        self.job_failures: list[Exception] = []
        self._soar_job = SoarJob(self.secops, self.logger)
        requests = Requests(self.vega)
        monkeypatch.setattr(manager_module, "_requests", lambda: requests)
        for module in (
            manager_module,
            rate_limit_module,
            pipeline_module,
            connector_module,
            job_module,
            session_module,
        ):
            monkeypatch.setattr(module, "time", self.time)
        monkeypatch.setattr(pipeline_module, "utc_now", self.utc_now)
        monkeypatch.setattr(job_module, "unix_now", self.unix_now)
        for name in JOB_PATCHES:
            patch_job(monkeypatch, name, getattr(self.secops, name))
        monkeypatch.setattr(connector_module, "alert_grouping_limit", self.secops.alert_grouping_limit)
        # The connector and the job find the integration instance through this lookup.
        monkeypatch.setattr(
            secops_cases_module, "integration_instance_identifier", self.secops.integration_instance_identifier
        )
        monkeypatch.setattr(connector_module, "grouping_rule_problem", self.secops.grouping_rule_problem)
        base_sync_job = importlib.import_module("TIPCommon.base.job.base_sync_job")
        base_job = importlib.import_module("TIPCommon.base.job.base_job")
        monkeypatch.setattr(base_sync_job, "get_cases_by_timestamp_filter", self._list_cases)
        monkeypatch.setattr(base_sync_job, "unix_now", self.unix_now)
        monkeypatch.setattr(base_job, "unix_now", self.unix_now)
        monkeypatch.setattr(base_job, "utc_now", self.utc_now)
        monkeypatch.setattr(base_job, "create_soar_job", lambda: self._soar_job)
        monkeypatch.setattr(base_job, "create_logger", lambda soar: self.logger)

    # ------------------------------------------------------------------ clock

    def utc_now(self) -> datetime:
        return datetime.fromtimestamp(self.vega.now_ms / 1000, tz=timezone.utc)

    def unix_now(self) -> int:
        return self.vega.now_ms

    def wait(self, seconds: float) -> None:
        self.vega.advance(seconds)

    def _list_cases(self, **kwargs: Any) -> list[SingleJson]:
        return self.secops.get_cases_by_timestamp_filter(**kwargs)

    # ------------------------------------------------------------------ scripts

    def run_connector(self, **overrides: Any) -> list[Any]:
        """One scheduled run of the real connector script; returns the alerts SecOps created."""
        params = {**self.connector_params, **overrides}
        execution = ConnectorExecution(self.secops, self.logger)
        alert_infos = connector_module._run_ingest(execution, params)
        return self.secops.ingest(alert_infos)

    def test_connector(self, **overrides: Any) -> tuple[list[Any], str]:
        params = {**self.connector_params, **overrides, "is_test_run": True}
        return connector_module._run_test_connection(ConnectorExecution(self.secops, self.logger), params)

    def secops_soar(self) -> Any:
        """The SDK object a script gets, with the context storage every script of the integration shares."""
        return self._soar_job

    def run_job(self, **overrides: Any) -> Any:
        """One scheduled run of the real Sync Cases job."""
        job = job_module.SyncAlerts()
        for name, value in {**self.job_params, **overrides}.items():
            setattr(job.params, name, value)
        self.last_job = job
        try:
            job._init_api_clients()
            job._validate_params()
            job._perform_job()
        except Exception as error:
            # TIPCommon's Job.start does the same: the run is reported as failed and the schedule goes on.
            self.job_failures.append(error)
            self.logger.error(f"Job run failed: {error}")
        return job

    def cycle(self, minutes: int = 1, *, connector: bool = True, job: bool = True) -> None:
        """Let the schedules run: the connector, then the job, once a minute."""
        for _ in range(minutes):
            if connector:
                self.run_connector()
            if job:
                self.run_job()
            self.wait(60)

    def settle(self) -> None:
        """Run until both scripts have nothing left to do."""
        self.cycle(4)

    def checkpoint(self) -> SingleJson:
        raw = self.secops.connector_context.get(("connector-1", constants.CHECKPOINT_PROPERTY_KEY))
        return json.loads(raw) if raw else {}

    def case_state(self, case_id: int) -> SingleJson:
        raw = self.secops.case_context.get((str(case_id), constants.CASE_SYNC_STATE_CONTEXT_KEY))
        return json.loads(raw) if raw else {}

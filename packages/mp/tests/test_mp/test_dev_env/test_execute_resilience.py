# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Long-running execution, timeout, and transient-failure behavior of both dev-env adapters."""

from __future__ import annotations

import dataclasses
from http import HTTPStatus
from typing import TYPE_CHECKING
from unittest import mock

import pytest
import requests

from mp.dev_env import chronicle_api, models
from mp.dev_env.api import BackendAPI
from mp.dev_env.errors import (
    ApiRequestError,
    translate_execution_errors,
    translate_http_errors,
)
from mp.dev_env.models import (
    ActionPayload,
    IdeActionTestRequest,
    LiveActionSnapshot,
    LiveCaseActionRequest,
)

from .http_fakes import FakeResponse, FakeSession

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from mp.dev_env.models import ActionExecutionResult, HttpTimeout

BASE: str = "https://us-chronicle.googleapis.com/v1/projects/my-proj/locations/us/instances/iid-123"
BASE_ALPHA: str = "https://us-chronicle.googleapis.com/v1alpha/projects/my-proj/locations/us/instances/iid-123"
STAGING_ID: str = "VirusTotal__3f2b1c4e-8d7a-4e21-9b0f-1a2b3c4d5e6f"
INSTANCE_ID: str = "9c1e2d3f-aaaa-bbbb-cccc-0123456789ab"
LEGACY_ROOT: str = "https://soar.test"
LEGACY_EXECUTE_URL: str = f"{LEGACY_ROOT}/api/external/v1/cases/ExecuteManualAction?format=camel"
LEGACY_POLL_URL: str = f"{LEGACY_ROOT}/api/external/v1/cases/GetActionResultById/98765?format=camel"
RESOURCE_LINK: str = "<% resources/GetActionResultsById/98765 %>"


@dataclasses.dataclass
class _Clock:
    """A monotonic clock that only advances when the code under test sleeps."""

    now: float = 0.0
    sleeps: list[float] = dataclasses.field(default_factory=list)

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> _Clock:
    fake: _Clock = _Clock()
    monkeypatch.setattr(models.time, "monotonic", lambda: fake.now)
    monkeypatch.setattr(models.time, "sleep", fake.sleep)
    return fake


def _snapshot(
    status: str, *, output: str = "", result_value: str | None = None, result_json: object = None
) -> LiveActionSnapshot:
    return LiveActionSnapshot(
        status=status, result_id="r1", output=output, result_value=result_value, result_json=result_json
    )


def _scripted_fetch(
    *answers: LiveActionSnapshot | Exception,
) -> tuple[list[HttpTimeout], Callable[[str, HttpTimeout], LiveActionSnapshot]]:
    queue: list[LiveActionSnapshot | Exception] = list(answers)
    timeouts: list[HttpTimeout] = []

    def _fetch(result_id: str, timeout: HttpTimeout) -> LiveActionSnapshot:
        assert result_id == "r1"
        timeouts.append(timeout)
        answer: LiveActionSnapshot | Exception = queue.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    return timeouts, _fetch


@pytest.mark.parametrize(
    "transient",
    [
        ApiRequestError("throttled", status_code=HTTPStatus.TOO_MANY_REQUESTS),
        ApiRequestError("bad gateway", status_code=HTTPStatus.BAD_GATEWAY),
        ApiRequestError("unavailable", status_code=HTTPStatus.SERVICE_UNAVAILABLE),
        ApiRequestError("gateway timeout", status_code=HTTPStatus.GATEWAY_TIMEOUT),
        ApiRequestError("timed out", code="API_TIMEOUT"),
        ApiRequestError("unreachable", code="NETWORK_ERROR"),
        requests.ConnectionError("reset by peer"),
        requests.ReadTimeout("read timed out"),
    ],
)
def test_wait_for_live_action_retries_transient_poll_failures_and_resets_the_count(
    clock: _Clock, transient: Exception
) -> None:
    timeouts, fetch = _scripted_fetch(
        transient,
        transient,
        transient,
        transient,
        _snapshot("ASYNC_PENDING"),
        transient,
        _snapshot("COMPLETED"),
    )

    snapshot, timed_out = models.wait_for_live_action(
        _snapshot("ASYNC_PENDING"), fetch, timeout_seconds=600, poll_interval_seconds=2.0
    )

    assert (snapshot.status, timed_out) == ("COMPLETED", False)
    assert len(timeouts) == 7
    assert clock.sleeps == [2.0, 2.0, 4.0, 8.0, 15.0, 2.0, 2.0]


def test_wait_for_live_action_gives_up_after_max_consecutive_transient_failures(clock: _Clock) -> None:
    unavailable: ApiRequestError = ApiRequestError("unavailable", status_code=HTTPStatus.SERVICE_UNAVAILABLE)
    timeouts, fetch = _scripted_fetch(*[unavailable] * (models.MAX_CONSECUTIVE_POLL_ERRORS + 1))

    with pytest.raises(ApiRequestError, match="unavailable"):
        models.wait_for_live_action(_snapshot("STARTED"), fetch, timeout_seconds=600, poll_interval_seconds=2.0)

    assert len(timeouts) == models.MAX_CONSECUTIVE_POLL_ERRORS + 1


@pytest.mark.parametrize(
    "fatal",
    [
        ApiRequestError("forbidden", status_code=HTTPStatus.FORBIDDEN),
        ApiRequestError("server error", status_code=HTTPStatus.INTERNAL_SERVER_ERROR),
        requests.TooManyRedirects("loop"),
    ],
)
def test_wait_for_live_action_raises_non_transient_poll_failures_immediately(clock: _Clock, fatal: Exception) -> None:
    timeouts, fetch = _scripted_fetch(fatal)

    with pytest.raises(type(fatal)):
        models.wait_for_live_action(_snapshot("STARTED"), fetch, timeout_seconds=600, poll_interval_seconds=2.0)

    assert len(timeouts) == 1


def test_wait_for_live_action_clamps_sleep_and_poll_timeout_to_the_deadline(clock: _Clock) -> None:
    timeouts, fetch = _scripted_fetch(*[_snapshot("PENDING_RETRY")] * 3)

    snapshot, timed_out = models.wait_for_live_action(
        _snapshot("PENDING_RETRY"), fetch, timeout_seconds=25, poll_interval_seconds=10.0
    )

    assert (snapshot.status, timed_out) == ("PENDING_RETRY", True)
    assert clock.sleeps == [10.0, 10.0, 5.0]
    assert clock.now == 25.0
    assert timeouts == [(30, 30), (30, 20), (30, 15)]


def test_wait_for_live_action_retries_until_the_deadline_then_reports_the_last_snapshot(clock: _Clock) -> None:
    unavailable: ApiRequestError = ApiRequestError("unavailable", status_code=HTTPStatus.SERVICE_UNAVAILABLE)
    timeouts, fetch = _scripted_fetch(_snapshot("STARTED"), unavailable, unavailable, unavailable)

    snapshot, timed_out = models.wait_for_live_action(
        _snapshot("ASYNC_PENDING"), fetch, timeout_seconds=8, poll_interval_seconds=2.0
    )

    assert (snapshot.status, timed_out) == ("STARTED", True)
    assert clock.sleeps == [2.0, 2.0, 2.0, 2.0]
    assert timeouts[-1] == (30, 15)


def test_poll_http_timeout_stays_between_the_minimum_and_poll_timeout() -> None:
    assert models.poll_http_timeout(3600) == (models.CONNECT_TIMEOUT, models.POLL_TIMEOUT)
    assert models.poll_http_timeout(30) == (30, 45)
    assert models.poll_http_timeout(-50) == (30, models.MIN_POLL_READ_TIMEOUT_SECONDS)


@pytest.mark.parametrize(
    ("output", "result_json"),
    [
        (f"Results stored at {RESOURCE_LINK}", None),
        ("done", {"JsonResult": {"RawJson": RESOURCE_LINK}}),
        ("", f'{{"JsonResult": {{"RawJson": "{RESOURCE_LINK}"}}}}'),
        ("done", RESOURCE_LINK),
    ],
)
def test_live_action_result_notes_resource_link_truncation(
    output: str, result_json: object, caplog: pytest.LogCaptureFixture
) -> None:
    result: ActionExecutionResult = models.live_action_result(
        _snapshot("COMPLETED", output=output, result_json=result_json), timed_out=False, timeout_seconds=60
    )

    assert result.status == "success"
    assert result.output.endswith(models.RESOURCE_LINK_NOTE)
    assert result.output.startswith(output)
    assert models.RESOURCE_LINK_NOTE in caplog.text


def test_live_action_result_reports_result_name_from_platform_or_fallback() -> None:
    plain: ActionExecutionResult = models.live_action_result(
        _snapshot("COMPLETED", output="ok", result_value="true"), timed_out=False, timeout_seconds=60
    )
    assert (plain.output, plain.result_name) == ("ok", None)

    fallback: ActionExecutionResult = models.live_action_result(
        _snapshot("COMPLETED"), timed_out=False, timeout_seconds=60, result_name="is_success"
    )
    assert fallback.result_name == "is_success"

    reported: LiveActionSnapshot = models.live_snapshot_from_json({"status": "COMPLETED", "resultName": "verdict"})
    named: ActionExecutionResult = models.live_action_result(
        reported, timed_out=False, timeout_seconds=60, result_name="is_success"
    )
    assert named.result_name == "verdict"


@pytest.mark.parametrize(
    ("raised", "code"),
    [
        (requests.ReadTimeout("read timed out"), "API_TIMEOUT"),
        (requests.ConnectTimeout("connect timed out"), "API_TIMEOUT"),
        (requests.ConnectionError("name resolution failed"), "NETWORK_ERROR"),
        (requests.TooManyRedirects("redirect loop"), "API_ERROR"),
    ],
)
def test_translate_http_errors_maps_request_exceptions_to_typed_codes(raised: Exception, code: str) -> None:
    with pytest.raises(ApiRequestError, match="List cases") as error, translate_http_errors("List cases"):
        raise raised

    assert error.value.code == code
    assert error.value.status_code is None
    assert error.value.__cause__ is raised


def test_translate_execution_errors_turns_timeouts_into_actionable_api_timeouts() -> None:
    with (
        pytest.raises(ApiRequestError, match=r"larger --timeout <seconds> \(current: 120s\)") as plain,
        translate_execution_errors("Execute IDE test", timeout_seconds=120, gateway_deadline=None),
    ):
        raise requests.ReadTimeout

    assert plain.value.code == "API_TIMEOUT"

    with (
        pytest.raises(ApiRequestError, match=r"--production --live-case --timeout") as gateway,
        translate_execution_errors("Execute action test", timeout_seconds=600, gateway_deadline=300),
    ):
        raise requests.ReadTimeout

    assert gateway.value.code == "API_TIMEOUT"

    deadline_504: ApiRequestError = ApiRequestError("Execute action test failed with HTTP 504", status_code=504)
    with (
        pytest.raises(ApiRequestError, match=r"--production --live-case") as gateway_504,
        translate_execution_errors("Execute action test", timeout_seconds=60, gateway_deadline=300),
    ):
        raise deadline_504

    assert (gateway_504.value.code, gateway_504.value.status_code) == ("API_TIMEOUT", 504)

    bad_request: ApiRequestError = ApiRequestError("Execute action test failed with HTTP 400", status_code=400)
    with (
        pytest.raises(ApiRequestError, match="HTTP 400") as other,
        translate_execution_errors("Execute action test", timeout_seconds=60, gateway_deadline=300),
    ):
        raise bad_request

    assert other.value.code == "API_ERROR"


def _chronicle(monkeypatch: pytest.MonkeyPatch, session: FakeSession) -> chronicle_api.ChronicleClient:
    monkeypatch.setattr("google.auth.default", lambda scopes=None: (mock.MagicMock(), "proj"))
    monkeypatch.setattr(chronicle_api, "AuthorizedSession", lambda _credentials: session)
    return chronicle_api.ChronicleClient(project="my-proj", location="US", instance="iid-123")


def _legacy(session: FakeSession) -> BackendAPI:
    api: BackendAPI = BackendAPI(api_root=LEGACY_ROOT, api_key="test_key")
    api.session = session  # ty: ignore[invalid-assignment]
    return api


def _action(*, timeout: int = 180, is_async: bool = False) -> ActionPayload:
    return ActionPayload(display_name="Scan IP", script="print('hi')", timeout_seconds=timeout, is_async=is_async)


def _live_request(timeout_seconds: int = 600) -> LiveCaseActionRequest:
    return LiveCaseActionRequest(
        prod_id="VirusTotal",
        instance_id=INSTANCE_ID,
        case_id=104,
        alert_group_identifier="g1",
        action=_action(is_async=True),
        timeout_seconds=timeout_seconds,
    )


def test_chronicle_ide_read_timeout_and_504_surface_api_timeout_with_live_case_hint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    url: str = f"{BASE}/integrations/VirusTotal/actions:executeTest"
    session: FakeSession = FakeSession()
    session.add(
        "POST",
        url,
        requests.ReadTimeout("read timed out"),
        FakeResponse({"error": "upstream request timeout"}, HTTPStatus.GATEWAY_TIMEOUT),
    )
    client: chronicle_api.ChronicleClient = _chronicle(monkeypatch, session)
    request: IdeActionTestRequest = IdeActionTestRequest(
        prod_id="VirusTotal", is_staging=False, instance_id=INSTANCE_ID, case_id=104, action=_action(timeout=900)
    )

    assert client.sync_http_deadline_seconds == chronicle_api.SYNC_HTTP_DEADLINE_SECONDS == 300
    for _ in range(2):
        with pytest.raises(ApiRequestError, match="--production --live-case --timeout") as error:
            client.execute_ide_action_test(request)
        assert error.value.code == "API_TIMEOUT"

    assert [call.timeout for call in session.calls_to("POST", url)] == [(30, 960), (30, 960)]


@pytest.mark.parametrize("is_async", [False, True])
def test_chronicle_live_case_dispatch_timeout_gets_the_manual_action_gateway_hint(
    monkeypatch: pytest.MonkeyPatch, *, is_async: bool
) -> None:
    url: str = f"{BASE_ALPHA}/legacyCases:executeManualAction"
    session: FakeSession = FakeSession()
    session.add(
        "POST",
        url,
        FakeResponse({"error": "upstream request timeout"}, HTTPStatus.GATEWAY_TIMEOUT),
        requests.ReadTimeout("read timed out"),
    )
    client: chronicle_api.ChronicleClient = _chronicle(monkeypatch, session)
    request: LiveCaseActionRequest = dataclasses.replace(
        _live_request(timeout_seconds=180), action=_action(is_async=is_async)
    )

    for expected_status in (HTTPStatus.GATEWAY_TIMEOUT, None):
        with pytest.raises(ApiRequestError) as error:
            client.execute_live_case_action(request)
        assert (error.value.code, error.value.status_code) == ("API_TIMEOUT", expected_status)
        assert "synchronous manual-action dispatch requests after about 300s" in error.value.message
        assert "check the case wall in the SecOps UI before re-running" in error.value.message
        assert "new execution on the Production case" in error.value.message
        assert "Re-run with a larger --timeout" not in error.value.message
        assert "--production --live-case" not in error.value.message


def test_translate_execution_errors_qualifies_the_ide_gateway_hint_as_async_only() -> None:
    with (
        pytest.raises(ApiRequestError) as ide,
        translate_execution_errors("Execute action test", timeout_seconds=600, gateway_deadline=300),
    ):
        raise requests.ReadTimeout

    assert "for async actions, --production --live-case --timeout <seconds> polls" in ide.value.message.lower()
    assert "synchronous actions share the ~300s HTTP gateway limit in both modes" in ide.value.message


@pytest.mark.parametrize("backend", ["chronicle", "legacy"])
def test_execute_ping_gateway_timeout_maps_to_api_timeout(monkeypatch: pytest.MonkeyPatch, backend: str) -> None:
    session: FakeSession = FakeSession()
    client: chronicle_api.ChronicleClient | BackendAPI
    if backend == "chronicle":
        url: str = f"{BASE}/integrations/VirusTotal/integrationInstances/{INSTANCE_ID}:executeTest"
        client = _chronicle(monkeypatch, session)
    else:
        url = f"{LEGACY_ROOT}/api/1p/external/v1/integrations/VirusTotal/integrationInstances/{INSTANCE_ID}:executeTest"
        client = _legacy(session)
    session.add("POST", url, FakeResponse({"error": "upstream request timeout"}, HTTPStatus.GATEWAY_TIMEOUT))

    with pytest.raises(ApiRequestError) as error:
        client.execute_ping("VirusTotal", INSTANCE_ID, is_staging=False)

    assert (error.value.code, error.value.status_code) == ("API_TIMEOUT", HTTPStatus.GATEWAY_TIMEOUT)
    assert models.PING_RETRY_HINT in error.value.message
    assert "--timeout" not in error.value.message
    assert [call.timeout for call in session.calls_to("POST", url)] == [(30, models.PING_READ_TIMEOUT)]


def test_chronicle_live_case_rides_out_transient_poll_failures_and_reports_result_name(
    monkeypatch: pytest.MonkeyPatch, clock: _Clock
) -> None:
    session: FakeSession = FakeSession()
    poll_url: str = f"{BASE_ALPHA}/legacyCases:getActionResultById"
    session.add(
        "POST",
        f"{BASE_ALPHA}/legacyCases:executeManualAction",
        FakeResponse({"id": "98765", "status": "ASYNC_PENDING"}),
    )
    session.add(
        "GET",
        poll_url,
        FakeResponse("busy", HTTPStatus.SERVICE_UNAVAILABLE),
        requests.ConnectionError("connection reset"),
        FakeResponse({"id": "98765", "status": "PENDING_RETRY"}),
        FakeResponse({"id": "98765", "status": "COMPLETED", "message": "done", "resultValue": "true"}),
    )
    client: chronicle_api.ChronicleClient = _chronicle(monkeypatch, session)

    result: ActionExecutionResult = client.execute_live_case_action(_live_request())

    assert (result.status, result.engine_status, result.result_name) == ("success", "COMPLETED", "is_success")
    assert len(session.calls_to("GET", poll_url)) == 4
    assert clock.sleeps == [2.0, 2.0, 4.0, 2.0]


def test_chronicle_get_installed_integrations_seeds_the_staging_identifier_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session: FakeSession = FakeSession()
    session.add(
        "GET",
        f"{BASE}/integrations",
        FakeResponse({
            "integrations": [
                {
                    "name": f"projects/p/integrations/{STAGING_ID}",
                    "identifier": STAGING_ID,
                    "staging": True,
                    "productionIdentifier": "VirusTotal",
                },
                {"name": "projects/p/integrations/VirusTotal", "identifier": "VirusTotal"},
            ]
        }),
    )
    client: chronicle_api.ChronicleClient = _chronicle(monkeypatch, session)

    client.get_installed_integrations()

    assert client.target_integration_id("virustotal", is_staging=True) == STAGING_ID
    assert client.target_integration_id("VirusTotal", is_staging=True) == STAGING_ID
    assert len(session.calls_to("GET", f"{BASE}/integrations")) == 1


def test_legacy_login_package_and_upload_calls_use_connect_and_read_timeouts(tmp_path: Path) -> None:
    zip_path: Path = tmp_path / "VirusTotal.zip"
    zip_path.write_bytes(b"PK")
    session: FakeSession = FakeSession()
    verify_url: str = f"{LEGACY_ROOT}/api/external/v1/settings/GetSourceRepositorySettings"
    details_url: str = f"{LEGACY_ROOT}/api/external/v1/ide/GetPackageDetails?format=camel&isStaging=true"
    upload_url: str = f"{LEGACY_ROOT}/api/external/v1/ide/ImportPackage?format=camel"
    session.add("GET", verify_url, FakeResponse({}))
    session.add("POST", details_url, FakeResponse({"identifier": "VirusTotal"}))
    session.add("POST", upload_url, FakeResponse({"status": "ok"}))
    api: BackendAPI = _legacy(session)

    api.login()
    api.get_integration_details(zip_path, is_staging=True)
    api.upload_integration(zip_path, "VirusTotal")

    assert [call.timeout for call in session.calls] == [(30, 60), (30, 60), (30, 300)]

    password_session: FakeSession = FakeSession()
    login_url: str = f"{LEGACY_ROOT}/api/external/v1/accounts/Login?format=camel"
    password_session.add("POST", login_url, FakeResponse({"token": "t"}))
    credentials: dict[str, str] = {"username": "u", "password": "p"}
    password_api: BackendAPI = BackendAPI(api_root=LEGACY_ROOT, **credentials)
    password_api.session = password_session  # ty: ignore[invalid-assignment]
    password_api.login()
    assert [call.timeout for call in password_session.calls] == [(30, 60)]


def test_legacy_live_case_retries_poll_timeouts_and_ide_timeout_suggests_larger_timeout(clock: _Clock) -> None:
    session: FakeSession = FakeSession()
    session.add("POST", LEGACY_EXECUTE_URL, FakeResponse({"id": 98765, "status": 1}))
    session.add(
        "GET",
        LEGACY_POLL_URL,
        requests.ReadTimeout("read timed out"),
        FakeResponse({"id": 98765, "status": 2, "resultName": "verdict"}),
    )
    ide_url: str = f"{LEGACY_ROOT}/api/external/v1/ide/TestItem?format=camel"
    session.add("POST", ide_url, requests.ReadTimeout("read timed out"))
    api: BackendAPI = _legacy(session)

    result: ActionExecutionResult = api.execute_live_case_action(_live_request(timeout_seconds=3600))

    assert (result.status, result.result_name) == ("success", "verdict")
    assert clock.sleeps == [2.0, 2.0]
    assert [call.timeout for call in session.calls_to("POST", LEGACY_EXECUTE_URL)] == [(30, 3660)]

    assert api.sync_http_deadline_seconds is None
    request: IdeActionTestRequest = IdeActionTestRequest(
        prod_id="VirusTotal", is_staging=False, instance_id=INSTANCE_ID, case_id=104, action=_action(timeout=900)
    )
    with pytest.raises(ApiRequestError, match=r"larger --timeout <seconds> \(current: 900s\)") as error:
        api.execute_ide_action_test(request)
    assert error.value.code == "API_TIMEOUT"
    assert "--live-case" not in error.value.message

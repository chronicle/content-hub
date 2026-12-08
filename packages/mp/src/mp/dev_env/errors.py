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

"""Typed dev-env errors that carry a stable code, a message, and an exit code.

These errors let callers such as `mp execute --json` report a structured error
document instead of a bare `typer.Exit(1)` whose reason only reached the log.
"""

from __future__ import annotations

import contextlib
from http import HTTPStatus
from typing import TYPE_CHECKING, ClassVar

import requests

if TYPE_CHECKING:
    from collections.abc import Generator

GUARDRAIL_EXIT_CODE: int = 3
MAX_ERROR_BODY_CHARS: int = 1000
API_TIMEOUT_CODE: str = "API_TIMEOUT"
NETWORK_ERROR_CODE: str = "NETWORK_ERROR"
GATEWAY_DEADLINE_MARGIN_SECONDS: int = 60


class DevEnvError(Exception):
    """Base class for dev-env failures that should be reported to the user."""

    default_code: ClassVar[str] = "DEV_ENV_ERROR"
    default_exit_code: ClassVar[int] = 1

    def __init__(self, message: str, *, code: str | None = None, exit_code: int | None = None) -> None:
        super().__init__(message)
        self.message: str = message
        self.code: str = code or self.default_code
        self.exit_code: int = self.default_exit_code if exit_code is None else exit_code

    def __str__(self) -> str:
        return self.message


class NotLoggedInError(DevEnvError):
    default_code: ClassVar[str] = "NOT_LOGGED_IN"


class AuthFailedError(DevEnvError):
    default_code: ClassVar[str] = "AUTH_FAILED"


class IntegrationNotFoundError(DevEnvError):
    default_code: ClassVar[str] = "INTEGRATION_NOT_FOUND"


class BuildFailedError(DevEnvError):
    default_code: ClassVar[str] = "BUILD_FAILED"


class UploadFailedError(DevEnvError):
    default_code: ClassVar[str] = "UPLOAD_FAILED"


class StagingNotFoundError(DevEnvError):
    default_code: ClassVar[str] = "STAGING_NOT_FOUND"


class InstanceNotConfiguredError(DevEnvError):
    default_code: ClassVar[str] = "INSTANCE_NOT_CONFIGURED"


class AmbiguousInstanceError(DevEnvError):
    default_code: ClassVar[str] = "AMBIGUOUS_INSTANCE"


class CaseNotFoundError(DevEnvError):
    default_code: ClassVar[str] = "CASE_NOT_FOUND"


class AlertNotFoundError(DevEnvError):
    default_code: ClassVar[str] = "ALERT_NOT_FOUND"


class ActionNotFoundError(DevEnvError):
    default_code: ClassVar[str] = "ACTION_NOT_FOUND"


class ParameterValidationError(DevEnvError):
    default_code: ClassVar[str] = "INVALID_PARAMETER"


class GuardrailBlockedError(DevEnvError):
    default_code: ClassVar[str] = "GUARDRAIL_BLOCKED"
    default_exit_code: ClassVar[int] = GUARDRAIL_EXIT_CODE


class ApiRequestError(DevEnvError):
    default_code: ClassVar[str] = "API_ERROR"

    def __init__(self, message: str, *, status_code: int | None = None, code: str | None = None) -> None:
        super().__init__(message, code=code)
        self.status_code: int | None = status_code


def raise_for_api_status(resp: requests.Response, operation: str, *, not_found: DevEnvError | None = None) -> None:
    """Raise a typed error that names the operation when a backend call failed.

    Args:
        resp: The HTTP response to check.
        operation: A short description of the call, such as "List cases".
        not_found: The error to raise instead on HTTP 404.

    Raises:
        ApiRequestError: For a non-2xx response (or `not_found` on HTTP 404).

    """
    if resp.ok:
        return
    if not_found is not None and resp.status_code == HTTPStatus.NOT_FOUND:
        raise not_found
    body: str = (resp.text or "").strip()[:MAX_ERROR_BODY_CHARS]
    msg: str = f"{operation} failed with HTTP {resp.status_code}: {body}"
    raise ApiRequestError(msg, status_code=resp.status_code)


@contextlib.contextmanager
def translate_http_errors(operation: str) -> Generator[None]:
    """Turn `requests` exceptions raised inside the block into a typed `ApiRequestError`.

    Args:
        operation: A short description of the call, such as "List cases".

    Yields:
        Control to the wrapped block.

    Raises:
        ApiRequestError: `API_TIMEOUT` for timeouts, `NETWORK_ERROR` for
            connection failures, and `API_ERROR` for HTTP and other request errors.

    """
    try:
        yield
    except requests.HTTPError as e:
        response: requests.Response | None = e.response
        if response is None:
            msg: str = f"{operation} failed: {e}"
            raise ApiRequestError(msg) from e
        body: str = (response.text or "").strip()[:MAX_ERROR_BODY_CHARS]
        msg = f"{operation} failed with HTTP {response.status_code}: {body}"
        raise ApiRequestError(msg, status_code=response.status_code) from e
    except requests.Timeout as e:
        msg = f"{operation} timed out waiting for the platform: {e}"
        raise ApiRequestError(msg, code=API_TIMEOUT_CODE) from e
    except requests.ConnectionError as e:
        msg = f"{operation} could not reach the platform: {e}"
        raise ApiRequestError(msg, code=NETWORK_ERROR_CODE) from e
    except requests.RequestException as e:
        msg = f"{operation} failed: {e}"
        raise ApiRequestError(msg) from e


@contextlib.contextmanager
def translate_execution_errors(
    operation: str,
    *,
    timeout_seconds: int,
    gateway_deadline: int | None,
    live_case_dispatch: bool = False,
    retry_hint: str | None = None,
) -> Generator[None]:
    """Translate errors of a call that runs a script, turning timeouts into an actionable `API_TIMEOUT`.

    Args:
        operation: A short description of the call, such as "Execute action test".
        timeout_seconds: The script timeout the call waited for.
        gateway_deadline: The synchronous HTTP deadline of the backend gateway
            in seconds, or None when the backend enforces none.
        live_case_dispatch: Whether the call dispatches a live-case manual
            action, whose synchronous run happens inside the dispatch request.
        retry_hint: The hint to show when the gateway deadline was not hit,
            instead of suggesting a larger `--timeout`.

    Yields:
        Control to the wrapped block.

    Raises:
        ApiRequestError: `API_TIMEOUT` for a client read timeout or HTTP 504,
            otherwise the error from `translate_http_errors`.

    """
    try:
        with translate_http_errors(operation):
            yield
    except ApiRequestError as e:
        if e.code != API_TIMEOUT_CODE and e.status_code != HTTPStatus.GATEWAY_TIMEOUT:
            raise
        hint: str = retry_hint or f"Re-run with a larger --timeout <seconds> (current: {timeout_seconds}s)."
        if live_case_dispatch and retry_hint is None:
            hint = (
                f"{hint} The action may still finish on the platform: check the case wall in the SecOps UI before "
                "re-running, because a re-run dispatches a new execution on the Production case."
            )
        # A dispatch read timeout is never shorter than the gateway deadline, so it means the gateway was hit.
        gateway_hit: bool = gateway_deadline is not None and (
            live_case_dispatch
            or e.status_code == HTTPStatus.GATEWAY_TIMEOUT
            or timeout_seconds + GATEWAY_DEADLINE_MARGIN_SECONDS >= gateway_deadline
        )
        if gateway_hit and live_case_dispatch:
            hint = (
                f"The platform HTTP gateway ends synchronous manual-action dispatch requests after about "
                f"{gateway_deadline}s (only async actions return early for polling), so a larger --timeout does "
                "not help. The action may still finish on the platform: check the case wall in the SecOps UI "
                "before re-running, because a re-run dispatches a new execution on the Production case."
            )
        elif gateway_hit:
            hint = (
                f"The platform HTTP gateway ends synchronous IDE runs after about {gateway_deadline}s. For async "
                "actions, --production --live-case --timeout <seconds> polls for the result past that limit; "
                f"synchronous actions share the ~{gateway_deadline}s HTTP gateway limit in both modes."
            )
        msg: str = f"{operation} exceeded the HTTP response window: {e.message} {hint}"
        raise ApiRequestError(msg, status_code=e.status_code, code=API_TIMEOUT_CODE) from e

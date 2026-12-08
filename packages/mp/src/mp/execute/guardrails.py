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

"""Pre-flight flag validation and confirmation gates for `mp execute`.

Usage errors raise `typer.BadParameter` (exit 2, nothing on stdout); policy
blocks raise `GuardrailBlockedError` (exit 3, a `blocked` JSON document).
"""

from __future__ import annotations

import logging
import sys

import typer

from mp.dev_env.errors import GuardrailBlockedError

logger: logging.Logger = logging.getLogger(__name__)

MIN_TIMEOUT_SECONDS: int = 1
MAX_IDE_TIMEOUT_SECONDS: int = 1200
MAX_LIVE_CASE_TIMEOUT_SECONDS: int = 86400


def validate_flag_combinations(
    *,
    production: bool,
    live_case: bool,
    alert_id: str | None,
    timeout: int | None,
) -> None:
    """Reject invalid `mp execute action` option combinations before any API call.

    Args:
        production: `--production`.
        live_case: `--live-case`.
        alert_id: `--alert-id`.
        timeout: `--timeout`.

    Raises:
        typer.BadParameter: For invalid flag combinations or values (exit 2).
        GuardrailBlockedError: For `--live-case` without `--production` (exit 3).

    """
    if alert_id is not None and not live_case:
        msg: str = "--alert-id is only valid together with --live-case."
        raise typer.BadParameter(msg)
    if alert_id is not None and not alert_id.strip():
        msg = "--alert-id must not be empty."
        raise typer.BadParameter(msg)
    max_timeout: int = MAX_LIVE_CASE_TIMEOUT_SECONDS if live_case else MAX_IDE_TIMEOUT_SECONDS
    if timeout is not None and not MIN_TIMEOUT_SECONDS <= timeout <= max_timeout:
        scope: str = (
            "with --live-case" if live_case else f"in IDE mode ({MAX_LIVE_CASE_TIMEOUT_SECONDS} with --live-case)"
        )
        msg = f"--timeout must be between {MIN_TIMEOUT_SECONDS} and {max_timeout} seconds {scope}, got {timeout}."
        raise typer.BadParameter(msg)
    if live_case and not production:
        msg = "--live-case runs a manual action on a live case and requires --production."
        raise GuardrailBlockedError(msg)


def require_confirmation(reason: str, *, yes: bool, json_mode: bool) -> None:
    """Ask the user to confirm a risky operation on stderr.

    Args:
        reason: What is about to happen, phrased as a yes/no question.
        yes: Whether `-y/--yes` was passed.
        json_mode: Whether `--json` was passed (never prompts).

    Raises:
        GuardrailBlockedError: If confirmation is impossible (`--json` or no
            TTY) without `--yes`, or the user declines.

    """
    if yes:
        return
    if json_mode or not sys.stdin.isatty():
        msg: str = f"{reason} Confirmation required: re-run with -y/--yes after the user approves."
        raise GuardrailBlockedError(msg)
    if not typer.confirm(reason, default=False, err=True):
        msg = f"{reason} Declined by the user."
        raise GuardrailBlockedError(msg)


def warn_if_gateway_deadline_exceeded(
    timeout: int, *, live_case: bool, gateway_deadline: int | None, is_async: bool
) -> None:
    """Warn when a run may outlast the backend's synchronous HTTP gateway deadline.

    Async live-case runs return early and are polled, so they never warn.
    Synchronous actions run inside the HTTP request in both modes, so the
    gateway deadline applies to them even with `--live-case`.

    Args:
        timeout: The effective execution timeout in seconds.
        live_case: Whether the run dispatches a live-case manual action.
        gateway_deadline: The client's synchronous HTTP deadline, or None.
        is_async: Whether the action is async.

    """
    if gateway_deadline is None or timeout <= gateway_deadline:
        return
    if live_case:
        if is_async:
            return
        logger.warning(
            "--timeout %ds exceeds the ~%ds Google Cloud HTTP gateway deadline. This action is synchronous, so its "
            "manual-action dispatch is still subject to that deadline (only async actions return early for "
            "polling). If the request is cut off, check the case wall in the SecOps UI before re-running.",
            timeout,
            gateway_deadline,
        )
        return
    if is_async:
        logger.warning(
            "--timeout %ds exceeds the ~%ds synchronous HTTP deadline that the Google Cloud gateway enforces on IDE "
            "tests, so the request may be cut off first. For async runs longer than 5 minutes, use "
            "--production --live-case --timeout %d, which polls for the result.",
            timeout,
            gateway_deadline,
            timeout,
        )
        return
    logger.warning(
        "--timeout %ds exceeds the ~%ds synchronous HTTP deadline that the Google Cloud gateway enforces, so the "
        "request may be cut off first. --live-case polling only extends past ~5 minutes for async actions; "
        "synchronous actions share this deadline in both modes.",
        timeout,
        gateway_deadline,
    )

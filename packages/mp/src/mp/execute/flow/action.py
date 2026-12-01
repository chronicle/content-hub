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

"""`mp execute action`: pre-flight checks, remote action lookup, case guardrails, then run.

The integration and action are resolved on the platform, so nothing is built,
uploaded, or read from local files. Every read-only check (flags, parameters
against the deployed action, the target case and its type) and every
confirmation runs before the action is dispatched.
"""

from __future__ import annotations

import dataclasses
import logging
from pathlib import Path  # ruff:ignore[typing-only-standard-library-import]
from typing import TYPE_CHECKING

import typer

from mp.dev_env.errors import AlertNotFoundError, CaseNotFoundError, GuardrailBlockedError
from mp.dev_env.models import (
    ALERT_STATUS_OPEN,
    CASE_STATUS_OPENED,
    CASE_TYPE_TEST,
    CaseDetails,
    IdeActionTestRequest,
    LiveCaseActionRequest,
)
from mp.execute import display
from mp.execute.flow import common
from mp.execute.guardrails import (
    require_confirmation,
    validate_flag_combinations,
    warn_if_gateway_deadline_exceeded,
)
from mp.execute.resolution import match_remote_action, select_configured_instance
from mp.execute.run_config import (
    load_run_config,
    parse_cli_param_overrides,
    resolve_effective_action_options,
    resolve_timeout,
    serialize_and_validate_parameters,
)

if TYPE_CHECKING:
    from mp.dev_env.interfaces import DevEnvClient
    from mp.dev_env.models import (
        ActionExecutionResult,
        ActionPayload,
        CaseAlertInfo,
        CaseSummary,
        DeployedActionSummary,
        IntegrationInstanceInfo,
    )
    from mp.execute.run_config import EffectiveActionOptions, RunConfig

logger: logging.Logger = logging.getLogger(__name__)

ENGINE_IDE: str = "ide"
ENGINE_LIVE_CASE: str = "live_case"
MISSING_TARGET_MESSAGE: str = "INTEGRATION and ACTION are required unless --list-cases is set."


@dataclasses.dataclass(frozen=True, slots=True)
class ActionCliArgs:
    """The raw `mp execute action` arguments, before the run-config merge.

    `integration` and `action` may be empty strings only with `--list-cases`.
    """

    integration: str
    action: str
    run_config: Path | None
    case_id: int | None
    alert_id: str | None
    instance: str | None
    params: tuple[str, ...]
    timeout: int | None
    production: bool
    live_case: bool
    list_cases: bool
    allow_real_case: bool
    yes: bool
    json_mode: bool


@dataclasses.dataclass(frozen=True, slots=True)
class _ResolvedAction:
    prod_id: str
    target_id: str
    payload: ActionPayload


def run(ctx: typer.Context, args: ActionCliArgs) -> int:
    """Run `mp execute action` (or `--list-cases`) and emit its result document.

    Args:
        ctx: The Typer context, used for CLI-over-run-config precedence.
        args: The raw command arguments.

    Returns:
        0 on a clean execution, 1 on errors, 3 on guardrail blocks, 130 when interrupted.

    """
    command: str = display.COMMAND_LIST_CASES if args.list_cases else display.COMMAND_ACTION
    return display.run_with_output_boundary(command, json_mode=args.json_mode, fn=lambda: _run(ctx, args))


def _run(ctx: typer.Context, args: ActionCliArgs) -> tuple[display.ResultDocument, int]:
    cli_params: dict[str, str] = parse_cli_param_overrides(args.params)
    config: RunConfig | None = load_run_config(args.run_config) if args.run_config else None
    options: EffectiveActionOptions = resolve_effective_action_options(
        ctx,
        run_config=config,
        case_id=args.case_id,
        alert_id=args.alert_id,
        instance=args.instance,
        timeout=args.timeout,
        production=args.production,
        live_case=args.live_case,
        allow_real_case=args.allow_real_case,
    )
    validate_flag_combinations(
        production=options.production,
        live_case=options.live_case,
        alert_id=options.alert_id,
        timeout=options.timeout,
    )
    if args.list_cases:
        return _list_cases(args, options)
    if not args.integration or not args.action:
        raise typer.BadParameter(MISSING_TARGET_MESSAGE)
    return _run_action(args, options, cli_params)


def _run_action(
    args: ActionCliArgs, options: EffectiveActionOptions, cli_params: dict[str, str]
) -> tuple[display.ResultDocument, int]:
    if options.production:
        require_confirmation(
            f"Run '{args.action}' against the PRODUCTION copy of '{args.integration}'?",
            yes=args.yes,
            json_mode=args.json_mode,
        )

    client: DevEnvClient = common.connect_client()
    resolved: _ResolvedAction = _resolve_action(client, args, options, cli_params)
    case: CaseSummary = _resolve_case(client, options)
    _check_case_type(case, options, args)
    live_alert: CaseAlertInfo | None = select_open_alert(case, options.alert_id) if options.live_case else None

    is_staging: bool = not options.production
    instance: IntegrationInstanceInfo = select_configured_instance(
        client.get_integration_instances(resolved.prod_id, is_staging=is_staging),
        requested_instance=options.instance,
        case_environment=case.environment,
        integration_name=resolved.prod_id,
        is_staging=is_staging,
    )
    warn_if_gateway_deadline_exceeded(
        resolved.payload.timeout_seconds,
        live_case=options.live_case,
        gateway_deadline=client.sync_http_deadline_seconds,
        is_async=resolved.payload.is_async,
    )

    result: ActionExecutionResult = _dispatch(
        client, resolved, options=options, case=case, instance=instance, live_alert=live_alert
    )
    document: display.ResultDocument = display.action_document(
        result,
        production=options.production,
        engine=ENGINE_LIVE_CASE if options.live_case else ENGINE_IDE,
        integration=resolved.prod_id,
        target_integration_id=resolved.target_id,
        action=resolved.payload.display_name,
        instance_id=instance.identifier,
        case=case,
        alert_ids=[] if live_alert is None else [live_alert.alert_group_identifier],
    )
    return document, 0 if result.status == display.STATUS_SUCCESS else 1


def _dispatch(  # ruff:ignore[too-many-arguments]
    client: DevEnvClient,
    resolved: _ResolvedAction,
    *,
    options: EffectiveActionOptions,
    case: CaseSummary,
    instance: IntegrationInstanceInfo,
    live_alert: CaseAlertInfo | None,
) -> ActionExecutionResult:
    timeout: int = resolved.payload.timeout_seconds
    logger.info(
        "Waiting for platform response: '%s' on %s (%s, %s), timeout=%ds...",
        resolved.payload.display_name,
        resolved.prod_id,
        display.environment_name(production=options.production),
        ENGINE_LIVE_CASE if live_alert is not None else ENGINE_IDE,
        timeout,
        extra={"markup": False},
    )
    if live_alert is not None:
        return client.execute_live_case_action(
            LiveCaseActionRequest(
                prod_id=resolved.prod_id,
                instance_id=instance.identifier,
                case_id=case.case_id,
                alert_group_identifier=live_alert.alert_group_identifier,
                action=resolved.payload,
                timeout_seconds=timeout,
            )
        )
    return client.execute_ide_action_test(
        IdeActionTestRequest(
            prod_id=resolved.prod_id,
            is_staging=not options.production,
            instance_id=instance.identifier,
            case_id=case.case_id,
            action=resolved.payload,
        )
    )


def _list_cases(args: ActionCliArgs, options: EffectiveActionOptions) -> tuple[display.ResultDocument, int]:
    if options.allow_real_case:
        require_confirmation(
            "List open non-test (real) cases as well as test cases?", yes=args.yes, json_mode=args.json_mode
        )
    client: DevEnvClient = common.connect_client()
    cases: list[CaseSummary] = client.list_cases(include_real_cases=options.allow_real_case)
    return display.list_cases_document(cases, include_real_cases=options.allow_real_case), 0


def _resolve_case(client: DevEnvClient, options: EffectiveActionOptions) -> CaseSummary:
    if options.case_id is not None:
        case: CaseDetails = client.get_case(options.case_id, include_alerts=options.live_case)
        if case.status != CASE_STATUS_OPENED:
            msg: str = f"Case {case.case_id} is {case.status or 'not open'}; pick an open case (see --list-cases)."
            raise CaseNotFoundError(msg)
        return case

    cases: list[CaseSummary] = [
        c for c in client.list_cases(include_real_cases=False) if c.status == CASE_STATUS_OPENED
    ]
    if not cases:
        msg = "No open TEST case found. Create a test case in the SecOps UI, or pass --case-id."
        raise CaseNotFoundError(msg)
    newest: CaseSummary = cases[0]
    logger.info("Using the newest open test case %s (%s).", newest.case_id, newest.title, extra={"markup": False})
    return client.get_case(newest.case_id, include_alerts=True) if options.live_case else newest


def _check_case_type(case: CaseSummary, options: EffectiveActionOptions, args: ActionCliArgs) -> None:
    if case.case_type == CASE_TYPE_TEST:
        return
    case_label: str = case.case_type or "non-test"
    article: str = "an" if case_label[0].lower() in {"a", "e", "i", "o", "u"} else "a"
    description: str = f"case {case.case_id} ('{case.title}') is {article} {case_label} case"
    if not options.allow_real_case:
        msg: str = f"Blocked: {description}, not a TEST case. Pass --allow-real-case after the user approves."
        raise GuardrailBlockedError(msg)
    require_confirmation(
        f"Run '{args.action}' on non-test case {case.case_id} ('{case.title}', type={case.case_type or 'unknown'})?",
        yes=args.yes,
        json_mode=args.json_mode,
    )


def _resolve_action(
    client: DevEnvClient,
    args: ActionCliArgs,
    options: EffectiveActionOptions,
    cli_params: dict[str, str],
) -> _ResolvedAction:
    """Resolve the deployed integration and action, and validate the parameters against it.

    Args:
        client: The authenticated client.
        args: The raw command arguments.
        options: The effective options.
        cli_params: The parsed `-p` overrides.

    Returns:
        The Production identifier, the target identifier, and the action payload
        with its parameter values and timeout set.

    """
    is_staging: bool = not options.production
    prod_id: str = common.resolve_prod_id(args.integration, client=client, production=options.production)
    target_id: str = client.target_integration_id(prod_id, is_staging=is_staging)
    summary: DeployedActionSummary = match_remote_action(
        args.action, client.list_deployed_actions(prod_id, is_staging=is_staging)
    )
    payload: ActionPayload = client.get_deployed_action(prod_id, summary.identifier, is_staging=is_staging)
    values: dict[str, str] = serialize_and_validate_parameters(
        payload.parameters, run_config_params=options.parameters, cli_params=cli_params
    )
    timeout: int = resolve_timeout(options.timeout, live_case=options.live_case, is_async=payload.is_async)
    return _ResolvedAction(
        prod_id=prod_id,
        target_id=target_id,
        payload=dataclasses.replace(payload, parameter_values=values, timeout_seconds=timeout),
    )


def select_open_alert(case: CaseSummary, alert_id: str | None) -> CaseAlertInfo:
    """Pick the target open alert on `case`, matching `alert_id` when given.

    Args:
        case: The target case (with alerts populated for live-case runs).
        alert_id: Optional `--alert-id` (group identifier or alert identifier).

    Returns:
        The matching open alert.

    Raises:
        AlertNotFoundError: If no open alerts exist or none match `alert_id`.

    """
    alerts: tuple[CaseAlertInfo, ...] = case.alerts if isinstance(case, CaseDetails) else ()
    open_alerts: list[CaseAlertInfo] = [a for a in alerts if a.status == ALERT_STATUS_OPEN]
    if not open_alerts:
        msg: str = f"Case {case.case_id} has no open alerts to run a live-case action on."
        raise AlertNotFoundError(msg)
    if alert_id is None:
        return open_alerts[0]
    for alert in open_alerts:
        if alert_id in {alert.alert_group_identifier, alert.identifier}:
            return alert
    available: str = ", ".join(a.alert_group_identifier for a in open_alerts)
    msg = f"No open alert in case {case.case_id} matches --alert-id {alert_id!r}. Open alerts: {available}."
    raise AlertNotFoundError(msg)

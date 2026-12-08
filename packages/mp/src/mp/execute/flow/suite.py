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

"""`mp execute suite`: multi-test YAML runner with declarative assertions, parallelism, and artifacts.

Loads one or more test files or directories, enforces all safety guardrails
(Production and non-`TEST` case confirmations) once upfront before running any
test, executes tests sequentially or across bounded worker threads (each with
its own `DevEnvClient`), evaluates declarative assertions, and optionally writes
per-test and summary artifacts to `--output-dir`.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import re
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from pathlib import Path  # ruff:ignore[typing-only-standard-library-import]
from typing import TYPE_CHECKING, Any, Final

import typer

from mp.dev_env.errors import CaseNotFoundError, DevEnvError, GuardrailBlockedError
from mp.dev_env.models import (
    CASE_STATUS_OPENED,
    CASE_TYPE_TEST,
    CaseDetails,
    IdeActionTestRequest,
    LiveCaseActionRequest,
)
from mp.execute import display
from mp.execute.assertions import AssertionOutcome, evaluate_assertions
from mp.execute.flow import action as action_flow
from mp.execute.flow import common
from mp.execute.guardrails import (
    require_confirmation,
    validate_flag_combinations,
    warn_if_gateway_deadline_exceeded,
)
from mp.execute.resolution import match_remote_action, match_remote_integration, select_configured_instance
from mp.execute.run_config import COMMANDLINE_SOURCE, resolve_timeout, serialize_and_validate_parameters
from mp.execute.suite import MAX_WORKERS, MIN_WORKERS, CliSuiteOverrides, ResolvedSuiteCase, load_suite_cases

if TYPE_CHECKING:
    from mp.dev_env.interfaces import DevEnvClient
    from mp.dev_env.models import (
        ActionExecutionResult,
        ActionPayload,
        CaseAlertInfo,
        CaseSummary,
        DeployedActionSummary,
        InstalledIntegrationInfo,
        IntegrationInstanceInfo,
        PingExecutionResult,
    )

logger: logging.Logger = logging.getLogger(__name__)

PASSWORD_PARAM_TYPE: Final[str] = "PASSWORD"  # ruff:ignore[hardcoded-password-string]
_SLUG_INVALID_RE: Final[re.Pattern[str]] = re.compile(r"[^A-Za-z0-9_-]+")
_MAX_SLUG_LEN: Final[int] = 60


@dataclasses.dataclass(frozen=True, slots=True)
class SuiteCliArgs:
    """The raw `mp execute suite` arguments."""

    paths: tuple[Path, ...]
    integration: str | None
    case_id: int | None
    alert_id: str | None
    instance: str | None
    timeout: int | None
    production: bool
    live_case: bool
    allow_real_case: bool
    name_filter: str | None
    workers: int
    fail_fast: bool
    output_dir: Path | None
    yes: bool
    json_mode: bool


@dataclasses.dataclass
class _SharedMetadata:
    """Thread-safe cache of read-only platform lookups shared across suite tests."""

    installed: list[InstalledIntegrationInfo]
    explicit_cases: dict[int, CaseDetails | BaseException]
    newest_test_case: CaseSummary | BaseException | None
    newest_test_case_with_alerts: CaseDetails | BaseException | None
    _lock: threading.Lock = dataclasses.field(default_factory=threading.Lock)
    _target_ids: dict[tuple[str, bool], str] = dataclasses.field(default_factory=dict)
    _instances: dict[tuple[str, bool], list[IntegrationInstanceInfo]] = dataclasses.field(default_factory=dict)
    _actions: dict[tuple[str, bool], list[DeployedActionSummary]] = dataclasses.field(default_factory=dict)
    _payloads: dict[tuple[str, bool, str], ActionPayload] = dataclasses.field(default_factory=dict)

    def target_integration_id(self, client: DevEnvClient, prod_id: str, *, is_staging: bool) -> str:
        key: tuple[str, bool] = (prod_id.casefold(), is_staging)
        with self._lock:
            if key in self._target_ids:
                return self._target_ids[key]
        value: str = client.target_integration_id(prod_id, is_staging=is_staging)
        with self._lock:
            self._target_ids[key] = value
        return value

    def get_instances(
        self, client: DevEnvClient, prod_id: str, *, is_staging: bool
    ) -> list[IntegrationInstanceInfo]:
        key: tuple[str, bool] = (prod_id.casefold(), is_staging)
        with self._lock:
            if key in self._instances:
                return self._instances[key]
        value: list[IntegrationInstanceInfo] = client.get_integration_instances(prod_id, is_staging=is_staging)
        with self._lock:
            self._instances[key] = value
        return value

    def list_actions(self, client: DevEnvClient, prod_id: str, *, is_staging: bool) -> list[DeployedActionSummary]:
        key: tuple[str, bool] = (prod_id.casefold(), is_staging)
        with self._lock:
            if key in self._actions:
                return self._actions[key]
        value: list[DeployedActionSummary] = client.list_deployed_actions(prod_id, is_staging=is_staging)
        with self._lock:
            self._actions[key] = value
        return value

    def get_action_payload(
        self, client: DevEnvClient, prod_id: str, action_id: str, *, is_staging: bool
    ) -> ActionPayload:
        key: tuple[str, bool, str] = (prod_id.casefold(), is_staging, action_id)
        with self._lock:
            if key in self._payloads:
                return self._payloads[key]
        value: ActionPayload = client.get_deployed_action(prod_id, action_id, is_staging=is_staging)
        with self._lock:
            self._payloads[key] = value
        return value


def run(ctx: typer.Context, args: SuiteCliArgs) -> int:
    """Run `mp execute suite` and emit its result document.

    Args:
        ctx: Typer context used to distinguish explicit CLI overrides from defaults.
        args: Raw suite command arguments.

    Returns:
        0 if every executed test passed, 1 on any test/runtime failure, 2 on usage
        errors, 3 on guardrail blocks, 130 when interrupted.

    """
    return display.run_with_output_boundary(
        display.COMMAND_SUITE,
        json_mode=args.json_mode,
        fn=lambda: _run(ctx, args),
    )


def _run(ctx: typer.Context, args: SuiteCliArgs) -> tuple[display.ResultDocument, int]:
    suite_start: float = time.monotonic()
    if not MIN_WORKERS <= args.workers <= MAX_WORKERS:
        msg: str = f"--workers must be between {MIN_WORKERS} and {MAX_WORKERS}, got {args.workers}."
        raise typer.BadParameter(msg)

    overrides: CliSuiteOverrides = _extract_overrides(ctx, args)
    cases: list[ResolvedSuiteCase] = load_suite_cases(args.paths, overrides, name_filter=args.name_filter)
    for case in cases:
        if case.kind == "action":
            validate_flag_combinations(
                production=case.production,
                live_case=case.live_case,
                alert_id=case.alert_id,
                timeout=case.timeout,
            )

    _confirm_production_upfront(cases, yes=args.yes, json_mode=args.json_mode)

    main_client: DevEnvClient = common.connect_client()
    metadata: _SharedMetadata = _prefetch_and_check_cases(
        main_client, cases, yes=args.yes, json_mode=args.json_mode
    )

    if args.output_dir is not None:
        (args.output_dir / "cases").mkdir(parents=True, exist_ok=True)

    effective_workers: int = min(args.workers, len(cases))
    entries: list[dict[str, Any]] = (
        _run_sequential(cases, main_client, metadata, fail_fast=args.fail_fast, output_dir=args.output_dir)
        if effective_workers == 1
        else _run_parallel(
            cases,
            metadata,
            workers=effective_workers,
            fail_fast=args.fail_fast,
            output_dir=args.output_dir,
        )
    )

    document: display.ResultDocument = display.suite_document(
        entries,
        workers=effective_workers,
        output_dir=None if args.output_dir is None else str(args.output_dir),
    )
    if args.output_dir is not None:
        document["duration_ms"] = int((time.monotonic() - suite_start) * 1000)
        _write_json_file(args.output_dir / "suite_results.json", document)

    exit_code: int = 0 if document["failed"] == 0 else 1
    return document, exit_code


def _is_cli(ctx: typer.Context, name: str) -> bool:
    source: object = ctx.get_parameter_source(name)
    return source is not None and getattr(source, "name", None) == COMMANDLINE_SOURCE


def _extract_overrides(ctx: typer.Context, args: SuiteCliArgs) -> CliSuiteOverrides:
    return CliSuiteOverrides(
        integration=args.integration if _is_cli(ctx, "integration") else None,
        case_id=args.case_id if _is_cli(ctx, "case_id") else None,
        alert_id=args.alert_id if _is_cli(ctx, "alert_id") else None,
        instance=args.instance if _is_cli(ctx, "instance") else None,
        timeout=args.timeout if _is_cli(ctx, "timeout") else None,
        production=args.production if _is_cli(ctx, "production") else None,
        live_case=args.live_case if _is_cli(ctx, "live_case") else None,
        allow_real_case=args.allow_real_case if _is_cli(ctx, "allow_real_case") else None,
    )


def _confirm_production_upfront(cases: list[ResolvedSuiteCase], *, yes: bool, json_mode: bool) -> None:
    prod_cases: list[ResolvedSuiteCase] = [c for c in cases if c.production]
    if not prod_cases:
        return
    integrations: str = ", ".join(sorted({c.integration for c in prod_cases}))
    require_confirmation(
        f"Run {len(prod_cases)} test(s) in this suite against PRODUCTION ({integrations})?",
        yes=yes,
        json_mode=json_mode,
    )


@dataclasses.dataclass(frozen=True, slots=True)
class _CaseRequirements:
    needs_alerts: dict[int, bool]
    requires_test_only: dict[int, bool]
    needs_newest: bool
    needs_newest_alerts: bool


def _collect_case_requirements(cases: list[ResolvedSuiteCase]) -> _CaseRequirements:
    needs_alerts: dict[int, bool] = {}
    requires_test_only: dict[int, bool] = {}
    needs_newest: bool = False
    needs_newest_alerts: bool = False
    for case in cases:
        if case.kind != "action":
            continue
        if case.case_id is None:
            needs_newest = True
            needs_newest_alerts = needs_newest_alerts or case.live_case
        else:
            needs_alerts[case.case_id] = needs_alerts.get(case.case_id, False) or case.live_case
            requires_test_only[case.case_id] = requires_test_only.get(case.case_id, False) or not case.allow_real_case
    return _CaseRequirements(
        needs_alerts=needs_alerts,
        requires_test_only=requires_test_only,
        needs_newest=needs_newest,
        needs_newest_alerts=needs_newest_alerts,
    )


def _fetch_explicit_cases(
    client: DevEnvClient,
    reqs: _CaseRequirements,
) -> tuple[dict[int, CaseDetails | BaseException], list[CaseDetails]]:
    explicit_cases: dict[int, CaseDetails | BaseException] = {}
    non_test_allowed: list[CaseDetails] = []
    for cid, include_alerts in reqs.needs_alerts.items():
        try:
            fetched: CaseDetails = client.get_case(cid, include_alerts=include_alerts)
        except DevEnvError as e:
            explicit_cases[cid] = e
            continue
        if fetched.status != CASE_STATUS_OPENED:
            explicit_cases[cid] = CaseNotFoundError(
                f"Case {fetched.case_id} is {fetched.status or 'not open'}; pick an open case."
            )
            continue
        explicit_cases[cid] = fetched
        if fetched.case_type != CASE_TYPE_TEST:
            if reqs.requires_test_only[cid]:
                label: str = fetched.case_type or "non-test"
                article: str = "an" if label[0].lower() in {"a", "e", "i", "o", "u"} else "a"
                msg: str = (
                    f"Blocked: case {fetched.case_id} ('{fetched.title}') is {article} {label} case, not a TEST case. "
                    "Pass --allow-real-case after the user approves."
                )
                raise GuardrailBlockedError(msg)
            non_test_allowed.append(fetched)
    return explicit_cases, non_test_allowed


def _prefetch_and_check_cases(
    client: DevEnvClient,
    cases: list[ResolvedSuiteCase],
    *,
    yes: bool,
    json_mode: bool,
) -> _SharedMetadata:
    installed: list[InstalledIntegrationInfo] = client.get_installed_integrations()
    reqs: _CaseRequirements = _collect_case_requirements(cases)
    explicit_cases, non_test_allowed = _fetch_explicit_cases(client, reqs)

    if non_test_allowed:
        summary: str = ", ".join(f"{c.case_id} ({c.case_type or 'unknown'})" for c in non_test_allowed)
        require_confirmation(
            f"Run suite tests against non-test case(s): {summary}?",
            yes=yes,
            json_mode=json_mode,
        )

    newest_summary: CaseSummary | BaseException | None = None
    newest_with_alerts: CaseDetails | BaseException | None = None
    if reqs.needs_newest:
        newest_summary, newest_with_alerts = _prefetch_newest_test_case(
            client, include_alerts=reqs.needs_newest_alerts
        )

    return _SharedMetadata(
        installed=installed,
        explicit_cases=explicit_cases,
        newest_test_case=newest_summary,
        newest_test_case_with_alerts=newest_with_alerts,
    )


def _fetch_newest_test_case_inner(
    client: DevEnvClient, *, include_alerts: bool
) -> tuple[CaseSummary | BaseException, CaseDetails | BaseException | None]:
    open_cases: list[CaseSummary] = [
        c for c in client.list_cases(include_real_cases=False) if c.status == CASE_STATUS_OPENED
    ]
    if not open_cases:
        err: CaseNotFoundError = CaseNotFoundError(
            "No open TEST case found. Create a test case in the SecOps UI, or pass --case-id."
        )
        return err, (err if include_alerts else None)
    newest: CaseSummary = open_cases[0]
    logger.info("Using the newest open test case %s (%s).", newest.case_id, newest.title, extra={"markup": False})
    with_alerts: CaseDetails | None = client.get_case(newest.case_id, include_alerts=True) if include_alerts else None
    return newest, with_alerts


def _prefetch_newest_test_case(
    client: DevEnvClient, *, include_alerts: bool
) -> tuple[CaseSummary | BaseException, CaseDetails | BaseException | None]:
    try:
        return _fetch_newest_test_case_inner(client, include_alerts=include_alerts)
    except DevEnvError as e:
        return e, (e if include_alerts else None)


def _run_sequential(
    cases: list[ResolvedSuiteCase],
    client: DevEnvClient,
    metadata: _SharedMetadata,
    *,
    fail_fast: bool,
    output_dir: Path | None,
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    halted: bool = False
    for case in cases:
        if halted:
            entry: dict[str, Any] = _skipped_entry(case)
            entries.append(entry)
            if output_dir is not None:
                _write_case_artifacts(output_dir, case, entry)
            continue
        entry = _execute_single_case(case, client, metadata)
        entries.append(entry)
        if output_dir is not None:
            _write_case_artifacts(output_dir, case, entry)
        if fail_fast and entry["status"] == "failed":
            halted = True
    return entries


def _run_parallel(
    cases: list[ResolvedSuiteCase],
    metadata: _SharedMetadata,
    *,
    workers: int,
    fail_fast: bool,
    output_dir: Path | None,
) -> list[dict[str, Any]]:
    thread_local: threading.local = threading.local()
    stop_event: threading.Event = threading.Event()
    results: dict[int, dict[str, Any]] = {}

    def _worker(case: ResolvedSuiteCase) -> dict[str, Any]:
        if stop_event.is_set():
            return _skipped_entry(case)
        worker_client: DevEnvClient | None = getattr(thread_local, "client", None)
        if worker_client is None:
            worker_client = common.connect_client()
            thread_local.client = worker_client
        return _execute_single_case(case, worker_client, metadata)

    executor: ThreadPoolExecutor = ThreadPoolExecutor(max_workers=workers)
    try:
        future_map: dict[Future[dict[str, Any]], ResolvedSuiteCase] = {
            executor.submit(_worker, case): case for case in cases
        }
        _collect_parallel_results(
            future_map, results, stop_event=stop_event, fail_fast=fail_fast, output_dir=output_dir
        )
    except KeyboardInterrupt:
        stop_event.set()
        executor.shutdown(wait=False, cancel_futures=True)
        raise
    else:
        executor.shutdown(wait=True)

    ordered: list[dict[str, Any]] = []
    for case in cases:
        entry: dict[str, Any] | None = results.get(case.index)
        if entry is None:
            entry = _skipped_entry(case)
            if output_dir is not None:
                _write_case_artifacts(output_dir, case, entry)
        ordered.append(entry)
    return ordered


def _collect_parallel_results(
    future_map: dict[Future[dict[str, Any]], ResolvedSuiteCase],
    results: dict[int, dict[str, Any]],
    *,
    stop_event: threading.Event,
    fail_fast: bool,
    output_dir: Path | None,
) -> None:
    for future in as_completed(future_map):
        if future.cancelled():
            continue
        case: ResolvedSuiteCase = future_map[future]
        entry: dict[str, Any] = future.result()
        results[case.index] = entry
        if output_dir is not None:
            _write_case_artifacts(output_dir, case, entry)
        if fail_fast and entry["status"] == "failed":
            stop_event.set()
            for pending_future in future_map:
                pending_future.cancel()


def _execute_single_case(
    case: ResolvedSuiteCase,
    client: DevEnvClient,
    metadata: _SharedMetadata,
) -> dict[str, Any]:
    start: float = time.monotonic()
    command_name: str = display.COMMAND_PING if case.kind == "ping" else display.COMMAND_ACTION
    secret_params: dict[str, str] = {}
    try:
        if case.kind == "ping":
            result_doc: display.ResultDocument = _run_ping_case(case, client, metadata)
        else:
            result_doc, secret_params = _run_action_case(case, client, metadata)
    except (GuardrailBlockedError, KeyboardInterrupt):
        raise
    except Exception as e:  # ruff:ignore[blind-except] - each test failure becomes a structured result doc
        result_doc, _ = display.failure_document(command_name, e)

    duration_ms: int = int((time.monotonic() - start) * 1000)
    result_doc["duration_ms"] = duration_ms
    outcomes: list[AssertionOutcome] = evaluate_assertions(
        result_doc,
        case.assertions,
        secret_params=secret_params,
    )
    passed: bool = all(o.passed for o in outcomes)
    return {
        "index": case.index,
        "name": case.name,
        "source": case.source,
        "kind": case.kind,
        "integration": case.integration,
        "action": case.action,
        "environment": display.environment_name(production=case.production),
        "status": "passed" if passed else "failed",
        "duration_ms": duration_ms,
        "assertions": [o.to_dict() for o in outcomes],
        "result": result_doc,
    }


def _run_ping_case(
    case: ResolvedSuiteCase,
    client: DevEnvClient,
    metadata: _SharedMetadata,
) -> display.ResultDocument:
    is_staging: bool = not case.production
    prod_id: str = match_remote_integration(case.integration, metadata.installed, production=case.production)
    target_id: str = metadata.target_integration_id(client, prod_id, is_staging=is_staging)
    instances: list[IntegrationInstanceInfo] = metadata.get_instances(client, prod_id, is_staging=is_staging)
    instance: IntegrationInstanceInfo = select_configured_instance(
        instances,
        requested_instance=case.instance,
        case_environment=None,
        integration_name=prod_id,
        is_staging=is_staging,
    )
    ping: PingExecutionResult = client.execute_ping(prod_id, instance.identifier, is_staging=is_staging)
    return display.ping_document(
        ping,
        production=case.production,
        integration=prod_id,
        target_integration_id=target_id,
        instance=instance,
    )


def _run_action_case(
    case: ResolvedSuiteCase,
    client: DevEnvClient,
    metadata: _SharedMetadata,
) -> tuple[display.ResultDocument, dict[str, str]]:
    is_staging: bool = not case.production
    prod_id: str = match_remote_integration(case.integration, metadata.installed, production=case.production)
    target_id: str = metadata.target_integration_id(client, prod_id, is_staging=is_staging)
    payload, secret_params = _prepare_action_payload(case, client, metadata, prod_id=prod_id, is_staging=is_staging)

    target_case: CaseSummary = _resolve_case_from_metadata(case, metadata)
    live_alert: CaseAlertInfo | None = (
        action_flow.select_open_alert(target_case, case.alert_id) if case.live_case else None
    )
    instance: IntegrationInstanceInfo = select_configured_instance(
        metadata.get_instances(client, prod_id, is_staging=is_staging),
        requested_instance=case.instance,
        case_environment=target_case.environment,
        integration_name=prod_id,
        is_staging=is_staging,
    )
    warn_if_gateway_deadline_exceeded(
        payload.timeout_seconds,
        live_case=case.live_case,
        gateway_deadline=client.sync_http_deadline_seconds,
        is_async=payload.is_async,
    )
    result: ActionExecutionResult = _dispatch_action(
        client,
        prod_id=prod_id,
        is_staging=is_staging,
        instance_id=instance.identifier,
        case_id=target_case.case_id,
        payload=payload,
        live_alert=live_alert,
    )
    doc: display.ResultDocument = display.action_document(
        result,
        production=case.production,
        engine=action_flow.ENGINE_LIVE_CASE if case.live_case else action_flow.ENGINE_IDE,
        integration=prod_id,
        target_integration_id=target_id,
        action=payload.display_name,
        instance_id=instance.identifier,
        case=target_case,
        alert_ids=[] if live_alert is None else [live_alert.alert_group_identifier],
    )
    return doc, secret_params


def _prepare_action_payload(
    case: ResolvedSuiteCase,
    client: DevEnvClient,
    metadata: _SharedMetadata,
    *,
    prod_id: str,
    is_staging: bool,
) -> tuple[ActionPayload, dict[str, str]]:
    actions: list[DeployedActionSummary] = metadata.list_actions(client, prod_id, is_staging=is_staging)
    summary: DeployedActionSummary = match_remote_action(case.action or "", actions)
    raw_payload: ActionPayload = metadata.get_action_payload(
        client, prod_id, summary.identifier, is_staging=is_staging
    )
    values: dict[str, str] = serialize_and_validate_parameters(
        raw_payload.parameters,
        run_config_params=case.parameters,
        cli_params={},
    )
    secret_params: dict[str, str] = {
        param.name: values[param.name]
        for param in raw_payload.parameters
        if param.param_type.upper() == PASSWORD_PARAM_TYPE and values.get(param.name)
    }
    timeout: int = resolve_timeout(case.timeout, live_case=case.live_case, is_async=raw_payload.is_async)
    return dataclasses.replace(raw_payload, parameter_values=values, timeout_seconds=timeout), secret_params


def _dispatch_action(  # ruff:ignore[too-many-arguments]
    client: DevEnvClient,
    *,
    prod_id: str,
    is_staging: bool,
    instance_id: str,
    case_id: int,
    payload: ActionPayload,
    live_alert: CaseAlertInfo | None,
) -> ActionExecutionResult:
    if live_alert is not None:
        return client.execute_live_case_action(
            LiveCaseActionRequest(
                prod_id=prod_id,
                instance_id=instance_id,
                case_id=case_id,
                alert_group_identifier=live_alert.alert_group_identifier,
                action=payload,
                timeout_seconds=payload.timeout_seconds,
            )
        )
    return client.execute_ide_action_test(
        IdeActionTestRequest(
            prod_id=prod_id,
            is_staging=is_staging,
            instance_id=instance_id,
            case_id=case_id,
            action=payload,
        )
    )


def _resolve_case_from_metadata(case: ResolvedSuiteCase, metadata: _SharedMetadata) -> CaseSummary:
    cached: CaseSummary | BaseException | None
    if case.case_id is not None:
        cached = metadata.explicit_cases.get(case.case_id)
    elif case.live_case:
        cached = metadata.newest_test_case_with_alerts
    else:
        cached = metadata.newest_test_case

    if isinstance(cached, BaseException):
        raise cached
    if cached is None:
        msg: str = "No open TEST case found. Create a test case in the SecOps UI, or pass --case-id."
        raise CaseNotFoundError(msg)
    return cached


def _skipped_entry(case: ResolvedSuiteCase) -> dict[str, Any]:
    return {
        "index": case.index,
        "name": case.name,
        "source": case.source,
        "kind": case.kind,
        "integration": case.integration,
        "action": case.action,
        "environment": display.environment_name(production=case.production),
        "status": "skipped",
        "duration_ms": 0,
        "assertions": [],
        "result": None,
    }


def _safe_case_slug(name: str) -> str:
    slug: str = _SLUG_INVALID_RE.sub("_", name).strip("_")[:_MAX_SLUG_LEN].strip("_")
    return slug or "test"


def _write_case_artifacts(output_dir: Path, case: ResolvedSuiteCase, entry: dict[str, Any]) -> None:
    case_dir: Path = output_dir / "cases" / f"{case.index:03d}_{_safe_case_slug(case.name)}"
    case_dir.mkdir(parents=True, exist_ok=True)
    _write_json_file(case_dir / "result.json", entry)
    result: object = entry.get("result")
    if isinstance(result, dict):
        debug_output: object = result.get("debug_output")
        if debug_output:
            (case_dir / "debug.log").write_text(str(debug_output), encoding="utf-8")


def _write_json_file(path: Path, payload: object) -> None:
    path.write_text(
        json.dumps(display.sanitize_json_value(payload), indent=2, default=str, allow_nan=False) + "\n",
        encoding="utf-8",
    )

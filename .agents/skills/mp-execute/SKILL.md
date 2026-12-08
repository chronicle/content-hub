---
name: mp-execute
description: Inspects deployed integration schemas, runs actions and Ping tests, and executes YAML test suites with declarative JSONPath assertions in a Google SecOps tenant without building or uploading. Use when testing deployed actions, parameters, credentials, or regression suites against a test case, including remote-only custom integrations. Don't use for deploying code (use mp-push) or offline unit tests (use mp-test).
---

# `mp execute` Skill

Runs integration code already deployed in a SecOps tenant - in **Staging** by default, against an open **TEST** case. `mp execute` never builds, uploads, or requires local files, so it also works for custom integrations that exist only in SecOps. Requires an active `~/.mp_dev_env.json` session (`mp-login` skill [SKILL.md](../mp-login/SKILL.md)).

> **Invocation**: Run `mp ...` (`wmp` on Windows) or `uv run --frozen --project packages/mp mp ...` from the `content-hub` root.

## Quick Start (Common Commands)

```bash
# 1. Inspect deployed instances, actions, and parameter schema (read-only; no confirmation even with --production)
mp execute inspect <INTEGRATION> --json
mp execute inspect <INTEGRATION> "<ACTION>" --json

# 2. List open TEST cases (newest first)
mp execute action --list-cases --json

# 3. Check Staging instance connectivity (Ping)
mp execute ping <INTEGRATION> --json

# 4. Run an action against Staging (uses newest open TEST case when --case-id is omitted)
mp execute action <INTEGRATION> "<ACTION>" -p "<Param>=<Value>" --json

# 5. Reuse a shared run-config YAML and override one parameter on the CLI
mp execute action <INTEGRATION> "<ACTION>" -f run.yaml -p "<Param>=<Override>" --json

# 6. Run a multi-test YAML regression suite with assertions, parallelism, and artifacts
mp execute suite tests/smoke_suite.yaml --workers 3 --output-dir ./suite_out --json
```

## Exact Subcommands & Flags

```bash
mp execute inspect <INTEGRATION> [<ACTION>] [--production|--prod|--staging] [--json]
mp execute ping <INTEGRATION> [-f <RUN_YAML>] [--instance <NAME_OR_GUID>] [--production|--prod|--staging] [-y] [--json]
mp execute action <INTEGRATION> <ACTION> [-f <RUN_YAML>] [-p "<Param>=<Value>"]... [--case-id <ID>]
    [--instance <NAME_OR_GUID>] [--timeout <SECONDS>] [--allow-real-case]
    [--production|--prod|--staging] [--live-case [--alert-id <ALERT_GROUP_ID>]] [-y] [--json]
mp execute action [<INTEGRATION> [<ACTION>]] --list-cases [--allow-real-case] [-y] [--json]
mp execute suite <PATH>... [-i/--integration <INTEGRATION>] [--case-id <ID>] [--alert-id <ALERT_GROUP_ID>]
    [--instance <NAME_OR_GUID>] [--timeout <SECONDS>] [--production|--prod|--staging] [--live-case]
    [--allow-real-case] [-k/--filter <SUBSTR>] [-w/--workers <1-5>] [-x/--fail-fast]
    [-o/--output-dir <DIR>] [-y] [--json]
```

- `<INTEGRATION>`: identifier, display name, repository folder name (`VirusTotal`, `virus_total`, `http_integration` for `HTTP`), or full `<Id>__<Guid>` Staging identifier.
- `<ACTION>`: deployed action display name (`"Scan IP"`, `ScanIP`, `scan_ip`).
- `-f/--run-config` YAML keys: `case_id`, `alert_id`, `instance`, `timeout`, `production`, `live_case`, `allow_real_case`, `parameters` (mapping). Unknown keys fail; `yes` is CLI-only. Precedence: CLI flags / `-p` > YAML file > action defaults (`--staging` overrides `production: true` and drops `live_case: true` from the file). `ping` reads only `instance` and `production`, so one file works across both commands.
- `suite` YAML: accepts single-test YAML files, multi-test suite files (`defaults:` + `tests:`), or directories (`*.yaml`/`*.yml`). Each test supports `kind: action` (default) or `kind: ping` and `assert:` (`status`, `error_code`, `result_value`, `output_contains`, `output_regex`, `debug_output_contains`, `debug_output_regex`, `json_result` JSONPath checks with automatic SecOps `JsonResult.RawJson` unpacking, and `no_secret_leaks` enabled by default for `PASSWORD` params). Precedence: CLI > per-test YAML > `defaults:` > built-in defaults. `yes` is rejected in YAML; all guardrails run once upfront before any test executes.

## Composing `mp push` and `mp execute`

| Situation | Commands |
| :--- | :--- |
| Integration already deployed (including remote-only custom integrations), or only parameters/cases/instances changed | `mp execute ...` alone |
| Local source edited (action, manager, or `pyproject.toml`) | `mp push integration <INTEGRATION> --staging`, then `mp execute ...` |
| Already-built package changed (V1 folder, V2 IDE export, or `.zip`) | `mp push integration <INTEGRATION> --staging --built --src <PATH>`, then `mp execute ...` |
| Start from the tenant's copy | `mp pull integration <INTEGRATION>`, edit, `mp push integration <INTEGRATION> --staging`, then `mp execute ...` |

## Agentic Workflow

1. **Deploy only if local files changed**: push via `mp-push` ([SKILL.md](../mp-push/SKILL.md)) when local source or built packages changed; otherwise skip straight to step 2.
   **Done when:** Push exits `0`, or no local files changed.
2. **Inspect schema (when unsure of action names, DDL options, or mandatory params)**: run `mp execute inspect <INTEGRATION> --json` and `mp execute inspect <INTEGRATION> "<ACTION>" --json` (read-only; executes nothing).
   **Done when:** You know the exact deployed action name, mandatory parameters, types, and DDL choices.
3. **Pick a TEST case**: run `mp execute action --list-cases --json` (or omit `--case-id` to auto-select the newest open TEST case).
   **Done when:** At least one open TEST case exists (otherwise ask the user to create one in the SecOps UI).
4. **Check connectivity**: run `mp execute ping <INTEGRATION> --json`.
   - `INSTANCE_NOT_CONFIGURED`: ask the user to configure `<Identifier> - Default Staging Instance` once in the SecOps UI.
   - `INTEGRATION_NOT_FOUND` or `STAGING_NOT_FOUND`: push to Staging first (`mp push integration <INTEGRATION> --staging`).
   **Done when:** `"status": "success"` and exit code `0`.
5. **Run actions or a YAML suite**: run `mp execute action <INTEGRATION> "<ACTION>" -p "<Param>=<Value>" --json` (or `mp execute suite <PATH> --workers 3 --output-dir <DIR> --json` for multi-test verification) and inspect `output`, `result_json`, `debug_output`, `assertions`, and `result_value` (populated on `--live-case` and Legacy SOAR IDE runs; `null` on Google Cloud IDE runs). Re-run this step alone for parameter or case sweeps.
   **Done when:** Exit code `0`; otherwise fix the code and push again (see `debug_output`) or fix inputs (see `error.message`).
6. **Side-effect gate for Production or real cases**: before adding `--production`/`--prod` (except read-only `inspect`), `--live-case`, `--allow-real-case`, or `-y/--yes`, show the user the exact command and target tenant (non-secret fields from `~/.mp_dev_env.json`) and wait for explicit approval.
   **Done when:** User explicitly approves the command.

## Exit Codes & JSON Contract

`--json` prints exactly one JSON document to stdout (`status`, `command`, and `error: {code, message}` on failure); all progress lines, warnings, and logs go to stderr. Always parse stdout only.

| Exit | Meaning |
| :--- | :--- |
| `0` | Ran cleanly (a domain result such as `result_value: "false"` still exits `0`). |
| `1` | Script crash (including any `Traceback (most recent call last):` in `output` or `debug_output`), failed Ping, API error, timeout, missing integration, or invalid parameter. |
| `2` | Invalid CLI flag or flag combination (stdout is empty). |
| `3` | Guardrail or confirmation block (`"status": "blocked"`). |
| `130` | Interrupted (`INTERRUPTED`). |

## Execution Modes & Timeouts

| Mode | Flags | Timeout Range (Default) | Notes |
| :--- | :--- | :--- | :--- |
| **IDE runner (default)** | Staging (or `--production`) | `1-1200s` (`180s`) | Synchronous HTTP (~300s gateway deadline on Google Cloud). Returns `debug_output`. |
| **Live Case manual action** | `--production --live-case` | `1-86400s` (`600s` for async) | Runs on first open alert (or `--alert-id`). Async actions return `ASYNC_PENDING` and poll with 30s stderr heartbeats; synchronous actions still hit the ~300s HTTP deadline. |

## Key Gotchas

- **Pre-flight validation**: unknown `-p` names, invalid DDL values, missing mandatory parameters, and closed or non-TEST cases fail before any action executes.
- **Venv warmup right after a Staging push**: when a push bumps an integration version (or recovers from a `503` upload timeout), remote pods can take 30-60s to finish building the new Python virtual environment; a transient `ModuleNotFoundError` right after a push usually clears if you wait ~15s and re-run `mp execute`.
- **Tracebacks fail IDE runs**: `Traceback (most recent call last):` anywhere in `output` or `debug_output` marks the run `ACTION_FAILED` (`exit 1`), even if the script caught the exception and returned a result.
- **Shared `run.yaml` across Staging and Prod**: omit `instance` so each environment auto-selects its own configured instance.
- **Staging-only custom integrations**: cannot run with `--production` (`INTEGRATION_NOT_FOUND`, "exists only in Staging"). Production may also cache scripts for ~5 minutes after a push.
- **Non-interactive confirmation**: `--production` and `--allow-real-case` require `-y/--yes` under `--json` or non-TTY shells (otherwise exit `3`).
- **Timed-out live-case runs**: on `API_TIMEOUT` with `--live-case`, ask the user to check the case wall before re-running (a re-run starts a second manual action).
- **Oversized results (>25,000 chars)**: a note in `output` referencing `<% resources/GetActionResultsById/... %>` means the full JSON is only viewable in the SecOps UI.

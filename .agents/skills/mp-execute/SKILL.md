---
name: mp-execute
description: Runs actions and connectivity tests (Ping) of integrations already deployed in a Google SecOps tenant with the mp execute CLI, returning script output, debug logs, and JSON results without building or uploading anything. Use when testing an action, parameters, or instance credentials in the platform against a test case, including remote-only custom integrations, or reading in-platform debug output. Don't use for deploying local or already-built code (use mp-push) or offline unit tests (use mp-test).
---

# `mp execute` Skill

Runs integration code that is already deployed in the SecOps platform, in **Staging** by default, against an open **TEST** case. `mp execute` never builds, uploads, or requires local files: it resolves the integration and action on the tenant, so it also works for custom integrations that exist only in SecOps. Requires an active `~/.mp_dev_env.json` session (`mp-login` skill [SKILL.md](../mp-login/SKILL.md)).

> **Invocation**: Run `mp ...` (`wmp` on Windows) or `uv run --frozen --project packages/mp mp ...` from the `content-hub` root.

## Exact Subcommands & Flags

```bash
mp execute ping <INTEGRATION> [-f <RUN_YAML>] [--instance <NAME_OR_GUID>] [--production|--prod|--staging] [-y] [--json]
mp execute action <INTEGRATION> <ACTION> [-f <RUN_YAML>] [-p "<Param>=<Value>"]... [--case-id <ID>]
    [--instance <NAME_OR_GUID>] [--timeout <SECONDS>] [--allow-real-case]
    [--production|--prod|--staging] [--live-case [--alert-id <ALERT_GROUP_ID>]] [-y] [--json]
mp execute action [<INTEGRATION> [<ACTION>]] --list-cases [--allow-real-case] [-y] [--json]
```

- `<INTEGRATION>`: identifier, display name, or repository folder name of an installed integration (`VirusTotal`, `virus_total`, `http_integration` for `HTTP`). Staging-only custom integrations match by their Production identifier, display name, or full `<Id>__<Guid>` Staging identifier.
- `<ACTION>`: deployed action display name (`"Scan IP"`, `ScanIP`, `scan_ip`).
- `-f/--run-config` YAML keys: `case_id`, `alert_id`, `instance`, `timeout`, `production`, `live_case`, `allow_real_case`, `parameters` (mapping). Unknown keys fail. Explicit CLI flags override the file (`--staging` undoes `production: true`); `-p` overrides `parameters`, which override the deployed action defaults. `ping` uses only `instance` and `production`, and `alert_id` is ignored unless `live_case` is on, so one file serves every command. `yes` is not allowed in the file.
- Deployment flags (`--src`, `--built`, `--custom`, `--keep-zip`) belong to `mp push integration`, not `mp execute`.

## Composing `mp push` and `mp execute`

| Situation | Commands |
| :--- | :--- |
| Integration exists only in SecOps (remote-only custom integration), or only parameters, cases, or instances change | `mp execute ...` alone |
| Local source changed (action, manager, or `pyproject.toml`) | `mp push integration <INTEGRATION> --staging`, then `mp execute ...` |
| Already-built package changed (V1 folder, V2 IDE export, or `.zip`) | `mp push integration <INTEGRATION> --staging --built --src <PATH>`, then `mp execute ...` |
| Start from the tenant copy | `mp pull integration <INTEGRATION>`, edit, `mp push integration <INTEGRATION> --staging`, then `mp execute ...` |

Re-run `mp execute` as often as needed without pushing again: it always runs the deployed copy.

## Agentic Workflow

1. **Deploy only when files changed**: if you edited local or built files, run the matching `mp push integration ... --staging` command first (`mp-push` skill [SKILL.md](../mp-push/SKILL.md)). Otherwise skip to step 2.
   **Done when:** The push exits `0`, or nothing local changed.
2. **Pick the target case**: `mp execute action --list-cases --json` lists open TEST cases (newest first). Omit `--case-id` to use the newest one.
   **Done when:** At least one open TEST case exists (otherwise ask the user to create one in the SecOps UI).
3. **Check connectivity**: `mp execute ping <INTEGRATION> --json`. `INSTANCE_NOT_CONFIGURED` means the user must configure `<Identifier> - Default Staging Instance` once in the SecOps UI; `INTEGRATION_NOT_FOUND` or `STAGING_NOT_FOUND` means it must be pushed first with `mp push integration <INTEGRATION> --staging`.
   **Done when:** `"status": "success"` and exit code `0`.
4. **Run the action**: `mp execute action <INTEGRATION> "<ACTION>" -p "<Param>=<Value>" --json`. Read `output`, `result_json`, `debug_output` (Python logs and tracebacks), and `result_value` (populated on `--live-case` and Legacy SOAR IDE runs; `null` on Google Cloud IDE runs). Sweep parameters or cases by re-running this step only.
   **Done when:** Exit code `0`; a non-zero exit means fix the code and push again (see `debug_output`) or fix the inputs (see `error.message`).
5. **Side-effect gate**: Never add `--production`/`--prod`, `--live-case`, `--allow-real-case`, or `-y/--yes` on your own. Show the user the exact command and tenant (from `~/.mp_dev_env.json`), explain that it runs against Production or a real (non-test) case, and proceed only after explicit approval.
   **Done when:** User explicitly approves the risky flags.

## Output & Exit Codes

- `--json` writes exactly one JSON document to stdout (`status`, `command`, and an `error: {code, message}` object on failure); all logs and warnings go to stderr. Parse stdout only.
- Exit `0`: ran cleanly (a domain result such as `result_value: "false"` still exits `0`). Exit `1`: script crash (including any `Traceback (most recent call last):` in `output` or `debug_output`, even when the action logged it and finished), failed Ping, API, timeout, not-installed integration, or input error. Exit `2`: invalid flag or flag combination (stdout empty). Exit `3`: guardrail or confirmation block (`"status": "blocked"`). Exit `130`: interrupted (`INTERRUPTED`).

## Key Gotchas

- **Pre-flight before dispatch**: unknown `-p` names, invalid DDL values, and missing mandatory parameters fail right after the deployed action is fetched, before any case or instance lookup; closed and non-TEST cases fail before anything runs.
- **Tracebacks fail the run**: in IDE mode, `Traceback (most recent call last):` anywhere in `output` or `debug_output` (like the runner failure sentinels) marks the run `ACTION_FAILED` with exit `1`, even if the action caught the exception and returned a result.
- **Run-config `instance`**: leave it out of a file shared between Staging and `--production` runs; with one configured instance per environment it is auto-selected. `--staging` also drops `live_case: true` from the file unless `--live-case` is passed.
- **Staging-only integrations**: a custom integration pushed only to Staging cannot run with `--production` (`INTEGRATION_NOT_FOUND`, "exists only in Staging").
- **Confirmation under `--json`**: `--production` and `--allow-real-case` need `-y/--yes` in `--json` or non-TTY shells, else exit `3`.
- **`--live-case` is Production-only** and runs a manual action on the first open alert (or `--alert-id`) of the case; Production may cache action scripts for about 5 minutes after a push.
- **Timeouts**: `--timeout` is `1-1200` in IDE mode (default `180`) and `1-86400` with `--live-case` (default `600` for async actions). Google Cloud tenants cut synchronous requests at about 300s. For async actions longer than 5 minutes, ask the user about `--production --live-case --timeout <seconds>`, which polls; synchronous actions hit the same 300s limit with `--live-case`. `API_TIMEOUT` means the wait ran out: follow the hint in the message. A timed-out live-case run may still finish on the platform, so have the user check the case wall before re-running (a re-run starts a new manual action). Progress lines on stderr mean it is still waiting.
- **Large results**: a note in `output` about `<% resources/GetActionResultsById/... %>` means the result exceeded 25,000 characters and only the SecOps UI shows it in full.
- **Flag errors (exit 2)**: `--alert-id` without `--live-case`, `--timeout` out of range, deployment flags such as `--src` or `--built`, and missing `<INTEGRATION> <ACTION>` without `--list-cases`.

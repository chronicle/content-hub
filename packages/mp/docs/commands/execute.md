# `mp execute`

Run integration code that is already deployed in a Google SecOps tenant from the terminal. `mp execute` runs actions and connectivity tests against the **Staging** copy by default, so you can test an action, its parameters, or the instance credentials without touching Production. It never builds, uploads, or requires local files: the integration and action are resolved on the tenant, so custom integrations that exist only in SecOps work too.

Deploy code with [`mp push integration`](dev_env.md#push-integration) first when local or already-built files changed, and authenticate with [`mp login`](dev_env.md#login) before using either command.

## Usage

```bash
mp execute inspect <INTEGRATION> [<ACTION>] [OPTIONS]
mp execute ping <INTEGRATION> [OPTIONS]
mp execute action <INTEGRATION> <ACTION> [OPTIONS]
mp execute action [<INTEGRATION> [<ACTION>]] --list-cases [OPTIONS]
mp execute suite <PATH>... [OPTIONS]
```

- `INTEGRATION`: identifier, display name, or repository folder name of an integration installed on the tenant (for example, `VirusTotal`, `virus_total`, or `http_integration` for `HTTP`). Names match case-insensitively, ignoring spaces and punctuation, and an `_integration` suffix is ignored. Custom integrations pushed only to Staging match by their Production identifier, display name, or full `<Identifier>__<GUID>` Staging identifier (as shown in `target_integration_id`). When a configured repository is available and nothing matches directly, the `definition.yaml` identifier of the matching repository folder is tried as an alias (for example, `socradar_xti` for `SOCRadar`); no local checkout is required.
- `ACTION`: deployed action display name (for example, `"Scan IP"`, `ScanIP`, or `scan_ip`). Optional in `inspect` and in `action --list-cases`.
- `PATH...`: one or more YAML test or suite files, or directories scanned recursively for `*.yaml` / `*.yml` files.

## Composing `mp push` and `mp execute`

| Situation | Commands |
| :--- | :--- |
| Integration exists only in SecOps, or only parameters, cases, or instances change | `mp execute ...` |
| Local source changed | `mp push integration <INTEGRATION> --staging`, then `mp execute ...` |
| Already-built package changed (V1 folder, V2 IDE export, or `.zip`) | `mp push integration <INTEGRATION> --staging --built --src <PATH>`, then `mp execute ...` |
| Start from the tenant copy | `mp pull integration <INTEGRATION>`, edit, `mp push integration <INTEGRATION> --staging`, then `mp execute ...` |

## Subcommands

### `mp execute inspect`

Read-only lookup against the deployed integration in Staging (default) or Production (`--production`). Executes nothing and requires no confirmation prompt even with `--production`.

- Without `<ACTION>`: lists all integration instances (configured/unconfigured, environment, GUID) and all deployed actions.
- With `<ACTION>`: returns instances plus the full parameter schema of that action (`name`, `param_type`, `mandatory`, `default_value`, `optional_values` for `DDL` parameters, `description`, `is_async`, and `script_result_name`).

**Options:**

| Option | Shorthand | Description | Type | Default |
| :--- | :--- | :--- | :--- | :--- |
| `--production`, `--prod` / `--staging` | | Inspect the Production copy instead of Staging (read-only; no confirmation required). | `bool` | `False` |
| `--json` | | Write exactly one JSON document to stdout; logs go to stderr. | `bool` | `False` |

### `mp execute ping`

Resolves the deployed integration in Staging (or Production with `--production`), selects a configured integration instance, and runs the platform connectivity test (the integration `Ping` action). If the integration has no `Ping` action, the platform reports a failed test and the command exits `1`.

**Options:**

| Option | Shorthand | Description | Type | Default |
| :--- | :--- | :--- | :--- | :--- |
| `--run-config` | `-f` | YAML run settings. Only `instance` and `production` are used; other recognized action settings are ignored (unknown keys are still rejected) so one file serves both commands. | `Path` | `None` |
| `--instance` | | Integration instance display name or GUID. Auto-selected when exactly one configured instance exists. | `str` | `None` |
| `--production`, `--prod` / `--staging` | | Target the Production copy instead of Staging (asks for confirmation). `--staging` overrides `production: true` in a run configuration. | `bool` | `False` |
| `--yes` | `-y` | Skip confirmation prompts. Required for confirmations under `--json` or without a terminal. | `bool` | `False` |
| `--json` | | Write exactly one JSON document to stdout; logs go to stderr. | `bool` | `False` |

### `mp execute action`

Runs a deployed action against an open case, in this order:

1. Parse `-p` values, merge the run configuration, and check flag combinations.
2. With `--list-cases`, list the open cases and exit.
3. Ask for confirmation when `--production` is set.
4. Resolve the installed integration and its Staging or Production copy, fetch the deployed action, and validate the parameters against it, before any case or instance lookup.
5. Check the target case: it must be open and of type `TEST` unless `--allow-real-case` is confirmed. With `--live-case`, select an open alert.
6. Select the configured instance for the case environment and run the action through the IDE test runner. With `--production --live-case`, the action runs as a manual action on the open alert instead, and `mp` polls for the result until it finishes or the timeout expires.

**Options:**

| Option | Shorthand | Description | Type | Default |
| :--- | :--- | :--- | :--- | :--- |
| `--run-config` | `-f` | YAML run settings and action parameters (see below). Explicit CLI flags take precedence. | `Path` | `None` |
| `--param` | `-p` | Action parameter override, repeatable: `-p "Threshold=5"`. Overrides `--run-config` parameters and the deployed action defaults. | `str` | `[]` |
| `--case-id` | | Case to run against. Default: the newest open `TEST` case. | `int` | `None` |
| `--list-cases` | | List open `TEST` cases (all open cases with `--allow-real-case`) and exit. `INTEGRATION` and `ACTION` are optional. | `bool` | `False` |
| `--instance` | | Integration instance display name or GUID. | `str` | `None` |
| `--timeout` | | Execution or polling timeout in seconds: `1-1200` in IDE mode, `1-86400` with `--live-case`. See [Long-Running Actions](#long-running-actions). | `int` | `180` (`600` for async actions with `--live-case`) |
| `--allow-real-case` | | Allow targeting or listing non-test cases (`EXTERNAL`, `REQUEST`); asks for confirmation. | `bool` | `False` |
| `--production`, `--prod` / `--staging` | | Target the Production copy instead of Staging (asks for confirmation). `--staging` overrides `production: true` in a run configuration. | `bool` | `False` |
| `--live-case` | | Run as a manual action on a live case alert with result polling. Requires `--production`. | `bool` | `False` |
| `--alert-id` | | Alert group identifier to target. Only valid with `--live-case`; defaults to the first open alert. | `str` | `None` |
| `--yes` | `-y` | Skip confirmation prompts. Required for confirmations under `--json` or without a terminal. | `bool` | `False` |
| `--json` | | Write exactly one JSON document to stdout; logs go to stderr. | `bool` | `False` |

### `mp execute suite`

Runs one or more YAML test files, multi-test suite files (`defaults:` + `tests:`), or directories of `*.yaml` / `*.yml` files against the deployed tenant, evaluates declarative assertions on each result, and optionally saves per-test and summary artifacts to `--output-dir`.

All YAML syntax, regexes, JSONPath expressions, flag combinations, and safety guardrails (Production and non-`TEST` case confirmations) are validated upfront before any test executes. Read-only metadata (installed integrations, target cases, instances, and deployed action schemas) is cached across tests in the run. When `--workers` is greater than `1`, each worker thread uses its own authenticated client and results are always reported in YAML declaration order.

**Options:**

| Option | Shorthand | Description | Type | Default |
| :--- | :--- | :--- | :--- | :--- |
| `--integration` | `-i` | Override the target integration for all tests in the suite. | `str` | `None` |
| `--case-id` | | Override the case ID for all action tests. | `int` | `None` |
| `--alert-id` | | Override the alert group identifier for live-case tests. | `str` | `None` |
| `--instance` | | Override the integration instance display name or GUID. | `str` | `None` |
| `--timeout` | | Override execution or polling timeout in seconds (`1-1200` IDE, `1-86400` live case). | `int` | `None` |
| `--production`, `--prod` / `--staging` | | Override target environment (`--staging` clears `production`, `live_case`, and `alert_id` from YAML). | `bool` | `False` |
| `--live-case` | | Run action tests as live-case manual actions (requires `--production`). | `bool` | `False` |
| `--allow-real-case` | | Allow targeting non-`TEST` cases (asks once upfront to confirm). | `bool` | `False` |
| `--filter` | `-k` | Run only tests whose name, action, or integration contains this case-insensitive substring. | `str` | `None` |
| `--workers` | `-w` | Parallel worker threads (`1-5`). Each worker uses its own client. | `int` | `1` |
| `--fail-fast` | `-x` | Stop running remaining tests after the first failure (unrun tests are marked `skipped`). | `bool` | `False` |
| `--output-dir` | `-o` | Write `suite_results.json` and per-test `cases/<index>_<slug>/result.json` (+ `debug.log`). | `Path` | `None` |
| `--yes` | `-y` | Skip upfront confirmation prompts. CLI-only; rejected in YAML. | `bool` | `False` |
| `--json` | | Write exactly one JSON document to stdout; logs go to stderr. | `bool` | `False` |

## YAML Test Suites and Declarative Assertions

A suite file can define either a multi-test suite (`defaults:` + `tests:`) or a single test mapping directly. Precedence is: CLI flags > per-test YAML > suite `defaults:` > built-in defaults. Unknown keys and `yes` keys in YAML are rejected upfront.

```yaml
name: Functions smoke suite
defaults:
  integration: Functions
  # case_id: 104   # Omit to auto-select the newest open TEST case
tests:
  - name: Staging connectivity
    kind: ping
    assert:
      output_contains: Connection

  - name: Detect IPv4 type
    action: Detect IP Type
    parameters:
      IP Addresses: "8.8.8.8"
    assert:
      output_contains: "8.8.8.8"
      json_result:
        - path: "$[0].IPType"
          equals: IPV4
        - path: "$[0].Address"
          regex: "^8\\.8\\."

  - name: Reject missing mandatory parameter
    action: SanitizeHTML
    assert:
      error_code: INVALID_PARAMETER
```

Supported `assert:` fields:

- `status`: `"success"` (default), `"error"`, or `"blocked"`. Setting `error_code` without `status` automatically sets `status` to `"error"` (or `"blocked"` for `GUARDRAIL_BLOCKED`).
- `error_code`: exact match on `error.code` (for negative tests such as `INVALID_PARAMETER`, `ACTION_NOT_FOUND`, `ACTION_FAILED`).
- `result_value`: exact match on `result_value` (booleans normalize to `"true"` / `"false"`). Note: Google Cloud IDE runs return `result_value: null`; use `--production --live-case` or Legacy SOAR to assert `result_value`.
- `output_contains` / `output_regex`: string or list of substrings / regexes matched against `output` (or `message` for `kind: ping`).
- `debug_output_contains` / `debug_output_regex`: string or list of substrings / regexes matched against `debug_output`.
- `no_secret_leaks`: boolean (default `true`). Scans `output`, `debug_output`, `message`, `result_json`, `result_json_raw`, and `error.message` for any resolved `PASSWORD`-type action parameter value (length >= 4) without printing the secret value on failure.
- `json_result`: list of JSONPath rules against `result_json`. SecOps `{"JsonResult": {"RawJson": "<json>"}}` wrappers are unpacked automatically so you can query payload paths directly (`$[0].IPType`, `$.domains[0]`) as well as envelope paths (`$.JsonResult.RawJson[0].IPType`, `$.EntityResults[0].Entity`, `$..Address`). Supported JSONPath tokens: `$`, `.field`, `..field`, `['key']`, `["key"]`, `[0]`, `[-1]`, `[*]`, `.*`, `..*`. Supported rule operators: `exists`, `equals` (strict bool vs int comparison), `contains`, `regex`, `gt`, `gte`, `lt`, `lte`, `length`, `min_length`, `max_length`.

## Not Installed or Not in Staging

- An integration that is not installed on the tenant fails with `INTEGRATION_NOT_FOUND` and a hint to run `mp push integration <INTEGRATION> --staging`.
- An integration installed in Production without a Staging copy fails with `STAGING_NOT_FOUND` and a hint to run `mp push integration <Identifier> --staging` (or to use `--production`).
- A custom integration installed only in Staging fails with `INTEGRATION_NOT_FOUND` under `--production`, because it is not installed in Production.

## Long-Running Actions

- **IDE mode** (the default) waits for the platform's synchronous test response. `--timeout` accepts `1-1200` seconds, and the HTTP client waits `--timeout` plus 60 seconds (at least 300) for the response, while an unreachable host fails after 30 seconds.
- **Google Cloud tenants** end synchronous HTTP requests at their gateway after about 300 seconds. With `--timeout` above 300, `mp` prints a warning. For async actions that run longer than 5 minutes, use `--production --live-case --timeout <seconds>`, which polls for the result. Synchronous actions run inside the request in both modes, so they share the 300-second limit even with `--live-case`.
- **Live case mode** (`--production --live-case`) dispatches a manual action and polls its result, so async actions can wait much longer: `--timeout` accepts `1-86400` seconds. Async actions (such as sandbox detonations) default to a 600-second timeout because the platform scheduler polls them every 30 to 60 seconds. `mp` logs a progress line about every 30 seconds while the action is pending, and retries transient polling failures (HTTP 429, 502, 503, 504, timeouts, and connection errors) up to 4 times in a row.
- When a request runs out of time, the error code is `API_TIMEOUT` and the message says what to try next: a larger `--timeout`, or live case mode for async actions on Google Cloud. A live case run that timed out (at the gateway or after the polling `--timeout`) may still finish on the platform: check the case wall in the SecOps UI before re-running, because every re-run dispatches a new manual action on the Production case. Press Ctrl-C to stop waiting: `mp` exits `130` with an `INTERRUPTED` document, and the platform may still finish the run.
- The platform replaces action results larger than 25,000 characters with a `<% resources/GetActionResultsById/... %>` link. `mp` adds a note to `output` when this happens; open the case in the SecOps UI to read the full result.

> [!NOTE]
> The platform caches Production action scripts for up to about 5 minutes, so a live case run right after a Production push may still run the previous script. Iterate in Staging (IDE mode) first.

## Run Configuration File

All keys are optional; unknown keys are rejected. `case_id` and `timeout` must be integers, and an empty `parameters:` key means no parameters. `-y/--yes` cannot be set in the file, so a file can never bypass a confirmation.

```yaml
case_id: 104
alert_id: "alert_group_001"   # Used when live_case is true (ignored in IDE mode and ping)
# instance: "VirusTotal - Default Staging Instance"  # Optional: auto-selected when one configured instance matches
timeout: 180
production: false
live_case: false
allow_real_case: false
parameters:
  Threshold: 5
  Add Insights: true
```

Parameter values are sent as strings: booleans become `true` / `false`, numbers use `str()` formatting, and lists are joined with commas. `DDL` values must be one of the action's options, and mandatory parameters must have a value.

## Permissions

- **Google Cloud Chronicle**: `roles/chronicle.admin` (or a custom role with Chronicle SOAR permissions covering integrations, integration instances, action definitions/test execution, cases, and manual actions; see [`mp login` IAM permissions](dev_env.md#minimum-api-permissions--iam-roles)).
- **Legacy SOAR**: an Admin API key (or username/password) configured via `mp login`.

## Output and Exit Codes

With `--json`, `mp execute` writes one JSON document to stdout for every success, error, and guardrail block. Logs, progress lines, update notices, and prompts go to stderr. Errors use `"status": "error"` (or `"blocked"`) with an `"error": {"code": "...", "message": "..."}` object.

A successful `mp execute action --json` document looks like this (`result_value` is populated on `--live-case` and Legacy SOAR IDE runs, and `null` on Google Cloud IDE runs):

```json
{
  "status": "success",
  "command": "execute_action",
  "environment": "staging",
  "engine": "ide",
  "integration": "VirusTotal",
  "target_integration_id": "VirusTotal__<guid>",
  "action": "Scan IP",
  "instance_id": "<instance guid>",
  "case_id": 104,
  "case_type": "TEST",
  "alert_ids": [],
  "result_name": "is_success",
  "result_value": null,
  "output": "Scanned 1 IP",
  "result_json": {"EntityResults": []},
  "result_json_raw": null,
  "debug_output": "<Python logs>",
  "error": null,
  "duration_ms": 8421
}
```

`mp execute ping --json` returns `status`, `command`, `environment`, `integration`, `target_integration_id`, `instance_id`, `instance_name`, `successful`, `message`, `error`, and `duration_ms`. `--list-cases --json` returns `status`, `command`, `include_real_cases`, `cases`, `error`, and `duration_ms`. `mp execute inspect --json` returns `status`, `command`, `environment`, `integration`, `target_integration_id`, `instances`, `actions`, `action`, `error`, and `duration_ms`. `mp execute suite --json` returns `status`, `command`, `total`, `passed`, `failed`, `skipped`, `workers`, `output_dir`, `tests`, `error` (`SUITE_FAILED` when any test fails), and `duration_ms`. An error or block before a result exists returns only `status`, `command`, `error`, and `duration_ms`.

| Exit code | Meaning |
| :--- | :--- |
| `0` | The operation ran cleanly (for `suite`, every executed test passed all assertions). A domain result such as `result_value: "false"` still exits `0`. |
| `1` | Script crash (see `debug_output`; in IDE mode, `Traceback (most recent call last):` anywhere in `output` or `debug_output` counts as a crash, alongside the runner failure sentinels, even if the action caught the exception and returned a result), failed connectivity test, failed suite test/assertion (`SUITE_FAILED`), API error or timeout (`API_ERROR`, `API_TIMEOUT`, `NETWORK_ERROR`), integration not installed or without a Staging copy, invalid parameter or suite YAML, missing or ambiguous instance, or no matching open case or alert. |
| `2` | Invalid flags, for example `--alert-id` without `--live-case`, `--timeout` or `--workers` outside its range, a missing `INTEGRATION` or `ACTION` without `--list-cases`, or a deployment flag such as `--src` or `--built` (those belong to `mp push integration`). Nothing is written to stdout. |
| `3` | Guardrail block: a non-`TEST` case without `--allow-real-case`, `--live-case` without `--production`, or a confirmation that was declined or needs `--yes`. |
| `130` | Interrupted with Ctrl-C (`"status": "blocked"`, `INTERRUPTED`). |

> [!NOTE]
> The Staging instance is created by the platform as `<Identifier> - Default Staging Instance`. Configure its credentials once in the SecOps UI before the first run.

## Examples

### Inspect deployed instances, actions, and parameter schemas (read-only)
```bash
mp execute inspect virus_total --json
mp execute inspect virus_total "Scan IP" --json
mp execute inspect my_custom_edr --production --json
```

### Check Staging connectivity
```bash
mp execute ping virus_total --json
```

### List open test cases
```bash
mp execute action --list-cases
```

### Run an action against the newest open test case
```bash
mp execute action virus_total "Scan IP" -p "Threshold=5"
```

### Reuse a run configuration and override one parameter
```bash
mp execute action virus_total "Scan IP" -f scan_ip_run.yaml -p "Threshold=10" --json
```

### Run a custom integration that exists only in SecOps
```bash
mp execute action my_custom_edr "Isolate Host" --case-id 104 -p "Threshold=5" --json
```

### Push local changes to Staging, then run
```bash
mp push integration virus_total --staging
mp execute action virus_total "Scan IP" -p "Threshold=5" --json
```

### Push an exported custom integration package to Staging, then run
```bash
mp push integration MyCustomIntegration --staging --built --src exports/MyCustomIntegration.zip
mp execute action MyCustomIntegration "Custom Enrich" -p "Mode=full" --json
```

### Production live case run on a specific alert (after user approval)
```bash
mp execute action virus_total "Scan IP" --production --live-case --case-id 104 --alert-id <alert_group_id> --yes
```

### Wait up to 30 minutes for a long-running async action (after user approval)
```bash
mp execute action joe_sandbox "Detonate File" --production --live-case --case-id 104 --timeout 1800 --yes --json
```

### Run a declarative YAML test suite in parallel and save artifacts
```bash
mp execute suite tests/smoke_suite.yaml --workers 3 --output-dir ./suite_out --json
mp execute suite tests/suites/ --filter "Scan IP" --fail-fast
```

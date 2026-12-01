---
name: mp
description: Orchestrates end-to-end Google SecOps Content Hub workflows with the mp CLI package - binary resolution, root-path setup, multi-step QA, packaging, and remote tenant sync. Use when working across multiple mp commands, onboarding to mp, or preparing an integration or playbook PR. Don't use for a single known mp subcommand (use the specific mp-<command> skill) or SIEM log parser validation.
---

# `mp` CLI Package Skill

`mp` (`wmp` on Windows, source in `packages/mp/`) is the CLI for developing, validating, testing, building, packaging, and syncing Google SecOps Content Hub content (response integrations, playbooks, Case/Alert views, custom fields, and alert grouping rules).

## Start Here: Pick Your Workflow

| Goal | Jump to |
| :--- | :--- |
| Prepare an integration or playbook PR locally | Setup (Sections 1-2) -> [Integration / Playbook Pre-PR Pipelines](#4-standard-multi-command-pipelines) |
| Deploy to Staging and run Ping or actions in SecOps | Setup (Sections 1-2) -> [In-Platform Integration Test Loop](#in-platform-integration-test-loop-remote-staging) |
| Authenticate, pull, or push against a SecOps tenant | Setup (Sections 1-2) -> `mp-login`, `mp-pull`, `mp-push` in [Section 3](#3-route-to-the-right-command-skill) |
| Run one known subcommand | Load that command's `mp-<command>` skill from [Section 3](#3-route-to-the-right-command-skill) |

## 1. Resolve the `mp` Invocation Prefix

Pick one invocation prefix and use it consistently for the session:

1. **From the `content-hub` checkout root (preferred when `mp` is not on `PATH` or when testing local `packages/mp` edits)**:
   ```bash
   uv run --frozen --project packages/mp mp --version
   ```
   - If system Python 3.11 lacks SQLite support (`ModuleNotFoundError: No module named '_sqlite3'`), use `uv`'s managed Python 3.11:
     ```bash
     uv run --frozen --python-preference only-managed --project packages/mp mp --version
     ```
2. **Globally installed `mp`**:
   ```bash
   mp --version
   ```
   *(On Windows, replace `mp` with `wmp` to avoid PowerShell alias collisions.)*

**Done when:** `<mp> --version` exits `0` and prints `mp <version>`.

## 2. Verify Repository Root Configuration (`.mp_config`)

`mp` does **not** infer the Content Hub root from your current working directory. On a fresh machine, `.mp_config` (stored per-user, e.g. `~/.config/mp-cli-tool/.mp_config` on Linux) defaults `marketplace_path` to `~/marketplace`, causing `build`, `validate`, `test`, `pack`, `push`, and `pull` to look in the wrong directory until configured.

```bash
<mp> config --display-config
```

If `Marketplace path` does not match the active `content-hub` repository root:
- **Side-effect gate**: Because `.mp_config` is shared across the user's machine and git worktrees, confirm with the user before overwriting `--root-path` if it already points to another existing checkout.
- Update the root path:
  ```bash
  <mp> config --root-path /absolute/path/to/content-hub --display-config
  ```

**Done when:** `Marketplace path` in `--display-config` matches the target `content-hub` root directory.

## 3. Route to the Right Command Skill

Load the dedicated skill (`mp-<command>`) for any command you are about to run so its flag rules, exit-code traps, and side-effect gates are active:

| Command | Skill | Purpose |
| :--- | :--- | :--- |
| `mp config` | `mp-config` ([SKILL.md](../mp-config/SKILL.md)) | Configure `root-path`, worker `processes` (`1-10`), Gemini key, and concurrency. |
| `mp format` | `mp-format` ([SKILL.md](../mp-format/SKILL.md)) | Format Python files via `ruff format`. |
| `mp check` | `mp-check` ([SKILL.md](../mp-check/SKILL.md)) | Lint (`ruff check`) and static type-check (`ty check`) Python files. |
| `mp validate` | `mp-validate` ([SKILL.md](../mp-validate/SKILL.md)) | Run pre-build structural, schema, and release-hygiene validations. |
| `mp test` | `mp-test` ([SKILL.md](../mp-test/SKILL.md)) | Run per-integration `pytest` suites in isolated `.venv` environments. |
| `mp build` | `mp-build` ([SKILL.md](../mp-build/SKILL.md)) | Compile integrations, playbooks, or repositories into `out/`, or `--deconstruct`. |
| `mp pack` | `mp-pack` ([SKILL.md](../mp-pack/SKILL.md)) | Package an integration into `<identifier><YYYYMMDD>.zip` under `out/pack/`. |
| `mp login` | `mp-login` ([SKILL.md](../mp-login/SKILL.md)) | Authenticate to a Chronicle SecOps (GCP IAM/ADC) or legacy SOAR tenant. |
| `mp pull` | `mp-pull` ([SKILL.md](../mp-pull/SKILL.md)) | List or pull integrations, playbooks, views, custom fields, or grouping rules. |
| `mp push` | `mp-push` ([SKILL.md](../mp-push/SKILL.md)) | Validate, build, and upload content to a remote SecOps tenant, including already-built integration folders or `.zip` packages (`--built --src`). |
| `mp execute` | `mp-execute` ([SKILL.md](../mp-execute/SKILL.md)) | Inspect deployed schemas (`inspect`), run actions or `ping`, and execute declarative YAML test `suite`s in the tenant (Staging by default); never builds or uploads. |
| `mp self update` | `mp-self` ([SKILL.md](../mp-self/SKILL.md)) | Upgrade a standalone `mp` installation from GitHub `main`. |

## 4. Standard Multi-Command Pipelines

### Integration Pre-PR Pipeline (Local Only)

Run in order from the repository root for `<integration_dir>` (with directory name `<integration_name>`):

1. **Sync lockfile & test venv if `pyproject.toml` changed**:
   `uv lock --project <integration_dir> && uv sync --dev --project <integration_dir>`
2. **Format**: `<mp> format <integration_dir>`
3. **Lint & Type-Check**: `<mp> check <integration_dir> --static-type-check --raise-error-on-violations --output-format concise`
4. **Validate Structure & Metadata** (`BROWSER=true` prevents opening a browser; once committed on a branch, include `GITHUB_PR_SHA=$(git rev-parse HEAD)` to enable version-bump checks against `origin/main`):
   `BROWSER=true GITHUB_PR_SHA=$(git rev-parse HEAD) <mp> validate integration <integration_name>`
5. **Run Unit Tests**: `BROWSER=true <mp> test --integration <integration_name>`
6. **Verify Build Compilation**: `<mp> build integration <integration_name>`

**Done when:** Every step exits `0`, logs confirm `<integration_name>` was actually processed (misspelled names log an error but still exit `0`), `out/content/response_integrations/` contains the built `Integration-*.def`, and `git status` has no stray untracked files.

### Playbook Pre-PR Pipeline (Local Only)

1. `BROWSER=true GITHUB_PR_SHA=$(git rev-parse HEAD) <mp> validate playbook <playbook_name>`
2. `<mp> build playbook <playbook_name>`

**Done when:** Both commands exit `0` and `out/content/Playbooks/playbook_definitions/` contains the built playbook JSON.

### In-Platform Integration Test Loop (Remote Staging)

`mp push integration` deploys and `mp execute` runs what is deployed; compose them based on what changed. With an active `mp login` session:

1. **Deploy only when files changed**:
   - Local source changed (after the local pipeline passes): `<mp> push integration <integration_name> --staging`.
   - Already-built package changed (V1 folder, V2 IDE export, or `.zip`): `<mp> push integration <identifier> --staging --built --src <path>`.
   - Remote-only custom integration, or only parameters, cases, or instances change: skip this step.
2. **Inspect schema (optional)**: `<mp> execute inspect <integration_name> ["<Action Name>"] --json` to list deployed actions, instances, mandatory parameters, defaults, and DDL options without executing anything.
3. **Connectivity**: `<mp> execute ping <integration_name> --json` (configure `<Identifier> - Default Staging Instance` in the SecOps UI if it reports `INSTANCE_NOT_CONFIGURED`; push first if it reports `INTEGRATION_NOT_FOUND` or `STAGING_NOT_FOUND`).
4. **Action or suite run**: `<mp> execute action <integration_name> "<Action Name>" -p "<Param>=<Value>" --json` for single runs, or `<mp> execute suite <path> --workers 3 --output-dir <dir> --json` for multi-test declarative YAML assertions. Repeat this step alone for parameter or case sweeps.

To start from the tenant copy instead, run `<mp> pull integration <integration_name>`, edit, then continue from step 1.

**Done when:** The push (if any) and both `execute` commands exit `0`. Never add `--production`, `--live-case`, `--allow-real-case`, or `--yes` without explicit user approval (see `mp-execute` [SKILL.md](../mp-execute/SKILL.md)).

## Global Agent & Sandbox Guardrails

- **Sandbox & network awareness**: Every `mp` invocation writes `[RUNTIME]` flags to `.mp_config`, runs a 2s background GitHub `main` version check, and posts sanitized telemetry for tracked commands unless `report: false` is set in `~/.config/mp-cli-tool/telemetry_config.yaml` (or CI env vars are active). Sandboxed agent runners (Codex CLI, Claude Code, Gemini CLI) need write access to `~/.config/mp-cli-tool/` (or custom `XDG_CONFIG_HOME`).
- **Verbosity flags**: Root `mp -v` enables `mp`'s own `DEBUG` logs (`setup_logging`), while subcommand `--verbose` sets the `[RUNTIME]` flag for tool verbosity (`ruff`, `ty`, `uv`, `pip`) and stack traces. For full debug output on `check`, `format`, `build`, `validate`, or `test`, pass both: `mp -v <cmd> --verbose`.
- **Working-tree cleanliness**: `out/`, `downloads/`, `.integrations_cache/`, and `.mp_cache/` are gitignored, whereas interrupted `<integration_dir>/.report.json` files are **not** gitignored. Ensure `git status` has no stray untracked artifacts before committing.
- **`packages/mp` CI gates**: Modifying `packages/mp/src/**` or `packages/mp/tests/**` triggers `package_version_check.yml` (which verifies `pyproject.toml` was bumped above `origin/main` via `cd packages/mp && uv version --bump patch` and runs `uv lock --check`) and should add a matching release note entry to `packages/mp/RN.json`; any `packages/mp/**` change also runs `lint.yml` (`ruff`, `ty`, `pyrefly`), `mp_code_check.yml` (`ruff`, `ty`), and `test_mp.yml` (`pytest tests`).

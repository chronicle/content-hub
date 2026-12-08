---
name: mp-push
description: Builds and uploads integrations, playbooks, Case/Alert views, custom fields, and alert grouping rules to a SecOps tenant. Use when deploying local Content Hub content or already-built packages (--built --src) to Staging/Prod, or preflight-validating a view. Don't use for offline ZIPs (use mp-pack), pulling (use mp-pull), or running actions (use mp-execute).
---

# `mp push` Skill

Builds and uploads local content (or already-built integration packages) to the remote SecOps tenant configured in `~/.mp_dev_env.json` (replaces deprecated `mp dev-env push` and `mp dev-env deploy`).

> **Invocation & Prerequisites**: Run `mp ...` (`wmp` on Windows) or `uv run --frozen --project packages/mp mp ...` from the `content-hub` root. Requires an active `~/.mp_dev_env.json` session (`mp-login` skill [SKILL.md](../mp-login/SKILL.md)) and `mp config --root-path` (`mp-config` skill [SKILL.md](../mp-config/SKILL.md)) for repository lookups.

## Exact Subcommands & Flags

Pay close attention to source-path flag differences (`--src` vs `--custom` vs positional path; note `--custom` is a boolean flag on `push integration`, whereas `--custom <DIR>` is a directory path on `push view`):

```bash
mp push integration <INTEGRATION> [--staging] [--src <PATH> [--built] | --custom] [--keep-zip]
mp push custom-integration-repository
mp push playbook <PLAYBOOK> [--src <DIR>] [--include-blocks] [--keep-zip]
mp push view [<VIEW_NAME_OR_ID>] [--custom <DIR>] [--validate] [--force] [--all]
mp push custom-field [<FIELD_NAME_OR_YAML_PATH>] [--scope <alert|case|alert,case|shared>] [--force] [--all]
mp push alert-grouping-rule [<RULE_NAME_OR_YAML_PATH>] [--force] [--all]
```

### Choosing `mp push integration` Flags

`<INTEGRATION>` accepts a folder name, identifier, or display name (`virus_total`, `VirusTotal`, `HTTP` for `http_integration`).

| Source Type | Command | Behavior |
| :--- | :--- | :--- |
| **Standard repo source** (`content/response_integrations/`) | `mp push integration <INTEGRATION> --staging` | Builds, bumps dev minor version, uploads. |
| **Custom repo source** (`content/response_integrations/custom/`) | `mp push integration <INTEGRATION> --custom --staging` | Searches only `custom/`; builds, bumps minor version, uploads. |
| **External source folder** | `mp push integration <INTEGRATION> --src <DIR> --staging` | Searches only `--src` (never the repo); builds non-built source, or auto-detects a built package. |
| **Already-built package** (V1 folder, V2 IDE export, or `.zip`) | `mp push integration <INTEGRATION> --staging --built --src <PATH>` | Skips `mp build` and version bumps; normalizes V2 exports to V1 in a temp dir without editing `--src`. |

- `--built` requires `--src`, and neither `--built` nor `--src` combines with `--custom` (`exit 2`, checked before login).
- `--keep-zip` saves the uploaded archive after upload (for `--built`, written to `out/content/response_integrations/custom/<Identifier>.zip` or the current folder outside a repo, using `<Identifier>.upload[.<n>].zip` to avoid overwriting existing files).

## Agentic Workflow

1. **Verify target tenant and preflight locally**:
   - Inspect non-secret fields (`auth_mode`, `project`, `location`, `instance`, `api_root`) in `~/.mp_dev_env.json` so you know which tenant will be modified (never print `api_key` or `password`).
   - For views, run the zero-upload preflight first:
     ```bash
     mp push view "<view_name_or_id>" --validate
     ```
     `--validate` checks all referenced custom fields, widgets, and integration dependencies against the live server without uploading. If it reports `[VALIDATION ERROR] Custom Field Not Installed`, push the required custom field(s) first (with `--force` if newly created).
   **Done when:** Target tenant is verified and preflight checks pass.

2. **Side-effect gate before any live upload**:
   Every `mp push` command without `--validate` mutates a live remote SecOps environment. Show the user the exact `mp push ...` command and target tenant identifier (`project`/`instance` or `api_root`), and highlight if `--force` (creates new views/widgets/fields/rules on server), `--all` (bulk push), or `custom-integration-repository` is included. Proceed only after explicit user confirmation.
   **Done when:** User explicitly approves the push.

3. **Execute `mp push` and verify post-push warnings**:
   Run the approved command. When pushing views, inspect logs for `[VALIDATION WARNING] Widget Not Persisted by Platform` (indicates the target tenant omitted a widget due to disabled feature flags or missing modules).
   **Done when:** Command exits `0` and logs upload confirmation without unexpected omissions.

4. **Test the pushed integration in Staging (optional)**:
   After `mp push integration <INTEGRATION> --staging`, test connectivity and actions with `mp execute ping <INTEGRATION> --json` and `mp execute action <INTEGRATION> "<Action>" --json` (`mp-execute` skill [SKILL.md](../mp-execute/SKILL.md)). Push again only when local or built files change.
   **Done when:** The `mp execute` commands exit `0`, or no in-platform test was requested.

## Key Gotchas

- **Creation requires `--force`**: `mp push view`, `mp push custom-field`, and `mp push alert-grouping-rule` update existing server entities by default and exit `1` if the entity (or a view widget) does not yet exist on the server unless `--force` is passed.
- **No `--custom` flag on `custom-field` or `alert-grouping-rule`**: pass an explicit `.yaml` file path as the positional argument to push a file outside `content/`.
- **Already-built package validation**: `--built` accepts full integration exports (V1 `Integration-<Id>.def` + `ActionsDefinitions/` + `ActionsScripts/`, or V2 `metadata.json` / `<Id>.json` + `Actions/`, or `.zip`), not items-only IDE exports. Unsafe paths (`..`, absolute paths, symlinks, encrypted zips) and non-UTF-8 scripts fail before upload; `--src` is never modified.
- **Automatic dev minor-version bump**: `mp push integration` hashes `pyproject.toml` dependencies into `<marketplace_path>/.integrations_cache/<built_integration_dir>/version_cache.yaml` (adding `+0.2` on the first push, then alternating `-0.1`/`+0.1` whenever the dependency hash changes) so SOAR rebuilds the integration's remote virtual environment when dependencies change.
- **Gateway `503` recovery on large Staging re-uploads**: if `Upload gateway timed out (503). Verifying if <Id> is installed...` appears while updating an already-staged integration, the backend may still take 15-60s to finish swapping scripts and rebuilding per-pod Python virtual environments before `mp execute` reflects the new code.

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

from __future__ import annotations

import json
import sys
import warnings
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
import typer
import yaml

import mp.core.config
import mp.core.constants
import mp.core.file_utils
from mp.dev_env import local_resolution
from mp.dev_env.errors import (
    ActionNotFoundError,
    AmbiguousInstanceError,
    AuthFailedError,
    DevEnvError,
    GuardrailBlockedError,
    InstanceNotConfiguredError,
    IntegrationNotFoundError,
)
from mp.dev_env.models import (
    ActionExecutionResult,
    CaseSummary,
    DeployedActionSummary,
    InstalledIntegrationInfo,
    IntegrationInstanceInfo,
    PingExecutionResult,
)
from mp.execute import display, guardrails, resolution

if TYPE_CHECKING:
    from collections.abc import Callable

BRACKETED_DEBUG: str = "File [/tmp/x.py] failed: [Errno 2] No such file [bold]not bold[/bold]"
EXPECTED_MIN_REPO_INTEGRATIONS: int = 340
CASE: CaseSummary = CaseSummary(case_id=104, title="T", case_type="TEST", status="OPENED", environment="Default")


def _instance(name: str, guid: str, *, configured: bool = True, environment: str = "*") -> IntegrationInstanceInfo:
    return IntegrationInstanceInfo(identifier=guid, display_name=name, configured=configured, environment=environment)


def _action_result(**overrides: object) -> ActionExecutionResult:
    values: dict[str, Any] = {
        "status": "success",
        "output": "Scanned [2] IPs",
        "debug_output": BRACKETED_DEBUG,
        "result_name": "is_success",
        "result_value": "false",
        "result_json": {"EntityResults": ["[x]"]},
    }
    values.update(overrides)
    return ActionExecutionResult(**values)


def test_remote_integration_and_action_name_resolution() -> None:
    installed: list[InstalledIntegrationInfo] = [
        InstalledIntegrationInfo("VirusTotal", "VirusTotal"),
        InstalledIntegrationInfo("VirusTotal__g", "VirusTotal", is_staging=True, production_identifier="VirusTotal"),
        InstalledIntegrationInfo("Shodan", "Shodan Pro"),
        InstalledIntegrationInfo("HTTP", "HTTP"),
    ]
    for query in ("virus_total", "VirusTotal", "virustotal", " VirusTotal "):
        assert resolution.match_remote_integration(query, installed, alias_lookup=None) == "VirusTotal"
    assert resolution.match_remote_integration("shodan pro", installed, alias_lookup=None) == "Shodan"
    for query in ("http_integration", "HTTP_INTEGRATION", "http"):
        assert resolution.match_remote_integration(query, installed, alias_lookup=None) == "HTTP"
    with pytest.raises(IntegrationNotFoundError) as missing:
        resolution.match_remote_integration("Censys", installed, alias_lookup=None)
    assert "'HTTP', 'Shodan', 'VirusTotal'" in missing.value.message
    assert "mp push integration Censys --staging" in missing.value.message

    deployed: list[DeployedActionSummary] = [
        DeployedActionSummary("4711", "Scan IP"),
        DeployedActionSummary("4712", "Ping"),
    ]
    for query in ("Scan IP", "ScanIP", "scan_ip"):
        assert resolution.match_remote_action(query, deployed).identifier == "4711"
    with pytest.raises(ActionNotFoundError, match="more than one action"):
        resolution.match_remote_action(
            "scan_ip", [DeployedActionSummary("1", "Scan IP"), DeployedActionSummary("2", "Scan-IP")]
        )
    many: list[DeployedActionSummary] = [DeployedActionSummary(str(i), f"Action {i:02d}") for i in range(20)]
    with pytest.raises(ActionNotFoundError, match=r"\(and 5 more\)"):
        resolution.match_remote_action("Missing", many)


def test_remote_integration_alias_lookup_runs_only_when_nothing_matches_and_never_fails() -> None:
    installed: list[InstalledIntegrationInfo] = [
        InstalledIntegrationInfo("SOCRadar", "SOCRadar"),
        InstalledIntegrationInfo("THINKST", "Thinkst Canary"),
    ]
    looked_up: list[str] = []
    aliases: dict[str, str] = {"socradar_xti": "SOCRadar", "thinkst_canary_tools": "THINKST"}

    def _alias(query: str) -> str | None:
        looked_up.append(query)
        return aliases.get(query)

    assert resolution.match_remote_integration("socradar", installed, alias_lookup=_alias) == "SOCRadar"
    assert looked_up == []
    assert resolution.match_remote_integration("socradar_xti", installed, alias_lookup=_alias) == "SOCRadar"
    assert resolution.match_remote_integration("thinkst_canary_tools", installed, alias_lookup=_alias) == "THINKST"
    with pytest.raises(IntegrationNotFoundError, match="is not installed on the platform"):
        resolution.match_remote_integration("unknown_tool", installed, alias_lookup=_alias)
    assert looked_up == ["socradar_xti", "thinkst_canary_tools", "unknown_tool"]


def test_full_staging_identifiers_resolve_to_their_production_identifier() -> None:
    installed: list[InstalledIntegrationInfo] = [
        InstalledIntegrationInfo("VirusTotal", "VirusTotal"),
        InstalledIntegrationInfo("VirusTotal__g1", "VirusTotal", is_staging=True, production_identifier="VirusTotal"),
        InstalledIntegrationInfo("MyNewInt__g2", "My New Int", is_staging=True, production_identifier="MyNewInt"),
        InstalledIntegrationInfo("Orphan__g3", "Orphan", is_staging=True),
    ]

    assert resolution.match_remote_integration("VirusTotal__g1", installed, alias_lookup=None) == "VirusTotal"
    assert resolution.match_remote_integration("virustotal__G1", installed, production=True, alias_lookup=None) == (
        "VirusTotal"
    )
    assert resolution.match_remote_integration("MyNewInt__g2", installed, alias_lookup=None) == "MyNewInt"
    assert resolution.match_remote_integration("Orphan__g3", installed, alias_lookup=None) == "Orphan"
    with pytest.raises(IntegrationNotFoundError, match="exists only in Staging"):
        resolution.match_remote_integration("MyNewInt__g2", installed, production=True, alias_lookup=None)


def test_staging_only_matches_are_rejected_for_production_runs() -> None:
    installed: list[InstalledIntegrationInfo] = [
        InstalledIntegrationInfo("VirusTotal", "VirusTotal"),
        InstalledIntegrationInfo("VirusTotal__g1", "VirusTotal", is_staging=True, production_identifier="VirusTotal"),
        InstalledIntegrationInfo("MyNewInt__g2", "My New Int", is_staging=True, production_identifier="MyNewInt"),
    ]

    assert resolution.match_remote_integration("VirusTotal", installed, production=True, alias_lookup=None) == (
        "VirusTotal"
    )
    assert resolution.match_remote_integration("my_new_int", installed, alias_lookup=None) == "MyNewInt"
    with pytest.raises(IntegrationNotFoundError) as staging_only:
        resolution.match_remote_integration("my_new_int", installed, production=True, alias_lookup=None)
    assert "exists only in Staging and is not installed in Production" in staging_only.value.message
    assert "mp push integration MyNewInt" in staging_only.value.message


def test_repo_alias_lookup_resolves_every_repo_folder_and_is_silent_without_a_repo(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    repo_root: Path = Path(__file__).resolve().parents[5]
    integrations_root: Path = repo_root / "content" / mp.core.constants.INTEGRATIONS_DIR_NAME
    if not integrations_root.is_dir():
        pytest.skip("content/response_integrations is not available in this checkout")
    definitions: dict[Path, tuple[str, str]] = {}
    for pattern in ("*/*/definition.yaml", "*/*/*/definition.yaml"):
        for definition in sorted(integrations_root.glob(pattern)):
            data: dict[str, Any] = yaml.safe_load(definition.read_text(encoding="utf-8"))
            definitions[definition.parent] = (str(data["identifier"]), str(data.get("name") or ""))
    assert len(definitions) >= EXPECTED_MIN_REPO_INTEGRATIONS
    real_get_marketplace_path: Callable[[], Path] = mp.core.config.get_marketplace_path
    monkeypatch.setattr(mp.core.config, "get_marketplace_path", lambda: repo_root)
    monkeypatch.setattr(mp.core.file_utils, "create_or_get_integrations_dir", lambda: integrations_root)
    monkeypatch.setattr(local_resolution, "_read_definition_names", definitions.__getitem__)
    monkeypatch.setattr(
        local_resolution.integration_utils, "get_integration_identifier", lambda path: definitions[path][0]
    )

    installed: list[InstalledIntegrationInfo] = [
        InstalledIntegrationInfo(identifier, display_name or identifier)
        for identifier, display_name in definitions.values()
    ]
    unresolved: list[str] = []
    for folder, (identifier, _) in definitions.items():
        try:
            matched: str = resolution.match_remote_integration(folder.name, installed)
        except IntegrationNotFoundError as e:
            unresolved.append(f"{folder.name}: {e.message[:120]}")
            continue
        if matched != identifier:
            unresolved.append(f"{folder.name}: matched {matched}, expected {identifier}")
    assert unresolved == []

    # Outside a repository (or with an unconfigured one), the alias lookup quietly returns nothing.
    missing: Path = tmp_path / "missing_repo"
    monkeypatch.setattr(mp.core.config, "get_marketplace_path", real_get_marketplace_path)
    monkeypatch.setattr(mp.core.config, "_get_config_key", lambda *_args: missing)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert local_resolution.find_repo_integration_identifier("virus_total") is None

    def _unconfigured() -> Path:
        raise ValueError

    monkeypatch.setattr(mp.core.config, "get_marketplace_path", _unconfigured)
    assert local_resolution.find_repo_integration_identifier("virus_total") is None
    assert resolution.match_remote_integration("VirusTotal", [InstalledIntegrationInfo("VirusTotal", "VT")]) == (
        "VirusTotal"
    )
    assert not (tmp_path / "missing_repo").exists()


def test_instance_selection_action_env_filter_vs_ping_no_env_filter() -> None:
    instances: list[IntegrationInstanceInfo] = [
        _instance("Env A", "guid-a", environment="ProdEnvA"),
        _instance("Env B", "guid-b", environment="ProdEnvB"),
        _instance("Unconfigured A", "guid-u", configured=False, environment="ProdEnvA"),
    ]
    picked: IntegrationInstanceInfo = resolution.select_configured_instance(
        instances, requested_instance=None, case_environment="ProdEnvA", integration_name="VirusTotal", is_staging=False
    )
    assert picked.identifier == "guid-a"

    all_envs: list[IntegrationInstanceInfo] = [_instance("Shared", "guid-s", environment="*"), instances[1]]
    picked = resolution.select_configured_instance(
        all_envs, requested_instance=None, case_environment="ProdEnvA", integration_name="VirusTotal", is_staging=False
    )
    assert picked.identifier == "guid-s"

    single_named_env: list[IntegrationInstanceInfo] = [instances[0], instances[2]]
    picked = resolution.select_configured_instance(
        single_named_env,
        requested_instance=None,
        case_environment=None,
        integration_name="VirusTotal",
        is_staging=False,
    )
    assert picked.identifier == "guid-a"

    for requested in ("env b", "GUID-B"):
        picked = resolution.select_configured_instance(
            instances,
            requested_instance=requested,
            case_environment="ProdEnvA",
            integration_name="VT",
            is_staging=False,
        )
        assert picked.identifier == "guid-b"

    with pytest.raises(InstanceNotConfiguredError, match="'Unconfigured A' is not configured"):
        resolution.select_configured_instance(
            instances, requested_instance="guid-u", case_environment=None, integration_name="VT", is_staging=False
        )
    with pytest.raises(InstanceNotConfiguredError, match="'Nope' was not found"):
        resolution.select_configured_instance(
            instances, requested_instance="Nope", case_environment=None, integration_name="VT", is_staging=False
        )
    duplicates: list[IntegrationInstanceInfo] = [_instance("Same", "g1"), _instance("Same", "g2")]
    with pytest.raises(AmbiguousInstanceError, match="pass a GUID"):
        resolution.select_configured_instance(
            duplicates, requested_instance="same", case_environment=None, integration_name="VT", is_staging=False
        )


def test_instance_selection_fails_cleanly_on_zero_or_multiple_configured_matches() -> None:
    unconfigured: list[IntegrationInstanceInfo] = [
        _instance("VirusTotal - Default Staging Instance", "guid-1", configured=False)
    ]
    with pytest.raises(InstanceNotConfiguredError) as staging_error:
        resolution.select_configured_instance(
            unconfigured, requested_instance=None, case_environment=None, integration_name="VirusTotal", is_staging=True
        )
    assert "No configured Staging instance of VirusTotal." in staging_error.value.message
    assert "'VirusTotal - Default Staging Instance'" in staging_error.value.message

    with pytest.raises(InstanceNotConfiguredError) as prod_error:
        resolution.select_configured_instance(
            [_instance("Other env", "g", environment="EnvB")],
            requested_instance=None,
            case_environment="EnvA",
            integration_name="VirusTotal",
            is_staging=False,
        )
    assert "No configured Production instance of VirusTotal for environment 'EnvA' (or '*')" in prod_error.value.message
    assert "--instance" in prod_error.value.message

    two: list[IntegrationInstanceInfo] = [_instance("One", "guid-1"), _instance("Two", "guid-2", environment="EnvA")]
    with pytest.raises(AmbiguousInstanceError) as ambiguous:
        resolution.select_configured_instance(
            two, requested_instance=None, case_environment="EnvA", integration_name="VirusTotal", is_staging=False
        )
    assert "One (guid-1" in ambiguous.value.message
    assert "Two (guid-2" in ambiguous.value.message


def _validate(
    *, production: bool = False, live_case: bool = False, alert_id: str | None = None, timeout: int | None = None
) -> None:
    guardrails.validate_flag_combinations(
        production=production, live_case=live_case, alert_id=alert_id, timeout=timeout
    )


def test_flag_validation_raises_bad_parameter_vs_guardrail_blocked() -> None:
    _validate()
    _validate(timeout=180)
    _validate(timeout=1200)
    _validate(production=True, live_case=True, alert_id="g1", timeout=1)
    _validate(production=True, live_case=True, timeout=86400)

    for invalid in (
        lambda: _validate(alert_id="g1"),
        lambda: _validate(timeout=1201),
        lambda: _validate(production=True, live_case=True, timeout=86401),
        lambda: _validate(timeout=0),
    ):
        with pytest.raises(typer.BadParameter):
            invalid()

    with pytest.raises(GuardrailBlockedError) as blocked:
        _validate(live_case=True)
    assert blocked.value.exit_code == 3
    assert "--production" in blocked.value.message


def test_confirmation_gate_tty_prompt_vs_non_tty_and_json_block(monkeypatch: pytest.MonkeyPatch) -> None:
    prompts: list[tuple[str, dict[str, Any]]] = []
    answers: list[bool] = [True, False]

    def _confirm(text: str, **kwargs: object) -> bool:
        prompts.append((text, dict(kwargs)))
        return answers.pop(0)

    monkeypatch.setattr(guardrails.typer, "confirm", _confirm)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    guardrails.require_confirmation("Run against Production?", yes=False, json_mode=False)
    assert prompts == [("Run against Production?", {"default": False, "err": True})]
    with pytest.raises(GuardrailBlockedError, match="Declined"):
        guardrails.require_confirmation("Run against Production?", yes=False, json_mode=False)

    with pytest.raises(GuardrailBlockedError, match="-y/--yes"):
        guardrails.require_confirmation("Run against Production?", yes=False, json_mode=True)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    with pytest.raises(GuardrailBlockedError, match="-y/--yes"):
        guardrails.require_confirmation("Run against Production?", yes=False, json_mode=False)

    guardrails.require_confirmation("Run against Production?", yes=True, json_mode=True)
    assert len(prompts) == 2


def test_display_renders_bracketed_output_and_errors_without_rich_markup_error(
    capsys: pytest.CaptureFixture[str],
) -> None:
    document: dict[str, Any] = display.action_document(
        _action_result(),
        production=False,
        engine="ide",
        integration="VirusTotal",
        target_integration_id="VirusTotal__g",
        action="Scan IP",
        instance_id="guid-1",
        case=CASE,
        alert_ids=[],
    )
    display.render_human(document)
    captured = capsys.readouterr()
    assert BRACKETED_DEBUG in captured.out
    assert "Scanned [2] IPs" in captured.out
    assert '"[x]"' in captured.out
    assert captured.err == ""

    exit_code: int = display.run_with_output_boundary(
        display.COMMAND_ACTION,
        json_mode=False,
        fn=lambda: (_ for _ in ()).throw(AuthFailedError("Login failed: [401] [/unauthorized]")),
    )
    captured = capsys.readouterr()
    assert exit_code == 1
    assert captured.out == ""
    assert "Error [AUTH_FAILED]: Login failed: [401] [/unauthorized]" in captured.err

    failed: dict[str, Any] = display.action_document(
        _action_result(
            status="error", error_message="Script crashed [Errno 5]", result_json=None, result_json_raw="{x"
        ),
        production=True,
        engine="live_case",
        integration="VirusTotal",
        target_integration_id="VirusTotal",
        action="Scan IP",
        instance_id="guid-1",
        case=CASE,
        alert_ids=["g1"],
    )
    display.render_human(failed)
    captured = capsys.readouterr()
    assert "result_json (raw)" in captured.out
    assert "{x" in captured.out
    assert "Error [ACTION_FAILED]: Script crashed [Errno 5]" in captured.err

    instance: IntegrationInstanceInfo = _instance("VT [staging]", "guid-1")
    display.render_human(
        display.ping_document(
            PingExecutionResult(successful=False, message="401 [Unauthorized]"),
            production=False,
            integration="VirusTotal",
            target_integration_id="VirusTotal__g",
            instance=instance,
        )
    )
    captured = capsys.readouterr()
    assert "via 'VT [staging]': FAILED" in captured.out
    assert "Error [PING_FAILED]: 401 [Unauthorized]" in captured.err

    display.render_human(display.list_cases_document([CASE], include_real_cases=False))
    display.render_human(display.list_cases_document([], include_real_cases=True))
    captured = capsys.readouterr()
    assert "104" in captured.out
    assert "No open cases found." in captured.out

    display.render_human(
        display.error_document("execute_ping", status="blocked", code="GUARDRAIL_BLOCKED", message="[x]")
    )
    assert "Blocked [GUARDRAIL_BLOCKED]: [x]" in capsys.readouterr().err


def _raise(error: BaseException) -> tuple[dict[str, Any], int]:
    raise error


@pytest.mark.parametrize(
    ("error", "status", "code", "exit_code"),
    [
        (DevEnvError("boom", code="BUILD_FAILED"), "error", "BUILD_FAILED", 1),
        (GuardrailBlockedError("needs --yes"), "blocked", "GUARDRAIL_BLOCKED", 3),
        (RuntimeError("kaboom"), "error", "UNEXPECTED_ERROR", 1),
        (typer.Abort(), "blocked", "ABORTED", 3),
        (typer.Exit(4), "error", "EXIT", 4),
    ],
)
def test_output_boundary_reraises_bad_parameter_and_wraps_errors_in_json(
    capsys: pytest.CaptureFixture[str],
    error: BaseException,
    status: str,
    code: str,
    exit_code: int,
) -> None:
    with pytest.raises(typer.BadParameter):
        display.run_with_output_boundary(
            "execute_action", json_mode=True, fn=lambda: _raise(typer.BadParameter("bad flag"))
        )
    with pytest.raises(typer.Exit):
        display.run_with_output_boundary("execute_action", json_mode=True, fn=lambda: _raise(typer.Exit(0)))
    assert capsys.readouterr().out == ""

    returned: int = display.run_with_output_boundary("execute_action", json_mode=True, fn=lambda: _raise(error))
    out: str = capsys.readouterr().out
    document: dict[str, Any] = json.loads(out)
    assert out.count("\n") == 1
    assert returned == exit_code
    assert tuple(document) == display.ERROR_KEYS
    assert (document["status"], document["command"], document["error"]["code"]) == (status, "execute_action", code)
    assert isinstance(document["duration_ms"], int)
    if type(error) is RuntimeError:
        assert document["error"]["message"] == "RuntimeError: kaboom"

    success: dict[str, Any] = display.list_cases_document([CASE], include_real_cases=False)
    assert display.run_with_output_boundary("list_cases", json_mode=True, fn=lambda: (success, 0)) == 0
    listed: dict[str, Any] = json.loads(capsys.readouterr().out)
    assert tuple(listed) == display.LIST_CASES_KEYS
    assert listed["cases"][0]["case_id"] == 104


def test_display_document_key_sets_are_stable() -> None:
    assert (
        tuple(
            display.action_document(
                _action_result(),
                production=False,
                engine="ide",
                integration="VT",
                target_integration_id="VT__g",
                action="A",
                instance_id="i",
                case=CASE,
                alert_ids=[],
            )
        )
        == display.ACTION_RESULT_KEYS
    )
    assert display.ACTION_RESULT_KEYS == (
        "status",
        "command",
        "environment",
        "engine",
        "integration",
        "target_integration_id",
        "action",
        "instance_id",
        "case_id",
        "case_type",
        "alert_ids",
        "result_name",
        "result_value",
        "output",
        "result_json",
        "result_json_raw",
        "debug_output",
        "error",
        "duration_ms",
    )
    ping: dict[str, Any] = display.ping_document(
        PingExecutionResult(successful=True, message="ok"),
        production=True,
        integration="VT",
        target_integration_id="VT",
        instance=_instance("I", "g"),
    )
    assert tuple(ping) == display.PING_RESULT_KEYS
    assert (ping["status"], ping["environment"], ping["error"]) == ("success", "production", None)

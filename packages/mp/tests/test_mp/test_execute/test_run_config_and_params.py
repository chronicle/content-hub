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

from pathlib import Path  # ruff:ignore[typing-only-standard-library-import]
from typing import Annotated, Any

import pytest
import typer
from typer.testing import CliRunner

from mp.dev_env.errors import ParameterValidationError
from mp.dev_env.models import RemoteActionParamDef
from mp.execute.run_config import (
    DEFAULT_TIMEOUT_SECONDS,
    EffectiveActionOptions,
    EffectivePingOptions,
    RunConfig,
    encode_parameter_value,
    load_run_config,
    parse_cli_param_overrides,
    resolve_effective_action_options,
    resolve_effective_ping_options,
    serialize_and_validate_parameters,
)

SHARED_RUN_YAML: str = """
case_id: 104
alert_id: 12345
instance: 99
timeout: 120
production: false
live_case: false
allow_real_case: true
parameters:
  Threshold: 5
  Add Insights: true
"""


def _write(tmp_path: Path, text: str, name: str = "run.yaml") -> Path:
    path: Path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def _param(
    name: str,
    *,
    param_type: str = "STRING",
    mandatory: bool = False,
    default: str | None = None,
    options: tuple[str, ...] = (),
) -> RemoteActionParamDef:
    return RemoteActionParamDef(
        name=name, param_type=param_type, mandatory=mandatory, default_value=default, optional_values=options
    )


def _action_capture_app(captured: dict[str, Any]) -> typer.Typer:
    app: typer.Typer = typer.Typer()

    @app.command()
    def action(  # ruff:ignore[too-many-arguments, too-many-positional-arguments]
        ctx: typer.Context,
        run_config: Annotated[Path | None, typer.Option("-f", "--run-config")] = None,
        case_id: Annotated[int | None, typer.Option("--case-id")] = None,
        alert_id: Annotated[str | None, typer.Option("--alert-id")] = None,
        instance: Annotated[str | None, typer.Option("--instance")] = None,
        timeout: Annotated[int, typer.Option("--timeout")] = DEFAULT_TIMEOUT_SECONDS,
        *,
        production: Annotated[bool, typer.Option("--production/--staging", "--prod")] = False,
        live_case: Annotated[bool, typer.Option("--live-case")] = False,
        allow_real_case: Annotated[bool, typer.Option("--allow-real-case")] = False,
    ) -> None:
        captured["action"] = resolve_effective_action_options(
            ctx,
            run_config=load_run_config(run_config) if run_config else None,
            case_id=case_id,
            alert_id=alert_id,
            instance=instance,
            timeout=timeout,
            production=production,
            live_case=live_case,
            allow_real_case=allow_real_case,
        )

    return app


def _ping_capture_app(captured: dict[str, Any]) -> typer.Typer:
    app: typer.Typer = typer.Typer()

    @app.command()
    def ping(
        ctx: typer.Context,
        run_config: Annotated[Path | None, typer.Option("-f", "--run-config")] = None,
        instance: Annotated[str | None, typer.Option("--instance")] = None,
        *,
        production: Annotated[bool, typer.Option("--production/--staging", "--prod")] = False,
    ) -> None:
        captured["ping"] = resolve_effective_ping_options(
            ctx,
            run_config=load_run_config(run_config) if run_config else None,
            instance=instance,
            production=production,
        )

    return app


def test_run_config_loads_supported_fields_coerces_ids_and_rejects_unknown_or_yes(tmp_path: Path) -> None:
    config: RunConfig = load_run_config(_write(tmp_path, SHARED_RUN_YAML))
    assert config == RunConfig(
        case_id=104,
        alert_id="12345",
        instance="99",
        timeout=120,
        production=False,
        live_case=False,
        allow_real_case=True,
        parameters={"Threshold": 5, "Add Insights": True},
    )

    invalid_documents: dict[str, str] = {
        "list.yaml": "- case_id: 1\n",
        "scalar.yaml": "just text\n",
        "broken.yaml": "case_id: [1\n",
        "unknown.yaml": "caseId: 104\n",
        "yes.yaml": "yes: true\n",
        "quoted_yes.yaml": '"yes": true\n',
        "bad_value.yaml": "case_id: abc\n",
        "no_push.yaml": "no_push: true\n",
        "built.yaml": "built: true\n",
    }
    for name, text in invalid_documents.items():
        with pytest.raises(ParameterValidationError) as error:
            load_run_config(_write(tmp_path, text, name))
        assert name in error.value.message or "run-config" in error.value.message.casefold()

    for name, text in {"empty.yaml": "", "comments.yaml": "# all keys are optional\n", "mapping.yaml": "{}\n"}.items():
        assert load_run_config(_write(tmp_path, text, name)) == RunConfig()

    with pytest.raises(ParameterValidationError, match="caseId"):
        load_run_config(tmp_path / "unknown.yaml")
    for removed in ("no_push", "built"):
        with pytest.raises(ParameterValidationError, match=removed):
            load_run_config(tmp_path / f"{removed}.yaml")
    with pytest.raises(ParameterValidationError, match="-y/--yes"):
        load_run_config(tmp_path / "yes.yaml")
    with pytest.raises(ParameterValidationError, match="Could not read"):
        load_run_config(tmp_path / "missing.yaml")


def test_cli_flags_and_prod_alias_override_run_config_for_action_and_ping(tmp_path: Path) -> None:
    run_yaml: Path = _write(tmp_path, SHARED_RUN_YAML)
    captured: dict[str, Any] = {}
    runner: CliRunner = CliRunner()

    result = runner.invoke(_action_capture_app(captured), ["-f", str(run_yaml), "--case-id", "200", "--prod"])
    assert result.exit_code == 0, result.output
    assert captured["action"] == EffectiveActionOptions(
        case_id=200,
        alert_id=None,
        instance="99",
        timeout=120,
        production=True,
        live_case=False,
        allow_real_case=True,
        parameters={"Threshold": 5, "Add Insights": True},
    )

    result = runner.invoke(_action_capture_app(captured), ["-f", str(run_yaml), "--prod", "--live-case"])
    assert result.exit_code == 0, result.output
    assert captured["action"].alert_id == "12345"
    assert captured["action"].live_case is True

    result = runner.invoke(_action_capture_app(captured), ["--timeout", "180", "-f", str(run_yaml)])
    assert result.exit_code == 0, result.output
    assert captured["action"].timeout == 180
    assert captured["action"].case_id == 104

    result = runner.invoke(_action_capture_app(captured), [])
    assert result.exit_code == 0, result.output
    assert captured["action"] == EffectiveActionOptions(
        case_id=None,
        alert_id=None,
        instance=None,
        timeout=DEFAULT_TIMEOUT_SECONDS,
        production=False,
        live_case=False,
        allow_real_case=False,
        parameters={},
    )

    result = runner.invoke(_ping_capture_app(captured), ["-f", str(run_yaml)])
    assert result.exit_code == 0, result.output
    assert captured["ping"] == EffectivePingOptions(instance="99", production=False)

    result = runner.invoke(_ping_capture_app(captured), ["-f", str(run_yaml), "--instance", "Other", "--prod"])
    assert result.exit_code == 0, result.output
    assert captured["ping"] == EffectivePingOptions(instance="Other", production=True)

    production_yaml: Path = _write(tmp_path, "production: true\ninstance: Prod\n", "production.yaml")
    result = runner.invoke(_ping_capture_app(captured), ["-f", str(production_yaml)])
    assert captured["ping"] == EffectivePingOptions(instance="Prod", production=True)
    result = runner.invoke(_ping_capture_app(captured), ["-f", str(production_yaml), "--staging"])
    assert result.exit_code == 0, result.output
    assert captured["ping"] == EffectivePingOptions(instance="Prod", production=False)
    result = runner.invoke(_action_capture_app(captured), ["-f", str(production_yaml), "--staging"])
    assert result.exit_code == 0, result.output
    assert captured["action"].production is False

    live_yaml: Path = _write(tmp_path, 'production: true\nlive_case: true\nalert_id: "g1"\n', "live.yaml")
    result = runner.invoke(_action_capture_app(captured), ["-f", str(live_yaml)])
    assert (captured["action"].production, captured["action"].live_case, captured["action"].alert_id) == (
        True,
        True,
        "g1",
    )
    result = runner.invoke(_action_capture_app(captured), ["-f", str(live_yaml), "--staging"])
    assert result.exit_code == 0, result.output
    assert (captured["action"].production, captured["action"].live_case, captured["action"].alert_id) == (
        False,
        False,
        None,
    )
    result = runner.invoke(_action_capture_app(captured), ["-f", str(live_yaml), "--staging", "--live-case"])
    assert (captured["action"].production, captured["action"].live_case) == (False, True)


def test_parameter_precedence_cli_over_run_config_over_action_yaml_defaults() -> None:
    definitions: list[RemoteActionParamDef] = [
        _param("Threshold", default="1"),
        _param("Mode", default="fast"),
        _param("Verbose", default="false"),
    ]

    assert serialize_and_validate_parameters(definitions, run_config_params={}, cli_params={}) == {
        "Threshold": "1",
        "Mode": "fast",
        "Verbose": "false",
    }
    assert serialize_and_validate_parameters(
        definitions, run_config_params={"Threshold": 5, "verbose": True}, cli_params={}
    ) == {"Threshold": "5", "Mode": "fast", "Verbose": "true"}
    assert serialize_and_validate_parameters(
        definitions, run_config_params={"Threshold": 5}, cli_params={"threshold": "10"}
    ) == {"Threshold": "10", "Mode": "fast", "Verbose": "false"}


def test_parse_cli_param_overrides_handles_equals_in_value_and_rejects_missing_equals() -> None:
    assert parse_cli_param_overrides(["Query=a=b=c", "Empty=", " Name = x "]) == {
        "Query": "a=b=c",
        "Empty": "",
        "Name": " x ",
    }
    assert parse_cli_param_overrides([]) == {}
    with pytest.raises(ParameterValidationError, match="MissingEquals"):
        parse_cli_param_overrides(["MissingEquals"])
    with pytest.raises(ParameterValidationError):
        parse_cli_param_overrides(["=value"])


def test_parameter_serialization_encodes_bool_int_float_and_list_to_strings() -> None:
    assert encode_parameter_value(False) == "false"
    assert encode_parameter_value(True) == "true"
    assert encode_parameter_value(25) == "25"
    assert encode_parameter_value(2.5) == "2.5"
    assert encode_parameter_value(["a", "b"]) == "a,b"
    assert encode_parameter_value(("x", 1, True)) == "x,1,true"
    assert encode_parameter_value(None) == ""
    assert encode_parameter_value("as is") == "as is"
    with pytest.raises(ParameterValidationError, match="Unsupported"):
        encode_parameter_value({"nested": 1})

    definitions: list[RemoteActionParamDef] = [_param("Flag"), _param("Count"), _param("Tags")]
    assert serialize_and_validate_parameters(
        definitions, run_config_params={"Flag": False, "Count": 25, "Tags": ["a", "b"]}, cli_params={}
    ) == {"Flag": "false", "Count": "25", "Tags": "a,b"}


def test_parameter_validation_rejects_invalid_ddl_choice_and_missing_mandatory() -> None:
    ddl: RemoteActionParamDef = _param("Mode", param_type="DDL", default="fast", options=("fast", "full"))
    mandatory: RemoteActionParamDef = _param("API Root", mandatory=True, default="")

    assert serialize_and_validate_parameters(
        [ddl, mandatory], run_config_params={}, cli_params={"Mode": "full", "API Root": "https://x"}
    ) == {"Mode": "full", "API Root": "https://x"}

    with pytest.raises(ParameterValidationError, match="'fast', 'full'"):
        serialize_and_validate_parameters([ddl], run_config_params={}, cli_params={"Mode": "slow"})
    with pytest.raises(ParameterValidationError, match="API Root"):
        serialize_and_validate_parameters([mandatory], run_config_params={}, cli_params={})
    with pytest.raises(ParameterValidationError, match="API Root"):
        serialize_and_validate_parameters([mandatory], run_config_params={"API Root": None}, cli_params={})
    with pytest.raises(ParameterValidationError, match="API Root"):
        serialize_and_validate_parameters([mandatory], run_config_params={}, cli_params={"API Root": "  "})

    free_text: RemoteActionParamDef = _param("Notes", param_type="STRING", options=("a",))
    assert serialize_and_validate_parameters([free_text], run_config_params={}, cli_params={"Notes": "zzz"}) == {
        "Notes": "zzz"
    }


def test_parameter_validation_rejects_unknown_cli_or_run_config_param_name() -> None:
    definitions: list[RemoteActionParamDef] = [_param("Threshold"), _param("Mode")]
    with pytest.raises(ParameterValidationError) as cli_error:
        serialize_and_validate_parameters(definitions, run_config_params={}, cli_params={"NonExistent": "1"})
    assert "'NonExistent' from -p" in cli_error.value.message
    assert "'Threshold', 'Mode'" in cli_error.value.message

    with pytest.raises(ParameterValidationError, match="from run-config"):
        serialize_and_validate_parameters(definitions, run_config_params={"Typo": 1}, cli_params={})
    with pytest.raises(ParameterValidationError, match=r"\(none\)"):
        serialize_and_validate_parameters([], run_config_params={}, cli_params={"Any": "1"})

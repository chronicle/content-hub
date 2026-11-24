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

"""Load `-f/--run-config` YAML, merge it under explicit CLI flags, and encode parameters.

Precedence, highest first: explicit CLI flags (and `-p`), the run-config file,
then the action's own parameter defaults and the CLI defaults.
"""

from __future__ import annotations

import dataclasses
from typing import TYPE_CHECKING, Annotated, Any, TypeVar

import pydantic
import yaml

from mp.dev_env.errors import ParameterValidationError

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from pathlib import Path

    import typer

    from mp.dev_env.models import RemoteActionParamDef

DEFAULT_TIMEOUT_SECONDS: int = 180
DEFAULT_ASYNC_LIVE_TIMEOUT_SECONDS: int = 600
COMMANDLINE_SOURCE: str = "COMMANDLINE"
DDL_PARAM_TYPE: str = "DDL"
LIST_SEPARATOR: str = ","

_T = TypeVar("_T")


class RunConfig(pydantic.BaseModel):
    """The keys accepted in a `-f/--run-config` YAML file. `-y/--yes` is deliberately CLI-only."""

    model_config = pydantic.ConfigDict(extra="forbid")

    case_id: pydantic.StrictInt | None = None
    alert_id: Annotated[str | None, pydantic.Field(coerce_numbers_to_str=True)] = None
    instance: Annotated[str | None, pydantic.Field(coerce_numbers_to_str=True)] = None
    timeout: pydantic.StrictInt | None = None
    production: bool | None = None
    live_case: bool | None = None
    allow_real_case: bool | None = None
    parameters: dict[str, Any] = pydantic.Field(default_factory=dict)

    @pydantic.field_validator("parameters", mode="before")
    @classmethod
    def _empty_parameters_when_null(cls, value: object) -> object:
        return {} if value is None else value


@dataclasses.dataclass(frozen=True, slots=True)
class EffectiveActionOptions:
    """`mp execute action` options after merging the run-config under explicit CLI flags."""

    case_id: int | None
    alert_id: str | None
    instance: str | None
    timeout: int | None
    production: bool
    live_case: bool
    allow_real_case: bool
    parameters: dict[str, Any]


@dataclasses.dataclass(frozen=True, slots=True)
class EffectivePingOptions:
    """`mp execute ping` options after merging the run-config under explicit CLI flags."""

    instance: str | None
    production: bool


def load_run_config(path: Path) -> RunConfig:
    """Load and validate a run-config YAML file with `yaml.safe_load`.

    Args:
        path: The YAML file path.

    Returns:
        The validated run configuration.

    Raises:
        ParameterValidationError: If the file is unreadable, not a YAML mapping,
            or contains unknown keys or invalid values.

    """
    try:
        raw: object = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as e:
        msg: str = f"Could not read run-config {path}: {e}"
        raise ParameterValidationError(msg) from e

    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        msg = f"Run-config {path} must be a YAML mapping of run settings."
        raise ParameterValidationError(msg)

    if any(isinstance(key, bool) for key in raw):
        msg = (
            f"Run-config {path} has a boolean key (an unquoted `yes`, `no`, `on`, or `off`). "
            "Confirmation can only be bypassed with -y/--yes on the command line."
        )
        raise ParameterValidationError(msg)

    try:
        return RunConfig.model_validate({str(key): value for key, value in raw.items()})
    except pydantic.ValidationError as e:
        problems: str = "; ".join(f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}" for err in e.errors())
        msg = f"Invalid run-config {path}: {problems}"
        raise ParameterValidationError(msg) from e


def resolve_effective_action_options(  # ruff:ignore[too-many-arguments]
    ctx: typer.Context,
    *,
    run_config: RunConfig | None,
    case_id: int | None,
    alert_id: str | None,
    instance: str | None,
    timeout: int | None,
    production: bool,
    live_case: bool,
    allow_real_case: bool,
) -> EffectiveActionOptions:
    """Merge `mp execute action` CLI options over the run-config.

    Args:
        ctx: The Typer context, used to tell explicit flags from defaults.
        run_config: The loaded run-config, if any.
        case_id: The `--case-id` value.
        alert_id: The `--alert-id` value.
        instance: The `--instance` value.
        timeout: The `--timeout` value, or None when not given.
        production: The `--production/--prod/--staging` value.
        live_case: The `--live-case` value.
        allow_real_case: The `--allow-real-case` value.

    Returns:
        The effective options; `timeout` stays None when neither the CLI nor
        the run-config sets it (see `resolve_timeout`).

    """
    config: RunConfig = run_config or RunConfig()
    effective_production: bool = _pick(ctx, "production", production, config.production)
    staging_override: bool = _is_cli(ctx, "production") and not production
    effective_live_case: bool = (
        live_case
        if staging_override and not _is_cli(ctx, "live_case")
        else _pick(ctx, "live_case", live_case, config.live_case)
    )
    effective_alert_id: str | None = (
        alert_id if _is_cli(ctx, "alert_id") else (config.alert_id if effective_live_case else None)
    )
    return EffectiveActionOptions(
        case_id=_pick(ctx, "case_id", case_id, config.case_id),
        alert_id=effective_alert_id,
        instance=_pick(ctx, "instance", instance, config.instance),
        timeout=_pick(ctx, "timeout", timeout, config.timeout),
        production=effective_production,
        live_case=effective_live_case,
        allow_real_case=_pick(ctx, "allow_real_case", allow_real_case, config.allow_real_case),
        parameters=dict(config.parameters),
    )


def resolve_effective_ping_options(
    ctx: typer.Context,
    *,
    run_config: RunConfig | None,
    instance: str | None,
    production: bool,
) -> EffectivePingOptions:
    """Merge `mp execute ping` CLI options over the run-config, ignoring action-only keys.

    Args:
        ctx: The Typer context, used to tell explicit flags from defaults.
        run_config: The loaded run-config, if any.
        instance: The `--instance` value.
        production: The `--production/--prod/--staging` value.

    Returns:
        The effective options.

    """
    config: RunConfig = run_config or RunConfig()
    return EffectivePingOptions(
        instance=_pick(ctx, "instance", instance, config.instance),
        production=_pick(ctx, "production", production, config.production),
    )


def resolve_timeout(timeout: int | None, *, live_case: bool, is_async: bool) -> int:
    """Return the effective execution or polling timeout.

    Async actions run as a live-case manual action are polled by the platform
    scheduler every 30 to 60 seconds, so they default to a longer timeout.

    Args:
        timeout: The explicit `--timeout` or run-config value, or None.
        live_case: Whether the action runs as a live-case manual action.
        is_async: Whether the action is asynchronous.

    Returns:
        `timeout` when set, `DEFAULT_ASYNC_LIVE_TIMEOUT_SECONDS` for async
        live-case runs, and `DEFAULT_TIMEOUT_SECONDS` otherwise.

    """
    if timeout is not None:
        return timeout
    if live_case and is_async:
        return DEFAULT_ASYNC_LIVE_TIMEOUT_SECONDS
    return DEFAULT_TIMEOUT_SECONDS


def parse_cli_param_overrides(raw_params: Sequence[str]) -> dict[str, str]:
    """Parse repeated `-p "Name=Value"` options; only the first `=` separates.

    Args:
        raw_params: The raw `-p` values.

    Returns:
        The overrides by parameter name.

    Raises:
        ParameterValidationError: If an item has no `=` or an empty name.

    """
    overrides: dict[str, str] = {}
    for item in raw_params:
        key, sep, value = item.partition("=")
        if not sep or not key.strip():
            msg: str = f'Invalid -p value {item!r}; expected -p "<Parameter Name>=<value>".'
            raise ParameterValidationError(msg)
        overrides[key.strip()] = value
    return overrides


def encode_parameter_value(value: object) -> str:
    """Encode a YAML or CLI parameter value as the string the platform expects.

    Args:
        value: The raw value.

    Returns:
        `"true"`/`"false"` for booleans, `str()` for numbers, comma-joined lists,
        and `""` for `None`.

    Raises:
        ParameterValidationError: For mappings and other unsupported values.

    """
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float, str)):
        return str(value)
    if isinstance(value, (list, tuple)):
        return LIST_SEPARATOR.join(encode_parameter_value(item) for item in value)
    msg: str = f"Unsupported parameter value {value!r}; use a string, number, boolean, or list."
    raise ParameterValidationError(msg)


def serialize_and_validate_parameters(
    definitions: Sequence[RemoteActionParamDef],
    *,
    run_config_params: Mapping[str, Any],
    cli_params: Mapping[str, str],
) -> dict[str, str]:
    """Merge parameter values and validate them against the action definition.

    Args:
        definitions: The action parameter definitions (defaults already encoded).
        run_config_params: `parameters` from the run-config.
        cli_params: Parsed `-p` overrides.

    Returns:
        The final string value of every parameter, in definition order.

    Raises:
        ParameterValidationError: On unknown names, invalid `DDL` choices, or
            missing mandatory values.

    """
    canonical: dict[str, str] = {d.name.casefold(): d.name for d in definitions}
    values: dict[str, str] = {d.name: d.default_value or "" for d in definitions}
    for source, overrides in (("run-config", run_config_params), ("-p", cli_params)):
        for raw_name, raw_value in overrides.items():
            name: str | None = canonical.get(raw_name.strip().casefold())
            if name is None:
                valid: str = ", ".join(repr(d.name) for d in definitions) or "(none)"
                msg: str = f"Unknown parameter {raw_name!r} from {source}. Valid parameters: {valid}."
                raise ParameterValidationError(msg)
            values[name] = encode_parameter_value(raw_value)

    for definition in definitions:
        value: str = values[definition.name]
        if definition.mandatory and not value.strip():
            msg = f'Missing value for mandatory parameter {definition.name!r}; pass -p "{definition.name}=<value>".'
            raise ParameterValidationError(msg)
        if (
            definition.param_type == DDL_PARAM_TYPE
            and value
            and definition.optional_values
            and value not in definition.optional_values
        ):
            choices: str = ", ".join(repr(v) for v in definition.optional_values)
            msg = f"Invalid value {value!r} for parameter {definition.name!r}. Choose one of: {choices}."
            raise ParameterValidationError(msg)
    return values


def _is_cli(ctx: typer.Context, name: str) -> bool:
    source: object = ctx.get_parameter_source(name)
    return source is not None and getattr(source, "name", None) == COMMANDLINE_SOURCE


def _pick(ctx: typer.Context, name: str, cli_value: _T, config_value: _T | None) -> _T:
    if _is_cli(ctx, name):
        return cli_value
    return cli_value if config_value is None else config_value

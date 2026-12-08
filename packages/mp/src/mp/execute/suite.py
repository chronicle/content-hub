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

"""Load and resolve `mp execute suite` YAML test files and directories.

Supports single-test YAML files, multi-test suite files (`defaults:` + `tests:`),
and directories scanned recursively for `*.yaml` / `*.yml`. Precedence, highest
first: CLI overrides, per-test YAML settings, suite `defaults:`, then built-in
defaults. `-y/--yes` is deliberately CLI-only and rejected in YAML.
"""

from __future__ import annotations

import dataclasses
from typing import TYPE_CHECKING, Annotated, Any, Final, Literal

import pydantic
import yaml

from mp.dev_env.errors import ParameterValidationError
from mp.execute.assertions import AssertionSpec

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path

MIN_WORKERS: Final[int] = 1
MAX_WORKERS: Final[int] = 5
YAML_SUFFIXES: Final[frozenset[str]] = frozenset({".yaml", ".yml"})


def _empty_dict_when_null(value: object) -> object:
    return {} if value is None else value


class SuiteDefaults(pydantic.BaseModel):
    """Shared defaults applied to every test in a multi-test suite YAML file."""

    model_config = pydantic.ConfigDict(extra="forbid")

    integration: str | None = None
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
    def _null_parameters(cls, value: object) -> object:
        return _empty_dict_when_null(value)


class SuiteTestSpec(pydantic.BaseModel):
    """One test case inside a suite file (or a standalone single-test YAML file)."""

    model_config = pydantic.ConfigDict(extra="forbid", populate_by_name=True)

    name: str | None = None
    kind: Literal["action", "ping"] = "action"
    integration: str | None = None
    action: str | None = None
    case_id: pydantic.StrictInt | None = None
    alert_id: Annotated[str | None, pydantic.Field(coerce_numbers_to_str=True)] = None
    instance: Annotated[str | None, pydantic.Field(coerce_numbers_to_str=True)] = None
    timeout: pydantic.StrictInt | None = None
    production: bool | None = None
    live_case: bool | None = None
    allow_real_case: bool | None = None
    parameters: dict[str, Any] = pydantic.Field(default_factory=dict)
    assertions: AssertionSpec = pydantic.Field(default_factory=AssertionSpec, alias="assert")

    @pydantic.field_validator("parameters", mode="before")
    @classmethod
    def _null_parameters(cls, value: object) -> object:
        return _empty_dict_when_null(value)

    @pydantic.field_validator("assertions", mode="before")
    @classmethod
    def _null_assertions(cls, value: object) -> object:
        return _empty_dict_when_null(value)


class SuiteFile(pydantic.BaseModel):
    """Top-level structure of a multi-test YAML suite file."""

    model_config = pydantic.ConfigDict(extra="forbid")

    name: str | None = None
    defaults: SuiteDefaults = pydantic.Field(default_factory=SuiteDefaults)
    tests: list[SuiteTestSpec]

    @pydantic.field_validator("defaults", mode="before")
    @classmethod
    def _null_defaults(cls, value: object) -> object:
        return _empty_dict_when_null(value)

    @pydantic.field_validator("tests")
    @classmethod
    def _non_empty_tests(cls, value: list[SuiteTestSpec]) -> list[SuiteTestSpec]:
        if not value:
            msg: str = "Suite 'tests' list must contain at least one test."
            raise ValueError(msg)
        return value


@dataclasses.dataclass(frozen=True, slots=True)
class CliSuiteOverrides:
    """Explicit CLI flags that override YAML suite settings (`None` means not set on CLI)."""

    integration: str | None = None
    case_id: int | None = None
    alert_id: str | None = None
    instance: str | None = None
    timeout: int | None = None
    production: bool | None = None
    live_case: bool | None = None
    allow_real_case: bool | None = None


@dataclasses.dataclass(frozen=True, slots=True)
class ResolvedSuiteCase:
    """A fully merged, validated test case ready for execution."""

    index: int
    name: str
    source: str
    kind: Literal["action", "ping"]
    integration: str
    action: str | None
    case_id: int | None
    alert_id: str | None
    instance: str | None
    timeout: int | None
    production: bool
    live_case: bool
    allow_real_case: bool
    parameters: dict[str, Any]
    assertions: AssertionSpec


def discover_suite_files(paths: Sequence[Path]) -> list[Path]:
    """Expand file and directory paths into a sorted, deduplicated list of YAML files.

    Args:
        paths: One or more YAML file paths or directories to scan recursively.

    Returns:
        Ordered list of YAML file paths.

    Raises:
        ParameterValidationError: If any path is missing or a directory contains no YAML files.

    """
    discovered: list[Path] = []
    seen: set[Path] = set()
    for path in paths:
        if not path.exists():
            msg: str = f"Suite path does not exist: {path}"
            raise ParameterValidationError(msg)
        if path.is_dir():
            found: list[Path] = sorted(
                p for p in path.rglob("*") if p.is_file() and p.suffix.lower() in YAML_SUFFIXES
            )
            if not found:
                msg = f"No YAML test files (*.yaml, *.yml) found under directory: {path}"
                raise ParameterValidationError(msg)
            for item in found:
                resolved: Path = item.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    discovered.append(item)
        else:
            resolved = path.resolve()
            if resolved not in seen:
                seen.add(resolved)
                discovered.append(path)
    return discovered


def load_suite_cases(
    paths: Sequence[Path],
    overrides: CliSuiteOverrides,
    *,
    name_filter: str | None = None,
) -> list[ResolvedSuiteCase]:
    """Load, merge, validate, and optionally filter all test cases from `paths`.

    Args:
        paths: YAML files or directories.
        overrides: Explicit CLI flag overrides.
        name_filter: Optional case-insensitive substring matched against test name,
            action, or integration.

    Returns:
        Ordered list of resolved test cases with sequential 1-based indices.

    Raises:
        ParameterValidationError: On unreadable/invalid YAML, missing required fields,
            boolean/confirmation keys in YAML, or zero tests matching `name_filter`.

    """
    files: list[Path] = discover_suite_files(paths)
    cases: list[ResolvedSuiteCase] = []
    for file_path in files:
        defaults, specs = _parse_yaml_file(file_path)
        for pos, spec in enumerate(specs, start=1):
            cases.append(_resolve_case(spec, defaults, overrides, source=file_path, file_pos=pos))

    if name_filter:
        needle: str = name_filter.strip().casefold()
        matched: list[ResolvedSuiteCase] = [c for c in cases if _matches_filter(c, needle)]
        if not matched:
            available: str = ", ".join(repr(c.name) for c in cases[:15])
            msg: str = f"No tests matched --filter {name_filter!r}. Available: {available or '(none)'}."
            raise ParameterValidationError(msg)
        cases = matched

    return [dataclasses.replace(case, index=idx) for idx, case in enumerate(cases, start=1)]


def _parse_yaml_file(path: Path) -> tuple[SuiteDefaults, list[SuiteTestSpec]]:
    try:
        raw: object = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as e:
        msg: str = f"Could not read suite file {path}: {e}"
        raise ParameterValidationError(msg) from e

    if not isinstance(raw, dict):
        msg = f"Suite file {path} must contain a YAML mapping."
        raise ParameterValidationError(msg)

    _reject_confirmation_keys(raw, path)

    try:
        if "tests" in raw:
            suite_file: SuiteFile = SuiteFile.model_validate(raw)
            return suite_file.defaults, suite_file.tests
        single: SuiteTestSpec = SuiteTestSpec.model_validate(raw)
    except pydantic.ValidationError as e:
        problems: str = "; ".join(f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}" for err in e.errors())
        msg = f"Invalid suite file {path}: {problems}"
        raise ParameterValidationError(msg) from e
    else:
        return SuiteDefaults(), [single]


def _reject_confirmation_keys(node: object, path: Path) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, bool) or (isinstance(key, str) and key.strip().casefold() == "yes"):
                msg: str = (
                    f"Suite file {path} contains a boolean or 'yes' key ({key!r}). "
                    "Confirmation can only be bypassed with -y/--yes on the command line."
                )
                raise ParameterValidationError(msg)
            if key not in {"parameters", "assert", "assertions"}:
                _reject_confirmation_keys(value, path)
    elif isinstance(node, list):
        for item in node:
            _reject_confirmation_keys(item, path)


def _resolve_case(
    spec: SuiteTestSpec,
    defaults: SuiteDefaults,
    overrides: CliSuiteOverrides,
    *,
    source: Path,
    file_pos: int,
) -> ResolvedSuiteCase:
    integration: str | None = overrides.integration or spec.integration or defaults.integration
    if not integration or not integration.strip():
        msg: str = (
            f"Test #{file_pos} in {source} is missing 'integration' "
            "(set it on the test, in defaults, or via --integration)."
        )
        raise ParameterValidationError(msg)

    if spec.kind == "ping":
        if spec.action is not None:
            msg = f"Test #{file_pos} in {source} has kind 'ping' and must not set 'action'."
            raise ParameterValidationError(msg)
        action_name: str | None = None
    else:
        if not spec.action or not spec.action.strip():
            msg = f"Test #{file_pos} in {source} is missing required field 'action'."
            raise ParameterValidationError(msg)
        action_name = spec.action.strip()

    effective_production, effective_live_case, effective_alert_id = _resolve_env_and_live(spec, defaults, overrides)
    effective_allow_real: bool = (
        _first_non_none(overrides.allow_real_case, spec.allow_real_case, defaults.allow_real_case) or False
    )
    effective_case_id: int | None = _first_non_none(overrides.case_id, spec.case_id, defaults.case_id)
    effective_instance: str | None = _first_non_none(overrides.instance, spec.instance, defaults.instance)
    effective_timeout: int | None = _first_non_none(overrides.timeout, spec.timeout, defaults.timeout)

    if spec.kind == "ping":
        effective_case_id = None
        effective_alert_id = None
        effective_timeout = None
        effective_live_case = False
        effective_allow_real = False
        merged_params: dict[str, Any] = {}
    else:
        merged_params = {**defaults.parameters, **spec.parameters}

    default_name: str = f"{integration.strip()}: {action_name or 'Ping'}"
    raw_name: str = (spec.name or "").strip()
    test_name: str = raw_name or f"{default_name} #{file_pos}"

    return ResolvedSuiteCase(
        index=file_pos,
        name=test_name,
        source=str(source),
        kind=spec.kind,
        integration=integration.strip(),
        action=action_name,
        case_id=effective_case_id,
        alert_id=effective_alert_id,
        instance=effective_instance,
        timeout=effective_timeout,
        production=effective_production,
        live_case=effective_live_case,
        allow_real_case=effective_allow_real,
        parameters=merged_params,
        assertions=spec.assertions,
    )


def _resolve_env_and_live(
    spec: SuiteTestSpec,
    defaults: SuiteDefaults,
    overrides: CliSuiteOverrides,
) -> tuple[bool, bool, str | None]:
    effective_production: bool = _first_non_none(overrides.production, spec.production, defaults.production) or False
    cli_staging_override: bool = overrides.production is False
    test_staging_override: bool = overrides.production is None and spec.production is False

    if cli_staging_override and overrides.live_case is None:
        effective_live_case: bool = False
    elif test_staging_override and overrides.live_case is None and spec.live_case is None:
        effective_live_case = False
    else:
        effective_live_case = _first_non_none(overrides.live_case, spec.live_case, defaults.live_case) or False

    if overrides.alert_id is not None:
        effective_alert_id: str | None = overrides.alert_id
    elif effective_live_case:
        effective_alert_id = _first_non_none(spec.alert_id, defaults.alert_id)
    else:
        effective_alert_id = None

    return effective_production, effective_live_case, effective_alert_id


def _first_non_none(*values: Any) -> Any:  # ruff:ignore[any-type]
    for value in values:
        if value is not None:
            return value
    return None


def _matches_filter(case: ResolvedSuiteCase, needle: str) -> bool:
    haystacks: tuple[str, ...] = (case.name, case.integration, case.action or "ping")
    return any(needle in text.casefold() for text in haystacks)

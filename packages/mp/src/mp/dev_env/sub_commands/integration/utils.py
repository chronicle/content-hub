# Copyright 2025 Google LLC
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

import dataclasses
import json
import logging
import shutil
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

import typer

import mp.core.constants
import mp.core.file_utils
from mp.build_project.sub_commands.integration.build import (
    build_integration as execute_build_integration,
)
from mp.build_project.sub_commands.repository.build import build_repository
from mp.core.custom_types import RepositoryType
from mp.core.data_models.common.condition.condition import MatchType
from mp.core.data_models.common.condition.condition_group import LogicalOperator
from mp.core.data_models.integrations.action.parameter import OPT_TYPES, ActionParamType
from mp.core.data_models.integrations.connector.parameter import ParamMode
from mp.core.data_models.integrations.connector.rule import ConnectorRuleType
from mp.core.data_models.integrations.integration import Integration
from mp.core.data_models.integrations.script.parameter import ScriptParamType
from mp.core.utils import to_snake_case

if TYPE_CHECKING:
    from collections.abc import Callable

    from mp.core.custom_types import SingleJson

logger: logging.Logger = logging.getLogger(__name__)


def get_integration_path(integration: str, src: Path | None = None, *, custom: bool = False) -> Path:
    """Find the source path for a given integration.

    Args:
        integration: The name of the integration to find.
        src: Customize source folder to search from.
        custom: Whether to search in the custom repository.


    Returns:
        The path to the integration's source directory.

    Raises:
        typer.Exit: If the integration directory is not found.

    """
    if src and (src / integration).exists():
        return src / integration

    integrations_root: Path = mp.core.file_utils.create_or_get_integrations_dir()
    if custom:
        source_path = integrations_root / mp.core.constants.CUSTOM_REPO_NAME / integration
        if source_path.exists():
            return source_path

    for repo, folders in mp.core.constants.INTEGRATIONS_DIRS_NAMES_DICT.items():
        if repo == mp.core.constants.THIRD_PARTY_REPO_NAME:
            for folder in folders:
                candidate: Path = integrations_root / repo / folder / integration
                if folder == mp.core.constants.POWERUPS_DIR_NAME:
                    candidate: Path = integrations_root / folder / integration

                if candidate.exists():
                    return candidate
        else:
            candidate: Path = integrations_root / repo / integration
            if candidate.exists():
                return candidate

    logger.error("Could not find source integration at %s/.../%s", integrations_root, integration)
    raise typer.Exit(1)


def get_integration_identifier(source_path: Path) -> str:
    """Get the integration identifier from the non-built integration path.

    Args:
        source_path: Path to the integration source directory.

    Returns:
        str: The integration identifier.

    Raises:
        typer.Exit: If the identifier cannot be determined.

    """
    try:
        integration_obj = Integration.from_non_built_path(source_path)
    except ValueError as e:
        logger.exception("Could not determine integration identifier")
        raise typer.Exit(1) from e
    else:
        return integration_obj.identifier


def build_integration(integration: str, src: Path | None = None, *, custom: bool = False) -> None:
    """Invoke the build command for a single integration.

    Args:
        integration: The name of the integration to build.
        src: Customize source folder to build from.
        custom: build integration from the custom repository.

    Raises:
        typer.Exit: If the build fails.

    """
    try:
        execute_build_integration([integration], src=src, custom_integration=custom, quiet=True)
        logger.info("Build successful for %s", integration)

    except typer.Exit as e:
        logger.exception("Build failed")
        raise typer.Exit(1) from e


def find_built_integration_dir(identifier: str, src: Path | None = None, *, custom: bool = False) -> Path:
    """Find the built integration directory.

    Args:
        identifier: The integration identifier.
        src: Customize source folder to search from.
        custom: search integration in the out folder of custom repository.


    Returns:
        Path: The path to the built integration directory.

    Raises:
        typer.Exit: If the built integration is not found.

    """
    root: Path = mp.core.file_utils.create_or_get_out_integrations_dir()
    if src and (candidate := root / src.name / identifier).exists():
        return candidate

    if custom:
        candidate = root / mp.core.constants.CUSTOM_REPO_NAME / identifier
        if candidate.exists():
            return candidate

    for repo in mp.core.constants.INTEGRATIONS_DIRS_NAMES_DICT:
        if (candidate := root / repo / identifier).exists():
            return candidate

    logger.error("Built integration not found for identifier '%s' in %s.", identifier, root)
    raise typer.Exit(1)


def zip_integration_dir(integration_dir: Path, *, custom: bool = False) -> Path:
    """Zip the contents of a built integration directory for upload.

    Args:
        integration_dir: Path to the built integration directory.
        custom: Whether the integration is from the custom repository.

    Returns:
        Path: The path to the created zip file.

    """
    if custom:
        _change_integration_to_custom(integration_dir)

    return Path(shutil.make_archive(str(integration_dir), "zip", integration_dir))


def build_integrations_custom_repository() -> None:
    """Build command for all integrations in the custom repository.

    Raises:
        typer.Exit: If the build fails.

    """
    try:
        build_repository([RepositoryType.CUSTOM])

    except typer.Exit as e:
        logger.exception("Build failed")
        raise typer.Exit(1) from e


def zip_integration_custom_repository() -> list[Path]:
    """Zip the contents of the custom repository for upload.

    Returns:
        list[Path]: List of paths to the created zip file.

    """
    custom_repo_out_dir: Path = (
        mp.core.file_utils.create_or_get_out_integrations_dir() / mp.core.constants.CUSTOM_REPO_NAME
    )

    for integration in custom_repo_out_dir.iterdir():
        _change_integration_to_custom(integration)

    return [
        zip_integration_dir(integration_path)
        for integration_path in custom_repo_out_dir.iterdir()
        if integration_path.is_dir()
    ]


def _change_integration_to_custom(built_path: Path) -> None:
    for file in built_path.iterdir():
        if file.name == mp.core.constants.INTEGRATION_DEF_FILE.format(built_path.name):
            _modify_def_file_to_custom(
                built_path / mp.core.constants.INTEGRATION_DEF_FILE.format(built_path.name)
            )
    if (built_path / mp.core.constants.OUT_ACTIONS_META_DIR).exists():
        _modify_def_files_to_custom(
            built_path / mp.core.constants.OUT_ACTIONS_META_DIR,
            mp.core.constants.ACTIONS_META_SUFFIX,
        )
    if (built_path / mp.core.constants.OUT_CONNECTORS_META_DIR).exists():
        _modify_def_files_to_custom(
            built_path / mp.core.constants.OUT_CONNECTORS_META_DIR,
            mp.core.constants.CONNECTORS_META_SUFFIX,
        )
    if (built_path / mp.core.constants.OUT_JOBS_META_DIR).exists():
        _modify_def_files_to_custom(
            built_path / mp.core.constants.OUT_JOBS_META_DIR, mp.core.constants.JOBS_META_SUFFIX
        )


def _modify_def_files_to_custom(def_files_dir: Path, suffix: str) -> None:
    for file in def_files_dir.iterdir():
        if file.suffix == suffix:
            _modify_def_file_to_custom(file)


def _modify_def_file_to_custom(file: Path) -> None:
    try:
        with Path.open(file, "r", encoding="utf-8") as f:
            data = json.load(f)

        data["IsCustom"] = True

        with Path.open(file, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4, sort_keys=True)

    except (OSError, json.JSONDecodeError):
        logger.exception("Failed to process %s", file)


def save_integration_as_zip(integration_name: str, data: bytes, dst: Path) -> Path:
    """Save raw integration ZIP bytes into a file.

    Args:
        integration_name: The name of the integration to save.
        data: The raw integration package ZIP bytes.
        dst: The directory where the ZIP file should be saved.

    Returns:
        The path to the saved ZIP file.

    """
    safe_name: str = integration_name.replace("/", "_").replace("\\", "_").strip()
    zip_path = dst / f"{safe_name}.zip"
    zip_path.write_bytes(data)
    return zip_path


def unzip_integration(zip_path: Path, temp_path: Path) -> Path:
    """Unzips an integration to a destination and normalizes built structure for deconstruction.

    Args:
        zip_path: The path to the source ZIP file.
        temp_path: temp path that the built integration will be extracted to.

    Returns:
        A path to the successfully extracted folder.

    """
    dest: Path = temp_path / zip_path.stem
    dest.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "r") as zip_ref:
        zip_ref.extractall(dest)

    _normalize_unzipped_integration(dest)
    def_files: list[Path] = sorted(dest.glob("Integration-*.def"))
    if def_files:
        actual_id: str = def_files[0].stem.removeprefix("Integration-")
        if actual_id and dest.name != actual_id:
            target_dest: Path = temp_path / actual_id
            if target_dest.exists():
                if target_dest.samefile(dest):
                    intermediate: Path = temp_path / f"__rename_{actual_id}"
                    dest = dest.rename(intermediate)
                else:
                    shutil.rmtree(target_dest)
            dest = dest.rename(target_dest)
    return dest


@dataclasses.dataclass(frozen=True, slots=True)
class _SubfolderConfig:
    sub: str
    def_dir: str
    script_dir: str
    suffix: str
    normalizer: Callable[[SingleJson, str], None]


def _normalize_unzipped_integration(dest: Path) -> None:
    identifier: str = ""
    json_defs: list[Path] = list(dest.glob("Integration-*.json"))
    for json_def in json_defs:
        identifier = _normalize_integration_def(json_def)

    subfolder_configs: list[_SubfolderConfig] = [
        _SubfolderConfig(
            "Actions",
            mp.core.constants.OUT_ACTIONS_META_DIR,
            mp.core.constants.OUT_ACTION_SCRIPTS_DIR,
            mp.core.constants.ACTIONS_META_SUFFIX,
            _normalize_action_def,
        ),
        _SubfolderConfig(
            "Connectors",
            mp.core.constants.OUT_CONNECTORS_META_DIR,
            mp.core.constants.OUT_CONNECTOR_SCRIPTS_DIR,
            mp.core.constants.CONNECTORS_META_SUFFIX,
            _normalize_connector_def,
        ),
        _SubfolderConfig(
            "Jobs",
            mp.core.constants.OUT_JOBS_META_DIR,
            mp.core.constants.OUT_JOB_SCRIPTS_DIR,
            mp.core.constants.JOBS_META_SUFFIX,
            _normalize_job_def,
        ),
        _SubfolderConfig(
            "Widgets",
            mp.core.constants.OUT_WIDGETS_META_DIR,
            mp.core.constants.OUT_WIDGET_SCRIPTS_DIR,
            mp.core.constants.JSON_SUFFIX,
            _normalize_widget_def,
        ),
    ]
    for cfg in subfolder_configs:
        _normalize_subfolder(dest, cfg, identifier)


_PARAM_TYPE_ALIASES: dict[str, str] = {
    "code_editor": "code",
    "close_case_reason": "close_case_reasons",
    "case_close_reason": "close_case_reasons",
    "close_case_reason_repository": "close_case_reasons",
    "close_case_root_cause_repository": "close_root_cause",
    "case_priority": "case_priorities",
    "priorities_repository": "case_priorities",
    "wfs_repository": "playbook_name",
    "user_repository": "user",
    "stages_repository": "stage",
    "list": "ddl",
    "multiple_choice_parameter": "multi_choice_parameter",
    "int": "integer",
    "values_list": "values",
    "values_as_semicolon_separated_string": "values_as_semicolon_separated",
    "values_as_semi_colon_separated_string": "values_as_semicolon_separated",
    "multi_values_selection": "multi_value_selection",
    "allow_list": "allow_list",
    "whitelist": "allow_list",
    "disallow_list": "disallow_list",
    "blocklist": "disallow_list",
    "block_list": "disallow_list",
    "blacklist": "disallow_list",
    "lesser_than": "less_than",
}

_ACTION_OPT_TYPE_VALUES: set[int] = {param_type.value for param_type in OPT_TYPES}
_PYTHON_2_VERSIONS: frozenset[str | int] = frozenset({"V2_7", "2.7", "2", 2, 1})
_PYTHON_3_7_VERSIONS: frozenset[str] = frozenset({"V3_7", "3.7"})
_PYTHON_3_11_VERSIONS: frozenset[str | int | None] = frozenset({
    "V3_11",
    "3.11",
    "3",
    3,
    None,
    "PYTHON_VERSION_UNSPECIFIED",
    0,
})


def _normalize_param_type(
    raw_type: str | int | None,
    enum_cls: type[ScriptParamType | ActionParamType | ParamMode | ConnectorRuleType | LogicalOperator | MatchType],
    default: int,
) -> int:
    """Normalize a raw parameter type to its integer enum value.

    Args:
        raw_type: Raw parameter type from definition or JSON.
        enum_cls: The enum class to resolve strings against.
        default: Fallback integer value.

    Returns:
        The integer representation of the parameter type.

    """
    if isinstance(raw_type, str):
        stripped: str = raw_type.strip()
        snake: str = to_snake_case(stripped)
        alias: str = _PARAM_TYPE_ALIASES.get(snake, snake)
        for candidate in (stripped, snake, alias):
            try:
                return enum_cls.from_string(candidate).value
            except KeyError:
                continue
        try:
            return enum_cls(int(stripped)).value
        except ValueError:
            return default
    if isinstance(raw_type, int) and not isinstance(raw_type, bool):
        try:
            return enum_cls(raw_type).value
        except ValueError:
            return default
    return default


def _normalize_script_param_type(
    raw_type: str | int | None,
    default: int = ScriptParamType.STRING.value,
) -> int:
    """Normalize a raw script or connector parameter type to its integer enum value.

    Args:
        raw_type: Raw parameter type from definition or JSON.
        default: Fallback integer value.

    Returns:
        The integer representation of the script parameter type.

    """
    return _normalize_param_type(raw_type, ScriptParamType, default)


def _normalize_action_param_type(
    raw_type: str | int | None,
    default: int = ActionParamType.STRING.value,
) -> int:
    """Normalize a raw action parameter type to its integer enum value.

    Args:
        raw_type: Raw parameter type from definition or JSON.
        default: Fallback integer value.

    Returns:
        The integer representation of the action parameter type.

    """
    return _normalize_param_type(raw_type, ActionParamType, default)


def _normalize_connector_param_mode(raw_mode: str | int | None, default: int = ParamMode.REGULAR.value) -> int:
    """Normalize a raw connector parameter mode to its integer enum value.

    Args:
        raw_mode: Raw parameter mode from definition or JSON.
        default: Fallback integer value.

    Returns:
        The integer representation of the connector parameter mode.

    """
    if isinstance(raw_mode, bool):
        return default
    normalized: int = _normalize_param_type(raw_mode, ParamMode, default)
    try:
        return ParamMode(normalized).value
    except ValueError:
        return default


def _normalize_integration_properties(def_data: SingleJson, identifier: str) -> None:
    props: Any = def_data.get("IntegrationProperties") or def_data.get("Parameters") or []
    for prop in props:
        if isinstance(prop, dict):
            prop["PropertyName"] = prop.get("PropertyName") or ""
            prop["PropertyDisplayName"] = (
                prop.get("PropertyDisplayName") or prop.get("DisplayName") or prop["PropertyName"]
            )
            prop.setdefault("Value", prop.get("DefaultValue"))
            prop["PropertyDescription"] = prop.get("PropertyDescription") or prop.get("Description") or ""
            if prop.get("IsMandatory") is None:
                prop["IsMandatory"] = bool(prop.get("Mandatory", False))
            prop["IntegrationIdentifier"] = prop.get("IntegrationIdentifier") or identifier
            prop["PropertyType"] = _normalize_script_param_type(
                prop.get("PropertyType", prop.get("Type", 2)),
                default=ScriptParamType.STRING.value,
            )

    def_data["IntegrationProperties"] = props


def _normalize_integration_def(json_def: Path) -> str:
    try:
        raw_text: str = json_def.read_text(encoding="utf-8")
        def_data: SingleJson = json.loads(raw_text)
    except (OSError, json.JSONDecodeError):
        logger.exception("Failed to read %s", json_def)
        return ""

    identifier: str = def_data.get("Identifier") or json_def.stem.replace("Integration-", "")
    _apply_integration_def_defaults(def_data, identifier)
    _normalize_integration_properties(def_data, identifier)

    try:
        def_file: Path = json_def.with_suffix(".def")
        def_file.write_text(json.dumps(def_data, indent=4), encoding="utf-8")
        json_def.unlink()
    except OSError:
        logger.exception("Failed to write normalized def file for %s", json_def)

    return identifier


def _apply_integration_def_defaults(def_data: SingleJson, identifier: str) -> None:
    svg_img: Any = def_data.get("SvgIcon") or def_data.get("SVGImage") or def_data.get("SvgImage") or None
    def_data["SvgImage"] = svg_img
    def_data["SVGImage"] = svg_img
    def_data["DocumentationLink"] = def_data.get("DocumentationLink") or None
    display_name: str = def_data.get("DisplayName") or def_data.get("Name") or identifier
    def_data["DisplayName"] = display_name
    def_data["MarketingDisplayName"] = def_data.get("MarketingDisplayName") or display_name
    def_data["ImageBase64"] = def_data.get("ImageBase64") or None

    default_fields: tuple[tuple[str, Any], ...] = (
        ("MinimumSystemVersion", 5.3),
        ("IsCustom", bool(def_data.get("Custom", True))),
        ("IsPowerUp", False),
        ("IsCertified", bool(def_data.get("Certified", False))),
        ("ShouldInstalledInSystem", False),
        ("IsAvailableForCommunity", True),
    )
    for key, fallback in default_fields:
        if def_data.get(key) is None:
            def_data[key] = fallback

    try:
        def_data["Version"] = float(def_data.get("Version") or 1.0)
    except (ValueError, TypeError):
        def_data["Version"] = 1.0

    python_version: Any = def_data.get("PythonVersion")
    if not isinstance(python_version, bool) and python_version in _PYTHON_2_VERSIONS:
        logger.warning(
            "Integration '%s' declares legacy Python 2 (%r); coercing PythonVersion metadata to 3 "
            "(underlying Python 2 code is not migrated).",
            identifier,
            python_version,
        )
        def_data["PythonVersion"] = 3
    elif python_version in _PYTHON_3_7_VERSIONS:
        logger.warning(
            "Integration '%s' declares legacy Python 3.7 (%r); coercing PythonVersion metadata to 3.",
            identifier,
            python_version,
        )
        def_data["PythonVersion"] = 3
    elif not isinstance(python_version, bool) and python_version in _PYTHON_3_11_VERSIONS:
        def_data["PythonVersion"] = 3


def _normalize_common_metadata(item_def: SingleJson) -> None:
    if not item_def.get("Creator"):
        item_def["Creator"] = item_def.get("Author") or "admin"
    if item_def.get("IsCustom") is None:
        item_def["IsCustom"] = bool(item_def.get("Custom", True))
    if item_def.get("IsEnabled") is None:
        item_def["IsEnabled"] = bool(item_def.get("Enabled", True))
    if not item_def.get("DocumentationLink"):
        item_def["DocumentationLink"] = None
    try:
        item_def["Version"] = float(item_def.get("Version") or 1.0)
    except (ValueError, TypeError):
        item_def["Version"] = 1.0


def _normalize_action_def(item_def: SingleJson, identifier: str) -> None:
    _normalize_common_metadata(item_def)
    if not item_def.get("Name"):
        item_def["Name"] = item_def.get("DisplayName") or ""
    if not item_def.get("IntegrationIdentifier"):
        item_def["IntegrationIdentifier"] = item_def.get("Integration") or identifier
    if item_def.get("IsAsync") is None:
        item_def["IsAsync"] = bool(item_def.get("Async", False))
    item_def["DynamicResultsMetadata"] = _normalize_dynamic_results(
        item_def.get("DynamicResultsMetadata") or item_def.get("DynamicResults") or []
    )
    if not item_def.get("SimulationDataJson"):
        item_def["SimulationDataJson"] = '{"Entities": []}'
    item_def["AiCategories"] = item_def.get("AiCategories") or item_def.get("AICategories") or []
    item_def.setdefault("AiDescription", item_def.get("AIDescription"))
    item_def.setdefault("AiShortDescription", item_def.get("AiShortDescription"))
    item_def.setdefault("ParametersDescription", item_def.get("ParametersDescription"))
    item_def["EntityTypes"] = item_def.get("EntityTypes") or []
    item_def["OutcomeCategories"] = item_def.get("OutcomeCategories") or []
    params: list[Any] = item_def.get("Parameters") or []
    item_def["Parameters"] = params
    for ap in params:
        if isinstance(ap, dict):
            _normalize_single_action_param(ap)


def _normalize_dynamic_results(dynamic_results: list[SingleJson]) -> list[SingleJson]:
    for drm in dynamic_results:
        if isinstance(drm, dict) and drm.get("ShowResult") is None and drm.get("DisplayResult") is not None:
            drm["ShowResult"] = bool(drm["DisplayResult"])
    return dynamic_results


def _normalize_single_action_param(ap: SingleJson) -> None:
    if not ap.get("Name"):
        ap["Name"] = ap.get("DisplayName") or ""
    ap["Description"] = ap.get("Description") or ""
    if ap.get("IsMandatory") is None:
        ap["IsMandatory"] = bool(ap.get("Mandatory", False))
    norm_type: int = _normalize_action_param_type(ap.get("Type", 0), default=ActionParamType.STRING.value)
    ap["Type"] = norm_type
    if "OptionalValues" not in ap or (ap.get("OptionalValues") == [] and norm_type not in _ACTION_OPT_TYPE_VALUES):
        ap["OptionalValues"] = None
    ap.setdefault("DefaultValue", ap.get("DefaultValue"))


def _normalize_connector_def(item_def: SingleJson, identifier: str) -> None:
    _normalize_common_metadata(item_def)
    item_def["Integration"] = item_def.get("Integration") or identifier
    item_def["Name"] = item_def.get("Name") or item_def.get("DisplayName") or ""
    rules: list[Any] = _normalize_connector_rules(item_def.get("Rules") or [])
    item_def["Rules"] = rules
    if item_def.get("IsConnectorRulesSupported") is None:
        raw_supported: Any = item_def.get("ConnectorRulesSupported")
        item_def["IsConnectorRulesSupported"] = bool(raw_supported) if raw_supported is not None else bool(rules)
    params: list[Any] = item_def.get("Parameters") or []
    item_def["Parameters"] = params
    for cp in params:
        if isinstance(cp, dict):
            _normalize_single_connector_param(cp)


def _normalize_connector_rules(rules: list[Any]) -> list[Any]:
    for rule in rules:
        if isinstance(rule, dict):
            rule["RuleName"] = rule.get("RuleName") or rule.get("Name") or rule.get("DisplayName") or ""
            raw_rule_type: Any = rule.get("RuleType") if rule.get("RuleType") is not None else rule.get("Type", 0)
            rule["RuleType"] = _normalize_param_type(
                raw_rule_type,
                ConnectorRuleType,
                ConnectorRuleType.ALLOW_LIST.value,
            )
    return rules


def _normalize_single_connector_param(cp: SingleJson) -> None:
    cp["Name"] = cp.get("Name") or cp.get("DisplayName") or ""
    cp["Description"] = cp.get("Description") or ""
    if cp.get("IsMandatory") is None:
        cp["IsMandatory"] = bool(cp.get("Mandatory", False))
    if cp.get("IsAdvanced") is None:
        cp["IsAdvanced"] = bool(cp.get("Advanced", False))
    cp.setdefault("DefaultValue", cp.get("DefaultValue"))
    cp["Mode"] = _normalize_connector_param_mode(cp.get("Mode"), default=ParamMode.REGULAR.value)
    cp["Type"] = _normalize_script_param_type(cp.get("Type", 2), default=ScriptParamType.STRING.value)


def _normalize_job_def(item_def: SingleJson, identifier: str) -> None:
    _normalize_common_metadata(item_def)
    if not item_def.get("Integration"):
        item_def["Integration"] = identifier
    if not item_def.get("Name"):
        item_def["Name"] = item_def.get("DisplayName") or ""
    if item_def.get("RunIntervalInSeconds") is None:
        item_def["RunIntervalInSeconds"] = 3600
    params: list[Any] = item_def.get("Parameters") or []
    item_def["Parameters"] = params
    for jp in params:
        if isinstance(jp, dict):
            if not jp.get("Name"):
                jp["Name"] = jp.get("DisplayName") or ""
            jp["Description"] = jp.get("Description") or ""
            if jp.get("IsMandatory") is None:
                jp["IsMandatory"] = bool(jp.get("Mandatory", False))
            jp.setdefault("DefaultValue", jp.get("DefaultValue"))
            jp["Type"] = _normalize_script_param_type(
                jp.get("Type", 2),
                default=ScriptParamType.STRING.value,
            )


def _normalize_widget_def(item_def: SingleJson, _identifier: str) -> None:
    if not item_def.get("Title"):
        item_def["Title"] = item_def.get("Name") or ""
    if item_def.get("Type") is None:
        item_def["Type"] = 3
    if item_def.get("Scope") is None:
        item_def["Scope"] = 0
    item_def["ActionIdentifier"] = item_def.get("ActionIdentifier") or None
    item_def["Description"] = item_def.get("Description") or ""
    if item_def.get("DataDefinition") is None:
        item_def["DataDefinition"] = {}
    cond_group: Any = item_def.setdefault("ConditionsGroup", None)
    if isinstance(cond_group, dict):
        _normalize_conditions_group(cond_group)
    if item_def.get("DefaultSize") in {None, 0, "0", ""}:
        item_def["DefaultSize"] = 1


def _normalize_conditions_group(cond_group: SingleJson) -> None:
    cond_group["LogicalOperator"] = _normalize_param_type(
        cond_group.get("LogicalOperator"),
        LogicalOperator,
        LogicalOperator.AND.value,
    )
    cond_group.setdefault("Conditions", [])
    for cond in cond_group.get("Conditions") or []:
        if isinstance(cond, dict):
            cond["MatchType"] = _normalize_param_type(cond.get("MatchType"), MatchType, MatchType.EQUAL.value)
            cond.setdefault("Value", None)


def _normalize_subfolder(dest: Path, cfg: _SubfolderConfig, identifier: str) -> None:
    src_sub: Path = dest / cfg.sub
    if not (src_sub.exists() and src_sub.is_dir()):
        return

    staging_dir: Path = dest / f"__temp_{cfg.sub}"
    src_sub.rename(staging_dir)

    try:
        target_defs: Path = dest / cfg.def_dir
        target_scripts: Path = dest / cfg.script_dir
        target_defs.mkdir(parents=True, exist_ok=True)
        target_scripts.mkdir(parents=True, exist_ok=True)

        files_list: list[Path] = list(staging_dir.iterdir())
        for sub_file in files_list:
            if sub_file.suffix == ".json":
                try:
                    item_def: SingleJson = json.loads(sub_file.read_text(encoding="utf-8"))
                    cfg.normalizer(item_def, identifier)
                    out_path: Path = target_defs / f"{sub_file.stem}{cfg.suffix}"
                    out_path.write_text(json.dumps(item_def, indent=4), encoding="utf-8")
                except (OSError, json.JSONDecodeError):
                    logger.exception("Failed to normalize %s", sub_file)
            elif sub_file.suffix == cfg.suffix:
                shutil.move(sub_file, target_defs / sub_file.name)
            elif sub_file.suffix in {".py", ".html"}:
                shutil.move(sub_file, target_scripts / sub_file.name)
    finally:
        shutil.rmtree(staging_dir, ignore_errors=True)


def deconstruct_integration(built_integration: Path, dst: Path) -> Path:
    """Deconstructs a built integration and restores the source to its original directory.

    Args:
        built_integration: Path to the built integration folder.
        dst: Destination folder.

    Returns:
        Path to the deconstructed integration.

    Raises:
        typer.Exit: If the deconstruction subprocess fails.

    """
    try:
        execute_build_integration(
            [built_integration.stem],
            src=built_integration.parent,
            dst=dst,
            deconstruct=True,
            quiet=True,
        )
        return dst / to_snake_case(built_integration.stem)

    except typer.Exit as e:
        logger.exception("Deconstruct failed")
        raise typer.Exit(1) from e

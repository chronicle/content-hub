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
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING
from unittest import mock

import pytest

from mp.build_project.restructure.playbooks.build import PlaybookBuilder
from mp.core.data_models.abc import parse_built_enum_list
from mp.core.data_models.common.widget.data import WidgetSize, WidgetType
from mp.core.data_models.integrations.action.ai.outcome_categories import OutcomeCategoriesEnum
from mp.core.data_models.integrations.action.dynamic_results_metadata import DynamicResultsMetadata
from mp.core.data_models.integrations.action.metadata import ActionMetadata
from mp.core.data_models.integrations.action.parameter import ActionParamType
from mp.core.data_models.integrations.action_widget.metadata import ActionWidgetMetadata, WidgetScope
from mp.core.data_models.integrations.connector.rule import ConnectorRuleType
from mp.core.data_models.integrations.integration_meta.ai.product_categories import IntegrationProductCategory
from mp.core.data_models.integrations.integration_meta.metadata import IntegrationMetadata
from mp.core.data_models.integrations.script.parameter import ScriptParamType
from mp.core.validators import validate_png_content
from mp.dev_env.sub_commands.integration import utils as integration_utils

if TYPE_CHECKING:
    from mp.core.custom_types import SingleJson


def test_action_param_type_integer_alias_and_pascal_case_normalizers() -> None:
    assert ActionParamType.from_string("integer") == ActionParamType.INTEGER
    assert ActionParamType.from_string("INTEGER") == ActionParamType.STRING

    norm_action = integration_utils._normalize_action_param_type  # ruff:ignore[private-member-access]
    norm_script = integration_utils._normalize_script_param_type  # ruff:ignore[private-member-access]
    assert norm_action("EmailContent") == ActionParamType.EMAIL_CONTENT.value
    assert norm_action("CodeEditor") == ActionParamType.CODE.value
    assert norm_script("IpOrHost") == ScriptParamType.IP_OR_HOST.value
    # Out-of-range int/numeric string and bool fall back safely to default
    assert norm_script(9999) == ScriptParamType.STRING.value
    assert norm_script("9999") == ScriptParamType.STRING.value
    assert norm_script(True) == ScriptParamType.STRING.value


def test_normalize_connector_and_integration_properties_handle_null_fields() -> None:
    conn_def: SingleJson = {
        "DisplayName": "Zero Param Connector",
        "Rules": [{"Name": "Allow Rule", "RuleType": "AllowList"}],
        "Parameters": None,
    }
    integration_utils._normalize_connector_def(conn_def, "CrowdStrike")  # ruff:ignore[private-member-access]
    assert conn_def["Parameters"] == []
    assert conn_def["Rules"][0]["RuleType"] == ConnectorRuleType.ALLOW_LIST.value

    int_def: SingleJson = {
        "IntegrationProperties": [
            {
                "PropertyName": "api_url",
                "PropertyDisplayName": None,
                "DisplayName": "API URL",
                "Description": None,
                "IsMandatory": None,
                "Mandatory": True,
                "Type": "IpOrHost",
            }
        ]
    }
    integration_utils._normalize_integration_properties(int_def, "CustomInt")  # ruff:ignore[private-member-access]
    prop = int_def["IntegrationProperties"][0]
    assert prop["PropertyDisplayName"] == "API URL"
    assert prop["PropertyDescription"] == ""
    assert prop["IsMandatory"] is True
    assert prop["IntegrationIdentifier"] == "CustomInt"
    assert prop["PropertyType"] == ScriptParamType.IP_OR_HOST.value


def test_dynamic_results_metadata_handles_malformed_json_dict_and_empty() -> None:
    malformed = DynamicResultsMetadata.from_built(
        {"ResultName": "JsonResult", "ShowResult": True, "ResultExample": '{"bad_number": 0123, trailing}'}
    )
    assert isinstance(malformed.result_example, str)

    parsed_dict = DynamicResultsMetadata.from_built(
        {"ResultName": "ObjResult", "ShowResult": True, "ResultExample": {"k": "v"}}
    )
    assert parsed_dict.result_example == {"k": "v"}

    empty = DynamicResultsMetadata.from_built({"ResultName": "Empty", "ShowResult": False, "ResultExample": ""})
    assert empty.result_example is None


def test_parse_built_enum_list_and_metadata_skip_unknown_categories() -> None:
    assert parse_built_enum_list(
        ["Delete file", OutcomeCategoriesEnum.ENRICH_IOC.value],
        OutcomeCategoriesEnum,
    ) == [OutcomeCategoriesEnum.ENRICH_IOC]
    assert parse_built_enum_list(None, IntegrationProductCategory) == []

    act = ActionMetadata.from_built(
        "Delete File",
        {
            "Creator": "admin",
            "Description": "desc",
            "DynamicResultsMetadata": [],
            "IntegrationIdentifier": "SiemplifyUtilities",
            "Name": "Delete File",
            "Parameters": [],
            "OutcomeCategories": ["Delete file", OutcomeCategoriesEnum.ENRICH_IOC.value],
        },
    )
    assert act.outcome_categories == [OutcomeCategoriesEnum.ENRICH_IOC]

    int_meta = IntegrationMetadata.from_built(
        "Integration-Custom.def",
        {
            "Categories": [],
            "Description": "desc",
            "DisplayName": "Custom Int",
            "Identifier": "CustomInt",
            "PythonVersion": 3,
            "DocumentationLink": None,
            "ImageBase64": None,
            "IntegrationProperties": [],
            "ShouldInstalledInSystem": False,
            "IsAvailableForCommunity": True,
            "MarketingDisplayName": "Custom Int",
            "MinimumSystemVersion": 5.3,
            "SVGImage": None,
            "Version": 1.0,
            "IsCustom": True,
            "IsPowerUp": False,
            "IsCertified": False,
            "ProductCategories": ["Unknown Legacy Category"],
        },
    )
    assert int_meta.product_categories == []


def test_action_widget_metadata_handles_null_conditions_string_enums_and_invalid_ints() -> None:
    widget = ActionWidgetMetadata.from_built(
        "Overview",
        {
            "Title": "Overview Widget",
            "Type": "Html",
            "Scope": "Case",
            "ActionIdentifier": "",
            "Description": "",
            "DataDefinition": {
                "htmlHeight": "invalid",
                "safeRendering": False,
                "type": 9999,
                "widgetDefinitionScope": "Both",
            },
            "ConditionsGroup": None,
            "DefaultSize": 0,
        },
    )
    assert widget.action_identifier is None
    assert widget.type_ is WidgetType.HTML
    assert widget.scope is WidgetScope.CASE
    assert widget.default_size is WidgetSize.HALF_WIDTH
    assert widget.condition_group.conditions == []
    assert widget.data_definition.html_height == 400


def test_unzip_integration_handles_display_name_spaces_and_preserves_legacy_defs(tmp_path: Path) -> None:
    zip_file: Path = tmp_path / "AWS Elastic Compute Cloud (EC2).zip"
    with zipfile.ZipFile(zip_file, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Integration-AWSEC2.def", json.dumps({"Identifier": "AWSEC2", "DisplayName": "AWS EC2"}))
        zf.writestr("Connectors/EC2 Connector.connectordef", json.dumps({"Name": "EC2 Connector"}))
        zf.writestr("Connectors/EC2 Connector.py", "print('ok')\n")
        zf.writestr("Jobs/EC2 Sync.jobdef", json.dumps({"Name": "EC2 Sync"}))
        zf.writestr("Jobs/EC2 Sync.py", "print('job')\n")
    extracted = integration_utils.unzip_integration(zip_file, tmp_path / "ext")
    assert extracted.name == "AWSEC2"
    assert (extracted / "Connectors" / "EC2 Connector.connectordef").is_file()
    assert (extracted / "Jobs" / "EC2 Sync.jobdef").is_file()


def test_unzip_integration_case_only_rename_on_case_insensitive_fs(tmp_path: Path) -> None:
    zip_file: Path = tmp_path / "aws_ec2.zip"
    with zipfile.ZipFile(zip_file, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Integration-AWS_EC2.def", json.dumps({"Identifier": "AWS_EC2", "DisplayName": "AWS EC2"}))

    ext_dir: Path = tmp_path / "ext"
    target_dest: Path = ext_dir / "AWS_EC2"
    orig_exists = Path.exists

    def fake_exists(self: Path) -> bool:
        return True if self == target_dest else orig_exists(self)

    with (
        mock.patch.object(Path, "exists", fake_exists),
        mock.patch.object(Path, "samefile", return_value=True),
        mock.patch.object(integration_utils.shutil, "rmtree") as mock_rmtree,
    ):
        extracted: Path = integration_utils.unzip_integration(zip_file, ext_dir)

    mock_rmtree.assert_not_called()
    assert extracted == target_dest
    assert (extracted / "Integration-AWS_EC2.def").is_file()


def test_apply_integration_def_defaults_warns_on_python2_coercion(caplog: pytest.LogCaptureFixture) -> None:
    apply_defaults = integration_utils._apply_integration_def_defaults  # ruff:ignore[private-member-access]
    py2_def: SingleJson = {"PythonVersion": "V2_7"}
    with caplog.at_level("WARNING"):
        apply_defaults(py2_def, "LegacyInt")
    assert py2_def["PythonVersion"] == 3
    assert "LegacyInt" in caplog.text
    assert "Python 2" in caplog.text

    caplog.clear()
    py3_def: SingleJson = {"PythonVersion": "V3_11"}
    with caplog.at_level("WARNING"):
        apply_defaults(py3_def, "ModernInt")
    assert py3_def["PythonVersion"] == 3
    assert caplog.text == ""


def test_validate_png_content_tolerates_valid_dims_idat_error_and_rejects_corrupt(tmp_path: Path) -> None:
    png_path: Path = tmp_path / "icon.png"
    png_path.write_bytes(b"\x89PNG\r\n\x1a\npayload")

    with mock.patch("mp.core.validators.Image.open") as mock_open:
        mock_img = mock.MagicMock()
        mock_img.format = "PNG"
        mock_img.size = (64, 64)
        mock_img.verify.side_effect = SyntaxError("bad header checksum in b'IDAT'")
        mock_open.return_value.__enter__.return_value = mock_img
        assert validate_png_content(png_path) == b"\x89PNG\r\n\x1a\npayload"

    with mock.patch("mp.core.validators.Image.open") as mock_open:
        mock_img = mock.MagicMock()
        mock_img.format = "PNG"
        mock_img.size = (64, 64)
        mock_img.verify.side_effect = SyntaxError("broken PNG file (truncated chunk)")
        mock_open.return_value.__enter__.return_value = mock_img
        with pytest.raises(ValueError, match="Corrupted PNG file"):
            validate_png_content(png_path)

    with mock.patch("mp.core.validators.Image.open") as mock_open:
        mock_img = mock.MagicMock()
        mock_img.format = "PNG"
        mock_img.size = (0, 64)
        mock_img.verify.side_effect = SyntaxError("bad header checksum in b'IDAT'")
        mock_open.return_value.__enter__.return_value = mock_img
        with pytest.raises(ValueError, match="Corrupted PNG file"):
            validate_png_content(png_path)

    with mock.patch("mp.core.validators.Image.open") as mock_open:
        mock_img = mock.MagicMock()
        mock_img.format = "PNG"
        mock_img.size = (True, 64)
        mock_img.verify.side_effect = SyntaxError("bad header checksum in b'IDAT'")
        mock_open.return_value.__enter__.return_value = mock_img
        with pytest.raises(ValueError, match="Corrupted PNG file"):
            validate_png_content(png_path)


def test_playbook_builder_skips_missing_html_widget_file(tmp_path: Path) -> None:
    widget = mock.MagicMock()
    widget.type = WidgetType.HTML
    widget.title = "Empty Widget"
    widget.data_definition.html_content = ""
    playbook = mock.MagicMock()
    playbook.widgets = [widget]
    playbook.overviews = []
    builder = PlaybookBuilder(playbook=playbook, playbook_path=tmp_path, out_path=tmp_path)
    builder._load_widgets_html_content()  # ruff:ignore[private-member-access]
    assert widget.data_definition.html_content == ""


@pytest.mark.parametrize(
    ("raw_type", "expected"),
    [
        ("List", ActionParamType.DDL.value),
        ("LIST", ActionParamType.DDL.value),
        ("MultipleChoiceParameter", ActionParamType.MULTI_CHOICE_PARAMETER.value),
        ("WFS_Repository", ActionParamType.PLAYBOOK_NAME.value),
        ("User_Repository", ActionParamType.USER.value),
        ("Stages_Repository", ActionParamType.STAGE.value),
        ("CloseCase_Reason_Repository", ActionParamType.CLOSE_CASE_REASONS.value),
        ("CloseCase_RootCause_Repository", ActionParamType.CLOSE_ROOT_CAUSE.value),
        ("Priorities_Repository", ActionParamType.CASE_PRIORITIES.value),
    ],
)
def test_1p_action_param_type_aliases(raw_type: str, expected: int) -> None:
    norm_action = integration_utils._normalize_action_param_type  # ruff:ignore[private-member-access]
    assert norm_action(raw_type) == expected


@pytest.mark.parametrize(
    ("raw_type", "expected"),
    [
        ("Int", ScriptParamType.INTEGER.value),
        ("INT", ScriptParamType.INTEGER.value),
        ("ValuesList", ScriptParamType.VALUES.value),
        ("ValuesAsSemicolonSeparatedString", ScriptParamType.VALUES_AS_SEMICOLON_SEPARATED.value),
        ("VALUES_AS_SEMI_COLON_SEPARATED_STRING", ScriptParamType.VALUES_AS_SEMICOLON_SEPARATED.value),
        ("MultiValuesSelection", ScriptParamType.MULTI_VALUE_SELECTION.value),
    ],
)
def test_1p_script_param_type_aliases(raw_type: str, expected: int) -> None:
    norm_script = integration_utils._normalize_script_param_type  # ruff:ignore[private-member-access]
    assert norm_script(raw_type) == expected


def test_1p_action_def_normalization() -> None:
    action_def: SingleJson = {
        "DisplayName": "Enrich Host",
        "DocumentationLink": "",
        "DynamicResults": [{"ResultName": "JsonResult", "DisplayResult": False, "ResultExample": "{}"}],
        "Parameters": [
            {"DisplayName": "Mode", "Type": "List", "OptionalValues": ["Fast", "Deep"]},
            {"DisplayName": "Host", "Type": "String", "OptionalValues": []},
            {"DisplayName": "Flags", "Type": "MultipleChoiceParameter", "OptionalValues": ["A", "B"]},
        ],
    }
    integration_utils._normalize_action_def(action_def, "DemoInt")  # ruff:ignore[private-member-access]
    assert action_def["DocumentationLink"] is None
    assert action_def["DynamicResultsMetadata"][0]["ShowResult"] is False
    assert action_def["Parameters"][0]["Type"] == ActionParamType.DDL.value
    assert action_def["Parameters"][0]["OptionalValues"] == ["Fast", "Deep"]
    assert action_def["Parameters"][1]["Type"] == ActionParamType.STRING.value
    assert action_def["Parameters"][1]["OptionalValues"] is None
    assert action_def["Parameters"][2]["Type"] == ActionParamType.MULTI_CHOICE_PARAMETER.value
    assert action_def["Parameters"][2]["OptionalValues"] == ["A", "B"]


def test_1p_connector_def_normalization() -> None:
    conn_def: SingleJson = {
        "DisplayName": "Alert Connector",
        "DocumentationLink": "",
        "Rules": [{"DisplayName": "Block Rule", "Type": "BLOCK_LIST"}],
        "Parameters": [{"DisplayName": "Retries", "Type": "Int", "Advanced": True}],
    }
    integration_utils._normalize_connector_def(conn_def, "DemoInt")  # ruff:ignore[private-member-access]
    assert conn_def["DocumentationLink"] is None
    assert conn_def["IsConnectorRulesSupported"] is True
    assert conn_def["Rules"][0]["RuleName"] == "Block Rule"
    assert conn_def["Rules"][0]["RuleType"] == ConnectorRuleType.DISALLOW_LIST.value
    assert conn_def["Parameters"][0]["IsAdvanced"] is True
    assert conn_def["Parameters"][0]["Type"] == ScriptParamType.INTEGER.value


def test_1p_integration_metadata_normalization(caplog: pytest.LogCaptureFixture) -> None:
    int_def: SingleJson = {"Custom": False, "PythonVersion": "V3_7"}
    with caplog.at_level("WARNING"):
        integration_utils._apply_integration_def_defaults(int_def, "DemoInt")  # ruff:ignore[private-member-access]
    assert int_def["IsCustom"] is False
    assert int_def["PythonVersion"] == 3
    assert "3.7" in caplog.text


def test_1p_widget_def_normalization() -> None:
    widget_def: SingleJson = {
        "Title": "1P Widget",
        "Type": "JSON_RESULTS",
        "DefaultSize": "ONE_THIRD_WIDTH",
        "DataDefinition": {"type": "ENTITIES_HIGHLIGHT", "widgetDefinitionScope": "ALERT"},
        "ConditionsGroup": {
            "LogicalOperator": "OR",
            "Conditions": [{"FieldName": "score", "Value": "5", "MatchType": "LESSER_THAN"}],
        },
    }
    integration_utils._normalize_widget_def(widget_def, "DemoInt")  # ruff:ignore[private-member-access]
    parsed_widget = ActionWidgetMetadata.from_built("1P Widget", widget_def)
    assert parsed_widget.type_ is WidgetType.JSON_RESULT
    assert parsed_widget.default_size is WidgetSize.THIRD_WIDTH
    assert parsed_widget.data_definition.type is WidgetType.ENTITIES_HIGHLIGHTS
    assert parsed_widget.condition_group is not None
    assert parsed_widget.condition_group.logical_operator.value == 1
    assert parsed_widget.condition_group.conditions[0].match_type.value == 4


def test_normalize_1p_null_rule_type_show_result_and_omitted_proto3_condition_defaults() -> None:
    dyn_results: list[SingleJson] = [
        {"ResultName": "JsonResult", "ShowResult": None, "DisplayResult": False},
        {"ResultName": "ScriptResult", "ShowResult": True, "DisplayResult": False},
    ]
    integration_utils._normalize_dynamic_results(dyn_results)  # ruff:ignore[private-member-access]
    assert dyn_results[0]["ShowResult"] is False
    assert dyn_results[1]["ShowResult"] is True

    conn_def: SingleJson = {
        "Name": "Null RuleType Conn",
        "Rules": [{"Name": "Block Rule", "RuleType": None, "Type": "BLOCK_LIST"}],
        "Parameters": [],
    }
    integration_utils._normalize_connector_def(conn_def, "DemoInt")  # ruff:ignore[private-member-access]
    assert conn_def["Rules"][0]["RuleType"] == ConnectorRuleType.DISALLOW_LIST.value

    widget_omitted_defaults: SingleJson = {
        "Title": "Proto3 Default Widget",
        "Type": "HTML",
        "DefaultSize": "FULL_WIDTH",
        "DataDefinition": {"type": "HTML"},
        "ConditionsGroup": {
            "Conditions": [{"FieldName": "status"}],
        },
    }
    integration_utils._normalize_widget_def(widget_omitted_defaults, "DemoInt")  # ruff:ignore[private-member-access]
    parsed = ActionWidgetMetadata.from_built("Proto3 Default Widget", widget_omitted_defaults)
    assert parsed.condition_group is not None
    assert parsed.condition_group.logical_operator.value == 0
    assert parsed.condition_group.conditions[0].match_type.value == 0
    assert parsed.condition_group.conditions[0].value is None

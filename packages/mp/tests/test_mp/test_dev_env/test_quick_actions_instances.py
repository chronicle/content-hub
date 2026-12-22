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

import base64
import io
import json
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest import mock

import pytest
import requests
import typer
import yaml
from typer.testing import CliRunner

from mp.core.data_models.common.widget.data import WidgetType
from mp.dev_env.chronicle_api import ChronicleClient
from mp.dev_env.sub_commands.playbook import pull as playbook_pull
from mp.dev_env.sub_commands.playbook import push as playbook_push
from mp.dev_env.sub_commands.playbook import push_ops
from mp.dev_env.sub_commands.playbook.workflow_ops import merge_workflow_full_info
from mp.dev_env.sub_commands.pull import pull_app
from mp.dev_env.sub_commands.push import push_app
from mp.dev_env.sub_commands.quick_actions import (
    IntegrationInstanceIndex,
    LazyInstanceIndex,
    built_playbook_has_quick_actions,
    is_quick_actions_widget_type,
    replace_playbook_quick_actions_ids_with_display_names,
    replace_quick_actions_ids_with_display_names,
    resolve_playbook_quick_actions_display_names_to_ids,
    resolve_quick_actions_display_names_to_ids,
)
from mp.dev_env.sub_commands.view import pull as view_pull
from mp.dev_env.sub_commands.view import push as view_push

if TYPE_CHECKING:
    from mp.core.custom_types import SingleJson

runner = CliRunner()
_MOCK_BUILT_PLAYBOOK_JSON: Path = (
    Path(__file__).resolve().parents[1] / "mock_content_hub/playbooks/mock_built_playbook/mock_built_playbook.json"
)


def _inst(
    identifier: str,
    display_name: str,
    integration: str = "Siemplify",
    *,
    env: str = "*",
    configured: bool = True,
) -> SingleJson:
    return {
        "name": f"projects/p/locations/us/instances/i/integrations/{integration}/integrationInstances/{identifier}",
        "identifier": identifier,
        "displayName": display_name,
        "integrationIdentifier": integration,
        "environment": env,
        "configured": configured,
    }


def _sample_instances() -> list[SingleJson]:
    return [
        _inst("src-siem-1", "Siemplify_1", "Siemplify"),
        _inst("src-siem-def", "System Default Instance", "Siemplify", env="Default Environment", configured=False),
        _inst("src-wiz-def", "System Default Instance", "Wiz", env="Default Environment"),
        _inst("stg-sn-1", "SN Prod", "ServiceNow__stage-uuid", configured=False),
        _inst("prod-sn-1", "SN Prod", "ServiceNow"),
    ]


def _make_qa_playbook(actions: list[dict[str, Any]], *, pb_id: str = "pb-qa-1") -> SingleJson:
    doc: SingleJson = json.loads(_MOCK_BUILT_PLAYBOOK_JSON.read_text(encoding="utf-8"))
    doc["Definition"].update({"Identifier": pb_id, "OriginalWorkflowIdentifier": pb_id, "Name": "QA Flow", "Steps": []})
    qa_cfg: dict[str, Any] = {"type": WidgetType.QUICK_ACTIONS.value, "widgetDefinitionScope": 2, "actions": actions}
    doc["WidgetTemplates"] = [
        {
            "Title": "Quick Actions Panel",
            "Description": "QA panel",
            "Identifier": "w-qa-1",
            "Order": 0,
            "TemplateIdentifier": "overview_1",
            "Type": WidgetType.QUICK_ACTIONS.value,
            "DataDefinitionJson": json.dumps(qa_cfg),
            "GridColumns": 2,
            "ActionWidgetTemplateIdentifier": None,
            "StepIdentifier": None,
            "StepIntegration": None,
            "BlockStepIdentifier": None,
            "BlockStepInstanceName": None,
            "PresentIfEmpty": False,
            "ConditionsGroup": {"LogicalOperator": 0, "Conditions": []},
            "IntegrationName": None,
        }
    ]
    return doc


def _zip_doc(doc: SingleJson) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{doc['Definition']['Name']}.json", json.dumps(doc))
    return buf.getvalue()


@pytest.mark.parametrize(
    ("raw_type", "expected"),
    [
        (WidgetType.QUICK_ACTIONS.value, True),
        ("QUICK_ACTIONS", True),
        ("quick_actions", True),
        ("21", True),
        (True, False),
        (1, False),
        ("HTML", False),
        (None, False),
    ],
)
def test_is_quick_actions_widget_type(raw_type: object, expected: bool) -> None:
    assert is_quick_actions_widget_type(raw_type) is expected


def test_instance_index_scopes_by_integration_and_handles_resource_path() -> None:
    resource_only: SingleJson = {
        "name": "projects/p/locations/us/instances/i/integrations/CrowdStrike/integrationInstances/cs-from-name",
        "displayName": "CS Primary",
        "configured": True,
    }
    index = IntegrationInstanceIndex.from_instances([*_sample_instances(), resource_only])

    assert index.display_name_for_id("src-siem-1") == "Siemplify_1"
    assert index.display_name_for_id("CS-FROM-NAME") == "CS Primary"
    assert index.resolve_id("System Default Instance", "Siemplify") == "src-siem-def"
    assert index.resolve_id("System Default Instance", "Wiz") == "src-wiz-def"
    assert index.resolve_id("SN Prod", "ServiceNow") == "prod-sn-1"
    assert index.resolve_id("cs primary", "crowdstrike") == "cs-from-name"
    assert index.resolve_id("System Default Instance") is None
    assert index.resolve_id("SN Prod") == "prod-sn-1"


def test_instance_index_tie_breaks_multiple_environments(caplog: pytest.LogCaptureFixture) -> None:
    index = IntegrationInstanceIndex.from_instances([
        _inst("id-env-b", "Shared Name", env="EnvB", configured=False),
        _inst("id-shared", "Shared Name", env="*", configured=True),
        _inst("id-default", "Shared Name", env="Default Environment", configured=True),
    ])
    with caplog.at_level("WARNING"):
        assert index.resolve_id("Shared Name", "Siemplify") == "id-shared"
    assert "Multiple integration instances named 'Shared Name'" in caplog.text


def test_lazy_instance_index_handles_api_failure_gracefully(caplog: pytest.LogCaptureFixture) -> None:
    api = mock.MagicMock()
    api.list_integration_instances.side_effect = requests.ConnectionError("boom")

    with caplog.at_level("WARNING"):
        assert LazyInstanceIndex(api, "pull").get() is None
        empty_idx = LazyInstanceIndex(api, "push", default_empty=True).get()
    assert empty_idx is not None
    assert empty_idx.by_id == {}
    assert "Failed to fetch integration instances" in caplog.text


def test_config_pull_push_cross_instance_direct_name_and_missing_error() -> None:
    src_index = IntegrationInstanceIndex.from_instances(_sample_instances())
    dst_index = IntegrationInstanceIndex.from_instances([
        _inst("dst-siem-999", "Siemplify_1"),
        _inst("dst-wiz-888", "System Default Instance", "Wiz"),
    ])
    config: dict[str, Any] = {
        "type": WidgetType.QUICK_ACTIONS.value,
        "actions": [
            {"integrationIdentifier": "Siemplify", "actionName": "Case Tag", "instanceId": "src-siem-1"},
            {
                "integrationIdentifier": "Wiz",
                "actionName": "Get Issue",
                "instanceId": None,
                "instanceConfiguration": {"isDynamicMode": True, "fallbackInstance": "src-wiz-def"},
            },
            {"integrationIdentifier": "Siemplify", "actionName": "No Instance", "instanceId": "DYNAMIC_INSTANCE"},
        ],
    }

    assert replace_quick_actions_ids_with_display_names(config, src_index) is True
    assert config["actions"][0]["instanceDisplayName"] == "Siemplify_1"
    assert "instanceId" not in config["actions"][0]
    assert config["actions"][1]["instanceConfiguration"]["fallbackInstanceDisplayName"] == "System Default Instance"
    assert "fallbackInstance" not in config["actions"][1]["instanceConfiguration"]
    assert config["actions"][2]["instanceId"] == "DYNAMIC_INSTANCE"

    assert resolve_quick_actions_display_names_to_ids(config, dst_index, widget_title="QA Panel") == []
    assert config["actions"][0]["instanceId"] == "dst-siem-999"
    assert "instanceDisplayName" not in config["actions"][0]
    assert config["actions"][1]["instanceConfiguration"]["fallbackInstance"] == "dst-wiz-888"

    # Direct display name in instanceId / fallbackInstance + valid UUID preservation
    direct_cfg: dict[str, Any] = {
        "actions": [
            {"integrationIdentifier": "Siemplify", "actionName": "A1", "instanceId": "Siemplify_1"},
            {"integrationIdentifier": "Siemplify", "actionName": "A2", "instanceId": "dst-siem-999"},
            {
                "integrationIdentifier": "Siemplify",
                "actionName": "A3",
                "instanceConfiguration": {"isDynamicMode": True, "fallbackInstance": "Siemplify_1"},
            },
        ]
    }
    assert resolve_quick_actions_display_names_to_ids(direct_cfg, dst_index) == []
    assert direct_cfg["actions"][0]["instanceId"] == "dst-siem-999"
    assert direct_cfg["actions"][1]["instanceId"] == "dst-siem-999"
    assert direct_cfg["actions"][2]["instanceConfiguration"]["fallbackInstance"] == "dst-siem-999"

    # Missing display name produces clear validation error
    missing_cfg: dict[str, Any] = {
        "actions": [{"integrationIdentifier": "Siemplify", "actionName": "Tag", "instanceDisplayName": "Missing"}]
    }
    errors = resolve_quick_actions_display_names_to_ids(missing_cfg, dst_index, widget_title="My Quick Actions")
    assert len(errors) == 1
    assert "[VALIDATION ERROR] Integration Instance Not Found" in errors[0]
    assert "Missing" in errors[0]
    assert "My Quick Actions" in errors[0]


def test_chronicle_client_list_integration_instances_paginates() -> None:
    with mock.patch.object(ChronicleClient, "_build_authorized_session") as mock_builder:
        session = mock.MagicMock()
        mock_builder.return_value = session
        p1, p2 = mock.MagicMock(), mock.MagicMock()
        p1.json.return_value = {"integrationInstances": [{"identifier": "inst-1"}], "nextPageToken": "tok-2"}
        p2.json.return_value = {"integrationInstances": [{"identifier": "inst-2"}]}
        session.get.side_effect = [p1, p2]

        result = ChronicleClient(project="proj", location="us", instance="inst-uuid").list_integration_instances("-")

    assert [r["identifier"] for r in result] == ["inst-1", "inst-2"]
    first_url = session.get.call_args_list[0].args[0]
    assert first_url.endswith("/v1/projects/proj/locations/us/instances/inst-uuid/integrations/-/integrationInstances")
    assert session.get.call_args_list[1].kwargs["params"]["pageToken"] == "tok-2"


def test_playbook_pull_and_push_quick_actions_round_trip(tmp_path: Path) -> None:
    built_doc = _make_qa_playbook(
        actions=[
            {"integrationIdentifier": "Siemplify", "actionName": "Case Tag", "instanceId": "src-siem-1"},
            {
                "integrationIdentifier": "Wiz",
                "actionName": "Enrich",
                "instanceId": None,
                "instanceConfiguration": {"isDynamicMode": True, "fallbackInstance": "src-wiz-def"},
            },
        ]
    )
    assert built_playbook_has_quick_actions(built_doc) is True

    src_api = mock.MagicMock()
    src_api.list_playbooks.return_value = [{"identifier": "pb-qa-1", "name": "QA Flow"}]
    src_api.download_playbook.return_value = {"blob": base64.b64encode(_zip_doc(built_doc)).decode()}
    src_api.list_integration_instances.return_value = _sample_instances()

    pull_dst = tmp_path / "pulled"
    with (
        mock.patch.object(playbook_pull, "load_dev_env_config", return_value={}),
        mock.patch.object(playbook_pull, "get_backend_api", return_value=src_api),
    ):
        res = runner.invoke(pull_app, ["playbook", "QA Flow", "--dst", str(pull_dst)])
    assert res.exit_code == 0, res.output
    src_api.list_integration_instances.assert_called_once_with("-")

    loaded_widget = yaml.safe_load((pull_dst / "qa_flow/widgets/Quick Actions Panel.yaml").read_text(encoding="utf-8"))
    actions = loaded_widget["data_definition"]["actions"]
    assert actions[0]["instanceDisplayName"] == "Siemplify_1"
    assert "instanceId" not in actions[0]
    assert actions[1]["instanceConfiguration"]["fallbackInstanceDisplayName"] == "System Default Instance"

    dst_api = mock.MagicMock()
    dst_api.list_integration_instances.return_value = [
        _inst("target-siem-777", "Siemplify_1"),
        _inst("target-wiz-888", "System Default Instance", "Wiz"),
    ]
    captured_docs: list[SingleJson] = []

    def _capture_upload(zip_path: Path) -> SingleJson:
        with zipfile.ZipFile(zip_path, "r") as zf:
            captured_docs.extend(json.loads(zf.read(n).decode("utf-8")) for n in zf.namelist() if n.endswith(".json"))
        return {"status": "ok"}

    dst_api.upload_playbook.side_effect = _capture_upload
    out_base = tmp_path / "out"
    with (
        mock.patch.object(playbook_push, "load_dev_env_config", return_value={}),
        mock.patch.object(playbook_push, "get_backend_api", return_value=dst_api),
        mock.patch("mp.core.file_utils.get_playbook_out_base_dir", return_value=out_base),
        mock.patch("mp.core.file_utils.playbooks.file_utils.get_playbook_out_base_dir", return_value=out_base),
    ):
        res_push = runner.invoke(push_app, ["playbook", "qa_flow", "--src", str(pull_dst)])
    assert res_push.exit_code == 0, res_push.output
    dst_api.list_integration_instances.assert_called_once_with("-")
    pushed_cfg = json.loads(captured_docs[0]["WidgetTemplates"][0]["DataDefinitionJson"])
    assert pushed_cfg["actions"][0]["instanceId"] == "target-siem-777"
    assert pushed_cfg["actions"][1]["instanceConfiguration"]["fallbackInstance"] == "target-wiz-888"


def test_stage_built_playbooks_exits_on_unresolved_instance_and_pull_skips_when_absent(tmp_path: Path) -> None:
    doc = _make_qa_playbook(
        actions=[{"integrationIdentifier": "Siemplify", "actionName": "Tag", "instanceDisplayName": "DoesNotExist"}]
    )
    assert built_playbook_has_quick_actions(doc) is True
    built_file = tmp_path / "pb.json"
    built_file.write_text(json.dumps(doc), encoding="utf-8")
    staging_dir = tmp_path / "staging"
    staging_dir.mkdir()

    with pytest.raises(typer.Exit) as exc_info:
        push_ops.stage_built_playbooks_for_zip(
            [built_file],
            staging_dir,
            push_ops.PlaybookStagingConfig(
                installed_cards=[],
                local_block_names_by_id={},
                instance_index=IntegrationInstanceIndex.from_instances([]),
            ),
        )
    assert exc_info.value.exit_code == 1

    # No Quick Actions widgets -> pull skips list_integration_instances
    plain_doc = _make_qa_playbook(actions=[])
    plain_doc["WidgetTemplates"] = []
    api = mock.MagicMock()
    api.list_playbooks.return_value = [{"identifier": "pb-qa-1", "name": "QA Flow"}]
    api.download_playbook.return_value = {"blob": base64.b64encode(_zip_doc(plain_doc)).decode()}
    with (
        mock.patch.object(playbook_pull, "load_dev_env_config", return_value={}),
        mock.patch.object(playbook_pull, "get_backend_api", return_value=api),
    ):
        res = runner.invoke(pull_app, ["playbook", "QA Flow", "--dst", str(tmp_path / "plain_out")])
    assert res.exit_code == 0, res.output
    api.list_integration_instances.assert_not_called()


def test_view_pull_push_and_missing_instance_validation(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    src_api = mock.MagicMock()
    src_api.list_views.return_value = [{"identifier": "view-qa-1", "name": "QA View", "type": 3}]
    src_api.list_custom_fields.return_value = []
    src_api.list_integration_instances.return_value = _sample_instances()
    src_api.download_view.return_value = {
        "identifier": "view-qa-1",
        "name": "QA View",
        "creator": "system",
        "playbookIdentifier": "",
        "type": 3,
        "roles": [],
        "roleNames": [],
        "widgets": [
            {
                "metadata": {
                    "title": "Quick Actions",
                    "description": "QA",
                    "identifier": "w-1",
                    "order": 1,
                    "templateIdentifier": "view-qa-1",
                    "type": WidgetType.QUICK_ACTIONS.value,
                    "width": 2,
                },
                "config": {
                    "type": WidgetType.QUICK_ACTIONS.value,
                    "widgetDefinitionScope": 2,
                    "actions": [
                        {"integrationIdentifier": "Siemplify", "actionName": "Case Tag", "instanceId": "src-siem-1"},
                        {
                            "integrationIdentifier": "Wiz",
                            "actionName": "Get Issue",
                            "instanceConfiguration": {"isDynamicMode": True, "fallbackInstance": "src-wiz-def"},
                        },
                    ],
                },
            }
        ],
    }

    views_dir = tmp_path / "views"
    with (
        mock.patch.object(view_pull, "load_dev_env_config", return_value={}),
        mock.patch.object(view_pull, "get_backend_api", return_value=src_api),
    ):
        pull_res = runner.invoke(pull_app, ["view", "QA View", "--custom", str(views_dir)])
    assert pull_res.exit_code == 0, pull_res.output
    src_api.list_integration_instances.assert_called_once_with("-")

    widget_yaml = views_dir / "view-qa-1/widgets/Quick Actions.yaml"
    pulled_actions = yaml.safe_load(widget_yaml.read_text(encoding="utf-8"))["data_definition"]["actions"]
    assert pulled_actions[0]["instanceDisplayName"] == "Siemplify_1"
    assert pulled_actions[1]["instanceConfiguration"]["fallbackInstanceDisplayName"] == "System Default Instance"

    dst_api = mock.MagicMock()
    dst_api.list_views.return_value = [{"id": 7, "identifier": "view-qa-1", "name": "QA View", "type": 3}]
    dst_api.download_view.return_value = {"identifier": "view-qa-1", "widgets": [{"metadata": {"identifier": "w-1"}}]}
    dst_api.list_custom_fields.return_value = []
    dst_api.list_installed_integrations.return_value = [{"identifier": "Siemplify"}, {"identifier": "Wiz"}]
    dst_api.list_integration_instances.return_value = [
        _inst("dst-siem-222", "Siemplify_1"),
        _inst("dst-wiz-333", "System Default Instance", "Wiz"),
    ]
    dst_api.upload_view.return_value = {"status": "ok"}

    with (
        mock.patch.object(view_push, "load_dev_env_config", return_value={}),
        mock.patch.object(view_push, "get_backend_api", return_value=dst_api),
        mock.patch("mp.core.file_utils.get_view_out_dir", return_value=tmp_path / "view_out"),
    ):
        push_res = runner.invoke(push_app, ["view", "view-qa-1", "--custom", str(views_dir)])
    assert push_res.exit_code == 0, push_res.output
    pushed_actions = dst_api.upload_view.call_args.args[0]["widgets"][0]["config"]["actions"]
    assert pushed_actions[0]["instanceId"] == "dst-siem-222"
    assert pushed_actions[1]["instanceConfiguration"]["fallbackInstance"] == "dst-wiz-333"

    # Negative: missing target instance fails validation with rc=1
    dst_api.list_integration_instances.return_value = []
    with (
        mock.patch.object(view_push, "load_dev_env_config", return_value={}),
        mock.patch.object(view_push, "get_backend_api", return_value=dst_api),
        mock.patch("mp.core.file_utils.get_view_out_dir", return_value=tmp_path / "view_out_neg"),
        caplog.at_level("ERROR"),
    ):
        neg_res = runner.invoke(push_app, ["view", "view-qa-1", "--custom", str(views_dir), "--validate"])
    assert neg_res.exit_code == 1
    assert "[VALIDATION ERROR] Integration Instance Not Found" in caplog.text


def test_overview_templates_resolution_and_merge_rekeys_widgets() -> None:
    raw_unchanged = '{"actions":[{"integrationIdentifier":"Siemplify","instanceId":"dst-siem-555"}]}'
    doc: SingleJson = {
        "OverviewTemplatesDetails": [
            {
                "OverviewTemplate": {
                    "Widgets": [
                        {
                            "Title": "Nested QA",
                            "Type": "QUICK_ACTIONS",
                            "DataDefinitionJson": json.dumps({
                                "actions": [{"integrationIdentifier": "Siemplify", "instanceId": "src-siem-1"}]
                            }),
                        },
                        {"Title": "Untouched QA", "Type": 21, "DataDefinitionJson": raw_unchanged},
                    ]
                }
            }
        ]
    }
    src_idx = IntegrationInstanceIndex.from_instances(_sample_instances())
    dst_idx = IntegrationInstanceIndex.from_instances([_inst("dst-siem-555", "Siemplify_1")])

    assert replace_playbook_quick_actions_ids_with_display_names(doc, src_idx) is True
    assert resolve_playbook_quick_actions_display_names_to_ids(doc, dst_idx) == []
    widgets: list[dict[str, Any]] = doc["OverviewTemplatesDetails"][0]["OverviewTemplate"]["Widgets"]
    assert json.loads(str(widgets[0]["DataDefinitionJson"]))["actions"][0]["instanceId"] == "dst-siem-555"
    assert widgets[1]["DataDefinitionJson"] == raw_unchanged

    merged = merge_workflow_full_info(
        {"id": "10", "identifier": "old-pb-id", "originalPlaybookIdentifier": "old-pb-id", "name": "QA Flow"},
        {
            "id": "99",
            "identifier": "temp-pb-id",
            "name": "IMPORT 1 - QA Flow",
            "overviewTemplates": [
                {
                    "id": "31",
                    "identifier": "temp-ov-id",
                    "playbookIdentifier": "temp-pb-id",
                    "widgets": [
                        {
                            "metadata": {"id": "109", "identifier": "temp-w-id", "templateIdentifier": "temp-ov-id"},
                            "config": {"type": 21, "actions": [{"instanceId": "dst-siem-1"}]},
                        }
                    ],
                }
            ],
        },
    )
    ov = merged["overviewTemplates"][0]
    w_meta = ov["widgets"][0]["metadata"]
    assert ov["id"] == "0"
    assert ov["playbookIdentifier"] == "old-pb-id"
    assert ov["identifier"] != "temp-ov-id"
    assert w_meta["id"] == "0"
    assert w_meta["identifier"] != "temp-w-id"
    assert w_meta["templateIdentifier"] == ov["identifier"]

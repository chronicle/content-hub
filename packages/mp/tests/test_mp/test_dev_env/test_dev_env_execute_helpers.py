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

"""Unit tests for the backend-neutral helpers shared by both dev-env adapters."""

from __future__ import annotations

from http import HTTPStatus
from typing import TYPE_CHECKING, cast

import pytest
import typer

from mp.dev_env import models, param_types
from mp.dev_env import utils as dev_env_utils
from mp.dev_env.errors import (
    MAX_ERROR_BODY_CHARS,
    ActionNotFoundError,
    ApiRequestError,
    AuthFailedError,
    CaseNotFoundError,
    DevEnvError,
    GuardrailBlockedError,
    NotLoggedInError,
    ParameterValidationError,
    raise_for_api_status,
)

from .http_fakes import FakeResponse

if TYPE_CHECKING:
    from pathlib import Path

    import requests


def _resp(body: object, status: int = HTTPStatus.OK) -> requests.Response:
    return cast("requests.Response", FakeResponse(body, status))


def test_dev_env_errors_carry_default_and_overridden_codes() -> None:
    assert (DevEnvError("x").code, DevEnvError("x").exit_code) == ("DEV_ENV_ERROR", 1)
    assert (GuardrailBlockedError("x").code, GuardrailBlockedError("x").exit_code) == ("GUARDRAIL_BLOCKED", 3)
    assert ParameterValidationError("bad").code == "INVALID_PARAMETER"
    custom: DevEnvError = DevEnvError("boom [x]", code="CUSTOM", exit_code=7)
    assert (custom.code, custom.exit_code, str(custom), custom.message) == ("CUSTOM", 7, "boom [x]", "boom [x]")


def test_raise_for_api_status_names_operation_truncates_body_and_maps_404() -> None:
    raise_for_api_status(_resp({"ok": True}), "List cases")

    with pytest.raises(ApiRequestError) as error:
        raise_for_api_status(_resp("x" * 5000, HTTPStatus.INTERNAL_SERVER_ERROR), "List cases")
    assert error.value.message.startswith("List cases failed with HTTP 500: ")
    assert error.value.message.endswith("x" * MAX_ERROR_BODY_CHARS)
    assert len(error.value.message) < 5000
    assert error.value.status_code == HTTPStatus.INTERNAL_SERVER_ERROR

    with pytest.raises(CaseNotFoundError):
        raise_for_api_status(_resp({}, HTTPStatus.NOT_FOUND), "Get case", not_found=CaseNotFoundError("gone"))
    with pytest.raises(ApiRequestError):
        raise_for_api_status(_resp({}, HTTPStatus.NOT_FOUND), "Get case")


def test_auth_helpers_wrap_malformed_config_and_client_build_exit(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    config_path: Path = tmp_path / ".mp_dev_env.json"
    config_path.write_text("{not json", encoding="utf-8")
    monkeypatch.setattr(dev_env_utils, "CONFIG_PATH", config_path)
    with pytest.raises(NotLoggedInError, match="mp login"):
        dev_env_utils.load_dev_env_config_or_raise()

    config_path.write_text('{"auth_mode": "api_key", "api_root": "https://soar.test"}', encoding="utf-8")
    assert dev_env_utils.load_dev_env_config_or_raise()["auth_mode"] == "api_key"

    def _exit(_mode: str, _config: object) -> object:
        raise typer.Exit(1)

    monkeypatch.setattr(dev_env_utils, "_build_client", _exit)
    with pytest.raises(AuthFailedError, match="'user_pass' backend client"):
        dev_env_utils.get_backend_api_or_raise({})


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Test", "TEST"),
        ("Opened", "OPENED"),
        ("Close", "CLOSE"),
        ("CreationPending", "CREATION_PENDING"),
        ("PriorityMedium", "PRIORITY_MEDIUM"),
        ("PRIORITY_MEDIUM", "PRIORITY_MEDIUM"),
        ("open", "OPEN"),
        ("", ""),
        (None, ""),
    ],
)
def test_normalize_enum_name_handles_legacy_pascal_case_and_chronicle_names(raw: object, expected: str) -> None:
    assert models.normalize_enum_name(raw) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (0, "FAULTED"),
        (12, "PENDING_ACTION_TIMEOUT_AND_SKIPPED"),
        ("5", "STARTED"),
        ("completed", "COMPLETED"),
        (13, "PENDING_RETRY"),
        (14, "UNKNOWN(14)"),
        (-1, "UNKNOWN(-1)"),
        (True, "UNKNOWN(True)"),
        (None, "UNKNOWN(None)"),
        ("pending_retry", "PENDING_RETRY"),
        ("NOT_A_STATUS", "UNKNOWN(NOT_A_STATUS)"),
    ],
)
def test_normalize_action_status_maps_names_ints_and_unknowns(raw: object, expected: str) -> None:
    assert models.normalize_action_status(raw) == expected


def test_parse_result_json_and_case_id_helpers() -> None:
    assert models.parse_result_json(None) == (None, None)
    assert models.parse_result_json("  ") == (None, None)
    assert models.parse_result_json('{"a": 1}') == ({"a": 1}, None)
    assert models.parse_result_json([1]) == ([1], None)
    assert models.parse_result_json("{bad") == (None, "{bad")

    assert models.parse_case_id({"id": 7}) == 7
    assert models.parse_case_id({"id": True, "name": "projects/p/cases/8"}) == 8
    assert models.parse_case_id({"id": "abc", "name": "projects/p/cases/9"}) == 9
    assert models.parse_case_id({"name": "projects/p/cases/104"}) == 104
    assert models.parse_case_id({"name": "projects/p/cases/x"}, fallback=3) == 3
    with pytest.raises(CaseNotFoundError):
        models.parse_case_id({"name": "projects/p/cases/x"})

    assert models.execution_http_timeout(30) == (models.CONNECT_TIMEOUT, models.EXECUTE_TIMEOUT)
    assert models.execution_http_timeout(290) == (30, 290 + models.EXECUTION_HTTP_MARGIN_SECONDS)
    assert models.execution_http_timeout(1200) == (30, 1260)
    assert models.has_ide_execution_failure_sentinel(None, None) is False


def test_param_type_translation_tables_cover_every_backend_spelling() -> None:
    assert param_types.to_gcp_param_type("ddl") == "LIST"
    assert param_types.to_gcp_param_type("CODE") == "CODE"
    assert param_types.from_gcp_param_type("LIST") == "DDL"
    assert param_types.from_gcp_param_type("MULTIPLE_CHOICE_PARAMETER") == "MULTI_CHOICE_PARAMETER"
    assert param_types.from_gcp_param_type("INTEGER") == "STRING"
    assert param_types.from_gcp_param_type(15) == "DDL"
    assert param_types.from_gcp_param_type(99) == "STRING"
    assert param_types.from_gcp_param_type("NOT_A_TYPE") == "STRING"
    assert param_types.from_gcp_param_type(None) == "STRING"

    assert param_types.from_legacy_param_type("CloseCase_RootCause_Repository") == "CLOSE_ROOT_CAUSE"
    assert param_types.from_legacy_param_type("Priorities_Repository") == "CASE_PRIORITIES"
    assert param_types.from_legacy_param_type("MultiValues") == "MULTI_VALUES"
    assert param_types.from_legacy_param_type("21") == "MULTI_CHOICE_PARAMETER"
    assert param_types.from_legacy_param_type("LIST") == "DDL"
    assert param_types.from_legacy_param_type(True) == "STRING"

    assert param_types.to_legacy_ide_param_type("PLAYBOOK_NAME") == 14
    assert param_types.to_legacy_ide_param_type("MULTI_VALUES") == param_types.LEGACY_IDE_STRING_PARAM_TYPE
    assert param_types.to_legacy_ide_param_type("boolean") == 0


def test_staging_lookup_and_action_mapping_defaults() -> None:
    integrations: list[models.InstalledIntegrationInfo] = [
        models.InstalledIntegrationInfo("VirusTotal", "VirusTotal"),
        models.InstalledIntegrationInfo(
            "VirusTotal__g", "VirusTotal", is_staging=True, production_identifier="VirusTotal"
        ),
    ]
    assert models.find_staging_identifier("VIRUSTOTAL", integrations) == "VirusTotal__g"

    payload: models.ActionPayload = models.action_payload_from_json(
        {"displayName": "Ping", "timeoutSeconds": "0", "parameters": [{"displayName": "A"}, "junk"]},
        param_type_parser=param_types.from_gcp_param_type,
    )
    assert payload.timeout_seconds == models.DEFAULT_ACTION_TIMEOUT_SECONDS
    assert payload.script_result_name == models.DEFAULT_SCRIPT_RESULT_NAME
    assert payload.parameters == (models.RemoteActionParamDef("A", "STRING", mandatory=False),)
    assert models.action_summary_from_json({"name": "projects/p/actions/9"}).identifier == "9"
    assert isinstance(ActionNotFoundError("x"), DevEnvError)

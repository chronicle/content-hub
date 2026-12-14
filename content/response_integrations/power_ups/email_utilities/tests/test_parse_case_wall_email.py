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

"""Tests for parameter handling in the Parse Case Wall Email action."""

from __future__ import annotations

import io
from typing import Any
from unittest.mock import MagicMock

import pytest
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED

from ..actions import ParseCaseWallEmail


@pytest.mark.parametrize(
    ("parameters", "expected"),
    [
        ({}, True),
        ({"Fang Entities": None}, True),
        ({"Fang Entities": ""}, True),
        ({"Fang Entities": "true"}, True),
        ({"Fang Entities": "TRUE"}, True),
        ({"Fang Entities": True}, True),
        ({"Fang Entities": "false"}, False),
        ({"Fang Entities": "False"}, False),
        ({"Fang Entities": False}, False),
    ],
)
def test_get_bool_param_defaults_and_parsing(
    parameters: dict[str, Any],
    expected: bool,
) -> None:
    """Test _get_bool_param handles missing, empty, string, and bool values safely."""
    assert ParseCaseWallEmail._get_bool_param(parameters, "Fang Entities") is expected


def test_parse_case_wall_email_omitted_optional_params_defaults_to_true(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Test main completes without KeyError when optional boolean params are omitted."""
    siemplify = MagicMock()
    siemplify.parameters = {}
    siemplify.case_id = "1"
    siemplify.alert_id = "alert-1"
    siemplify.execution_scope = ParseCaseWallEmail.ExecutionScope.Alert
    siemplify.get_attachment.return_value = io.BytesIO(b"From: a@example.com\r\n\r\nbody")

    attachment_meta = {
        "evidenceId": "att-1",
        "evidenceName": "sample",
        "fileType": ".eml",
        "description": "Original email attachment",
    }
    attach_mgr = MagicMock()
    attach_mgr.get_attachments_for_target_alerts.return_value = [attachment_meta]
    attach_mgr.add_attachment.return_value = "saved-att-1"

    parsed_email: dict[str, Any] = {
        "attached_emails": [{"level": 0, "header": {}, "body": []}],
        "attachments": [{"filename": "nested.eml", "raw": "YmFzZTY0"}],
    }
    email_mgr = MagicMock()
    email_mgr.parse_email.return_value = parsed_email
    email_mgr.get_alert_entity_identifiers.return_value = []
    email_mgr.get_alert_entities.return_value = []

    monkeypatch.setattr(ParseCaseWallEmail, "SiemplifyAction", MagicMock(return_value=siemplify))
    monkeypatch.setattr(ParseCaseWallEmail, "AttachmentsManager", MagicMock(return_value=attach_mgr))
    monkeypatch.setattr(ParseCaseWallEmail, "EmailManager", MagicMock(return_value=email_mgr))

    ParseCaseWallEmail.main()

    email_mgr.create_entities.assert_called_once_with(
        True,
        "All",
        None,
        parsed_email["attached_emails"][0],
        True,
    )
    attach_mgr.add_attachment.assert_called_once_with(
        "nested.eml",
        "YmFzZTY0",
        "1",
        "alert-1",
    )
    siemplify.end.assert_called_once_with(
        "Parsed message file.",
        True,
        EXECUTION_STATE_COMPLETED,
    )

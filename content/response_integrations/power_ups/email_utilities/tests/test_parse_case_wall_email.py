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

import dataclasses
import io
from typing import TYPE_CHECKING
from unittest.mock import MagicMock

import pytest
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED

from ..actions import ParseCaseWallEmail

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


@dataclasses.dataclass(slots=True)
class ParseCaseWallMocks:
    """Bundled mocks for running Parse Case Wall Email without external I/O."""

    siemplify: MagicMock
    attach_mgr: MagicMock
    email_mgr: MagicMock
    parsed_email: SingleJson


@pytest.fixture
def action_mocks(monkeypatch: pytest.MonkeyPatch) -> ParseCaseWallMocks:
    """Sets up mocked Siemplify, AttachmentsManager, and EmailManager objects."""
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

    parsed_email: SingleJson = {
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

    return ParseCaseWallMocks(
        siemplify=siemplify,
        attach_mgr=attach_mgr,
        email_mgr=email_mgr,
        parsed_email=parsed_email,
    )


def test_parse_case_wall_email_omitted_optional_params_defaults_to_true(action_mocks: ParseCaseWallMocks) -> None:
    """Test main completes without KeyError when optional boolean params are omitted."""
    ParseCaseWallEmail.main()

    action_mocks.email_mgr.create_entities.assert_called_once_with(
        True,
        "All",
        None,
        action_mocks.parsed_email["attached_emails"][0],
        True,
    )
    action_mocks.attach_mgr.add_attachment.assert_called_once_with(
        "nested.eml",
        "YmFzZTY0",
        "1",
        "alert-1",
    )
    action_mocks.siemplify.end.assert_called_once_with(
        "Parsed message file.",
        True,
        EXECUTION_STATE_COMPLETED,
    )


@pytest.mark.parametrize(
    ("parameters", "expected_fang"),
    [
        ({}, True),
        ({"Fang Entities": None}, True),
        ({"Fang Entities": ""}, True),
        ({"Fang Entities": "true"}, True),
        ({"Fang Entities": "TRUE"}, True),
        ({"Fang Entities": True}, True),
        ({"Fang Entities": "false"}, False),
        ({"Fang Entities": "False"}, False),
    ],
)
def test_parse_case_wall_email_boolean_param_parsing(
    action_mocks: ParseCaseWallMocks,
    parameters: SingleJson,
    expected_fang: bool,
) -> None:
    """Test main parses optional boolean params consistently via TIPCommon extraction."""
    action_mocks.siemplify.parameters = dict(parameters)

    ParseCaseWallEmail.main()

    action_mocks.email_mgr.create_entities.assert_called_once_with(
        True,
        "All",
        None,
        action_mocks.parsed_email["attached_emails"][0],
        expected_fang,
    )

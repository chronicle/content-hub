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
import types
from typing import TYPE_CHECKING
from unittest.mock import MagicMock, patch

import pytest
from TIPCommon.base.job.job_case import JobCase

from microsoft365_defender.core import constants
from microsoft365_defender.core.Microsoft365DefenderExceptions import (
    Microsoft365DefenderException,
    NotFoundItemException,
)
from microsoft365_defender.core.Microsoft365DefenderManager import Microsoft365DefenderManager
from microsoft365_defender.core.UtilsManager import (
    get_alert_id_from_display_id,
    get_m365_alert_id_from_soar_alert,
)
from microsoft365_defender.jobs.SyncAlerts import SyncAlerts

if TYPE_CHECKING:
    from pytest_mock import MockerFixture

CUSTOM_DETECTION_ALERT_ID = "ead740e759-a5cf-436b-bb58-30598e150419_aml"
DOCUMENTED_ALERT_ID = "da637551227677560813_-961444813"
CONNECTOR_ALERT_HASH = "62660e86d980dcdca477fca4353b9a4b"
DEFENDER_INCIDENT_ID = "56549"
DISPLAY_ID_KEY = "DisplayId"


def test_get_alerts_by_ids_handles_404_gracefully():
    """Test that get_alerts_by_ids skips 404 alerts without raising an exception."""
    manager = MagicMock(spec=Microsoft365DefenderManager)
    manager.siemplify = MagicMock()
    manager.not_found_alert_ids = set()
    manager.get_alerts_by_ids = (
        Microsoft365DefenderManager.get_alerts_by_ids.__get__(manager)
    )

    def mock_get_alert(alert_id):
        if alert_id == "404_alert_id":
            raise NotFoundItemException(
                "Alert '404_alert_id' wasn't found in Microsoft 365 Defender."
            )
        alert = MagicMock()
        alert.alert_id = alert_id
        return alert

    manager.get_alert = mock_get_alert

    alert_ids = ["valid_alert_1", "404_alert_id", "valid_alert_2"]
    results = manager.get_alerts_by_ids(alert_ids)
    assert len(results) == 2
    assert [a.alert_id for a in results] == ["valid_alert_1", "valid_alert_2"]


def test_remove_synced_data_purges_404_alerts_from_state():
    """Test that remove_synced_data_from_db removes confirmed 404 alerts from state."""
    job = MagicMock(spec=SyncAlerts)
    job.soar_job = MagicMock()
    job.logger = MagicMock()
    job.manager = MagicMock()
    job.manager.not_found_alert_ids = {"invalid_alert_id"}
    job.processed_items = {"case_19": ["invalid_alert_id"]}
    job._remove_synced_entries = SyncAlerts._remove_synced_entries.__get__(job)
    job.remove_synced_data_from_db = (
        SyncAlerts.remove_synced_data_from_db.__get__(job)
    )

    job_case = MagicMock()
    job_case.case_detail.id_ = "case_19"
    mock_alert = MagicMock()
    mock_alert.alert_group_identifier = "invalid_alert_id"
    mock_alert.incident = MagicMock()
    mock_alert.incident.alert_id = "invalid_alert_id"
    job_case.case_detail.alerts = [mock_alert]

    product_details = []

    target_func = (
        "microsoft365_defender.jobs.SyncAlerts"
        ".get_m365_alert_id_from_soar_alert"
    )
    with patch(target_func, return_value="invalid_alert_id"):
        job.remove_synced_data_from_db(job_case, product_details)

    assert "case_19" not in job.processed_items


def test_remove_synced_data_retains_transient_fetch_failures():
    """Test that remove_synced_data_from_db retains alerts in state if missing
    due to transient fetch error.
    """
    job = MagicMock(spec=SyncAlerts)
    job.soar_job = MagicMock()
    job.logger = MagicMock()
    job.manager = MagicMock()
    job.manager.not_found_alert_ids = set()
    job.processed_items = {"case_19": ["glitched_alert_id"]}
    job._remove_synced_entries = SyncAlerts._remove_synced_entries.__get__(job)
    job.remove_synced_data_from_db = (
        SyncAlerts.remove_synced_data_from_db.__get__(job)
    )

    job_case = MagicMock()
    job_case.case_detail.id_ = "case_19"
    mock_alert = MagicMock()
    mock_alert.alert_group_identifier = "glitched_alert_id"
    mock_alert.incident = MagicMock()
    mock_alert.incident.alert_id = "glitched_alert_id"
    job_case.case_detail.alerts = [mock_alert]

    product_details = []

    target_func = (
        "microsoft365_defender.jobs.SyncAlerts"
        ".get_m365_alert_id_from_soar_alert"
    )
    with patch(target_func, return_value="glitched_alert_id"):
        job.remove_synced_data_from_db(job_case, product_details)

    assert "case_19" in job.processed_items
    assert "glitched_alert_id" in job.processed_items["case_19"]


def test_sync_case_status_to_product_handles_404():
    """Test that _sync_case_status_to_product catches NotFoundItemException."""
    job = MagicMock(spec=SyncAlerts)
    job.soar_job = MagicMock()
    job.logger = MagicMock()
    job.manager = MagicMock()
    job.manager.update_alert.side_effect = NotFoundItemException("Alert not found")
    job._remove_synced_entries = MagicMock()
    job._get_m365_closure_details = MagicMock(
        return_value=("truePositive", "maliciousUserActivity", False)
    )
    job.get_secops_closure_comment = MagicMock(return_value="Case closed")
    job._sync_case_status_to_product = (
        SyncAlerts._sync_case_status_to_product.__get__(job)
    )

    job_case = MagicMock()
    job_case.case_detail.id_ = "case_19"

    res = MagicMock()
    req = {
        "is_case_closed": False,
        "reason": "Malicious",
        "meta": MagicMock(incident_number="404_alert_id"),
    }
    res.incidents_to_close_in_product = [req]

    job._sync_case_status_to_product(res, job_case)
    job.logger.warn.assert_called_once()
    job._remove_synced_entries.assert_called_once_with(
        synced_list=[("case_19", "404_alert_id")]
    )


def test_push_comment_to_alert_handles_404():
    """Test that _push_comment_to_alert catches NotFoundItemException for 404 alert."""
    job = MagicMock(spec=SyncAlerts)
    job.logger = MagicMock()
    job.manager = MagicMock()
    job.manager.add_comment_to_alert.side_effect = NotFoundItemException(
        "Alert not found"
    )
    job._push_comment_to_alert = SyncAlerts._push_comment_to_alert.__get__(job)

    alert = MagicMock()
    alert.incident.alert_id = "404_alert_id"

    job._push_comment_to_alert(alert, "Test comment")
    job.logger.warn.assert_called_once()


def test_get_m365_alert_id_from_soar_alert_fallback_to_context_property():
    """Test get_m365_alert_id_from_soar_alert falls back to context property
    when DisplayId is missing or ticket_id is non-numeric.
    """
    soar_job = MagicMock()
    soar_job.get_context_property.return_value = "m365_context_alert_123"

    # Case 1: valid_ticket_id is True (numeric), but DisplayId is missing
    # in additional_properties
    alert_1 = MagicMock()
    alert_1.ticket_id = "12345"
    alert_1.additional_properties = json.dumps({})
    alert_1.alert_group_identifier = "group_1"

    alert_id_1 = get_m365_alert_id_from_soar_alert(soar_job, alert_1)
    assert alert_id_1 == "m365_context_alert_123"

    # Case 2: valid_ticket_id is False (non-numeric UUID), falls back
    # to context property
    alert_2 = MagicMock()
    alert_2.ticket_id = "c3a0d3d5-a90a-4095-a1f3-878568453594"
    alert_2.alert_group_identifier = "group_2"

    alert_id_2 = get_m365_alert_id_from_soar_alert(soar_job, alert_2)
    assert alert_id_2 == "m365_context_alert_123"


@pytest.mark.parametrize(
    ("display_id", "expected_alert_id"),
    [
        (CUSTOM_DETECTION_ALERT_ID, CUSTOM_DETECTION_ALERT_ID),
        (
            f"{CUSTOM_DETECTION_ALERT_ID}_{CONNECTOR_ALERT_HASH}",
            CUSTOM_DETECTION_ALERT_ID,
        ),
        (
            f"{CUSTOM_DETECTION_ALERT_ID}_{CONNECTOR_ALERT_HASH}".upper(),
            CUSTOM_DETECTION_ALERT_ID.upper(),
        ),
        (DOCUMENTED_ALERT_ID, DOCUMENTED_ALERT_ID),
        (f"{DOCUMENTED_ALERT_ID}_{CONNECTOR_ALERT_HASH}", DOCUMENTED_ALERT_ID),
    ],
)
def test_get_alert_id_from_display_id_removes_only_connector_hash(display_id: str, expected_alert_id: str) -> None:
    """Test that underscores belonging to the Defender alert ID are preserved."""
    assert get_alert_id_from_display_id(display_id) == expected_alert_id


def test_get_m365_alert_id_from_soar_alert_with_untracked_display_id(mocker: MockerFixture) -> None:
    """Test that a DisplayId without the connector hash resolves to the full ID.

    This is the DisplayId format created when "Disable Alert Tracking" is enabled.
    """
    soar_job = mocker.Mock()
    alert = mocker.Mock(
        ticket_id=DEFENDER_INCIDENT_ID,
        additional_properties=json.dumps({DISPLAY_ID_KEY: CUSTOM_DETECTION_ALERT_ID}),
    )

    alert_id = get_m365_alert_id_from_soar_alert(soar_job, alert)

    assert alert_id == CUSTOM_DETECTION_ALERT_ID
    soar_job.get_context_property.assert_not_called()


def test_parse_sync_directions_default():
    """Test parsing default sync directions."""
    with patch("TIPCommon.base.job.base_job.create_soar_job"):
        job = SyncAlerts()
        job._params = MagicMock()
        job._params.sync_direction = ""
        job._logger = MagicMock()

        directions = job._parse_sync_directions()
        assert directions == {
            "Status": "Bidirectional",
            "Comments": "Bidirectional",
        }


def test_parse_sync_directions_custom():
    """Test parsing custom sync directions."""
    with patch("TIPCommon.base.job.base_job.create_soar_job"):
        job = SyncAlerts()
        job._params = MagicMock()
        job._params.sync_direction = json.dumps(
            {"Status": "toXDR", "Comments": "toSecOps"}
        )
        job._logger = MagicMock()

        directions = job._parse_sync_directions()
        assert directions == {
            "Status": "toXDR",
            "Comments": "toSecOps",
        }


def test_parse_sync_directions_empty_value_returns_none():
    """Test that present key with empty string "" or "none" returns "None"."""
    with patch("TIPCommon.base.job.base_job.create_soar_job"):
        job = SyncAlerts()
        job._params = MagicMock()
        job._params.sync_direction = json.dumps(
            {"Status": "toXDR", "Comments": ""}
        )
        job._logger = MagicMock()

        directions = job._parse_sync_directions()
        assert directions == {
            "Status": "toXDR",
            "Comments": "None",
        }


def test_parse_sync_directions_omitted_key_defaults_to_bidirectional():
    """Test that omitted key entirely defaults to "Bidirectional"."""
    with patch("TIPCommon.base.job.base_job.create_soar_job"):
        job = SyncAlerts()
        job._params = MagicMock()
        job._params.sync_direction = json.dumps(
            {"Status": "toXDR"}
        )
        job._logger = MagicMock()

        directions = job._parse_sync_directions()
        assert directions == {
            "Status": "toXDR",
            "Comments": "Bidirectional",
        }


def test_parse_sync_directions_invalid_value_logs_and_returns_raw_string():
    """Test invalid direction value logs message and returns raw string."""
    with patch("TIPCommon.base.job.base_job.create_soar_job"):
        job = SyncAlerts()
        job._params = MagicMock()
        job._params.sync_direction = json.dumps(
            {"Status": "InvalidDirection", "Comments": "toSecOps"}
        )
        job._logger = MagicMock()

        directions = job._parse_sync_directions()
        assert directions == {
            "Status": "InvalidDirection",
            "Comments": "toSecOps",
        }
        job.logger.info.assert_called_with(
            "Invalid direction value 'InvalidDirection' provided. "
            "Supported values are: 'Bidirectional', 'toXDR', "
            "'toSecOps', 'None'."
        )


def test_parse_sync_directions_invalid_json_format():
    """Test invalid JSON for Sync Direction logs warning and skips sync."""
    with patch("TIPCommon.base.job.base_job.create_soar_job"):
        job = SyncAlerts()
        job._params = MagicMock()
        job._params.sync_direction = '{  "Status": "tes'
        job._logger = MagicMock()

        directions = job._parse_sync_directions()
        assert directions == {
            "Status": "Invalid",
            "Comments": "Invalid",
        }
        assert job.logger.info.called


def test_parse_closed_reason_mapping_default():
    """Test parsing default closed reason mapping."""
    with patch("TIPCommon.base.job.base_job.create_soar_job"):
        job = SyncAlerts()
        job._params = MagicMock()
        job._params.closed_reason_mapping = ""
        job._logger = MagicMock()

        mapping = job._parse_closed_reason_mapping()
        assert "Malicious" in mapping
        assert "Fallback" in mapping
        assert mapping["Fallback"] == {
            "classification": "unknownFutureValue",
            "determination": "other",
        }


def test_parse_closed_reason_mapping_missing_fallback_raises_exception():
    """Test that missing Fallback key or malformed JSON raises exception."""
    with patch("TIPCommon.base.job.base_job.create_soar_job"):
        job = SyncAlerts()
        job._params = MagicMock()
        job._params.closed_reason_mapping = '{  "Status": "tes}'
        job._logger = MagicMock()

        with pytest.raises(Microsoft365DefenderException):
            job._parse_closed_reason_mapping()
        assert job.logger.info.called


def test_get_m365_closure_details_matching_and_unclassified():
    """Test closure details matching with curly braces, case, and fallback."""
    with patch("TIPCommon.base.job.base_job.create_soar_job"):
        job = SyncAlerts()
        job._params = MagicMock()
        job._params.closed_reason_mapping = json.dumps(
            {
                "{Malicious | Misconfigured system}": {
                    "classification": "truePositive",
                    "determination": "malware",
                },
                "{NotMalicious | legit action}": {
                    "classification": "informationalExpectedActivity",
                    "determination": "securityTesting",
                },
                "Malicious": {
                    "classification": "truePositive",
                    "determination": "maliciousUserActivity",
                },
                "Fallback": {
                    "classification": "unknownFutureValue",
                    "determination": "other",
                },
            }
        )
        job._logger = MagicMock()

        # Priority 1: Match key with curly braces stripped
        c1, d1, fb1 = job._get_m365_closure_details(
            "Malicious", "Misconfigured system"
        )
        assert c1 == "truePositive"
        assert d1 == "malware"
        assert fb1 is False

        # Case-insensitive match
        c2, d2, fb2 = job._get_m365_closure_details(
            "NotMalicious", "Legit action"
        )
        assert c2 == "informationalExpectedActivity"
        assert d2 == "securityTesting"
        assert fb2 is False

        # Priority 3: Match single Reason key
        c3, d3, fb3 = job._get_m365_closure_details("Malicious", "Other")
        assert c3 == "truePositive"
        assert d3 == "maliciousUserActivity"
        assert fb3 is False

        # Priority 4: Unmapped match -> Fallback
        c4, d4, fb4 = job._get_m365_closure_details(
            "UnknownReason", "UnknownRootCause"
        )
        assert c4 == "unknownFutureValue"
        assert d4 == "other"
        assert fb4 is True


def test_to_camel_case_with_commas_and_spaces():
    """Test camelCase conversion for comma-separated or spaced strings."""
    with patch("TIPCommon.base.job.base_job.create_soar_job"):
        job = SyncAlerts()
        r1 = job._to_camel_case("Malicious, user activity")
        assert r1 == "maliciousUserActivity"
        assert job._to_camel_case("True, Positive") == "truePositive"
        r2 = job._to_camel_case("Not Malicious, False Positive")
        assert r2 == "notMaliciousFalsePositive"
        assert job._to_camel_case("newMaliciousAttack") == "newMaliciousAttack"
        assert job._to_camel_case("new malicious attack") == "newMaliciousAttack"


def test_get_m365_closure_details_empty_classification_uses_fallback():
    """Test empty classification logs and uses Fallback mapping."""
    with patch("TIPCommon.base.job.base_job.create_soar_job"):
        job = SyncAlerts()
        job._params = MagicMock()
        job._params.closed_reason_mapping = json.dumps(
            {
                "Malicious | Other": {
                    "classification": "",
                    "determination": None,
                },
                "Fallback": {
                    "classification": "TruePositive",
                    "determination": "maliciousUserActivity",
                },
            }
        )
        job._logger = MagicMock()

        c, d, fb = job._get_m365_closure_details("Malicious", "Other")
        assert c == "truePositive"
        assert d == "maliciousUserActivity"
        assert fb is True
        job.logger.info.assert_called_with(
            "No closure mapping entry found for 'Malicious | Other'. Using Fallback mapping."
        )


def test_get_m365_closure_details_unclassified_or_unknown_values_use_fallback():
    """Test classification or determination with unknown/unclassified values use Fallback."""
    with patch("TIPCommon.base.job.base_job.create_soar_job"):
        job = SyncAlerts()
        job._params = MagicMock()
        job._params.closed_reason_mapping = json.dumps(
            {
                "inconclusive| no clear conclusion": {
                    "classification": "Unclassified",
                    "determination": "other",
                },
                "notMalicious|unknown": {
                    "classification": None,
                    "determination": "",
                },
                "Malicious|unknown": {
                    "classification": "none",
                    "determination": None,
                },
                "Fallback": {
                    "classification": "unclassified",
                    "determination": "other",
                },
            }
        )
        job._logger = MagicMock()

        # Unclassified classification -> Uses Fallback
        c1, d1, fb1 = job._get_m365_closure_details("Inconclusive", "No clear conclusion")
        assert c1 == "unknownFutureValue"
        assert d1 == "other"
        assert fb1 is True

        # None / empty -> Uses Fallback
        c2, d2, fb2 = job._get_m365_closure_details("NotMalicious", "Unknown")
        assert c2 == "unknownFutureValue"
        assert d2 == "other"
        assert fb2 is True

        # "none" -> Uses Fallback
        c3, d3, fb3 = job._get_m365_closure_details("Malicious", "Unknown")
        assert c3 == "unknownFutureValue"
        assert d3 == "other"
        assert fb3 is True


def test_get_m365_closure_details_invalid_reason_or_root_cause_uses_fallback():
    """Test reason or root cause containing none, null, empty string goes to Fallback when unmapped."""
    with patch("TIPCommon.base.job.base_job.create_soar_job"):
        job = SyncAlerts()
        job._params = MagicMock()
        job._params.closed_reason_mapping = json.dumps(
            {
                "Malicious": {
                    "classification": "truePositive",
                    "determination": "malware",
                },
                "Fallback": {
                    "classification": "unclassified",
                    "determination": "other",
                },
            }
        )
        job._logger = MagicMock()

        # Invalid reason ("none") and no single reason mapping -> Fallback
        c1, d1, fb1 = job._get_m365_closure_details("none", "none")
        assert c1 == "unknownFutureValue"
        assert d1 == "other"
        assert fb1 is True
        job.logger.info.assert_called_with(
            "No closure mapping entry found for 'none | none'. Using Fallback mapping."
        )

        # Valid reason ("Malicious") with invalid root cause ("none") -> Fallback to single reason "Malicious"
        c2, d2, fb2 = job._get_m365_closure_details("Malicious", "none")
        assert c2 == "truePositive"
        assert d2 == "malware"
        assert fb2 is False

        # Invalid reason ("null") with no mapping -> Fallback
        c3, d3, fb3 = job._get_m365_closure_details("null", "")
        assert c3 == "unknownFutureValue"
        assert d3 == "other"
        assert fb3 is True


def test_sync_case_status_to_product_retries_with_fallback_on_api_error():
    """Test status sync retries with Fallback mapping on API error."""
    job = MagicMock(spec=SyncAlerts)
    job.soar_job = MagicMock()
    job.logger = MagicMock()
    job.manager = MagicMock()

    # Primary call fails, fallback call succeeds
    job.manager.update_alert.side_effect = [
        Exception("Invalid classification parameter"),
        None,
    ]
    job._remove_synced_entries = MagicMock()
    job._get_m365_closure_details = MagicMock(
        return_value=("TruePositive", "maliciousUserActivity", False)
    )
    job._get_m365_fallback_closure_details = MagicMock(
        return_value=("unknown", None)
    )
    job.get_secops_closure_comment = MagicMock(return_value="Case closed")
    job._sync_case_status_to_product = (
        SyncAlerts._sync_case_status_to_product.__get__(job)
    )

    job_case = MagicMock()
    job_case.case_detail.id_ = "case_100"

    res = MagicMock()
    req = {
        "is_case_closed": False,
        "reason": "Malicious",
        "root_cause": "Other",
        "meta": MagicMock(incident_number="alert_100"),
    }
    res.incidents_to_close_in_product = [req]

    job._sync_case_status_to_product(res, job_case)

    # Verify update_alert called twice: first with primary mapping, second with Fallback
    assert job.manager.update_alert.call_count == 2
    job.manager.update_alert.assert_any_call(
        "alert_100", "resolved", "TruePositive", "maliciousUserActivity"
    )
    job.manager.update_alert.assert_any_call(
        "alert_100", "resolved", "unknown", None
    )
    job.logger.warn.assert_called_once()


def test_get_secops_closure_comment_preserves_multiline_comments() -> None:
    """Test get_secops_closure_comment preserves multi-paragraph closure comments via TIPCommon."""
    job = MagicMock(spec=SyncAlerts)
    job.soar_job = MagicMock()
    job.get_secops_closure_comment = types.MethodType(
        SyncAlerts.get_secops_closure_comment, job
    )

    job_case = MagicMock()
    job_case.case_detail.id_ = "202"

    multi_line_text = "M365 Paragraph 1.\n\nM365 Paragraph 2.\nLine 3."
    mock_response = MagicMock()
    mock_response.json.return_value = {
        "caseWallRecords": [
            {"activityDataJson": json.dumps({"comment": multi_line_text})}
        ]
    }

    mock_client = MagicMock()
    mock_client.get_case_close_comment.return_value = mock_response

    with (
        patch(
            "TIPCommon.rest.soar_api.get_soar_client",
            return_value=mock_client,
        ),
        patch("TIPCommon.rest.soar_api.validate_response"),
    ):
        result = job.get_secops_closure_comment(
            job_case, {"is_case_closed": True}
        )
        assert result == multi_line_text


def _build_comment_sync_job() -> SyncAlerts:
    """Create a SyncAlerts instance with comment-sync helpers ready for unit tests."""
    job = SyncAlerts.__new__(SyncAlerts)
    job._logger = MagicMock()
    job.manager = MagicMock()
    job._soar_job = MagicMock()
    job.last_run_time = 0
    return job


def _build_job_case_with_comments(case_comments: list[object] | None, case_id: str = "11487") -> MagicMock:
    """Create a mock JobCase reusing TIPCommon's comment validation and hashing."""
    job_case = MagicMock()
    job_case.case_detail.id_ = case_id
    job_case.case_comments = case_comments
    job_case._is_valid_secops_comment = types.MethodType(JobCase._is_valid_secops_comment, job_case)
    job_case._generate_string_hash = types.MethodType(JobCase._generate_string_hash, job_case)
    return job_case


def test_get_case_comments_to_sync_skips_none_empty_and_invalid_entries() -> None:
    """Skip null, empty, whitespace, missing-key, and product-prefixed case comments without crashing."""
    job = _build_comment_sync_job()
    job_case = _build_job_case_with_comments(
        [
            {"comment": None},
            {"comment": ""},
            {"comment": "   \n\t  "},
            {},
            None,
            {"comment": f"{constants.M365_COMMENT_PREFIX}alert-1: synced from Defender"},
            {"comment": "Valid analyst note"},
        ]
    )

    result = job._get_case_comments_to_sync(
        job_case,
        constants.SECOPS_COMMENT_PREFIX,
        constants.M365_COMMENT_PREFIX,
        set(),
    )

    assert result == [f"{constants.SECOPS_COMMENT_PREFIX}11487: Valid analyst note"]


def test_get_case_comments_to_sync_handles_none_comments_list() -> None:
    """Return an empty list when case_comments is None."""
    job = _build_comment_sync_job()
    job_case = _build_job_case_with_comments(None)

    result = job._get_case_comments_to_sync(
        job_case,
        constants.SECOPS_COMMENT_PREFIX,
        constants.M365_COMMENT_PREFIX,
        set(),
    )

    assert result == []


def test_chunk_comments_splits_oversized_comment_without_empty_block() -> None:
    """Split a single oversized comment into non-empty chunks within MAX_CHARS."""
    job = _build_comment_sync_job()
    oversized = "a" * (constants.MAX_CHARS * 2 + 25)

    blocks = job._chunk_comments([oversized])

    assert len(blocks) == 3
    assert all(blocks)
    assert all(len(block) <= constants.MAX_CHARS for block in blocks)
    assert "".join(blocks) == oversized


def test_chunk_comments_preserves_secops_prefix_and_avoids_echo_loop() -> None:
    """Keep the SecOps header on every split chunk so Defender comments are not echoed back."""
    job = _build_comment_sync_job()
    prefix = f"{constants.SECOPS_COMMENT_PREFIX}11487: "
    body = "x" * (constants.MAX_CHARS * 2)

    blocks = job._chunk_comments([f"{prefix}{body}"])

    assert len(blocks) == 3
    assert all(len(block) <= constants.MAX_CHARS for block in blocks)
    assert all(block.startswith(prefix) for block in blocks)
    assert "".join(block.removeprefix(prefix) for block in blocks) == body

    alert = MagicMock()
    alert.alert_id = "sn-alert-1"
    alert.raw_data = {
        "comments": [{"comment": block, "createdDateTime": "2026-12-16T08:00:00Z"} for block in blocks]
    }
    assert job._get_new_m365_comments(alert) == []


def test_chunk_comments_falls_back_to_base_prefix_when_separator_exceeds_limit() -> None:
    """Fall back to SECOPS_COMMENT_PREFIX when the first ': ' appears at or past MAX_CHARS."""
    job = _build_comment_sync_job()
    body = "y" * constants.MAX_CHARS + ": trailing"
    comment = f"{constants.SECOPS_COMMENT_PREFIX}{body}"

    blocks = job._chunk_comments([comment])

    assert len(blocks) == 2
    assert all(len(block) <= constants.MAX_CHARS for block in blocks)
    assert all(block.startswith(constants.SECOPS_COMMENT_PREFIX) for block in blocks)
    assert "".join(block.removeprefix(constants.SECOPS_COMMENT_PREFIX) for block in blocks) == body


def test_chunk_comments_handles_mixed_short_oversized_and_empty_comments() -> None:
    """Flush buffered short comments before oversized parts and skip empty entries."""
    job = _build_comment_sync_job()
    oversized = "b" * (constants.MAX_CHARS + 50)

    blocks = job._chunk_comments(["", "first", oversized, "last"])

    assert blocks[0] == "first"
    assert blocks[1] == "b" * constants.MAX_CHARS
    assert blocks[2] == f"{'b' * 50}\nlast"
    assert all(0 < len(block) <= constants.MAX_CHARS for block in blocks)


def test_chunk_comments_empty_and_exact_boundary() -> None:
    """Return no blocks for empty input and a single block for exact MAX_CHARS length."""
    job = _build_comment_sync_job()
    exact = "c" * constants.MAX_CHARS

    assert job._chunk_comments([]) == []
    assert job._chunk_comments([""]) == []
    assert job._chunk_comments([exact]) == [exact]


def _build_closure_sync_inputs(
    *,
    is_case_closed: bool,
    closure_comment: str,
    case_id: str = "3",
    alert_id: str = "sn-alert-3",
) -> tuple[SyncAlerts, MagicMock, MagicMock]:
    """Create a SyncAlerts instance and closure payload inputs for status-sync tests."""
    job = _build_comment_sync_job()
    job._params = MagicMock()
    job._params.closed_reason_mapping = constants.DEFAULT_CLOSED_REASON_MAPPING_JSON
    job.soar_job.get_case_closure_details.return_value = [{"reason": constants.REASON_NOT_MALICIOUS, "root_cause": ""}]
    job.get_secops_closure_comment = MagicMock(return_value=closure_comment)
    job._remove_synced_entries = MagicMock()

    job_case = MagicMock()
    job_case.case_detail.id_ = case_id
    res = MagicMock()
    res.incidents_to_close_in_product = [
        {
            "is_case_closed": is_case_closed,
            "reason": constants.REASON_NOT_MALICIOUS,
            "root_cause": "",
            "meta": MagicMock(incident_number=alert_id),
        }
    ]
    return job, job_case, res


@pytest.mark.parametrize("is_case_closed", [True, False])
def test_sync_case_status_to_product_splits_oversized_closure_comment(is_case_closed: bool) -> None:
    """Split oversized case and alert closure comments within MAX_CHARS while preserving the prefix."""
    case_id = "3"
    alert_id = "sn-alert-3"
    prefix = f"{constants.SECOPS_COMMENT_PREFIX}{case_id}: "
    closure_body = "z" * (constants.MAX_CHARS + 600)
    job, job_case, res = _build_closure_sync_inputs(
        is_case_closed=is_case_closed,
        closure_comment=closure_body,
        case_id=case_id,
        alert_id=alert_id,
    )

    job._sync_case_status_to_product(res, job_case)

    job.manager.update_alert.assert_called_once_with(
        alert_id,
        constants.M365_STATUS_RESOLVED,
        constants.CLASSIFICATION_FALSE_POSITIVE,
        "notMalicious",
    )
    posted_chunks = [call.args[1] for call in job.manager.add_comment_to_alert.call_args_list]
    assert len(posted_chunks) == 2
    assert all(call.args[0] == alert_id for call in job.manager.add_comment_to_alert.call_args_list)
    assert all(len(chunk) <= constants.MAX_CHARS for chunk in posted_chunks)
    assert all(chunk.startswith(prefix) for chunk in posted_chunks)
    assert "".join(chunk.removeprefix(prefix) for chunk in posted_chunks) == closure_body
    job.logger.warn.assert_not_called()
    job.logger.error.assert_not_called()
    job._remove_synced_entries.assert_called_once_with(synced_list=[(case_id, alert_id)])

    alert = MagicMock()
    alert.alert_id = alert_id
    alert.raw_data = {
        "comments": [{"comment": chunk, "createdDateTime": "2026-12-18T08:00:00Z"} for chunk in posted_chunks]
    }
    assert job._get_new_m365_comments(alert) == []


def test_sync_case_status_to_product_does_not_fallback_when_comment_fails() -> None:
    """Keep mapped classification and do not retry update_alert when posting the closure comment fails."""
    job, job_case, res = _build_closure_sync_inputs(is_case_closed=True, closure_comment="Closing note")
    job.manager.add_comment_to_alert.side_effect = RuntimeError("400 Bad Request")

    job._sync_case_status_to_product(res, job_case)

    job.manager.update_alert.assert_called_once_with(
        "sn-alert-3",
        constants.M365_STATUS_RESOLVED,
        constants.CLASSIFICATION_FALSE_POSITIVE,
        "notMalicious",
    )
    job.manager.add_comment_to_alert.assert_called_once()
    job.logger.warn.assert_not_called()
    job.logger.error.assert_called_once()
    assert "closure comment" in job.logger.error.call_args.args[0]
    job._remove_synced_entries.assert_called_once_with(synced_list=[("3", "sn-alert-3")])


def test_sync_case_status_to_product_stops_closure_chunks_on_404() -> None:
    """Stop posting remaining closure comment chunks when Defender returns NotFoundItemException."""
    closure_body = "z" * (constants.MAX_CHARS + 600)
    job, job_case, res = _build_closure_sync_inputs(is_case_closed=True, closure_comment=closure_body)
    job.manager.add_comment_to_alert.side_effect = NotFoundItemException("Alert not found")

    job._sync_case_status_to_product(res, job_case)

    job.manager.update_alert.assert_called_once()
    job.manager.add_comment_to_alert.assert_called_once()
    job.logger.warn.assert_called_once()
    job.logger.error.assert_not_called()


def test_sync_case_status_to_product_splits_comment_after_fallback_update_succeeds() -> None:
    """Post split closure comment chunks once when primary update_alert fails and Fallback succeeds."""
    closure_body = "z" * (constants.MAX_CHARS + 600)
    job, job_case, res = _build_closure_sync_inputs(is_case_closed=True, closure_comment=closure_body)
    job.manager.update_alert.side_effect = [RuntimeError("Invalid classification"), None]

    job._sync_case_status_to_product(res, job_case)

    assert job.manager.update_alert.call_count == 2
    posted_chunks = [call.args[1] for call in job.manager.add_comment_to_alert.call_args_list]
    assert len(posted_chunks) == 2
    assert all(len(chunk) <= constants.MAX_CHARS for chunk in posted_chunks)
    job.logger.warn.assert_called_once()
    job.logger.error.assert_not_called()


def test_sync_case_status_to_product_skips_comment_when_fallback_update_fails() -> None:
    """Do not post closure comments when both primary and Fallback update_alert calls fail."""
    job, job_case, res = _build_closure_sync_inputs(is_case_closed=True, closure_comment="Closing note")
    job.manager.update_alert.side_effect = [RuntimeError("Primary failed"), RuntimeError("Fallback failed")]

    job._sync_case_status_to_product(res, job_case)

    assert job.manager.update_alert.call_count == 2
    job.manager.add_comment_to_alert.assert_not_called()
    job.logger.warn.assert_called_once()
    job.logger.error.assert_called_once()


def test_chunk_comments_splits_before_word_crossing_limit() -> None:
    """Split before a word that would cross MAX_CHARS instead of breaking it mid-word."""
    job = _build_comment_sync_job()
    prefix = f"{constants.SECOPS_COMMENT_PREFIX}11487: "
    body_limit = constants.MAX_CHARS - len(prefix)
    lead = "a" * (body_limit - 3)
    comment = f"{prefix}{lead} alert continues here"

    blocks = job._chunk_comments([comment])

    assert blocks == [f"{prefix}{lead}", f"{prefix}alert continues here"]
    assert all(len(block) <= constants.MAX_CHARS for block in blocks)

    alert = MagicMock()
    alert.alert_id = "sn-alert-1"
    alert.raw_data = {
        "comments": [{"comment": block, "createdDateTime": "2026-12-21T08:00:00Z"} for block in blocks]
    }
    assert job._get_new_m365_comments(alert) == []


def test_chunk_comments_preserves_all_words_across_multiple_chunks() -> None:
    """Keep every word intact across multi-chunk prose comments without leading/trailing whitespace."""
    job = _build_comment_sync_job()
    prefix = f"{constants.SECOPS_COMMENT_PREFIX}11487: "
    words = [f"alert{idx}" for idx in range(260)]
    comment = f"{prefix}{' '.join(words)}"

    blocks = job._chunk_comments([comment])

    assert len(blocks) >= 3
    assert all(len(block) <= constants.MAX_CHARS for block in blocks)
    assert all(block.startswith(prefix) for block in blocks)
    bodies = [block.removeprefix(prefix) for block in blocks]
    assert all(body == body.strip() for body in bodies)
    assert [word for body in bodies for word in body.split()] == words


def test_chunk_comments_handles_exact_word_and_newline_boundaries() -> None:
    """Preserve internal newlines and split cleanly when whitespace falls on or before MAX_CHARS."""
    job = _build_comment_sync_job()
    prefix = f"{constants.SECOPS_COMMENT_PREFIX}11487: "
    body_limit = constants.MAX_CHARS - len(prefix)

    exact_word_lead = "a" * body_limit
    exact_blocks = job._chunk_comments([f"{prefix}{exact_word_lead} next"])
    assert exact_blocks == [f"{prefix}{exact_word_lead}", f"{prefix}next"]

    multiline_lead = f"Paragraph 1.\n\n{'m' * (body_limit - 18)}"
    multiline_blocks = job._chunk_comments([f"{prefix}{multiline_lead}\nalert details"])
    assert multiline_blocks == [f"{prefix}{multiline_lead}", f"{prefix}alert details"]
    assert all(len(block) <= constants.MAX_CHARS for block in multiline_blocks)


def test_chunk_comments_handles_oversized_single_token_and_trailing_spaces() -> None:
    """Split before an oversized token, hard-split only that token, and omit trailing blank chunks."""
    job = _build_comment_sync_job()
    prefix = f"{constants.SECOPS_COMMENT_PREFIX}11487: "
    body_limit = constants.MAX_CHARS - len(prefix)

    long_token = "x" * (constants.MAX_CHARS + 50)
    token_blocks = job._chunk_comments([f"{prefix}See URL: {long_token} end"])
    assert token_blocks == [
        f"{prefix}See URL:",
        f"{prefix}{long_token[:body_limit]}",
        f"{prefix}{long_token[body_limit:]} end",
    ]
    assert all(len(block) <= constants.MAX_CHARS for block in token_blocks)

    trailing_space_blocks = job._chunk_comments([f"{prefix}{'w' * body_limit}   "])
    assert trailing_space_blocks == [f"{prefix}{'w' * body_limit}"]


@pytest.mark.parametrize("is_case_closed", [True, False])
def test_sync_case_status_to_product_splits_closure_comment_on_word_boundary(
    is_case_closed: bool,
) -> None:
    """Split oversized case and alert closure comments before a word that would cross MAX_CHARS."""
    case_id = "3"
    alert_id = "sn-alert-3"
    prefix = f"{constants.SECOPS_COMMENT_PREFIX}{case_id}: "
    body_limit = constants.MAX_CHARS - len(prefix)
    lead = "c" * (body_limit - 3)
    closure_body = f"{lead} alert closed in SecOps"
    job, job_case, res = _build_closure_sync_inputs(
        is_case_closed=is_case_closed,
        closure_comment=closure_body,
        case_id=case_id,
        alert_id=alert_id,
    )

    job._sync_case_status_to_product(res, job_case)

    posted_chunks = [call.args[1] for call in job.manager.add_comment_to_alert.call_args_list]
    assert posted_chunks == [f"{prefix}{lead}", f"{prefix}alert closed in SecOps"]
    assert all(len(chunk) <= constants.MAX_CHARS for chunk in posted_chunks)
    job.logger.error.assert_not_called()


def test_chunk_comments_skips_long_leading_and_whitespace_only_bodies() -> None:
    """Skip >= MAX_CHARS runs of whitespace instead of emitting blank-body chunks."""
    job = _build_comment_sync_job()
    prefix = f"{constants.SECOPS_COMMENT_PREFIX}11487: "
    long_spaces = " " * (constants.MAX_CHARS + 50)

    assert job._chunk_comments([f"{prefix}{long_spaces}closing note"]) == [f"{prefix}closing note"]
    assert job._chunk_comments([f"{prefix}{long_spaces}"]) == []
    assert job._chunk_comments([f"{prefix}first{long_spaces}second"]) == [f"{prefix}first\n{prefix}second"]

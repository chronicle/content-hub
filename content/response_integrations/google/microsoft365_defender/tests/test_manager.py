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

from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, call, patch

import pytest

from soar_sdk.SiemplifyUtils import unix_now

from microsoft365_defender.core.constants import (
    ALERTS_LIMIT_PER_REQUEST,
    CONNECTOR_REQUEST_INTERVAL_SECONDS,
    INCIDENTS_LIMIT_PER_REQUEST,
    INCIDENTS_MAX_DIRECT_PAGES,
    RATE_LIMIT_RETRY_BUFFER_SECONDS,
    RETRY_SLEEP,
)
from microsoft365_defender.core.datamodels import AlertWithEvidence
from microsoft365_defender.core.Microsoft365DefenderExceptions import (
    APIPermissionError,
    Microsoft365DefenderException,
    NotFoundItemException,
    TooManyRequestsError,
)
from microsoft365_defender.core.Microsoft365DefenderManager import (
    Microsoft365DefenderManager,
)
from microsoft365_defender.core.Microsoft365DefenderParser import (
    Microsoft365DefenderParser,
)
from microsoft365_defender.core.UtilsManager import (
    parse_retry_after_seconds,
    write_processed_incident_timestamps,
)

if TYPE_CHECKING:
    from pytest_mock import MockerFixture

CUSTOM_DETECTION_ALERT_ID = "ead740e759-a5cf-436b-bb58-30598e150419_aml"
CONNECTOR_ALERT_HASH = "62660e86d980dcdca477fca4353b9a4b"
INGESTED_ALERT_ID = "da637551227677560813_-961444813"
NEW_ALERT_ID = "da637551227677560814_-961444814"


# pylint: disable=redefined-outer-name
@pytest.fixture
def manager():
    """Prepare a Manager instance for testing."""
    with patch(
        "microsoft365_defender.core.Microsoft365DefenderManager"
        ".Microsoft365DefenderManager._generate_token",
        MagicMock(return_value="dummy-token"),
    ):
        manager_instance = Microsoft365DefenderManager(
            api_root="https://api.microsoft.com",
            client_id="client_id",
            client_secret="client_secret",
            tenant_id="tenant_id",
            verify_ssl=False,
            microsoft_graph_url="https://graph.microsoft.com",
        )
        manager_instance.session = MagicMock()

        yield manager_instance


def test_search_for_devices_api_method_is_graph(manager):
    """Test that graph API is called when api_method is equal to `graph`"""
    manager.session.post.return_value.status_code = 200
    manager.session.post.return_value.json.return_value = {"Results": []}

    with patch.object(manager.parser, "build_device_objects", return_value=[]):
        custom_query = "DeviceEvents"
        limit = 10

        expected_url = "https://graph.microsoft.com/beta/security/runHuntingQuery"
        expected_payload = {"query": f"{custom_query}| limit {limit}"}

        devices, query = manager.search_for_devices(
            custom_query=custom_query, limit=limit
        )

        assert devices == []
        assert query == expected_payload["query"]

        manager.session.post.assert_called_once_with(
            expected_url, json=expected_payload
        )


def test_search_for_devices_custom_query_with_timeframe(manager: Microsoft365DefenderManager) -> None:
    """Test that graph API is called with timestamp filtering when custom query and time bounds are provided."""
    manager.session.post.return_value.status_code = 200
    manager.session.post.return_value.json.return_value = {"Results": []}

    with patch.object(manager.parser, "build_device_objects", return_value=[]):
        custom_query: str = "DeviceEvents"
        start_time: str = "2026-10-15T00:00:00Z"
        end_time: str = "2026-10-15T12:00:00Z"
        limit: int = 10

        expected_url: str = "https://graph.microsoft.com/beta/security/runHuntingQuery"
        expected_query: str = (
            f"{custom_query}| where Timestamp between(datetime({start_time}) .. datetime({end_time}))"
            f"| limit {limit}"
        )
        expected_payload: dict[str, str] = {"query": expected_query}

        devices, query = manager.search_for_devices(
            custom_query=custom_query,
            start_time=start_time,
            end_time=end_time,
            limit=limit,
        )

        assert devices == []
        assert query == expected_payload["query"]

        manager.session.post.assert_called_once_with(expected_url, json=expected_payload)


def test_search_for_devices_fallback(manager):
    """Test that the fallback API is called after the Graph API call fails with a
     permission error."""
    graph_api_response = MagicMock()
    graph_api_response.status_code = 403

    fallback_api_response = MagicMock()
    fallback_api_response.status_code = 200
    fallback_api_response.json.return_value = {"Results": []}

    manager.session.post.side_effect = [
        graph_api_response,
        fallback_api_response,
    ]

    with patch(
        "microsoft365_defender.core.Microsoft365DefenderManager"
        ".validate_response"
    ) as mock_validate_response:
        mock_validate_response.side_effect = [APIPermissionError, None]

        with patch.object(
            manager.parser, "build_device_objects", return_value=[]
        ):
            custom_query = "DeviceEvents"
            limit = 20

            graph_url = "https://graph.microsoft.com/beta/security/runHuntingQuery"
            graph_payload = {"query": f"{custom_query}| limit {limit}"}

            fallback_url = "https://api.microsoft.com/api/advancedhunting/run"
            fallback_payload = {"Query": f"{custom_query}| limit {limit}"}

            devices, query = manager.search_for_devices(
                custom_query=custom_query, limit=limit
            )

            assert devices == []
            assert query == graph_payload["query"]

            calls = [
                call(graph_url, json=graph_payload),
                call(fallback_url, json=fallback_payload),
            ]
            manager.session.post.assert_has_calls(calls, any_order=False)
            assert manager.session.post.call_count == 2


def test_search_for_devices_raises_exception_on_bad_request(manager):
    """Test that an exception is raised for a 400 status code."""
    manager.session.post.return_value.status_code = 400
    manager.session.post.return_value.json.return_value = {
        "error": {"message": "Invalid query"}
    }

    with pytest.raises(Microsoft365DefenderException, match="Invalid query"):
        manager.search_for_devices(custom_query="invalid query", limit=10)


def test_get_incident_success(manager):
    """Test that get_incident returns parsed Incident object on a 200 response."""
    mock_incident = MagicMock()
    manager.session.get.return_value.status_code = 200
    manager.session.get.return_value.json.return_value = {
        "id": "inc-123",
        "status": "active",
    }

    with patch.object(
        manager.parser, "build_incident_object", return_value=mock_incident
    ):
        result = manager.get_incident(incident_id="123")

        assert result is mock_incident
        manager.session.get.assert_called_once()


def test_get_incident_not_found(manager):
    """Test that get_incident raises NotFoundItemException on a 404 response."""
    manager.session.get.return_value.status_code = 404

    with pytest.raises(NotFoundItemException, match='incident "123" wasn\'t found'):
        manager.get_incident(incident_id="123")


def test_get_incident_calls_parser(manager):
    """Test that get_incident passes the JSON response to build_incident_object."""
    mock_incident = MagicMock()
    raw_response = {"id": "inc-456", "displayName": "Test Incident"}
    manager.session.get.return_value.status_code = 200
    manager.session.get.return_value.json.return_value = raw_response

    with patch.object(
        manager.parser, "build_incident_object", return_value=mock_incident
    ) as mock_build:
        manager.get_incident(incident_id="456")

        mock_build.assert_called_once_with(raw_response)


def test_alert_with_evidence_create_events():
    """Test that AlertWithEvidence creates Incident, Alert, and Evidence events."""
    raw_alert = {
        "id": "alert-1",
        "incidentId": "inc-1",
        "title": "Test Alert",
        "severity": "high",
        "assignedTo": "user@example.com",
        "firstActivityDateTime": "2023-01-01T00:00:00Z",
        "lastActivityDateTime": "2023-01-01T01:00:00Z",
        "description": "Test alert description",
        "additionalData": {
            "Query": "DeviceFileEvents",
            "Analytic Rule Name": "Rule1",
            "UnwantedKey": "should_be_removed",
        },
    }
    evidences = [
        {
            "mdeDeviceId": "dev-1",
            "createdDateTime": f"2023-01-01T00:{i:02d}:00Z",
            "additionalData": {"noisy": "data"},
        }
        for i in range(10)
    ]
    alert_obj = AlertWithEvidence(
        raw_data=raw_alert,
        alert_id="alert-1",
        incident_id="inc-1",
        title="Test Alert",
        severity="high",
        assignee="user@example.com",
        first_activity="2023-01-01T00:00:00Z",
        last_activity="2023-01-01T01:00:00Z",
        description="Test alert description",
        evidences=evidences,
    )

    incident_event = {"event_type": "Incident", "incidentId": "inc-1"}
    events = alert_obj.create_events(incident_event)

    assert len(events) == 12
    assert events[0]["event_type"] == "Incident"
    assert events[1]["event_type"] == "Alert"
    assert events[2]["event_type"] == "Evidence"
    assert events[1]["additionalData_Query"] == "DeviceFileEvents"
    assert events[1]["additionalData_Analytic Rule Name"] == "Rule1"
    assert "additionalData_UnwantedKey" not in events[1]
    assert "additionalData" not in events[2]
    assert "additionalData_noisy" not in events[2]
    assert events[2]["alert_metadata_title"] == "Test Alert"


def test_alert_additional_data_subset_keys():
    """Test that AlertWithEvidence handles subset of allowlisted additionalData keys without error."""
    raw_alert = {
        "id": "alert-subset",
        "incidentId": "inc-subset",
        "title": "Subset Keys Test",
        "severity": "medium",
        "additionalData": {
            "Query": "SecurityEvent | limit 10",
            "WorkspaceName": "myWorkspace",
            "WorkspaceId": "ws-12345",
        },
    }
    alert_obj = AlertWithEvidence(
        raw_data=raw_alert,
        alert_id="alert-subset",
        incident_id="inc-subset",
        title="Subset Keys Test",
        severity="medium",
        assignee="user@example.com",
        first_activity="2023-01-01T00:00:00Z",
        last_activity="2023-01-01T01:00:00Z",
        description="Subset test description",
        evidences=[],
    )

    incident_event = {"event_type": "Incident", "incidentId": "inc-subset"}
    events = alert_obj.create_events(incident_event)

    assert len(events) == 2
    assert events[1]["event_type"] == "Alert"
    assert events[1]["additionalData_Query"] == "SecurityEvent | limit 10"
    assert events[1]["additionalData_WorkspaceName"] == "myWorkspace"
    assert events[1]["additionalData_WorkspaceId"] == "ws-12345"


def test_alert_additional_data_no_allowed_keys():
    """Test that AlertWithEvidence handles additionalData with no allowlisted keys safely."""
    raw_alert = {
        "id": "alert-mde",
        "incidentId": "inc-mde",
        "title": "MDE Alert Test",
        "severity": "low",
        "additionalData": {
            "MachineId": "mde-machine-001",
            "ProcessCommandLine": "cmd.exe /c calc.exe",
            "DetectorId": "det-999",
        },
    }
    alert_obj = AlertWithEvidence(
        raw_data=raw_alert,
        alert_id="alert-mde",
        incident_id="inc-mde",
        title="MDE Alert Test",
        severity="low",
        assignee="user@example.com",
        first_activity="2023-01-01T00:00:00Z",
        last_activity="2023-01-01T01:00:00Z",
        description="MDE alert test",
        evidences=[],
    )

    incident_event = {"event_type": "Incident", "incidentId": "inc-mde"}
    events = alert_obj.create_events(incident_event)

    assert len(events) == 2
    assert events[1]["event_type"] == "Alert"
    assert "additionalData" not in events[1]
    assert "additionalData_MachineId" not in events[1]


def test_alert_additional_data_missing_or_none():
    """Test that AlertWithEvidence handles missing or None additionalData safely."""
    raw_alert = {
        "id": "alert-none",
        "incidentId": "inc-none",
        "title": "None additionalData Test",
        "severity": "low",
        "additionalData": None,
    }
    alert_obj = AlertWithEvidence(
        raw_data=raw_alert,
        alert_id="alert-none",
        incident_id="inc-none",
        title="None additionalData Test",
        severity="low",
        assignee="user@example.com",
        first_activity="2023-01-01T00:00:00Z",
        last_activity="2023-01-01T01:00:00Z",
        description="None additionalData test",
        evidences=[],
    )

    incident_event = {"event_type": "Incident", "incidentId": "inc-none"}
    events = alert_obj.create_events(incident_event)

    assert len(events) == 2
    assert events[1]["event_type"] == "Alert"
    assert "additionalData" not in events[1]


def test_get_incidents_assignees_and_tags_filtering(manager):
    """Test get_incidents with assignees and tags filtering."""
    manager.siemplify = MagicMock()
    incidents_data = [
        {
            "id": "1",
            "lastUpdateDateTime": "2023-01-01T00:00:00Z",
            "assignedTo": "user1@example.com",
            "tags": ["TagA", "TagB"],
        },
        {
            "id": "2",
            "lastUpdateDateTime": "2023-01-01T01:00:00Z",
            "assignedTo": "user2@example.com",
            "tags": ["TagC"],
        },
    ]

    with patch.object(
        manager, "_paginate_results", return_value=incidents_data
    ), patch.object(
        manager, "get_incident_alerts", return_value=[MagicMock()]
    ):
        incidents = manager.get_incidents(
            existing_incidents={},
            limit=10,
            start_time=datetime.now(timezone.utc),
            end_time=datetime.now(timezone.utc),
            statuses=["active"],
            detection_source=[],
            service_source=[],
            connector_starting_time=unix_now(),
            python_process_timeout=100,
            assignees=["user1@example.com"],
            tags=["TagA"],
        )

        assert len(incidents) == 1
        assert incidents[0].incident_id == "1"


def test_get_incidents_tags_filtering_with_dicts_and_nulls(manager):
    """Test get_incidents tag filtering with dict tags, None values, and numbers."""
    manager.siemplify = MagicMock()
    incidents_data = [
        {
            "id": "1",
            "lastUpdateDateTime": "2023-01-01T00:00:00Z",
            "tags": [{"name": "DictTag"}, None, 123],
        },
        {
            "id": "2",
            "lastUpdateDateTime": "2023-01-01T01:00:00Z",
            "tags": [None, "OtherTag"],
        },
    ]

    with patch.object(
        manager, "_paginate_results", return_value=incidents_data
    ), patch.object(
        manager, "get_incident_alerts", return_value=[MagicMock()]
    ):
        incidents = manager.get_incidents(
            existing_incidents={},
            limit=10,
            start_time=datetime.now(timezone.utc),
            end_time=datetime.now(timezone.utc),
            statuses=["active"],
            detection_source=[],
            service_source=[],
            connector_starting_time=unix_now(),
            python_process_timeout=100,
            tags=["DictTag"],
        )

        assert len(incidents) == 1
        assert incidents[0].incident_id == "1"


def test_get_incident_alerts_no_start_time_filter(manager):
    """Test get_incident_alerts does not restrict query with start_time."""
    manager.siemplify = MagicMock()
    manager.use_graph_api_for_alerts = True

    incident_mock = MagicMock()
    incident_mock.incident_id = "9789"
    incident_mock.last_update_time = "2026-07-22T11:42:05Z"
    incident_mock.raw_data = {"alerts": []}

    with patch.object(
        manager, "_paginate_results", return_value=[]
    ) as mock_paginate, patch.object(
        manager,
        "_build_api_params",
        return_value={"$filter": "incidentId eq '9789'"},
    ) as mock_build_params:

        alerts = manager.get_incident_alerts(
            incident=incident_mock,
            incidents_start_time=None,
            existing_alerts=set(),
            detection_source=[],
            service_source=[],
            is_tracking_enabled=False,
        )

        mock_build_params.assert_called_once_with(
            additional_filters={
                "incidentId": "9789",
                "detectionSource": [],
                "serviceSource": [],
            },
            graph=True,
        )
        assert "start_time" not in mock_build_params.call_args.kwargs


def test_get_incidents_odata_nextlink_pagination(manager):
    """Test _paginate_results using @odata.nextLink."""
    page1 = {
        "value": [{"id": "1"}],
        "@odata.nextLink": (
            "https://graph.microsoft.com/v1.0/security/incidents?$skiptoken=page2"
        ),
    }
    page2 = {
        "value": [{"id": "2"}]
    }

    mock_resp1 = MagicMock()
    mock_resp1.status_code = 200
    mock_resp1.json.return_value = page1

    mock_resp2 = MagicMock()
    mock_resp2.status_code = 200
    mock_resp2.json.return_value = page2

    manager.session.request.side_effect = [mock_resp1, mock_resp2]

    results = manager._paginate_results(
        method="GET",
        url="https://graph.microsoft.com/v1.0/security/incidents",
        params={},
        limit_per_request=50
    )

    assert len(results) == 2
    assert results[0]["id"] == "1"
    assert results[1]["id"] == "2"


def test_parser_fallback_title_extraction():
    """Test fallback title extraction logic in Microsoft365DefenderParser."""
    parser = Microsoft365DefenderParser()

    raw1 = {"title": "Title From Key"}
    alert1 = parser.build_alert_with_evidence_object(raw1)
    assert alert1.title == "Title From Key"

    raw2 = {"alertTitle": "Title From AlertTitle"}
    alert2 = parser.build_alert_with_evidence_object(raw2)
    assert alert2.title == "Title From AlertTitle"

    raw3 = {"displayName": "Title From DisplayName"}
    alert3 = parser.build_alert_with_evidence_object(raw3)
    assert alert3.title == "Title From DisplayName"


def test_alert_with_evidence_500_limit():
    """Test that AlertWithEvidence caps evidence events at 500 max."""

    evidences = [
        {
            "createdDateTime": (
                f"2026-08-01T{i//3600:02d}:{(i%3600)//60:02d}:{i%60:02d}Z"
            ),
            "evidence_id": i,
            "additionalData": {"junk": "data"},
        }
        for i in range(600)
    ]

    alert = AlertWithEvidence(
        raw_data={"id": "alert_123", "title": "Test Alert"},
        alert_id="alert_123",
        incident_id="inc_456",
        title="Test Alert",
        severity="High",
        assignee="admin@example.com",
        first_activity="2026-08-01T00:00:00Z",
        last_activity="2026-08-01T00:00:00Z",
        description="Test Alert Description",
        evidences=evidences,
    )

    incident_event = {"event_type": "Incident", "incidentId": "inc_456"}
    events = alert.create_events(incident_event)

    assert len(events) == 502
    assert events[0]["event_type"] == "Incident"
    assert events[1]["event_type"] == "Alert"

    evidence_events = events[2:]
    assert len(evidence_events) == 500
    for ev in evidence_events:
        assert ev["event_type"] == "Evidence"
        assert "additionalData" not in ev

    assert int(evidence_events[0]["evidence_id"]) == 100
    assert int(evidence_events[-1]["evidence_id"]) == 599


def test_get_alerts_by_ids_handles_not_found(manager):
    """Test that get_alerts_by_ids skips alerts that return NotFoundItemException."""
    def mock_get_alert(alert_id):
        if alert_id == "404_alert":
            raise NotFoundItemException("Alert not found")
        mock_alert = MagicMock()
        mock_alert.alert_id = alert_id
        return mock_alert

    with patch.object(manager, "get_alert", side_effect=mock_get_alert):
        alert_ids = ["valid_alert_1", "404_alert", "valid_alert_2"]
        alerts = manager.get_alerts_by_ids(alert_ids)
        assert len(alerts) == 2
        assert [a.alert_id for a in alerts] == ["valid_alert_1", "valid_alert_2"]


def test_get_alerts_by_ids_raises_on_non_404_exception(manager):
    """Test that get_alerts_by_ids re-raises non-404 exceptions."""
    with patch.object(manager, "get_alert", side_effect=Exception("Network failure")):
        with pytest.raises(Exception, match="Network failure"):
            manager.get_alerts_by_ids(["alert_1"])


def test_build_alert_object():
    """Test that Microsoft365DefenderParser.build_alert_with_evidence_object creates Alert without error."""
    from microsoft365_defender.core.Microsoft365DefenderParser import Microsoft365DefenderParser

    parser = Microsoft365DefenderParser()
    raw_alert = {
        "id": "alert-957744",
        "incidentId": "957744",
        "title": "Test Defender Alert",
        "severity": "high",
        "firstActivity": "2026-08-13T09:00:00Z",
        "lastActivity": "2026-08-13T09:10:00Z",
        "description": "Sample alert description",
        "assignedTo": "user@example.com",
    }
    alert = parser.build_alert_with_evidence_object(raw_data=raw_alert)
    assert alert.alert_id == "alert-957744"
    assert alert.incident_id == "957744"
    assert alert.title == "Test Defender Alert"
    assert alert.assignee == "user@example.com"

def test_get_incidents_does_not_cap_pagination_by_limit_no_filters(
    manager: Microsoft365DefenderManager,
) -> None:
    """Test that get_incidents passes limit=None and direct page cap when no filters are set."""
    manager.siemplify = MagicMock()
    with patch.object(manager, "_paginate_results", return_value=[]) as mock_paginate:
        manager.get_incidents(
            existing_incidents={},
            limit=5,
            start_time=datetime.now(timezone.utc),
            end_time=datetime.now(timezone.utc),
            statuses=["Active"],
            detection_source=[],
            service_source=[],
            assignees=None,
            tags=None,
            connector_starting_time=1000,
            python_process_timeout=600,
        )

        assert mock_paginate.called
        call_kwargs = mock_paginate.call_args[1]
        assert call_kwargs["limit"] is None
        assert call_kwargs["max_pages"] == INCIDENTS_MAX_DIRECT_PAGES
        assert call_kwargs["connector_starting_time"] == 1000
        assert call_kwargs["python_process_timeout"] == 600


def test_get_incidents_does_not_cap_pagination_by_limit_with_filters(
    manager: Microsoft365DefenderManager,
) -> None:
    """Test that get_incidents passes limit=None and direct page cap when assignees/tags exist."""
    manager.siemplify = MagicMock()
    with patch.object(manager, "_paginate_results", return_value=[]) as mock_paginate:
        manager.get_incidents(
            existing_incidents={},
            limit=5,
            start_time=datetime.now(timezone.utc),
            end_time=datetime.now(timezone.utc),
            statuses=["Active"],
            detection_source=[],
            service_source=[],
            assignees=["user@example.com"],
            tags=None,
            connector_starting_time=1000,
            python_process_timeout=600,
        )

        assert mock_paginate.called
        call_kwargs = mock_paginate.call_args[1]
        assert call_kwargs["limit"] is None
        assert call_kwargs["max_pages"] == INCIDENTS_MAX_DIRECT_PAGES


def test_get_incident_alerts_passes_limit_to_paginate_results(manager):
    """Test that get_incident_alerts specifies limit=ALERTS_LIMIT_PER_REQUEST."""
    manager.siemplify = MagicMock()
    mock_incident = MagicMock()
    mock_incident.incident_id = "12345"

    with patch.object(manager, "_paginate_results", return_value=[]) as mock_paginate, \
         patch.object(manager, "get_filtered_alerts", return_value=[]):
        manager.get_incident_alerts(
            incident=mock_incident,
            incidents_start_time=datetime.now(timezone.utc),
            existing_alerts=set(),
            detection_source=[],
            service_source=[],
        )

        assert mock_paginate.called
        call_kwargs = mock_paginate.call_args[1]
        assert call_kwargs["limit"] == ALERTS_LIMIT_PER_REQUEST
        assert call_kwargs["limit_per_request"] == ALERTS_LIMIT_PER_REQUEST


def test_paginate_results_respects_limit_in_next_link(manager):
    """Test that _paginate_results stops next_link pagination when limit is reached."""
    page_1 = {"value": [{"id": "1"}, {"id": "2"}], "@odata.nextLink": "http://next/page2"}
    page_2 = {"value": [{"id": "3"}, {"id": "4"}], "@odata.nextLink": "http://next/page3"}

    mock_resp1 = MagicMock()
    mock_resp1.json.return_value = page_1
    mock_resp1.status_code = 200

    mock_resp2 = MagicMock()
    mock_resp2.json.return_value = page_2
    mock_resp2.status_code = 200

    with patch.object(manager.session, "request", side_effect=[mock_resp1, mock_resp2]) as mock_request:
        results = manager._paginate_results(
            method="GET",
            url="http://test/incidents",
            limit=2,
        )

        assert len(results) == 2
        assert mock_request.call_count == 1


def test_paginate_results_breaks_on_timeout_in_next_link(manager):
    """Test that _paginate_results stops next_link pagination when approaching timeout."""
    manager.siemplify = MagicMock()
    page_1 = {"value": [{"id": "1"}], "@odata.nextLink": "http://next/page2"}

    mock_resp1 = MagicMock()
    mock_resp1.json.return_value = page_1
    mock_resp1.status_code = 200

    with patch.object(manager.session, "request", return_value=mock_resp1), \
         patch("microsoft365_defender.core.Microsoft365DefenderManager.is_approaching_timeout", return_value=True):
        results = manager._paginate_results(
            method="GET",
            url="http://test/incidents",
            connector_starting_time=1000,
            python_process_timeout=600,
        )

        assert len(results) == 1


def test_paginate_results_breaks_on_timeout_in_skip_loop(manager):
    """Test that _paginate_results stops $skip pagination when approaching timeout."""
    manager.siemplify = MagicMock()
    page_1 = {"value": [{"id": "1"}] * INCIDENTS_LIMIT_PER_REQUEST}

    mock_resp1 = MagicMock()
    mock_resp1.json.return_value = page_1
    mock_resp1.status_code = 200

    with patch.object(manager.session, "request", return_value=mock_resp1), \
         patch("microsoft365_defender.core.Microsoft365DefenderManager.is_approaching_timeout", return_value=True):
        results = manager._paginate_results(
            method="GET",
            url="http://test/incidents",
            connector_starting_time=1000,
            python_process_timeout=600,
        )

        assert len(results) == INCIDENTS_LIMIT_PER_REQUEST


def test_add_comment_to_alert_skips_empty_comment(manager):
    """Test that add_comment_to_alert returns early and skips HTTP request
    for empty, None, or whitespace comment.
    """
    manager.add_comment_to_alert(alert_id="alert123", comment="")
    manager.session.post.assert_not_called()

    manager.add_comment_to_alert(alert_id="alert123", comment=None)
    manager.session.post.assert_not_called()

    manager.add_comment_to_alert(alert_id="alert123", comment="   ")
    manager.session.post.assert_not_called()


@pytest.mark.parametrize(
    "stored_alert_id",
    [
        CUSTOM_DETECTION_ALERT_ID,
        f"{CUSTOM_DETECTION_ALERT_ID}_{CONNECTOR_ALERT_HASH}",
    ],
)
def test_get_filtered_alerts_skips_ingested_alert_with_underscore_in_id(
    manager: Microsoft365DefenderManager,
    mocker: MockerFixture,
    stored_alert_id: str,
) -> None:
    """Test that an ingested alert whose ID contains "_" isn't ingested again.

    Covers IDs stored with alert tracking disabled (raw ID) and enabled (ID with hash).
    """
    manager.siemplify = mocker.Mock()
    alert = mocker.Mock(alert_id=CUSTOM_DETECTION_ALERT_ID)

    filtered_alerts = manager.get_filtered_alerts(
        alerts=[alert],
        existing_ids={stored_alert_id},
        is_tracking_enabled=False,
    )

    assert not filtered_alerts


def test_get_filtered_alerts_returns_new_alert_when_tracking_disabled(
    manager: Microsoft365DefenderManager,
    mocker: MockerFixture,
) -> None:
    """Test that alerts which weren't ingested before are still returned."""
    manager.siemplify = mocker.Mock()
    new_alert = mocker.Mock(alert_id=NEW_ALERT_ID)

    filtered_alerts = manager.get_filtered_alerts(
        alerts=[new_alert],
        existing_ids={INGESTED_ALERT_ID},
        is_tracking_enabled=False,
    )

    assert filtered_alerts == [new_alert]


def _make_mock_response(
    status_code: int,
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    text: str = "",
) -> MagicMock:
    """Create a mocked requests.Response object."""
    response = MagicMock()
    response.status_code = status_code
    response.json.return_value = payload or {}
    response.headers = headers or {}
    response.text = text

    return response


def test_get_incidents_burst_over_50_fetches_all_pages_and_ingests_oldest_first(
    manager: Microsoft365DefenderManager,
    mocker: MockerFixture,
) -> None:
    """Verify bursts >50 follow @odata.nextLink and return oldest incidents first (b/586466595)."""
    manager.siemplify = MagicMock()
    base_time = datetime(2026, 11, 12, 6, 0, 0, tzinfo=timezone.utc)
    # 120 incidents ordered newest-first as returned by Microsoft Graph API.
    all_incidents_desc = [
        {
            "id": str(305086 + idx),
            "displayName": f"Incident {305086 + idx}",
            "severity": "medium",
            "createdDateTime": (base_time + timedelta(seconds=idx)).strftime(
                "%Y-%m-%dT%H:%M:%S.000000Z"
            ),
            "lastUpdateDateTime": (base_time + timedelta(seconds=idx)).strftime(
                "%Y-%m-%dT%H:%M:%S.000000Z"
            ),
        }
        for idx in reversed(range(120))
    ]
    page_1 = _make_mock_response(
        200,
        {
            "value": all_incidents_desc[:50],
            "@odata.nextLink": "https://graph.microsoft.com/v1.0/security/incidents?page=2",
        },
    )
    page_2 = _make_mock_response(
        200,
        {
            "value": all_incidents_desc[50:100],
            "@odata.nextLink": "https://graph.microsoft.com/v1.0/security/incidents?page=3",
        },
    )
    page_3 = _make_mock_response(200, {"value": all_incidents_desc[100:]})
    manager.session.request.side_effect = [page_1, page_2, page_3]

    mocker.patch(
        "microsoft365_defender.core.Microsoft365DefenderManager.time.sleep",
    )
    mocker.patch.object(
        manager, "get_incident_alerts", return_value=[MagicMock()]
    )

    incidents = manager.get_incidents(
        existing_incidents={},
        limit=10,
        start_time=base_time - timedelta(minutes=5),
        end_time=base_time + timedelta(minutes=2),
        statuses=["active"],
        detection_source=[],
        service_source=[],
        connector_starting_time=unix_now(),
        python_process_timeout=600,
    )

    assert manager.session.request.call_count == 3
    assert [inc.incident_id for inc in incidents] == [
        str(305086 + i) for i in range(10)
    ]


def test_get_incidents_bisects_large_backlog_window_to_fetch_oldest_first(
    manager: Microsoft365DefenderManager,
    mocker: MockerFixture,
) -> None:
    """Verify dense >250 incident backlogs bisect into chronological sub-windows."""
    manager.siemplify = MagicMock()
    start_time = datetime(2026, 11, 12, 0, 0, 0, tzinfo=timezone.utc)
    end_time = datetime(2026, 11, 12, 6, 0, 0, tzinfo=timezone.utc)
    # 360 incidents spaced 1 minute apart across 6 hours.
    backlog = [
        {
            "id": str(1000 + i),
            "displayName": f"Backlog {i}",
            "severity": "medium",
            "createdDateTime": (start_time + timedelta(minutes=i)).strftime(
                "%Y-%m-%dT%H:%M:%S.000000Z"
            ),
            "lastUpdateDateTime": (start_time + timedelta(minutes=i)).strftime(
                "%Y-%m-%dT%H:%M:%S.000000Z"
            ),
        }
        for i in range(360)
    ]

    def fake_request(
        method: str,
        url: str,
        params: dict[str, Any] | None = None,
        json: Any = None,
    ) -> MagicMock:
        if "$filter" in (params or {}):
            filter_str = params["$filter"]
            ge_part = filter_str.split("lastUpdateDateTime ge ")[1].split(" and ")[0]
            le_part = filter_str.split("lastUpdateDateTime le ")[1].split(" and ")[0]
            matching = [
                inc
                for inc in reversed(backlog)
                if ge_part <= inc["lastUpdateDateTime"] <= le_part
            ]
            skip = params.get("$skip", 0)
            top = params.get("$top", INCIDENTS_LIMIT_PER_REQUEST)
            page = matching[skip : skip + top]
            payload: dict[str, Any] = {"value": page}
            if skip + top < len(matching):
                payload["@odata.nextLink"] = (
                    f"{url}?ge={ge_part}&le={le_part}&offset={skip + top}"
                )
            return _make_mock_response(200, payload)

        # Follow simulated @odata.nextLink.
        query = url.split("?")[1]
        parts = dict(item.split("=", 1) for item in query.split("&"))
        ge_part = parts["ge"]
        le_part = parts["le"]
        offset = int(parts["offset"])
        matching = [
            inc
            for inc in reversed(backlog)
            if ge_part <= inc["lastUpdateDateTime"] <= le_part
        ]
        page = matching[offset : offset + INCIDENTS_LIMIT_PER_REQUEST]
        payload = {"value": page}
        if offset + INCIDENTS_LIMIT_PER_REQUEST < len(matching):
            payload["@odata.nextLink"] = (
                f"{url.split('?')[0]}?ge={ge_part}&le={le_part}"
                f"&offset={offset + INCIDENTS_LIMIT_PER_REQUEST}"
            )
        return _make_mock_response(200, payload)

    manager.session.request.side_effect = fake_request
    mocker.patch(
        "microsoft365_defender.core.Microsoft365DefenderManager.time.sleep",
    )
    mocker.patch.object(
        manager, "get_incident_alerts", return_value=[MagicMock()]
    )

    incidents = manager.get_incidents(
        existing_incidents={},
        limit=5,
        start_time=start_time,
        end_time=end_time,
        statuses=["active"],
        detection_source=[],
        service_source=[],
        connector_starting_time=unix_now(),
        python_process_timeout=600,
    )

    assert [inc.incident_id for inc in incidents] == [
        "1000",
        "1001",
        "1002",
        "1003",
        "1004",
    ]
    assert manager.is_fetch_incomplete is False


def test_get_incidents_bisection_skips_empty_left_half_and_deduplicates_boundary(
    manager: Microsoft365DefenderManager,
    mocker: MockerFixture,
) -> None:
    """Verify bisection advances past empty left sub-windows and deduplicates midpoint overlap."""
    manager.siemplify = MagicMock()
    start_time = datetime(2026, 11, 12, 0, 0, 0, tzinfo=timezone.utc)
    end_time = datetime(2026, 11, 12, 4, 0, 0, tzinfo=timezone.utc)
    midpoint = start_time + timedelta(hours=2)
    boundary_ts = midpoint.strftime("%Y-%m-%dT%H:%M:%S.000000Z")
    later_ts = (midpoint + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%S.000000Z")

    boundary_incident = {
        "id": "5001",
        "displayName": "Boundary Incident",
        "severity": "high",
        "createdDateTime": boundary_ts,
        "lastUpdateDateTime": boundary_ts,
    }
    later_incident = {
        "id": "5002",
        "displayName": "Later Incident",
        "severity": "high",
        "createdDateTime": later_ts,
        "lastUpdateDateTime": later_ts,
    }

    # Initial fetch triggers bisection; left half returns boundary incident,
    # right half returns both boundary + later incident.
    mocker.patch.object(
        manager,
        "_fetch_incidents_page_window",
        side_effect=[
            ([boundary_incident], True, False),
            ([boundary_incident], False, False),
            ([later_incident, boundary_incident], False, False),
        ],
    )
    mock_get_alerts = mocker.patch.object(
        manager, "get_incident_alerts", return_value=[MagicMock()]
    )

    incidents = manager.get_incidents(
        existing_incidents={},
        limit=5,
        start_time=start_time,
        end_time=end_time,
        statuses=["active"],
        detection_source=[],
        service_source=[],
        connector_starting_time=unix_now(),
        python_process_timeout=600,
    )

    assert [inc.incident_id for inc in incidents] == ["5001", "5002"]
    assert mock_get_alerts.call_count == 2
    assert manager.completed_window_end == end_time


def test_get_incidents_timeout_during_direct_pagination_marks_incomplete(
    manager: Microsoft365DefenderManager,
    mocker: MockerFixture,
) -> None:
    """Verify timeout during direct pagination returns [] and marks fetch incomplete."""
    manager.siemplify = MagicMock()
    mocker.patch.object(
        manager,
        "_fetch_incidents_page_window",
        return_value=([{"id": "999", "lastUpdateDateTime": "2026-11-12T06:00:00Z"}], True, True),
    )

    incidents = manager.get_incidents(
        existing_incidents={},
        limit=10,
        start_time=datetime(2026, 11, 12, 5, 0, 0, tzinfo=timezone.utc),
        end_time=datetime(2026, 11, 12, 6, 0, 0, tzinfo=timezone.utc),
        statuses=["active"],
        detection_source=[],
        service_source=[],
        connector_starting_time=unix_now(),
        python_process_timeout=600,
    )

    assert incidents == []
    assert manager.is_fetch_incomplete is True


def test_get_incidents_skips_unchanged_checked_incidents_without_alert_api_calls(
    manager: Microsoft365DefenderManager,
    mocker: MockerFixture,
) -> None:
    """Verify unchanged already-checked incidents incur zero alert API calls (b/590659563)."""
    manager.siemplify = MagicMock()
    base_time = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)
    incidents_data = [
        {
            "id": str(i),
            "displayName": f"Incident {i}",
            "severity": "medium",
            "createdDateTime": (base_time + timedelta(seconds=i)).strftime(
                "%Y-%m-%dT%H:%M:%S.000000Z"
            ),
            "lastUpdateDateTime": (base_time + timedelta(seconds=i)).strftime(
                "%Y-%m-%dT%H:%M:%S.000000Z"
            ),
        }
        for i in range(45)
    ]
    # First 40 were already checked; incident 20 has since been updated.
    existing_timestamps = {
        str(i): incidents_data[i]["lastUpdateDateTime"] for i in range(40)
    }
    incidents_data[20]["lastUpdateDateTime"] = (
        base_time + timedelta(seconds=20, milliseconds=500)
    ).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    mocker.patch.object(manager, "_paginate_results", return_value=incidents_data)

    def fake_alerts(incident: Any, **_kwargs: Any) -> list[MagicMock]:
        # Incident 40 has no matching alerts (e.g., filtered out by service source).
        if incident.incident_id == "40":
            return []
        return [MagicMock()]

    mock_get_alerts = mocker.patch.object(
        manager, "get_incident_alerts", side_effect=fake_alerts
    )

    incidents = manager.get_incidents(
        existing_incidents={},
        limit=5,
        start_time=base_time - timedelta(minutes=5),
        end_time=base_time + timedelta(minutes=2),
        statuses=["active"],
        detection_source=[],
        service_source=[],
        connector_starting_time=unix_now(),
        python_process_timeout=600,
        existing_incident_timestamps=existing_timestamps,
    )

    # 39 unchanged incidents skipped; checked: 20 (updated), 40 (empty), 41, 42, 43, 44.
    assert mock_get_alerts.call_count == 6
    assert [inc.incident_id for inc in incidents] == ["20", "41", "42", "43", "44"]
    assert manager.checked_empty_incident_timestamps == {
        "40": incidents_data[40]["lastUpdateDateTime"]
    }


def test_paginate_results_retries_on_429_using_retry_after_header(
    manager: Microsoft365DefenderManager,
    mocker: MockerFixture,
) -> None:
    """Verify _paginate_results honors Retry-After and retries when within timeout budget."""
    manager.siemplify = MagicMock()
    resp_429 = _make_mock_response(429, headers={"Retry-After": "5"})
    resp_200 = _make_mock_response(200, payload={"value": [{"id": "1"}]})
    manager.session.request.side_effect = [resp_429, resp_200]

    mock_sleep = mocker.patch(
        "microsoft365_defender.core.Microsoft365DefenderManager.time.sleep"
    )
    now_ms = unix_now()

    results = manager._paginate_results(
        method="GET",
        url="https://graph.microsoft.com/v1.0/security/incidents",
        connector_starting_time=now_ms,
        python_process_timeout=600,
    )

    assert results == [{"id": "1"}]
    assert manager.session.request.call_count == 2
    mock_sleep.assert_any_call(5 + RATE_LIMIT_RETRY_BUFFER_SECONDS)


def test_paginate_results_retries_on_429_using_response_body_fallback(
    manager: Microsoft365DefenderManager,
    mocker: MockerFixture,
) -> None:
    """Verify _paginate_results parses wait seconds from 429 body when header is absent."""
    manager.siemplify = MagicMock()
    resp_429 = _make_mock_response(
        429,
        headers={},
        text="You can send requests again in 7 seconds",
    )
    resp_200 = _make_mock_response(200, payload={"value": [{"id": "2"}]})
    manager.session.request.side_effect = [resp_429, resp_200]

    mock_sleep = mocker.patch(
        "microsoft365_defender.core.Microsoft365DefenderManager.time.sleep"
    )
    now_ms = unix_now()

    results = manager._paginate_results(
        method="GET",
        url="https://graph.microsoft.com/v1.0/security/alerts_V2",
        connector_starting_time=now_ms,
        python_process_timeout=600,
    )

    assert results == [{"id": "2"}]
    mock_sleep.assert_any_call(7 + RATE_LIMIT_RETRY_BUFFER_SECONDS)


def test_paginate_results_raises_429_immediately_when_wait_exceeds_timeout_budget(
    manager: Microsoft365DefenderManager,
    mocker: MockerFixture,
) -> None:
    """Verify _paginate_results does not sleep past timeout threshold on HTTP 429."""
    manager.siemplify = MagicMock()
    resp_429 = _make_mock_response(429, headers={"Retry-After": "57"})
    manager.session.request.return_value = resp_429

    mock_sleep = mocker.patch(
        "microsoft365_defender.core.Microsoft365DefenderManager.time.sleep"
    )
    # 140s elapsed out of 180s timeout (threshold 0.8 = 144s -> only 4s remaining).
    start_ms = unix_now() - 140_000

    with pytest.raises(TooManyRequestsError):
        manager._paginate_results(
            method="GET",
            url="https://graph.microsoft.com/v1.0/security/alerts_V2",
            connector_starting_time=start_ms,
            python_process_timeout=180,
        )

    mock_sleep.assert_not_called()


def test_get_incidents_handles_429_on_incidents_list_endpoint(
    manager: Microsoft365DefenderManager,
    mocker: MockerFixture,
) -> None:
    """Verify TooManyRequestsError from incidents list endpoint is caught cleanly."""
    manager.siemplify = MagicMock()
    mocker.patch.object(
        manager,
        "_paginate_results",
        side_effect=TooManyRequestsError("Rate limited", retry_after="57"),
    )

    incidents = manager.get_incidents(
        existing_incidents={},
        limit=10,
        start_time=datetime(2026, 11, 26, 9, 0, 0, tzinfo=timezone.utc),
        end_time=datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc),
        statuses=["active"],
        detection_source=[],
        service_source=[],
        connector_starting_time=unix_now(),
        python_process_timeout=180,
    )

    assert incidents == []
    assert manager.too_many_request_last_occurrence is not None
    assert manager.is_fetch_incomplete is True


def test_pace_request_enforces_minimum_interval_between_consecutive_calls(
    manager: Microsoft365DefenderManager,
    mocker: MockerFixture,
) -> None:
    """Verify consecutive connector requests sleep only the remaining pacing interval."""
    mock_sleep = mocker.patch(
        "microsoft365_defender.core.Microsoft365DefenderManager.time.sleep"
    )
    mocker.patch(
        "microsoft365_defender.core.Microsoft365DefenderManager.time.monotonic",
        side_effect=[100.0, 100.2, 101.5],
    )
    now_ms = unix_now()

    manager._pace_request(now_ms, 600)
    mock_sleep.assert_not_called()

    manager._pace_request(now_ms, 600)
    mock_sleep.assert_called_once()
    assert mock_sleep.call_args.args[0] == pytest.approx(
        CONNECTOR_REQUEST_INTERVAL_SECONDS - 0.2
    )


@pytest.mark.parametrize(
    ("raw_value", "expected"),
    [
        ("57", 57),
        (" 12.2 ", 13),
        (10, 10),
        ("0", RETRY_SLEEP),
        ("-5", RETRY_SLEEP),
        ("Wed, 21 Oct 2026 07:28:00 GMT", RETRY_SLEEP),
        (None, RETRY_SLEEP),
    ],
)
def test_parse_retry_after_seconds(raw_value, expected: int) -> None:
    """Verify parse_retry_after_seconds safely handles valid and invalid values."""
    assert parse_retry_after_seconds(raw_value, RETRY_SLEEP) == expected


def test_write_processed_incident_timestamps_caps_and_preserves_recency(
    mocker: MockerFixture,
) -> None:
    """Verify persisted incident timestamps retain most recent entries up to the limit."""
    mock_siemplify = MagicMock()
    mock_write = mocker.patch(
        "microsoft365_defender.core.UtilsManager.write_content"
    )
    existing = {"1": "2026-11-01T00:00:00Z", "2": "2026-11-01T00:01:00Z", "3": "2026-11-01T00:02:00Z"}
    updated = {"1": "2026-11-01T00:05:00Z", "4": "2026-11-01T00:06:00Z"}

    write_processed_incident_timestamps(
        mock_siemplify,
        existing_timestamps=existing,
        updated_timestamps=updated,
        limit_of_incidents=3,
    )

    mock_write.assert_called_once()
    written = mock_write.call_args.kwargs["content_to_write"]
    assert list(written.keys()) == ["3", "1", "4"]
    assert written["1"] == "2026-11-01T00:05:00Z"


@pytest.mark.parametrize(
    "existing_incidents",
    [
        {},
        {"2": ["alert_2_p1"]},
    ],
)
def test_get_incidents_stops_without_caching_when_alert_pagination_times_out(
    manager: Microsoft365DefenderManager,
    mocker: MockerFixture,
    existing_incidents: dict[str, list[str]],
) -> None:
    """Verify alert pagination timeout marks fetch incomplete without caching partial incident."""
    manager.siemplify = MagicMock()
    base_time = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)
    incidents_data = [
        {
            "id": "1",
            "displayName": "Incident 1",
            "severity": "high",
            "createdDateTime": "2026-11-26T10:00:10.000000Z",
            "lastUpdateDateTime": "2026-11-26T10:00:10.000000Z",
        },
        {
            "id": "2",
            "displayName": "Incident 2",
            "severity": "high",
            "createdDateTime": "2026-11-26T10:00:20.000000Z",
            "lastUpdateDateTime": "2026-11-26T10:00:20.000000Z",
        },
    ]

    incidents_resp = _make_mock_response(200, payload={"value": incidents_data})
    inc1_alerts_resp = _make_mock_response(
        200,
        payload={
            "value": [
                {
                    "id": "alert_1_p1",
                    "incidentId": "1",
                    "title": "Alert 1",
                    "severity": "high",
                    "createdDateTime": "2026-11-26T10:00:10Z",
                    "lastUpdateDateTime": "2026-11-26T10:00:10Z",
                }
            ]
        },
    )
    inc2_alerts_page1_resp = _make_mock_response(
        200,
        payload={
            "value": [
                {
                    "id": "alert_2_p1",
                    "incidentId": "2",
                    "title": "Alert 2 Page 1",
                    "severity": "high",
                    "createdDateTime": "2026-11-26T10:00:20Z",
                    "lastUpdateDateTime": "2026-11-26T10:00:20Z",
                }
            ],
            "@odata.nextLink": "https://graph.microsoft.com/v1.0/security/alerts_V2?$skiptoken=next",
        },
    )
    manager.session.request.side_effect = [
        incidents_resp,
        inc1_alerts_resp,
        inc2_alerts_page1_resp,
    ]
    mocker.patch.object(manager, "_pace_request")
    # Sequence of is_approaching_timeout calls:
    # 1. before processing inc 1 -> False
    # 2. before processing inc 2 -> False
    # 3. inside _should_stop_pagination before inc 2 alerts page 2 -> True
    mocker.patch(
        "microsoft365_defender.core.Microsoft365DefenderManager.is_approaching_timeout",
        side_effect=[False, False, True],
    )

    incidents = manager.get_incidents(
        existing_incidents=existing_incidents,
        limit=10,
        start_time=base_time,
        end_time=base_time + timedelta(minutes=5),
        statuses=["active"],
        detection_source=[],
        service_source=[],
        connector_starting_time=unix_now(),
        python_process_timeout=180,
    )

    assert [inc.incident_id for inc in incidents] == ["1"]
    assert manager.is_fetch_incomplete is True
    assert "2" not in manager.checked_empty_incident_timestamps

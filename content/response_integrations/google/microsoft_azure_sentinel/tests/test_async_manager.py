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

import asyncio
import json
import types
import unittest
from unittest.mock import AsyncMock, MagicMock, Mock, patch

from microsoft_azure_sentinel.connectors.IncidentConnectorV2 import IssuesConnector
from microsoft_azure_sentinel.core.constants import (
    NRT_ALERT_TYPE_STRING,
    RESPONSE_SIZE_ERROR,
    SCHEDULED_ALERT_TYPE_STRING,
)
from microsoft_azure_sentinel.core.datamodels import (
    Incident,
    IncidentAlert,
    IncidentProperties,
    ScheduledAlert,
)
from microsoft_azure_sentinel.core.exceptions import MicrosoftAzureSentinelManagerError
from microsoft_azure_sentinel.core.MicrosoftAzureSentinelAsyncManager import (
    MicrosoftAzureSentinelAsyncManager,
)

RAISE_IF_TIMEOUT_TARGET = (
    "microsoft_azure_sentinel.core.MicrosoftAzureSentinelAsyncManager."
    "MicrosoftAzureSentinelCommon.raise_if_timeout"
)


def _build_manager() -> MicrosoftAzureSentinelAsyncManager:
    """Create a MicrosoftAzureSentinelAsyncManager with token fetching mocked."""
    with patch.object(
        MicrosoftAzureSentinelAsyncManager,
        "fetch_token",
        return_value="dummy_token",
    ):
        manager = MicrosoftAzureSentinelAsyncManager(
            http_timeout_seconds=60,
            api_root="https://management.azure.com",
            login_url="https://login.microsoftonline.com",
            client_id="test-client-id",
            client_secret="test-client-secret",
            tenant_id="test-tenant-id",
            workspace_id="test-workspace",
            resource="test-rg",
            subscription_id="test-sub-id",
        )
    manager.logger = Mock()
    return manager


def _build_incident_alert(
    product_component_name: str = SCHEDULED_ALERT_TYPE_STRING,
    system_alert_id: str = "sys-alert-1",
    name: str = "alert-1",
) -> IncidentAlert:
    """Build an IncidentAlert model with realistic properties."""
    props = {
        "systemAlertId": system_alert_id,
        "productComponentName": product_component_name,
        "vendorName": "Microsoft",
    }
    return IncidentAlert(
        raw_data={"name": name, "properties": props},
        id=f"/alerts/{name}",
        name=name,
        properties=props,
    )


def _build_incident(
    alerts: list[IncidentAlert] | None = None,
    incident_number: int = 1001,
    name: str = "incident-1001",
) -> Incident:
    """Build an Incident model with optional alerts attached."""
    props = {
        "incidentNumber": incident_number,
        "title": "Test Sentinel Incident",
        "additionalData": {"alertsCount": len(alerts or [])},
    }
    incident = Incident(
        raw_data={"name": name, "properties": props},
        id_=f"/incidents/{name}",
        name=name,
        incident_properties=IncidentProperties(**props),
    )
    incident.properties.alerts = list(alerts or [])
    return incident


def _build_scheduled_alert(
    system_alert_id: str = "sys-alert-1",
    product_component_name: str = SCHEDULED_ALERT_TYPE_STRING,
    size_limit_exceeded: bool = False,
) -> ScheduledAlert:
    """Build a ScheduledAlert model with ExtendedProperties JSON."""
    raw_data = {
        "SystemAlertId": system_alert_id,
        "ProductComponentName": product_component_name,
        "VendorName": "Microsoft",
        "ExtendedProperties": json.dumps(
            {
                "Query": "SigninLogs | take 10",
                "Query Start Time UTC": "2026-12-28T00:00:00Z",
                "Query End Time UTC": "2026-12-28T01:00:00Z",
            }
        ),
    }
    scheduled_alert = ScheduledAlert(
        raw_data=raw_data,
        system_alert_id=system_alert_id,
        product_component_name=product_component_name,
        vendor_name="Microsoft",
    )
    if size_limit_exceeded:
        scheduled_alert.size_limit_exceeded = True
    return scheduled_alert


class TestMicrosoftAzureSentinelAsyncManagerParameterHandling(unittest.TestCase):
    """Tests for use_same_approach, alerts_for_no_entities, and scheduled alert handling."""

    async def _run_adjust_incident(
        self,
        manager: MicrosoftAzureSentinelAsyncManager,
        incident: Incident,
        *,
        use_same_approach: bool,
        alerts_for_no_entities: bool,
        wait_for_scheduled_alerts: bool,
    ) -> Incident:
        """Execute adjust_incidents_alerts_data with timeout checks stubbed out."""
        with patch(RAISE_IF_TIMEOUT_TARGET, return_value=None):
            return await manager.adjust_incidents_alerts_data(
                incident=incident,
                connector_starting_time=0,
                python_process_timeout=60,
                incidents_alerts_limit_to_ingest=10,
                use_same_approach=use_same_approach,
                scheduled_alerts_events_limit=100,
                backlog_ids={},
                alerts_for_no_entities=alerts_for_no_entities,
                wait_for_scheduled_alerts=wait_for_scheduled_alerts,
            )

    def test_use_same_approach_allows_zero_entity_scheduled_alert(self) -> None:
        """Scheduled alert with 0 entities is complete when use_same_approach and alerts_for_no_entities are True."""
        async def run_test() -> None:
            manager = _build_manager()
            alert = _build_incident_alert(product_component_name=SCHEDULED_ALERT_TYPE_STRING)
            incident = _build_incident(alerts=[alert])
            manager.fetch_scheduled_alerts = AsyncMock()
            manager.get_incident_entities = AsyncMock(return_value=[])

            await self._run_adjust_incident(
                manager,
                incident,
                use_same_approach=True,
                alerts_for_no_entities=True,
                wait_for_scheduled_alerts=False,
            )

            manager.fetch_scheduled_alerts.assert_not_awaited()
            self.assertTrue(alert.fully_fetched)
            self.assertTrue(incident.fully_fetched)

        asyncio.run(run_test())

    def test_use_same_approach_allows_zero_entity_nrt_alert(self) -> None:
        """NRT alert with 0 entities is complete when use_same_approach and alerts_for_no_entities are True."""
        async def run_test() -> None:
            manager = _build_manager()
            alert = _build_incident_alert(product_component_name=NRT_ALERT_TYPE_STRING)
            incident = _build_incident(alerts=[alert])
            manager.fetch_scheduled_alerts = AsyncMock()
            manager.get_incident_entities = AsyncMock(return_value=[])

            await self._run_adjust_incident(
                manager,
                incident,
                use_same_approach=True,
                alerts_for_no_entities=True,
                wait_for_scheduled_alerts=False,
            )

            manager.fetch_scheduled_alerts.assert_not_awaited()
            self.assertTrue(alert.fully_fetched)
            self.assertTrue(incident.fully_fetched)

        asyncio.run(run_test())

    def test_use_same_approach_zero_entity_scheduled_alert_blocked_when_alerts_for_no_entities_disabled(
        self,
    ) -> None:
        """Scheduled alert with 0 entities remains incomplete when alerts_for_no_entities is False."""
        async def run_test() -> None:
            manager = _build_manager()
            alert = _build_incident_alert(product_component_name=SCHEDULED_ALERT_TYPE_STRING)
            incident = _build_incident(alerts=[alert])
            manager.get_incident_entities = AsyncMock(return_value=[])

            await self._run_adjust_incident(
                manager,
                incident,
                use_same_approach=True,
                alerts_for_no_entities=False,
                wait_for_scheduled_alerts=False,
            )

            self.assertFalse(alert.fully_fetched)
            self.assertFalse(incident.fully_fetched)

        asyncio.run(run_test())

    def test_use_same_approach_entity_fetch_failure_stays_incomplete(self) -> None:
        """Scheduled alert with entities=None (API failure) remains incomplete even if alerts_for_no_entities=True."""
        async def run_test() -> None:
            manager = _build_manager()
            alert = _build_incident_alert(product_component_name=SCHEDULED_ALERT_TYPE_STRING)
            incident = _build_incident(alerts=[alert])
            manager.get_incident_entities = AsyncMock(return_value=None)

            await self._run_adjust_incident(
                manager,
                incident,
                use_same_approach=True,
                alerts_for_no_entities=True,
                wait_for_scheduled_alerts=False,
            )

            self.assertFalse(alert.fully_fetched)
            self.assertFalse(incident.fully_fetched)

        asyncio.run(run_test())

    def test_default_approach_zero_entity_scheduled_alert_waits_for_kql_events(self) -> None:
        """With use_same_approach=False and failed KQL fetch, 0-entity Scheduled alert remains incomplete."""
        async def run_test() -> None:
            manager = _build_manager()
            alert = _build_incident_alert(product_component_name=SCHEDULED_ALERT_TYPE_STRING)
            incident = _build_incident(alerts=[alert])
            manager._get_alerts_by_id_parsed = AsyncMock(return_value=[])
            manager.get_incident_entities = AsyncMock(return_value=[])

            await self._run_adjust_incident(
                manager,
                incident,
                use_same_approach=False,
                alerts_for_no_entities=True,
                wait_for_scheduled_alerts=False,
            )

            self.assertFalse(alert.fully_fetched)
            self.assertFalse(incident.fully_fetched)

        asyncio.run(run_test())

    def test_use_same_approach_does_not_wait_for_scheduled_alert_with_entities(self) -> None:
        """wait_for_scheduled_alerts must not block entity-bearing Scheduled alerts when use_same_approach=True."""
        async def run_test() -> None:
            manager = _build_manager()
            alert = _build_incident_alert(product_component_name=SCHEDULED_ALERT_TYPE_STRING)
            incident = _build_incident(alerts=[alert])
            entity = Mock()
            manager.get_incident_entities = AsyncMock(return_value=[entity])

            await self._run_adjust_incident(
                manager,
                incident,
                use_same_approach=True,
                alerts_for_no_entities=False,
                wait_for_scheduled_alerts=True,
            )

            self.assertTrue(alert.fully_fetched)
            self.assertTrue(incident.fully_fetched)
            self.assertEqual(alert.entities, [entity])

        asyncio.run(run_test())

    def test_use_same_approach_does_not_wait_for_scheduled_alert_zero_entities(self) -> None:
        """All three flags enabled with 0-entity NRT alert completes immediately."""
        async def run_test() -> None:
            manager = _build_manager()
            alert = _build_incident_alert(product_component_name=NRT_ALERT_TYPE_STRING)
            incident = _build_incident(alerts=[alert])
            manager.get_incident_entities = AsyncMock(return_value=[])

            await self._run_adjust_incident(
                manager,
                incident,
                use_same_approach=True,
                alerts_for_no_entities=True,
                wait_for_scheduled_alerts=True,
            )

            self.assertTrue(alert.fully_fetched)
            self.assertTrue(incident.fully_fetched)

        asyncio.run(run_test())

    def test_default_approach_waits_for_scheduled_alert_when_enabled(self) -> None:
        """With use_same_approach=False and wait_for_scheduled_alerts=True, missing scheduled_alert stays incomplete."""
        async def run_test() -> None:
            manager = _build_manager()
            alert = _build_incident_alert(product_component_name=SCHEDULED_ALERT_TYPE_STRING)
            incident = _build_incident(alerts=[alert])
            manager._get_alerts_by_id_parsed = AsyncMock(return_value=[])
            manager.get_incident_entities = AsyncMock(return_value=[Mock()])

            await self._run_adjust_incident(
                manager,
                incident,
                use_same_approach=False,
                alerts_for_no_entities=True,
                wait_for_scheduled_alerts=True,
            )

            self.assertFalse(alert.fully_fetched)
            self.assertFalse(incident.fully_fetched)

        asyncio.run(run_test())

    def test_size_limit_exceeded_preserves_fully_fetched_with_zero_entities(self) -> None:
        """KQL response-size error must not be overwritten to fully_fetched=False by set_entities_data."""
        async def run_test() -> None:
            manager = _build_manager()
            alert = _build_incident_alert(product_component_name=SCHEDULED_ALERT_TYPE_STRING)
            incident = _build_incident(alerts=[alert])
            scheduled_alert = _build_scheduled_alert(system_alert_id=alert.properties.system_alert_id)
            manager._get_alerts_by_id_parsed = AsyncMock(return_value=[scheduled_alert])
            manager._get_alert_events = AsyncMock(
                side_effect=MicrosoftAzureSentinelManagerError(RESPONSE_SIZE_ERROR)
            )
            manager.get_incident_entities = AsyncMock(return_value=[])

            await self._run_adjust_incident(
                manager,
                incident,
                use_same_approach=False,
                alerts_for_no_entities=False,
                wait_for_scheduled_alerts=True,
            )

            self.assertTrue(getattr(alert.scheduled_alert, "size_limit_exceeded", False))
            self.assertTrue(alert.fully_fetched)
            self.assertTrue(incident.fully_fetched)

        asyncio.run(run_test())

    def test_size_limit_exceeded_still_fetches_entities_and_marks_complete(self) -> None:
        """KQL response-size error still populates available entities and preserves fully_fetched=True."""
        async def run_test() -> None:
            manager = _build_manager()
            alert = _build_incident_alert(product_component_name=SCHEDULED_ALERT_TYPE_STRING)
            incident = _build_incident(alerts=[alert])
            scheduled_alert = _build_scheduled_alert(
                system_alert_id=alert.properties.system_alert_id,
                size_limit_exceeded=True,
            )
            alert.scheduled_alert = scheduled_alert
            alert.events_fetched = True

            entity = Mock()
            manager.get_incident_entities = AsyncMock(return_value=[entity])

            with patch(RAISE_IF_TIMEOUT_TARGET, return_value=None):
                await manager.set_entities_data(
                    alert=alert,
                    incident=incident,
                    connector_starting_time=0,
                    python_process_timeout=60,
                    backlog_ids={},
                    alerts_for_no_entities=False,
                    wait_for_scheduled_alerts=True,
                    use_same_approach=False,
                )

            self.assertEqual(alert.entities, [entity])
            self.assertTrue(alert.fully_fetched)

        asyncio.run(run_test())

    def test_non_size_kql_failure_with_zero_entities_stays_incomplete(self) -> None:
        """Non-size KQL error with 0 entities remains incomplete for backlog retry."""
        async def run_test() -> None:
            manager = _build_manager()
            alert = _build_incident_alert(product_component_name=SCHEDULED_ALERT_TYPE_STRING)
            incident = _build_incident(alerts=[alert])
            scheduled_alert = _build_scheduled_alert(system_alert_id=alert.properties.system_alert_id)
            manager._get_alerts_by_id_parsed = AsyncMock(return_value=[scheduled_alert])
            manager._get_alert_events = AsyncMock(
                side_effect=MicrosoftAzureSentinelManagerError("Transient query error")
            )
            manager.get_incident_entities = AsyncMock(return_value=[])

            await self._run_adjust_incident(
                manager,
                incident,
                use_same_approach=False,
                alerts_for_no_entities=True,
                wait_for_scheduled_alerts=False,
            )

            self.assertFalse(getattr(alert.scheduled_alert, "size_limit_exceeded", False))
            self.assertFalse(alert.fully_fetched)
            self.assertFalse(incident.fully_fetched)

        asyncio.run(run_test())

    def test_incident_connector_v2_ingests_zero_entity_scheduled_alert_on_first_cycle(
        self,
    ) -> None:
        """IncidentConnectorV2 passes filters and creates events on Cycle 1 without backlogging."""
        async def run_test() -> None:
            manager = _build_manager()
            alert = _build_incident_alert(product_component_name=SCHEDULED_ALERT_TYPE_STRING)
            incident = _build_incident(alerts=[alert])
            manager.get_incident_entities = AsyncMock(return_value=[])

            await self._run_adjust_incident(
                manager,
                incident,
                use_same_approach=True,
                alerts_for_no_entities=True,
                wait_for_scheduled_alerts=True,
            )

            connector = object.__new__(IssuesConnector)
            connector._logger = Mock()
            connector._siemplify = MagicMock()
            connector._siemplify.whitelist = []
            connector._connector_start_time = 1000
            connector._params = types.SimpleNamespace(
                use_dynamic_list_as_a_blocklist=False,
                incidents_tags_to_ingest=[],
                backlog_expiration_timer=60,
                use_same_approach=True,
                create_extra_events_for_all_entities=False,
                product_field_fallback=["ProductName", "properties_providerName"],
                fallback_logic_debug=False,
            )
            connector._context = types.SimpleNamespace(backlog_ids={})

            self.assertTrue(connector.pass_filters(incident))
            self.assertEqual(connector.context.backlog_ids, {})
            events = connector.build_events_data(incident, incident.raw_to_flat_data())
            self.assertEqual(len(events), 1)

        asyncio.run(run_test())


if __name__ == "__main__":
    unittest.main()

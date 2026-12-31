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

import unittest
from typing import TYPE_CHECKING
from unittest.mock import MagicMock, patch

from soar_sdk.SiemplifyConnectors import SiemplifyConnectorExecution
from TIPCommon.envcommon import EnvironmentHandleForDBSystem
from TIPCommon.smp_io import read_ids as tip_read_ids
from TIPCommon.smp_io import write_ids as tip_write_ids

from cyberint.connectors import AlertsConnector
from cyberint.core import UtilsManager

if TYPE_CHECKING:
    from collections.abc import Callable


class TestCyberintAlertsConnector(unittest.TestCase):
    """Unit tests for Cyberint Alerts Connector."""

    def setUp(self) -> None:
        """Sets up connector patches and mock alert objects for each test."""
        self.mock_alert = MagicMock()
        self.mock_alert.id = "alert-123"
        self.mock_alert.title = "Test Alert"
        self.mock_alert.description = "Test alert description"
        self.mock_alert.severity = "high"
        self.mock_alert.type = "phishing"
        self.mock_alert.created_date = "2026-08-14T07:00:00"
        self.mock_alert.rule_generator = "TestRule"
        self.mock_alert.ticket_id = "123"
        self.mock_alert.environment = "Default Environment"
        self.mock_alert.device_product = "Cyberint"
        self.mock_alert.as_event.return_value = {"event": "data"}
        mock_alert_info = MagicMock()
        mock_alert_info.rule_generator = "phishing"
        mock_alert_info.ticket_id = "alert-123"
        mock_alert_info.environment = "Default"
        mock_alert_info.device_product = "CyberInt"
        self.mock_alert.get_alert_info.return_value = mock_alert_info

        self.mock_siemplify_cls = self.enterContext(
            patch("cyberint.connectors.AlertsConnector.SiemplifyConnectorExecution")
        )
        self.mock_extract_param = self.enterContext(
            patch("cyberint.connectors.AlertsConnector.extract_connector_param")
        )
        self.mock_is_overflowed = self.enterContext(
            patch("cyberint.connectors.AlertsConnector.is_overflowed", return_value=True)
        )
        self.mock_manager_cls = self.enterContext(
            patch("cyberint.connectors.AlertsConnector.CyberintManager")
        )
        self.mock_get_environment_common = self.enterContext(
            patch("cyberint.connectors.AlertsConnector.get_environment_common")
        )
        self.enterContext(
            patch(
                "cyberint.connectors.AlertsConnector.get_last_success_time",
                return_value="2026-08-14T06:00:00Z",
            )
        )
        self.enterContext(
            patch("cyberint.connectors.AlertsConnector.read_ids", return_value=[])
        )
        self.enterContext(patch("cyberint.connectors.AlertsConnector.save_timestamp"))
        self.enterContext(patch("cyberint.connectors.AlertsConnector.write_ids"))
        self.enterContext(
            patch(
                "cyberint.connectors.AlertsConnector.is_approaching_timeout",
                return_value=False,
            )
        )
        self.enterContext(
            patch("cyberint.connectors.AlertsConnector.pass_filters", return_value=True)
        )

        self.mock_siemplify = MagicMock()
        self.mock_siemplify.whitelist = []
        self.mock_siemplify_cls.return_value = self.mock_siemplify

        mock_env = MagicMock()
        mock_env.get_environment.return_value = "Default"
        self.mock_get_environment_common.return_value = mock_env

        mock_manager = MagicMock()
        mock_manager.get_alerts.return_value = [self.mock_alert]
        self.mock_manager_cls.return_value = mock_manager

    def _create_param_side_effect(self, disable_overflow: bool = False) -> Callable[..., object]:
        """Creates a mock side effect function for siemplify.get_connector_context_property."""
        param_map: dict[str, object] = {
            "Disable Overflow": disable_overflow,
            "API Root": "https://test.cyberint.io",
            "API Key": "test-key",
            "Verify SSL": True,
            "PythonProcessTimeout": 180,
            "Max Hours Backwards": 1,
            "Max Alerts To Fetch": 100,
            "Use whitelist as a blacklist": False,
            "DeviceProductField": "Product Name",
        }

        def param_side_effect(
            siemplify: MagicMock,
            param_name: str | None = None,
            **kwargs: object,
        ) -> object:
            """Mock parameter retrieval lookup."""
            param = param_name or kwargs.get("param_name")
            if param in param_map:
                return param_map[param]
            return kwargs.get("default_value")

        return param_side_effect

    def test_overflow_alert_skipped_when_disable_overflow_is_false(self) -> None:
        """Test that an alert found to be overflowed is skipped when Disable Overflow is False."""
        self.mock_extract_param.side_effect = self._create_param_side_effect(
            disable_overflow=False
        )

        AlertsConnector.main(is_test_run=False)

        self.mock_is_overflowed.assert_called_once()
        self.mock_siemplify.LOGGER.info.assert_any_call(
            "phishing-alert-123-Default-CyberInt found as overflow alert. Skipping..."
        )

    def test_overflow_alert_processed_when_disable_overflow_is_true(self) -> None:
        """Test that an alert is processed when Disable Overflow is True even if overflow is met."""
        self.mock_extract_param.side_effect = self._create_param_side_effect(
            disable_overflow=True
        )

        AlertsConnector.main(is_test_run=False)

        self.mock_is_overflowed.assert_not_called()
        self.mock_siemplify.LOGGER.info.assert_any_call(
            "phishing-alert-123-Default-CyberInt is processing (overflow protection disabled)."
        )
        self.mock_siemplify.LOGGER.info.assert_any_call("Alert alert-123 was created.")


def _make_db_backed_siemplify(
    shared_db: dict[tuple[str, str], str],
    run_folder: str,
    connector_id: str = "test-connector-id",
) -> MagicMock:
    """Builds a connector siemplify mock whose context properties live in shared_db.

    Args:
        shared_db: In-memory dict emulating the platform connector context DB.
        run_folder: Local run folder of the pod (never shared between pods).
        connector_id: Connector identifier used as the DB context key.

    Returns:
        A MagicMock spec'd as SiemplifyConnectorExecution backed by shared_db.
    """
    siemplify = MagicMock(spec=SiemplifyConnectorExecution)
    siemplify.LOGGER = MagicMock()
    siemplify.context = MagicMock()
    siemplify.whitelist = []
    siemplify.run_folder = run_folder
    siemplify.context.connector_info.identifier = connector_id
    siemplify.get_connector_context_property.side_effect = lambda identifier, key: shared_db.get((identifier, key))
    siemplify.set_connector_context_property.side_effect = lambda identifier, key, value: shared_db.__setitem__(
        (identifier, key), value
    )
    return siemplify


class TestCyberintDbBackedIdPersistence(unittest.TestCase):
    """Tests for DB-backed alert ID persistence across multi-replica pods (b/597377971)."""

    def test_alerts_connector_imports_tipcommon_smp_io(self) -> None:
        """AlertsConnector must use TIPCommon.smp_io read_ids and write_ids."""
        self.assertIs(AlertsConnector.read_ids, tip_read_ids)
        self.assertIs(AlertsConnector.write_ids, tip_write_ids)

    def test_db_backed_ids_prevent_duplicates_across_pods_without_shared_fs(self) -> None:
        """Two pods with isolated local disks share processed alert IDs via DB context."""
        shared_db: dict[tuple[str, str], str] = {}
        pod_a = _make_db_backed_siemplify(shared_db, "/nonexistent/pod-a")
        pod_b = _make_db_backed_siemplify(shared_db, "/nonexistent/pod-b")

        # Pod A: first run has no stored IDs; processes alert ALERT-001 and persists to DB
        existing_ids_a = tip_read_ids(pod_a)
        self.assertEqual(existing_ids_a, [])
        tip_write_ids(pod_a, [*existing_ids_a, "ALERT-001"])

        # Pod B: different pod with no shared filesystem reads ALERT-001 from DB and skips it
        existing_ids_b = tip_read_ids(pod_b)
        self.assertEqual(existing_ids_b, ["ALERT-001"])

        alert = MagicMock()
        alert.id = "ALERT-001"
        filtered = UtilsManager.filter_old_alerts(pod_b.LOGGER, [alert], existing_ids_b)
        self.assertEqual(filtered, [])

    def test_utils_manager_read_write_ids_delegate_to_db_backed_tipcommon(self) -> None:
        """UtilsManager.read_ids/write_ids stay backward-compatible for custom connectors."""
        shared_db: dict[tuple[str, str], str] = {}
        siemplify = _make_db_backed_siemplify(shared_db, "/nonexistent/custom-pod", connector_id="custom-connector-id")

        self.assertEqual(UtilsManager.read_ids(siemplify), [])
        self.assertTrue(UtilsManager.write_ids(siemplify, ["ALERT-002", "ALERT-003"]))
        self.assertEqual(UtilsManager.read_ids(siemplify), ["ALERT-002", "ALERT-003"])

    def test_utils_manager_write_ids_returns_false_and_logs_on_db_failure(self) -> None:
        """UtilsManager.write_ids logs the error and returns False when the DB write fails."""
        siemplify = _make_db_backed_siemplify({}, "/nonexistent/failing-pod")
        db_error = Exception("DB unavailable")

        with patch("cyberint.core.UtilsManager.tip_write_ids", side_effect=db_error) as mock_tip_write_ids:
            result = UtilsManager.write_ids(siemplify, ["ALERT-004"])

        self.assertFalse(result)
        mock_tip_write_ids.assert_called_once()
        siemplify.LOGGER.exception.assert_called_once_with("Failed writing IDs to DataStream.")
        siemplify.LOGGER.info.assert_not_called()

    def test_connector_main_skips_alert_already_ingested_by_another_pod(self) -> None:
        """Two AlertsConnector.main runs on isolated pods ingest a shared alert only once."""
        shared_db: dict[tuple[str, str], str] = {}
        pod_a = _make_db_backed_siemplify(shared_db, "/nonexistent/pod-a")
        pod_b = _make_db_backed_siemplify(shared_db, "/nonexistent/pod-b")

        alert_info = MagicMock()
        alert_info.rule_generator = "phishing"
        alert_info.ticket_id = "ALERT-001"
        alert_info.environment = "Default"
        alert_info.device_product = "CyberInt"
        alert = MagicMock()
        alert.id = "ALERT-001"
        alert.type = "phishing"
        alert.get_alert_info.return_value = alert_info

        params: dict[str, object] = {
            "API Root": "https://test.cyberint.io",
            "API Key": "test-key",
            "Verify SSL": True,
            "PythonProcessTimeout": 180,
            "Max Hours Backwards": 1,
            "Max Alerts To Fetch": 100,
            "Use whitelist as a blacklist": False,
            "DeviceProductField": "Product Name",
            "Disable Overflow": True,
        }

        def param_side_effect(
            siemplify: MagicMock,
            param_name: str | None = None,
            **kwargs: object,
        ) -> object:
            """Mock connector parameter lookup."""
            return params.get(param_name, kwargs.get("default_value"))

        def get_alerts_side_effect(existing_ids: list[str], **_: object) -> list[MagicMock]:
            """Emulates the Cyberint API returning ALERT-001 filtered by existing IDs."""
            return UtilsManager.filter_old_alerts(MagicMock(), [alert], existing_ids)

        connector_module = "cyberint.connectors.AlertsConnector"
        with (
            patch(
                f"{connector_module}.SiemplifyConnectorExecution",
                side_effect=[pod_a, pod_b],
            ),
            patch(
                f"{connector_module}.extract_connector_param",
                side_effect=param_side_effect,
            ),
            patch(f"{connector_module}.CyberintManager") as mock_manager_cls,
            patch(f"{connector_module}.get_environment_common"),
            patch(
                f"{connector_module}.get_last_success_time",
                return_value="2026-08-14T06:00:00Z",
            ),
            patch(f"{connector_module}.save_timestamp"),
            patch(f"{connector_module}.is_approaching_timeout", return_value=False),
        ):
            mock_manager_cls.return_value.get_alerts.side_effect = get_alerts_side_effect

            AlertsConnector.main(is_test_run=False)
            AlertsConnector.main(is_test_run=False)

        pod_a.return_package.assert_called_once_with([alert_info])
        pod_b.return_package.assert_called_once_with([])
        pod_a.LOGGER.info.assert_any_call("Alert ALERT-001 was created.")
        pod_b.LOGGER.info.assert_any_call("Successfully loaded 1 existing alerts from ids file")
        observer = _make_db_backed_siemplify(shared_db, "/nonexistent/observer-pod")
        self.assertEqual(tip_read_ids(observer), ["ALERT-001"])

    def test_get_environment_common_uses_tipcommon_db_handle(self) -> None:
        """UtilsManager.get_environment_common uses TIPCommon without local map.json on DB platforms."""
        siemplify = MagicMock(spec=SiemplifyConnectorExecution)
        siemplify.LOGGER = MagicMock()
        siemplify.run_folder = "/nonexistent/pod-env"
        siemplify.context = MagicMock()
        siemplify.context.connector_info.environment = "Default Environment"

        env_common = UtilsManager.get_environment_common(siemplify, "env_field", ".*")

        self.assertIsInstance(env_common, EnvironmentHandleForDBSystem)
        self.assertEqual(env_common.get_environment({"env_field": "Prod"}), "Prod")
        self.assertEqual(env_common.get_environment({}), "Default Environment")

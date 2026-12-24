from __future__ import annotations

from typing import TYPE_CHECKING, Never

import pytest

from vega.core.constants import (
    MAX_ALERTS_IN_CASE_DEFAULT,
    MAX_EVENTS_PER_ALERT_DEFAULT,
    MSG_BAD_REQUEST,
    MSG_INVALID_ACCESS_KEY_ID,
    PARAM_MAX_ALERTS_IN_CASE,
    PARAM_MAX_EVENTS_IN_ALERT,
)
from vega.core.exceptions import VegaBadRequestException, VegaUnauthorizedException, VegaValidationException
from vega.core.utils import (
    ConnectorConfig,
    coerce_int_in_range,
    format_test_connection_summary,
    resolve_incident_filters,
    validate_connector_fields,
)
from vega.core.VegaManager import VegaClientConfig, VegaManager

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


class DummySession:
    trust_env = False
    verify = True


def _valid_config(**overrides: object) -> ConnectorConfig:
    values = {
        "api_root": "https://api.vega.io",
        "access_key_id": "kid",
        "access_key": "secret",
        "lookback_minutes": "5",
        "backfill_days": "30",
        "incident_severities": "",
        "incident_user_statuses": "",
        "incident_investigation_statuses": "",
        "incident_verdicts": "",
        "python_timeout": "930",
    }
    values.update(overrides)
    return ConnectorConfig(**values)


def _manager() -> VegaManager:
    return VegaManager(
        VegaClientConfig(
            api_root="https://api.vega.io",
            access_key_id="kid",
            access_key="secret",
        ),
        session=DummySession(),
        sleeper=lambda _seconds: None,
    )


def test_validate_connector_fields_accepts_valid_values() -> None:
    validate_connector_fields(_valid_config())


def test_validate_connector_fields_lists_every_invalid_field() -> None:
    with pytest.raises(VegaValidationException) as exc:
        validate_connector_fields(
            _valid_config(
                api_root="http://not-https.example",
                access_key_id="",
                lookback_minutes="999",
                incident_severities="URGENT",
                python_timeout="abc",
            )
        )
    text = str(exc.value)
    assert "Cannot run the Vega Alerts and Incidents Connector" in text
    assert "API Root" in text
    assert "Access Key ID" in text
    assert "Fetch Lookback Minutes" in text
    assert "Incident Severities to Fetch" in text
    assert "PythonProcessTimeout" in text
    assert "URGENT" in text


def test_coerce_int_in_range_falls_back_for_empty_and_out_of_range() -> None:
    value, note = coerce_int_in_range(
        "",
        PARAM_MAX_ALERTS_IN_CASE,
        1,
        90,
        MAX_ALERTS_IN_CASE_DEFAULT,
    )
    assert value == MAX_ALERTS_IN_CASE_DEFAULT
    assert note and "using default" in note

    value, note = coerce_int_in_range(
        "0",
        PARAM_MAX_EVENTS_IN_ALERT,
        0,
        200,
        MAX_EVENTS_PER_ALERT_DEFAULT,
    )
    assert value == 0
    assert note is None

    value, note = coerce_int_in_range("999", PARAM_MAX_ALERTS_IN_CASE, 1, 90, MAX_ALERTS_IN_CASE_DEFAULT)
    assert value == MAX_ALERTS_IN_CASE_DEFAULT
    assert note and "outside" in note

    value, note = coerce_int_in_range("12", PARAM_MAX_EVENTS_IN_ALERT, 0, 200, MAX_EVENTS_PER_ALERT_DEFAULT)
    assert value == 12
    assert note is None


def test_format_test_connection_summary_lists_counts() -> None:
    text = format_test_connection_summary(incident_count=12, sample_count=5)
    assert "Successfully connected to Vega." in text
    assert "- Vega incidents: 12" in text
    assert "Showing 5 sample alert(s) below. Nothing was ingested." in text
    assert "related" not in text.lower()


def test_format_test_connection_summary_includes_config_notes() -> None:
    text = format_test_connection_summary(
        incident_count=1,
        sample_count=1,
        notes=["Max Alerts in Case value 0 is outside 1-90; using default 30."],
    )
    assert "Configuration notes:" in text
    assert "using default 30" in text


def test_test_connection_maps_graphql_400_to_invalid_access_key_id() -> None:
    manager = _manager()

    def _get_alerts(_variables: SingleJson, max_records: int | None = None) -> Never:
        raise VegaBadRequestException(MSG_BAD_REQUEST)

    manager.get_alerts = _get_alerts  # type: ignore[method-assign]
    manager.login = lambda: "session"  # type: ignore[method-assign]
    with pytest.raises(VegaUnauthorizedException) as exc:
        manager.test_connection()
    assert MSG_INVALID_ACCESS_KEY_ID in str(exc.value)


def test_resolve_incident_filters_accepts_empty() -> None:
    filters = resolve_incident_filters({
        "incident_severities": "",
        "incident_user_statuses": "",
        "incident_investigation_statuses": "",
        "incident_verdicts": "",
    })
    assert filters["severities"] is None

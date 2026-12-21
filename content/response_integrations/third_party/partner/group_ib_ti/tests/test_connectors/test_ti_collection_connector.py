"""TI Collection Connector.

Synthetic pages pin the mechanics (cursor, bounds, grouping, priority, hunting rules, masking);
the fixture replays in TestFixtureReplay pin the real record shapes per collection.
"""

from __future__ import annotations

import json

import pytest
from integration_testing.platform.external_context import MockExternalContext
from integration_testing.platform.script_output import MockConnectorOutput
from integration_testing.set_meta import set_metadata

from group_ib_ti.connectors import ti_collection_connector
from group_ib_ti.core.case_feeds import CASE_COLLECTIONS
from group_ib_ti.core.config import Config

from ..common import failed_run
from ..core.product import MockGroupIBTI
from ..core.session import GroupIBTISession, query_params

COLLECTION = "compromised/account_group"
CURSOR = 1760000000000000
PLANT = "PLANTED-SECRET-7f3a"
PARAMS = {
    "API login": "analyst@example.com",
    "API key": "test-api-key",
    "API URL": "https://tap.group-ib.com/api/v2/",
    "Verify SSL": "true",
    "Collection": COLLECTION,
    "Apply hunting rules": "true",
    "Start date": "2026-10-12",
    "Default case severity": "Medium",
    "Max records per run": "200",
    "DeviceProductField": "device_product",
    "EventClassId": "event_type",
    "PythonProcessTimeout": "630",
}


def _account(rid: str, seq: int, severity: str | None = "red", **extra) -> dict:
    record = {
        "id": rid,
        "login": f"user-{rid}@masked.invalid",
        "password": PLANT,
        "dateFirstSeen": "2026-10-12T08:00:00+00:00",
        "dateLastSeen": "2026-10-13T09:30:00+00:00",
        "service": {"domain": "mail.example.com", "url": "https://mail.example.com/login", "host": None, "ip": None},
        "events": [
            {
                "id": f"ev-{rid}",
                "client": {"ipv4": {"ip": "192.0.2.10", "countryName": "Example"}},
                "malware": {"name": "RedLine"},
                "additionalData": {"raw": PLANT, "indexed": {"pcname": "DESKTOP-1", "hwid": "HW-1"}},
            }
        ],
        "evaluation": {"severity": severity, "tlp": "red", "admiraltyCode": "A2"} if severity else None,
        "portalLink": f"https://tap.group-ib.com/cd/accounts?id={rid}",
        "seqUpdate": seq,
    }
    record.update(extra)
    return record


def _page(records: list[dict]) -> dict:
    return {"count": len(records), "items": records, "seqUpdate": records[-1]["seqUpdate"]}


def _saved_timestamps(external_context: MockExternalContext) -> list:
    return [v for k, v in external_context._rows.items() if k.endswith("timestamp")]  # noqa: SLF001 - test-only peek at the mock store


def _alerts(output: MockConnectorOutput) -> list:
    return output.results.json_output.alerts


class TestCursor:
    @set_metadata(parameters=PARAMS)
    def test_first_run_bootstraps_from_a_collection_scoped_dated_cursor(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.set_feed(COLLECTION, [_page([_account("a1", CURSOR + 1)])], CURSOR)

        ti_collection_connector.main()

        first = gib_session.request_history[0].request
        assert first.url.path == "/api/v2/sequence_list"
        assert query_params(first) == {"date": "2026-10-12", "collection": COLLECTION}
        assert gib.updated_requests[0][1]["seqUpdate"] == str(CURSOR)
        assert gib_session.auth.username == "analyst@example.com"

    @set_metadata(parameters=PARAMS)
    def test_a_cursor_of_one_is_rejected_instead_of_starting_a_backfill(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_feed(COLLECTION, [_page([_account("a1", 2)])], 1)

        with failed_run(connector_output, ValueError, match="refusing to start a full backfill"):
            ti_collection_connector.main()

        assert gib.updated_requests == []

    @set_metadata(parameters=PARAMS)
    def test_the_stored_cursor_wins_over_start_date(
        self,
        connector_output: MockConnectorOutput,
        external_context: MockExternalContext,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
    ) -> None:
        # Run 1 bootstraps and saves CURSOR + 1; run 2 (same context store) must continue from it.
        gib.set_feed(COLLECTION, [_page([_account("a1", CURSOR + 1)])], CURSOR)
        ti_collection_connector.main()
        assert _saved_timestamps(external_context) == [json.dumps(CURSOR + 1)]
        gib.set_feed(COLLECTION, [_page([_account("a2", CURSOR + 2)])], CURSOR)
        gib_session.request_history.clear()
        gib.updated_requests.clear()

        ti_collection_connector.main()

        paths = [r.request.url.path for r in gib_session.request_history]
        assert "/api/v2/sequence_list" not in paths
        # Run 1 stored the id it delivered at CURSOR + 1, so run 2 backs up one and drops that id.
        assert gib.updated_requests[0][1]["seqUpdate"] == str(CURSOR + 1 - 1)
        assert _saved_timestamps(external_context) == [json.dumps(CURSOR + 2)]

    @set_metadata(parameters=PARAMS)
    def test_the_cursor_is_saved_once_after_the_last_consumed_portion(
        self, connector_output: MockConnectorOutput, external_context: MockExternalContext, gib: MockGroupIBTI
    ) -> None:
        pages = [_page([_account("a1", CURSOR + 1), _account("a2", CURSOR + 2)]), _page([_account("a3", CURSOR + 3)])]
        gib.set_feed(COLLECTION, pages, CURSOR)

        ti_collection_connector.main()

        assert len(gib.updated_requests) == 3  # two pages + the empty terminal one
        assert _saved_timestamps(external_context) == [json.dumps(CURSOR + 3)]
        assert len(_alerts(connector_output)) == 3

    @set_metadata(parameters=PARAMS)
    def test_an_empty_feed_saves_nothing_and_returns_no_alerts(
        self, connector_output: MockConnectorOutput, external_context: MockExternalContext, gib: MockGroupIBTI
    ) -> None:
        gib.set_feed(COLLECTION, [], CURSOR)

        ti_collection_connector.main()

        assert _saved_timestamps(external_context) == []
        assert _alerts(connector_output) == []


class TestBounds:
    @set_metadata(parameters={**PARAMS, "Max records per run": "3"})
    def test_max_records_stops_on_a_portion_boundary_and_saves_that_portions_cursor(
        self, connector_output: MockConnectorOutput, external_context: MockExternalContext, gib: MockGroupIBTI
    ) -> None:
        pages = [
            _page([_account("a1", CURSOR + 1), _account("a2", CURSOR + 2)]),
            _page([_account("a3", CURSOR + 3), _account("a4", CURSOR + 4)]),
            _page([_account("a5", CURSOR + 5)]),
        ]
        gib.set_feed(COLLECTION, pages, CURSOR)

        ti_collection_connector.main()

        assert len(gib.updated_requests) == 2  # the third page is left for the next run
        assert len(_alerts(connector_output)) == 4
        assert _saved_timestamps(external_context) == [json.dumps(CURSOR + 4)]

    @set_metadata(parameters={**PARAMS, "Max records per run": "3"})
    def test_portion_limit_follows_max_records_and_the_cap_table(self, connector_output, gib: MockGroupIBTI) -> None:
        gib.set_feed(COLLECTION, [], CURSOR)

        ti_collection_connector.main()

        assert gib.updated_requests[0][1]["limit"] == "3"


class TestHuntingRules:
    @set_metadata(parameters=PARAMS)
    def test_on_by_default_sends_1(self, connector_output, gib: MockGroupIBTI) -> None:
        gib.set_feed(COLLECTION, [], CURSOR)
        ti_collection_connector.main()
        assert gib.updated_requests[0][1]["apply_hunting_rules"] == "1"

    @set_metadata(parameters={**PARAMS, "Apply hunting rules": "false"})
    def test_off_omits_the_parameter_and_never_sends_0(self, connector_output, gib: MockGroupIBTI) -> None:
        gib.set_feed(COLLECTION, [], CURSOR)
        ti_collection_connector.main()
        for _, params in gib.updated_requests:
            assert "apply_hunting_rules" not in params
            assert "0" not in params.values()


class TestAlerts:
    @set_metadata(parameters=PARAMS)
    def test_alert_shape_grouping_and_priority(self, connector_output: MockConnectorOutput, gib: MockGroupIBTI) -> None:
        gib.set_feed(COLLECTION, [_page([_account("a1", CURSOR + 1, severity="red")])], CURSOR)

        ti_collection_connector.main()

        (alert,) = _alerts(connector_output)
        assert alert.ticket_id == "a1"
        assert alert.source_grouping_identifier == "a1"
        assert alert.display_id == f"{COLLECTION}:a1:{CURSOR + 1}"
        assert alert.name == "Compromised account: mail.example.com / user-a1@masked.invalid"
        assert alert.rule_generator.startswith(Config.GC_RULE_GENERATOR_PREFIX + " ")
        assert (
            alert.rule_generator
            == f"{Config.GC_RULE_GENERATOR_PREFIX} {COLLECTION}: mail.example.com / user-a1@masked.invalid"
        )
        assert alert.priority == 100  # red -> Critical
        assert alert.start_time == alert.end_time == 1791883800000  # dateLastSeen 2026-10-13T09:30Z
        assert alert.device_vendor == Config.GC_ALERT_VENDOR
        assert alert.device_product == Config.GC_ALERT_PRODUCT
        assert alert.source_system_url == "https://tap.group-ib.com/cd/accounts?id=a1"
        (event,) = alert.events
        assert event["event_type"] == COLLECTION
        assert event["device_product"] == Config.GC_ALERT_PRODUCT
        assert event["record_id"] == "a1"
        assert event["StartTime"] == event["EndTime"] == 1791883800000
        # Flattened by SiemplifyUtils.dict_to_flat: the keys ontology_mapping.yaml refers to.
        assert event["service_domain"] == "mail.example.com"
        assert event["login"] == "user-a1@masked.invalid"
        assert event["events_1_client_ipv4_ip"] == "192.0.2.10"

    @set_metadata(parameters=PARAMS)
    def test_duplicate_ids_within_a_run_collapse_into_one_alert(self, connector_output, gib: MockGroupIBTI) -> None:
        pages = [_page([_account("a1", CURSOR + 1)]), _page([_account("a1", CURSOR + 7), _account("a2", CURSOR + 8)])]
        gib.set_feed(COLLECTION, pages, CURSOR)

        ti_collection_connector.main()

        assert [a.ticket_id for a in _alerts(connector_output)] == ["a1", "a2"]

    @set_metadata(parameters={**PARAMS, "Default case severity": "Low"})
    def test_records_without_evaluation_take_the_default_severity(self, connector_output, gib: MockGroupIBTI) -> None:
        gib.set_feed(COLLECTION, [_page([_account("a1", CURSOR + 1, severity=None)])], CURSOR)

        ti_collection_connector.main()

        assert _alerts(connector_output)[0].priority == 40

    @set_metadata(parameters={**PARAMS, "Mask sensitive data": "true"})  # Masking is opt-in
    def test_no_planted_secret_reaches_the_package_or_the_log(
        self, caplog: pytest.LogCaptureFixture, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_feed(COLLECTION, [_page([_account("a1", CURSOR + 1)])], CURSOR)

        with caplog.at_level("DEBUG"):
            ti_collection_connector.main()

        (alert,) = _alerts(connector_output)
        dumped = json.dumps(alert.events) + json.dumps(vars(alert), default=str)
        assert PLANT not in dumped
        assert PLANT not in caplog.text
        (event,) = alert.events
        assert event["password"] == "********"
        assert event["events_1_additionalData_raw"].startswith("[masked raw, ")
        assert event["events_1_additionalData_indexed_pcname"] == "DESKTOP-1"  # device fingerprint kept

    @set_metadata(parameters=PARAMS)
    def test_long_lists_are_cut_and_counted(self, connector_output, gib: MockGroupIBTI) -> None:
        many = [{"id": f"ev-{i}", "malware": {"name": "RedLine"}} for i in range(25)]
        gib.set_feed(COLLECTION, [_page([_account("a1", CURSOR + 1, events=many)])], CURSOR)

        ti_collection_connector.main()

        (event,) = _alerts(connector_output)[0].events
        assert event["events_count"] == 25
        assert "events_20_id" in event and "events_21_id" not in event

    @set_metadata(parameters=PARAMS)
    def test_a_record_without_an_id_is_skipped_not_fatal(self, connector_output, gib: MockGroupIBTI) -> None:
        bad = _account("x", CURSOR + 1)
        bad["id"] = None
        gib.set_feed(COLLECTION, [_page([bad, _account("a2", CURSOR + 2)])], CURSOR)

        ti_collection_connector.main()

        assert [a.ticket_id for a in _alerts(connector_output)] == ["a2"]


class TestParameters:
    @set_metadata(parameters={**PARAMS, "Collection": "ioc/primary"})
    def test_an_ioc_collection_is_refused_before_any_request(
        self, connector_output, gib_session: GroupIBTISession
    ) -> None:
        with failed_run(connector_output, ValueError, match="not one this connector polls"):
            ti_collection_connector.main()
        assert gib_session.request_history == []

    @set_metadata(parameters={**PARAMS, "Default case severity": "Urgent"})
    def test_an_unknown_default_severity_is_refused(self, connector_output, gib_session: GroupIBTISession) -> None:
        with failed_run(connector_output, ValueError, match="Default case severity"):
            ti_collection_connector.main()
        assert gib_session.request_history == []

    @set_metadata(parameters={**PARAMS, "Verify SSL": "false"})
    def test_verify_ssl_reaches_the_http_session(self, connector_output, gib: MockGroupIBTI, gib_session) -> None:
        gib.set_feed(COLLECTION, [], CURSOR)
        ti_collection_connector.main()
        assert gib_session.verify is False

    @set_metadata(parameters=PARAMS)
    def test_script_name_is_the_collection_connector(self, connector_output, gib: MockGroupIBTI) -> None:
        import SiemplifyConnectors

        gib.set_feed(COLLECTION, [], CURSOR)
        seen: list[str] = []
        original = SiemplifyConnectors.SiemplifyConnectorExecution.return_package

        def spy(self, *args, **kwargs):
            seen.append(self.script_name)
            return original(self, *args, **kwargs)

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(SiemplifyConnectors.SiemplifyConnectorExecution, "return_package", spy)
            ti_collection_connector.main()

        assert seen == [Config.GC_COLLECTION_CONNECTOR_SCRIPT_NAME]

    def test_the_definition_offers_every_scoped_collection_and_nothing_else(self) -> None:
        import yaml

        from ..common import INTEGRATION_PATH

        doc = yaml.safe_load(
            (INTEGRATION_PATH / "connectors" / "ti_collection_connector.yaml").read_text(encoding="utf-8")
        )
        assert doc["name"] == Config.GC_COLLECTION_CONNECTOR_SCRIPT_NAME
        params = {p["name"]: p for p in doc["parameters"]}
        description = params["Collection"]["description"]
        for collection in CASE_COLLECTIONS:
            assert collection in description
        assert "ioc/" not in description.replace("IoC collections are not", "")
        assert params["Apply hunting rules"]["default_value"] is True
        assert params["Collection"]["default_value"] in CASE_COLLECTIONS


class TestBoundsAndMaskingPerPortion:
    """Bounds and masking apply to each portion."""

    @set_metadata(parameters={**PARAMS, "Max records per run": "0"})
    def test_max_records_below_one_is_refused_before_any_request(
        self, connector_output, gib_session: GroupIBTISession
    ) -> None:
        with failed_run(connector_output, ValueError, match="Max records per run"):
            ti_collection_connector.main()
        assert gib_session.request_history == []

    @set_metadata(parameters={**PARAMS, "Collection": "osi/public_leak", "Max records per run": "200"})
    def test_public_leak_runs_are_capped_in_code(
        self, caplog: pytest.LogCaptureFixture, connector_output, gib: MockGroupIBTI
    ) -> None:
        # Single records weigh MBs: the YAML default stays 200 for every other feed, the code caps this one.
        gib.set_feed("osi/public_leak", [], CURSOR)

        with caplog.at_level("INFO"):
            ti_collection_connector.main()

        assert gib.updated_requests[0][1]["limit"] == "10"
        assert (
            "osi/public_leak" in caplog.text and "Max records per run" in caplog.text and "capped to 10" in caplog.text
        )

    @set_metadata(parameters={**PARAMS, "Mask sensitive data": "true"})  # Masking is opt-in
    def test_records_are_masked_per_portion_before_they_are_buffered(
        self, monkeypatch: pytest.MonkeyPatch, connector_output, gib: MockGroupIBTI
    ) -> None:
        # No run-wide raw buffer: what the drain hands on is already masked.
        seen: list[dict] = []
        original = ti_collection_connector.build_alerts

        def spy(siemplify, profile, records, default_priority):
            seen.extend(records)
            return original(siemplify, profile, records, default_priority)

        monkeypatch.setattr(ti_collection_connector, "build_alerts", spy)
        gib.set_feed(COLLECTION, [_page([_account("a1", CURSOR + 1)])], CURSOR)

        ti_collection_connector.main()

        assert seen and all(r["password"] == "********" for r in seen) and PLANT not in json.dumps(seen)
        assert len(_alerts(connector_output)) == 1


class TestAlertBuildFailureLog:
    @set_metadata(parameters=PARAMS)
    def test_a_failing_alert_build_logs_the_class_and_id_never_the_exception_text(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        connector_output: MockConnectorOutput,
        gib: MockGroupIBTI,
    ) -> None:
        # An exception raised while building one alert can carry field values in its
        # text; the log names the exception class and the record id only (the IMC connector's rule, core/imc.py).
        gib.set_feed(COLLECTION, [_page([_account("a1", CURSOR + 1), _account("a2", CURSOR + 2)])], CURSOR)
        real_build = ti_collection_connector.build_alert

        def flaky(siemplify, profile, record, rid, default_priority):
            if rid == "a1":
                raise KeyError(f"value {PLANT} not mappable")
            return real_build(siemplify, profile, record, rid, default_priority)

        monkeypatch.setattr(ti_collection_connector, "build_alert", flaky)
        with caplog.at_level("INFO"):
            ti_collection_connector.main()

        assert [a.ticket_id for a in _alerts(connector_output)] == ["a2"]
        assert "KeyError" in caplog.text and "a1" in caplog.text
        assert PLANT not in caplog.text and "Traceback" not in caplog.text

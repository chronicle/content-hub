"""TI IoC Connector."""

from __future__ import annotations

import json

import pytest
from integration_testing.platform.external_context import MockExternalContext
from integration_testing.platform.script_output import MockConnectorOutput
from integration_testing.set_meta import set_metadata

from group_ib_ti.connectors import ti_ioc_connector
from group_ib_ti.core.config import Config

from ..common import failed_run
from ..core.product import MockGroupIBTI, load_fixture
from ..core.session import GroupIBTISession, query_params

COLLECTION = "ioc/primary"
CURSOR = 17922816000000
PARAMS = {
    "API login": "analyst@example.com",
    "API key": "test-api-key",
    "API URL": "https://tap.group-ib.com/api/v2/",
    "Verify SSL": "true",
    "IoC type": "network",
    "Minimum risk score": "",
    "Include unscored IoCs": "true",
    "Start date": "2026-10-18",
    "Max records per run": "500",
    "DeviceProductField": "device_product",
    "EventClassId": "event_type",
    "PythonProcessTimeout": "630",
}


def _feed(gib: MockGroupIBTI, pages: list[dict]) -> None:
    gib.set_feed(COLLECTION, pages, CURSOR)


def _alerts(output: MockConnectorOutput) -> list:
    return output.results.json_output.alerts


def _saved(external_context: MockExternalContext) -> list:
    return [v for k, v in external_context._rows.items() if k.endswith("timestamp")]  # noqa: SLF001


def _net(rid, seq, ip=None, score=None, domain=None):
    record = {
        "id": rid,
        "type": "network",
        "dateLastSeen": "2026-10-17T22:18:41Z",
        "ip": [],
        "domain": [],
        "url": [],
        "seqUpdate": seq,
    }
    if ip:
        record["ip"] = [{"ip": ip, **({"riskScore": score} if score is not None else {})}]
    if domain:
        record["domain"] = [{"domain": domain, **({"riskScore": score} if score is not None else {})}]
    return record


def _page(records):
    return {"count": len(records), "items": records, "seqUpdate": records[-1]["seqUpdate"]}


class TestRequests:
    @set_metadata(parameters=PARAMS)
    def test_network_type_sends_the_exact_q_filter_and_no_hunting_or_risk_params(
        self, connector_output, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        _feed(gib, [])
        ti_ioc_connector.main()
        first = gib_session.request_history[0].request
        assert query_params(first) == {"date": "2026-10-18", "collection": COLLECTION}
        _, params = gib.updated_requests[0]
        assert params["q"] == "type:network"
        assert params["seqUpdate"] == str(CURSOR)
        assert params["limit"] == "100"
        assert "risk_score" not in params and "apply_hunting_rules" not in params

    @set_metadata(parameters={**PARAMS, "IoC type": "File", "Minimum risk score": "80"})
    def test_min_score_travels_server_side_as_risk_score_next_to_q(self, connector_output, gib: MockGroupIBTI) -> None:
        _feed(gib, [])
        ti_ioc_connector.main()
        _, params = gib.updated_requests[0]
        assert params["q"] == "type:file"
        assert params["risk_score"] == "80"

    @set_metadata(parameters={**PARAMS, "Minimum risk score": "80"})
    def test_risk_score_is_not_sent_to_sequence_list(self, connector_output, gib: MockGroupIBTI, gib_session) -> None:
        _feed(gib, [])
        ti_ioc_connector.main()
        first = gib_session.request_history[0].request
        assert first.url.path == "/api/v2/sequence_list"
        assert "risk_score" not in query_params(first)

    @pytest.mark.parametrize("bad", ["101", "-1", "abc"])
    def test_invalid_min_score_is_refused_before_any_request(
        self, bad, connector_output: MockConnectorOutput, gib_session: GroupIBTISession
    ) -> None:
        @set_metadata(parameters={**PARAMS, "Minimum risk score": bad})
        def run():
            ti_ioc_connector.main()

        with failed_run(connector_output, ValueError, match="Minimum risk score"):
            run()
        assert gib_session.request_history == []

    @set_metadata(parameters={**PARAMS, "IoC type": "url"})
    def test_unknown_ioc_type_is_refused(
        self, connector_output: MockConnectorOutput, gib_session: GroupIBTISession
    ) -> None:
        with failed_run(connector_output, ValueError, match="IoC type"):
            ti_ioc_connector.main()
        assert gib_session.request_history == []


class TestAlerts:
    @set_metadata(parameters=PARAMS)
    def test_one_alert_per_portion_grouped_per_type_per_day(
        self, connector_output: MockConnectorOutput, external_context: MockExternalContext, gib: MockGroupIBTI
    ) -> None:
        pages = [
            _page([_net("a", CURSOR + 1, ip="198.51.100.1", score=95), _net("b", CURSOR + 2, domain="ioc-b.example")]),
            _page([_net("c", CURSOR + 3, ip="198.51.100.3", score=0)]),
        ]
        _feed(gib, pages)

        ti_ioc_connector.main()

        alerts = _alerts(connector_output)
        assert len(alerts) == 2
        first, second = alerts
        assert first.display_id == f"{COLLECTION}:network:{CURSOR + 2}"
        assert second.display_id == f"{COLLECTION}:network:{CURSOR + 3}"
        assert first.source_grouping_identifier == second.source_grouping_identifier
        assert first.source_grouping_identifier.startswith(f"{COLLECTION}:network:20")
        assert first.rule_generator.startswith(f"{Config.GC_RULE_GENERATOR_PREFIX} {COLLECTION}: network ")
        assert first.name == "Group-IB IoCs (network): 2 indicators"
        assert first.priority == 100  # highest score 95 -> Critical
        assert second.priority == 40  # a lone 0 -> Low
        assert [(e["ioc_type"], e["ioc"], e["risk_level"]) for e in first.events] == [
            ("ip", "198.51.100.1", "Critical"),
            ("domain", "ioc-b.example", "Unknown"),
        ]
        assert first.events[0]["event_type"] == COLLECTION
        assert first.events[0]["device_product"] == Config.GC_ALERT_PRODUCT
        assert first.events[0]["StartTime"] == 1792275521000  # dateLastSeen
        assert _saved(external_context) == [json.dumps(CURSOR + 3)]

    @set_metadata(parameters={**PARAMS, "Include unscored IoCs": "false"})
    def test_unscored_off_drops_the_domain_and_an_empty_portion_makes_no_alert(
        self, connector_output: MockConnectorOutput, external_context: MockExternalContext, gib: MockGroupIBTI
    ) -> None:
        pages = [
            _page([_net("b", CURSOR + 2, domain="ioc-b.example")]),
            _page([_net("a", CURSOR + 3, ip="198.51.100.1", score=95)]),
        ]
        _feed(gib, pages)

        ti_ioc_connector.main()

        alerts = _alerts(connector_output)
        assert [a.display_id for a in alerts] == [f"{COLLECTION}:network:{CURSOR + 3}"]
        assert _saved(external_context) == [json.dumps(CURSOR + 3)]  # the empty portion still advances the cursor

    @set_metadata(parameters={**PARAMS, "Minimum risk score": "80"})
    def test_min_score_prunes_elements_the_server_let_through(self, connector_output, gib: MockGroupIBTI) -> None:
        record = _net("a", CURSOR + 1, ip="198.51.100.1", score=95)
        record["domain"] = [{"domain": "ioc-low.example", "riskScore": 10}]
        _feed(gib, [_page([record])])

        ti_ioc_connector.main()

        (alert,) = _alerts(connector_output)
        assert [e["ioc"] for e in alert.events] == ["198.51.100.1"]

    @set_metadata(parameters=PARAMS)
    def test_duplicate_indicators_within_a_portion_collapse(self, connector_output, gib: MockGroupIBTI) -> None:
        _feed(
            gib,
            [
                _page([
                    _net("a", CURSOR + 1, ip="198.51.100.1", score=95),
                    _net("b", CURSOR + 2, ip="198.51.100.1", score=50),
                ])
            ],
        )
        ti_ioc_connector.main()
        (alert,) = _alerts(connector_output)
        assert len(alert.events) == 1

    @set_metadata(parameters={**PARAMS, "Max records per run": "2"})
    def test_max_records_stops_on_a_portion_boundary(
        self, connector_output, external_context: MockExternalContext, gib: MockGroupIBTI
    ) -> None:
        pages = [
            _page([
                _net("a", CURSOR + 1, ip="198.51.100.1", score=95),
                _net("b", CURSOR + 2, ip="198.51.100.2", score=95),
            ]),
            _page([_net("c", CURSOR + 3, ip="198.51.100.3", score=95)]),
        ]
        _feed(gib, pages)
        ti_ioc_connector.main()
        assert len(gib.updated_requests) == 1
        assert _saved(external_context) == [json.dumps(CURSOR + 2)]

    @set_metadata(parameters={**PARAMS, "Start date": "2026-10-18"})
    def test_a_degenerate_cursor_starts_at_the_cursor_computed_for_the_day(
        self, connector_output, gib: MockGroupIBTI
    ) -> None:
        # ioc/primary's cursor unit is known to the library, so a `sequence_list` answer of 1 is replaced by the cursor
        # of the day's start (midnight UTC less three hours) and the run starts there - never at 0 or 1.
        gib.set_feed(COLLECTION, [], 1)
        ti_ioc_connector.main()
        computed = 1792270800 * 10_000  # 2026-10-17T21:00:00Z in ioc/primary's unit
        sent = [params.get("seqUpdate") for _, params in gib.updated_requests]
        assert sent[-1] == str(computed) and "limit" in gib.updated_requests[-1][1]
        assert "0" not in sent and None not in sent


class TestFixtureReplay:
    @set_metadata(parameters=PARAMS)
    def test_network_page(self, connector_output: MockConnectorOutput, gib: MockGroupIBTI) -> None:
        page = load_fixture("ioc_primary_network_page.json")
        gib.set_feed(COLLECTION, [page], load_fixture("sequence_list_ioc_primary.json")["list"][COLLECTION])

        ti_ioc_connector.main()

        (alert,) = _alerts(connector_output)
        assert len(alert.events) == 5
        assert alert.priority == 100
        assert {e["ioc_type"] for e in alert.events} == {"ip", "domain"}
        assert all(e["ioc"].startswith("198.51.100.") or e["ioc"].endswith(".example") for e in alert.events)

    @set_metadata(parameters={**PARAMS, "IoC type": "file"})
    def test_file_page(self, connector_output: MockConnectorOutput, gib: MockGroupIBTI) -> None:
        page = load_fixture("ioc_primary_file_page.json")
        gib.set_feed(COLLECTION, [page], CURSOR)

        ti_ioc_connector.main()

        (alert,) = _alerts(connector_output)
        assert len(alert.events) == 5
        assert all(e["ioc_type"] == "hash" and len(e["sha256"]) == 64 for e in alert.events)
        assert gib.updated_requests[0][1]["q"] == "type:file"


class TestDefinition:
    def test_yaml_matches_the_code(self) -> None:
        import yaml

        from ..common import INTEGRATION_PATH

        doc = yaml.safe_load((INTEGRATION_PATH / "connectors" / "ti_ioc_connector.yaml").read_text(encoding="utf-8"))
        assert doc["name"] == Config.GC_IOC_CONNECTOR_SCRIPT_NAME
        params = {p["name"]: p for p in doc["parameters"]}
        assert "default_value" not in params["Minimum risk score"]  # the user decides
        assert params["Include unscored IoCs"]["default_value"] is True
        assert params["IoC type"]["default_value"] == "network"
        assert "Apply hunting rules" not in params  # a no-op on ioc/primary

    def test_the_two_score_parameters_say_how_they_work_together(self) -> None:
        import yaml

        from ..common import INTEGRATION_PATH

        doc = yaml.safe_load((INTEGRATION_PATH / "connectors" / "ti_ioc_connector.yaml").read_text(encoding="utf-8"))
        params = {p["name"]: " ".join(p["description"].split()) for p in doc["parameters"]}
        unscored, minimum = params["Include unscored IoCs"], params["Minimum risk score"]
        # The switch works with a minimum set too: a record that passes the server's filter on one high-scored
        # indicator can hold others without a score.
        assert "Only effective" not in unscored and "drops unscored records before" not in unscored
        assert "with or without Minimum risk score" in unscored and "turn this off" in unscored
        assert "Include unscored IoCs" in minimum
        readme = " ".join((INTEGRATION_PATH / "README.md").read_text(encoding="utf-8").split())
        assert "Only effective with an empty threshold" not in readme

    @set_metadata(parameters={**PARAMS, "Minimum risk score": "80"})
    def test_no_log_line_claims_the_switch_does_nothing(self, caplog, gib: MockGroupIBTI) -> None:
        gib.set_feed(COLLECTION, [], CURSOR)
        with caplog.at_level("INFO"):
            ti_ioc_connector.main()
        assert "has no effect" not in caplog.text

    def test_script_name_is_the_ioc_connector(self, gib: MockGroupIBTI) -> None:
        import SiemplifyConnectors

        gib.set_feed(COLLECTION, [], CURSOR)
        seen: list[str] = []
        original = SiemplifyConnectors.SiemplifyConnectorExecution.return_package

        def spy(self, *args, **kwargs):
            seen.append(self.script_name)
            return original(self, *args, **kwargs)

        @set_metadata(parameters=PARAMS)
        def run():
            ti_ioc_connector.main()

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(SiemplifyConnectors.SiemplifyConnectorExecution, "return_package", spy)
            run()
        assert seen == [Config.GC_IOC_CONNECTOR_SCRIPT_NAME]


class TestBounds:
    @set_metadata(parameters={**PARAMS, "Max records per run": "0"})
    def test_max_records_below_one_is_refused_before_any_request(
        self, connector_output: MockConnectorOutput, gib_session
    ) -> None:
        with failed_run(connector_output, ValueError, match="Max records per run"):
            ti_ioc_connector.main()
        assert gib_session.request_history == []


def test_two_portions_that_share_one_feed_position_get_distinct_alert_ids(connector_output, gib, monkeypatch) -> None:
    # A tie group larger than the page is read in two portions with the same top
    # seqUpdate (the doubled page); `display_id` carried only that position, so the two alerts
    # collided. Grouping stays per type and day.
    from integration_testing.set_meta import set_metadata

    from group_ib_ti.connectors import ti_ioc_connector
    from group_ib_ti.core import feed

    monkeypatch.setattr(feed, "TIE_SEEN_LIMIT", 500)  # remember the whole group, so the doubled page splits it in two
    tie = CURSOR + 5
    records = [_net(f"t{n:03d}", tie, ip=f"198.51.100.{n % 250 + 1}", score=95) for n in range(150)]
    gib.set_cursor_feed(COLLECTION, records, CURSOR)
    set_metadata(parameters={**PARAMS, "Max records per run": "500"})(ti_ioc_connector.main)()

    alerts = connector_output.results.json_output.alerts
    assert len(alerts) == 2
    assert len({a.display_id for a in alerts}) == 2 and len({a.ticket_id for a in alerts}) == 2
    assert len({a.source_grouping_identifier for a in alerts}) == 1

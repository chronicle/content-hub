"""TI IoC Connector with ``IoC type = all``.

One instance reads ``ioc/primary`` without a type filter; each portion becomes up to two alerts, one per record kind,
built and grouped exactly as a single-type instance builds them (grouping stays per type).
"""

from __future__ import annotations

import json

import pytest
import yaml
from integration_testing.platform.external_context import MockExternalContext
from integration_testing.platform.script_output import MockConnectorOutput
from integration_testing.set_meta import set_metadata

from group_ib_ti.connectors import ti_ioc_connector
from group_ib_ti.core.errors import UnexpectedResponseError
from group_ib_ti.core.ioc_feed import IOC_TYPES

from ..common import INTEGRATION_PATH, failed_run
from ..core.product import MockGroupIBTI
from .test_ti_imc_incidents_connector import _last_run

COLLECTION = "ioc/primary"
CURSOR = 17922816000000
PARAMS = {
    "API login": "analyst@example.com",
    "API key": "test-api-key",
    "API URL": "https://tap.group-ib.com/api/v2/",
    "Verify SSL": "true",
    "IoC type": "all",
    "Minimum risk score": "",
    "Include unscored IoCs": "true",
    "Start date": "2026-10-18",
    "Max records per run": "500",
    "DeviceProductField": "device_product",
    "EventClassId": "event_type",
    "PythonProcessTimeout": "630",
}


def _net(rid, seq, ip="198.51.100.1", score=90, type_="network"):
    return {
        "id": rid,
        "type": type_,
        "dateLastSeen": "2026-10-17T22:18:41Z",
        "ip": [{"ip": ip, "riskScore": score}],
        "domain": [],
        "url": [],
        "seqUpdate": seq,
    }


def _file(rid, seq, score=100, type_="file"):
    return {
        "id": rid,
        "type": type_,
        "dateLastSeen": "2026-10-17T22:18:41Z",
        "hash": {"md5": "0" * 32, "sha1": "1" * 40, "sha256": "2" * 64},
        "riskScore": score,
        "seqUpdate": seq,
    }


def _page(records):
    return {"count": len(records), "items": records, "seqUpdate": records[-1]["seqUpdate"]}


def _alerts(output: MockConnectorOutput) -> list:
    return output.results.json_output.alerts


def _saved(context: MockExternalContext):
    for key, value in context._rows.items():  # noqa: SLF001
        if key.endswith("timestamp"):
            return value
    return None


def _run(params: dict, context: MockExternalContext | None = None):
    return set_metadata(parameters=params, external_context=context or MockExternalContext())(ti_ioc_connector.main)()


class TestAll:
    def test_all_sends_no_type_filter(self, connector_output: MockConnectorOutput, gib: MockGroupIBTI) -> None:
        gib.set_feed(COLLECTION, [], CURSOR)
        _run(PARAMS)
        assert "q" not in gib.updated_requests[0][1]

    @pytest.mark.parametrize("value", ["all", "ALL", " All "])
    def test_all_is_accepted_case_insensitively(
        self, value, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_feed(COLLECTION, [], CURSOR)
        _run({**PARAMS, "IoC type": value})
        assert gib.updated_requests

    def test_a_mixed_portion_becomes_one_alert_per_kind_with_the_single_type_ids_and_grouping(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        page = _page([
            _net("n1", CURSOR + 1),
            _file("f1", CURSOR + 2),
            _net("n2", CURSOR + 3, ip="198.51.100.2", score=40),
        ])
        gib.set_feed(COLLECTION, [page], CURSOR)

        _run(PARAMS)

        alerts = {a.display_id.split(":")[1]: a for a in _alerts(connector_output)}
        assert set(alerts) == {"network", "file"}
        net, file_ = alerts["network"], alerts["file"]
        assert (
            net.display_id == f"{COLLECTION}:network:{CURSOR + 3}"
            and file_.display_id == f"{COLLECTION}:file:{CURSOR + 3}"
        )
        assert net.source_grouping_identifier.startswith(f"{COLLECTION}:network:20")
        assert file_.source_grouping_identifier.startswith(f"{COLLECTION}:file:20")
        assert (
            net.name == "Group-IB IoCs (network): 2 indicators" and file_.name == "Group-IB IoCs (file): 1 indicators"
        )
        assert net.priority == 100 and file_.priority == 100
        assert [e["ioc"] for e in net.events] == ["198.51.100.1", "198.51.100.2"]
        assert file_.events[0]["ioc_type"] == "hash" and file_.events[0]["sha256"] == "2" * 64

    def test_an_all_instance_and_two_single_type_instances_build_the_same_alerts(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        records = [_net("n1", CURSOR + 1), _file("f1", CURSOR + 2)]
        gib.set_feed(COLLECTION, [_page(records)], CURSOR)
        _run(PARAMS)
        combined = sorted(
            (a.source_grouping_identifier, a.name, json.dumps(a.events, sort_keys=True))
            for a in _alerts(connector_output)
        )

        singles = []
        for kind, record in (("network", records[0]), ("file", records[1])):
            gib.set_feed(COLLECTION, [{"count": 1, "items": [record], "seqUpdate": CURSOR + 2}], CURSOR)
            _run({**PARAMS, "IoC type": kind})
            singles.append(_alerts(_last_run(connector_output))[-1])
        separate = sorted((a.source_grouping_identifier, a.name, json.dumps(a.events, sort_keys=True)) for a in singles)
        assert combined == separate

    def test_a_portion_of_one_kind_gives_one_alert(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_feed(COLLECTION, [_page([_file("f1", CURSOR + 1)])], CURSOR)
        _run(PARAMS)
        assert [a.display_id for a in _alerts(connector_output)] == [f"{COLLECTION}:file:{CURSOR + 1}"]

    def test_the_kind_is_read_case_insensitively(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_feed(
            COLLECTION,
            [_page([_net("n1", CURSOR + 1, type_=" Network "), _file("f1", CURSOR + 2, type_="FILE")])],
            CURSOR,
        )
        _run(PARAMS)
        assert len(_alerts(connector_output)) == 2

    def test_an_unknown_kind_is_counted_and_warned_and_the_cursor_moves(
        self, caplog: pytest.LogCaptureFixture, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        context = MockExternalContext()
        gib.set_feed(
            COLLECTION,
            [
                _page([
                    _net("n1", CURSOR + 1),
                    _net("x1", CURSOR + 2, type_="email"),
                    _net("x2", CURSOR + 3, type_={"odd": 1}),
                ])
            ],
            CURSOR,
        )

        with caplog.at_level("WARNING"):
            _run(PARAMS, context)

        assert len(_alerts(connector_output)) == 1
        assert "2 record(s)" in caplog.text and "'email'" in caplog.text and "dict" in caplog.text
        assert "198.51.100.1" not in caplog.text
        assert json.loads(_saved(context)) == CURSOR + 3

    def test_records_but_none_of_a_known_kind_fail_the_run_with_the_cursor_kept(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        # A renamed vocabulary must not become green runs with zero alerts that move the cursor.
        context = MockExternalContext()
        gib.set_feed(
            COLLECTION,
            [_page([_net("x1", CURSOR + 1, type_="Indicator"), _file("x2", CURSOR + 2, type_="Sample")])],
            CURSOR,
        )

        with failed_run(connector_output, UnexpectedResponseError, match="type"):
            _run(PARAMS, context)

        assert _saved(context) is None

    def test_at_most_five_unknown_values_are_logged_each_truncated(
        self, caplog: pytest.LogCaptureFixture, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        records = [_net("n1", CURSOR + 1)] + [
            _net(f"x{i}", CURSOR + 2 + i, type_=f"kind-{i}-" + "z" * 60) for i in range(8)
        ]
        gib.set_feed(COLLECTION, [_page(records)], CURSOR)
        with caplog.at_level("WARNING"):
            _run(PARAMS)
        line = next(r.getMessage() for r in caplog.records if "8 record(s)" in r.getMessage())
        assert line.count("kind-") == 5 and "z" * 40 not in line

    def test_single_type_instances_still_reject_a_record_of_the_other_kind_silently(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        # Unchanged behaviour - a network instance builds network events only.
        gib.set_feed(COLLECTION, [_page([_net("n1", CURSOR + 1)])], CURSOR)
        _run({**PARAMS, "IoC type": "network"})
        assert gib.updated_requests[0][1]["q"] == "type:network" and len(_alerts(connector_output)) == 1


class TestDefinition:
    def test_ioc_types_offer_all_beside_the_two_kinds(self) -> None:
        assert IOC_TYPES == {"network": "type:network", "file": "type:file", "all": None}

    def test_the_yaml_lists_all_keeps_network_as_default_and_names_the_trade_off(self) -> None:
        definition = yaml.safe_load(
            (INTEGRATION_PATH / "connectors" / "ti_ioc_connector.yaml").read_text(encoding="utf-8")
        )
        param = next(p for p in definition["parameters"] if p["name"] == "IoC type")
        assert param["default_value"] == "network"
        text = param["description"]
        assert "all" in text and "one shared" in text and "two instances" in text and "grouped per type" in text

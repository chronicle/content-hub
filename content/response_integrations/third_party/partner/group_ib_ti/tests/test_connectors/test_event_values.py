"""What a TI Collection Connector event holds, checked on every synthetic record of every collection.

A value Group-IB did not send is an empty field, never the text ``None``: the ontology makes an entity from any
non-empty mapped field, so that text became a URL, domain or address entity called "None". ``false`` and ``0`` are
kept as they were sent. Every field an ontology row reads is in every event of its collection.
"""

from __future__ import annotations

import copy

import pytest
import yaml

from group_ib_ti.connectors.ti_collection_connector import build_event
from group_ib_ti.core.case_feeds import CONNECTOR_COLLECTIONS, ENTITY_FIELDS, record_id

from ..common import INTEGRATION_PATH, synthetic_records

ROWS = yaml.safe_load((INTEGRATION_PATH / "ontology_mapping.yaml").read_text(encoding="utf-8"))


def _page(collection: str) -> list[dict]:
    return synthetic_records(collection)


def _event(collection: str, record: dict) -> dict:
    profile = CONNECTOR_COLLECTIONS[collection]
    return build_event(profile, record, record_id(profile, record) or "x", 0)


def _entities(collection: str, event: dict) -> list[tuple[str, object]]:
    """The entities the ontology makes from ``event``: one per mapped field that holds a value."""
    return [
        (row["security_event_file_name"], event[row["raw_data_primary_field_match_term"]])
        for row in ROWS
        if row["event_name"] == collection and event.get(row["raw_data_primary_field_match_term"]) not in ("", None)
    ]


def _leaves(node, out: list) -> list:
    if isinstance(node, dict):
        for value in node.values():
            _leaves(value, out)
    elif isinstance(node, list):
        for value in node:
            _leaves(value, out)
    else:
        out.append(node)
    return out


COLLECTIONS = sorted(CONNECTOR_COLLECTIONS)


class TestOnEveryRecord:
    @pytest.mark.parametrize("collection", COLLECTIONS)
    def test_no_field_holds_the_text_none(self, collection: str) -> None:
        for record in _page(collection):
            assert "None" not in _leaves(record, [])  # the synthetic records hold no such string themselves
            event = _event(collection, record)
            assert [key for key, value in event.items() if value == "None"] == []

    @pytest.mark.parametrize("collection", COLLECTIONS)
    def test_no_entity_is_made_of_a_missing_value(self, collection: str) -> None:
        for record in _page(collection):
            for field, value in _entities(collection, _event(collection, record)):
                assert str(value).strip().lower() not in ("none", "null", ""), field

    @pytest.mark.parametrize("collection", COLLECTIONS)
    def test_every_field_an_ontology_row_reads_is_in_the_event(self, collection: str) -> None:
        mapped = [r["raw_data_primary_field_match_term"] for r in ROWS if r["event_name"] == collection]
        for record in _page(collection):
            event = _event(collection, record)
            assert [field for field in mapped if field not in event] == []

    def test_false_and_zero_are_kept_as_sent(self) -> None:
        kept = 0
        for collection in COLLECTIONS:
            for record in _page(collection):
                event = _event(collection, record)
                for key, value in record.items():
                    if value is False or (value == 0 and isinstance(value, (int, float)) and value is not False):
                        assert event[key] == value and type(event[key]) is type(value), f"{collection}: {key}"
                        kept += 1
        assert kept > 10  # the pages do hold such values


def test_the_mapped_fields_are_the_ontology_rows() -> None:
    from_rows: dict[str, list[str]] = {}
    for row in ROWS:
        if row["event_name"] in CONNECTOR_COLLECTIONS:
            from_rows.setdefault(row["event_name"], []).append(row["raw_data_primary_field_match_term"])
    assert {name: sorted(fields) for name, fields in ENTITY_FIELDS.items()} == {
        name: sorted(fields) for name, fields in from_rows.items()
    }


class TestARecordWithoutTheValue:
    def test_an_account_without_a_service_domain_gets_no_domain_entity(self) -> None:
        record = copy.deepcopy(_page("compromised/account_group")[0])
        record["service"]["domain"] = None
        event = _event("compromised/account_group", record)
        assert event["service_domain"] == ""
        assert "DestinationDomain" not in dict(_entities("compromised/account_group", event))

    def test_an_account_without_a_service_object_gets_none_either(self) -> None:
        record = copy.deepcopy(_page("compromised/account_group")[0])
        record["service"] = None
        event = _event("compromised/account_group", record)
        assert event["service"] == "" and event["service_domain"] == ""

    def test_an_account_event_without_c2_data_gets_no_url_entity(self) -> None:
        record = copy.deepcopy(_page("compromised/account_group")[0])
        record["events"][0]["cnc"] = {"cnc": "", "domain": None, "ipv4": None, "ipv6": None, "url": None}
        event = _event("compromised/account_group", record)
        assert event["events_1_cnc_url"] == "" and event["events_1_cnc_domain"] == ""
        assert "DestinationURL" not in dict(_entities("compromised/account_group", event))

    def test_a_card_without_shop_data_gets_no_url_domain_or_address_entity(self) -> None:
        record = copy.deepcopy(_page("compromised/bank_card_group")[0])
        record["events"][0]["cnc"] = None
        event = _event("compromised/bank_card_group", record)
        assert (event["events_1_cnc_url"], event["events_1_cnc_domain"], event["events_1_cnc_ipv4_ip"]) == ("", "", "")
        made = dict(_entities("compromised/bank_card_group", event))
        assert not {"DestinationURL", "DestinationDomain", "DestinationAddress"} & set(made)

    def test_a_masked_card_without_a_source_address_gets_no_address_entity(self) -> None:
        record = copy.deepcopy(_page("compromised/masked_card")[0])
        record["cnc"]["ipv4"] = {"ip": None}
        event = _event("compromised/masked_card", record)
        assert event["cnc_ipv4_ip"] == ""
        assert "DestinationAddress" not in dict(_entities("compromised/masked_card", event))


class TestAForumPost:
    def test_the_url_entity_is_the_whole_address_and_the_domain_entity_a_host(self) -> None:
        record = copy.deepcopy(_page("darkweb/forums")[0])
        record["domain"], record["url"] = "https://synthetic-forum.example/", "index.php?topic=5001"
        event = _event("darkweb/forums", record)
        made = dict(_entities("darkweb/forums", event))
        assert made["DestinationURL"] == "https://synthetic-forum.example/index.php?topic=5001"
        assert made["DestinationDomain"] == "synthetic-forum.example"
        assert (event["domain"], event["url"]) == (
            "https://synthetic-forum.example/",
            "index.php?topic=5001",
        )  # as sent

    def test_a_post_without_an_address_gets_no_url_entity(self) -> None:
        record = copy.deepcopy(_page("darkweb/forums")[0])
        record["url"] = ""
        event = _event("darkweb/forums", record)
        assert event["post_url"] == "" and "DestinationURL" not in dict(_entities("darkweb/forums", event))

    def test_the_synthetic_page_has_the_feeds_shape(self) -> None:
        # The feed's `domain` carries the scheme and `url` is relative to it.
        for record in _page("darkweb/forums"):
            assert record["domain"].startswith(("http://", "https://")) and "://" not in record["url"]

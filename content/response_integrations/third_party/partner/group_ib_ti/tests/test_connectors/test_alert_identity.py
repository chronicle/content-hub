"""An alert says which Group-IB item it is about, without opening its events.

Its description names the collection and the record id and carries the link that opens the record in the Group-IB
portal; ``source_system_url`` holds the same link. Both are built from the collection, the id and a link that passed
the link check - never from the record's content, so a card number or a post never reaches them.
"""

from __future__ import annotations

import types

import pytest

from group_ib_ti.connectors.ti_collection_connector import build_alert, build_oversize_alert
from group_ib_ti.core import imc
from group_ib_ti.core.case_feeds import CONNECTOR_COLLECTIONS, record_id
from group_ib_ti.core.links import record_description, record_portal_link
from group_ib_ti.core.masking import mask_record

from ..common import synthetic_records
from ..fixtures.generate import imc_incident

PORTAL = "https://tap.group-ib.com/"


def _siemplify():
    return types.SimpleNamespace(
        context=types.SimpleNamespace(connector_info=types.SimpleNamespace(environment="Default Environment")),
        LOGGER=types.SimpleNamespace(info=print, warn=print, error=print),
    )


@pytest.mark.parametrize("collection", sorted(CONNECTOR_COLLECTIONS))
def test_a_collection_alert_names_its_record_and_links_to_it(collection: str) -> None:
    profile = CONNECTOR_COLLECTIONS[collection]
    for record in synthetic_records(collection):
        rid = record_id(profile, record)
        alert = build_alert(_siemplify(), profile, record, rid, 60)
        link = record_portal_link(collection, record, rid)
        assert link is not None and alert.source_system_url == link and link.startswith(PORTAL)
        assert alert.description == "Group-IB TI {} record {} - {}".format(collection, rid, link)
        assert alert.description == record_description(collection, rid, link)


@pytest.mark.parametrize("collection", ["compromised/bank_card_group", "compromised/masked_card", "compromised/spd"])
def test_the_description_never_carries_what_the_title_hides(collection: str) -> None:
    profile = CONNECTOR_COLLECTIONS[collection]
    for record in synthetic_records(collection):
        alert = build_alert(_siemplify(), profile, record, record_id(profile, record), 60)
        for number in _card_numbers(record):
            assert number not in alert.description and number not in (alert.source_system_url or "")


def _card_numbers(node, found=None) -> list[str]:
    found = [] if found is None else found
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "number" and isinstance(value, str) and value.isdigit():
                found.append(value)
            _card_numbers(value, found)
    elif isinstance(node, list):
        for value in node:
            _card_numbers(value, found)
    return found


def test_a_masked_record_gives_the_same_description() -> None:
    profile = CONNECTOR_COLLECTIONS["compromised/account_group"]
    record = synthetic_records("compromised/account_group")[0]
    rid = record_id(profile, record)
    plain = build_alert(_siemplify(), profile, record, rid, 60)
    masked = build_alert(_siemplify(), profile, mask_record(record, "compromised/account_group"), rid, 60)
    assert masked.description == plain.description and masked.source_system_url == plain.source_system_url


def test_a_link_in_the_record_that_fails_the_check_never_reaches_the_alert() -> None:
    profile = CONNECTOR_COLLECTIONS["compromised/account_group"]
    record = {**synthetic_records("compromised/account_group")[0], "portalLink": "https://evil.example/x?id=1"}
    alert = build_alert(_siemplify(), profile, record, record_id(profile, record), 60)
    assert "evil.example" not in alert.description and alert.source_system_url.startswith(PORTAL)


def test_a_record_whose_id_cannot_stand_in_a_link_still_gets_its_alert() -> None:
    profile = CONNECTOR_COLLECTIONS["darkweb/forums"]
    record = synthetic_records("darkweb/forums")[0]
    alert = build_alert(_siemplify(), profile, record, "a b<script>", 60)
    assert alert.description == "Group-IB TI darkweb/forums record" and alert.source_system_url is None


def test_the_placeholder_for_a_skipped_record_names_its_feed_position_and_has_no_link() -> None:
    profile = CONNECTOR_COLLECTIONS["osi/public_leak"]
    alert = build_oversize_alert(_siemplify(), profile, {"seqUpdate": 4242, "note": "larger than the cap"}, 60)
    assert alert.description == "Group-IB TI osi/public_leak: a record at feed position 4242 was skipped"
    assert alert.source_system_url is None


def test_an_imc_alert_names_its_incident_and_links_to_it() -> None:
    incident = imc_incident(1)
    alert = imc.build_alert(_siemplify(), incident, 60)
    link = "https://tap.group-ib.com/imc/incidents?id={}".format(incident["id"])
    assert alert.source_system_url == link
    assert alert.description == "Group-IB IMC incident #1 ({}) - {}".format(incident["id"], link)


@pytest.mark.parametrize("iid", ["a b<x>", "x" * 600, "id\u202e"])
def test_an_imc_id_that_is_not_a_plain_token_is_left_out_of_the_description(iid: str) -> None:
    alert = imc.build_alert(_siemplify(), {**imc_incident(1), "id": iid}, 60)
    assert alert.description.startswith("Group-IB IMC incident #1")
    assert iid not in alert.description and "<" not in alert.description
    link = alert.source_system_url
    assert link is None or (link.startswith(PORTAL) and len(link) <= 512 and "<" not in link and " " not in link)
    assert (link or "") in alert.description


@pytest.mark.parametrize("number", ["1", True, 1.5, None, {"n": 1}])
def test_an_imc_number_that_is_not_a_whole_number_is_left_out(number) -> None:
    alert = imc.build_alert(_siemplify(), {**imc_incident(1), "number": number}, 60)
    assert "#" not in alert.description and alert.description.startswith("Group-IB IMC incident (")

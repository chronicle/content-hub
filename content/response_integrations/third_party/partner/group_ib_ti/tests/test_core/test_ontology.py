"""ontology_mapping.yaml against the events the connectors build.

A row is only useful if its field exists in the event: the collection connector flattens the record (nested keys
joined by ``_``, list items 1-based), so a mapped name that is not in that flattening silently yields no entity.
Every row is checked against the synthetic page of its collection, built through the connector's own masking and
event code.
"""

from __future__ import annotations

import pytest
import yaml

from group_ib_ti.connectors.ti_collection_connector import build_event
from group_ib_ti.core.case_feeds import CASE_COLLECTIONS, record_id

from ..common import INTEGRATION_PATH
from ..core.product import load_fixture

ROWS = yaml.safe_load((INTEGRATION_PATH / "ontology_mapping.yaml").read_text(encoding="utf-8"))

ADDED_WITH_CONNECTOR_HARDENING = {
    ("compromised/account_group", "events_1_cnc_url", "DestinationURL"),
    ("compromised/account_group", "events_1_client_ipv4_ip", "SourceAddress"),
    ("compromised/account_group", "events_1_additionalData_indexed_pcname", "SourceHostName"),
    ("compromised/access", "cnc_url", "DestinationURL"),
    ("compromised/access", "cnc_ipv4_ip", "DestinationAddress"),
    ("compromised/access", "target_domain", "DestinationDomain"),
    ("compromised/masked_card", "cnc_url", "DestinationURL"),
    ("compromised/masked_card", "cnc_ipv4_ip", "DestinationAddress"),
    ("compromised/bank_card_group", "events_1_cnc_url", "DestinationURL"),
    ("darkweb/forums", "post_url", "DestinationURL"),  # the whole address, joined from the feed's two parts
    ("darkweb/forums", "forum_host", "DestinationDomain"),  # the host of the feed's base address
    ("darkweb/forums", "nickname", "SourceUserName"),
    ("compromised/messenger", "author_userName", "SourceUserName"),
    ("compromised/discord", "author_name", "SourceUserName"),
}
# Never mapped: victim PII on card records, masked public-leak matches, git file contents. spd's card number is
# mapped (no masking by default).
NEVER = ("owner_email", "owner_name", "owner_phone", "matches_", "files_1_content")


def _events(collection: str) -> list[dict]:
    profile = CASE_COLLECTIONS[collection]
    page = load_fixture("updated_{}_page.json".format(collection.replace("/", "_")))
    items = page["items"] if isinstance(page, dict) else page
    # Events are built as the default delivers them - unmasked.
    return [build_event(profile, record, record_id(profile, record) or "x", 0) for record in items]


def _triples() -> set[tuple[str, str, str]]:
    return {(r["event_name"], r["raw_data_primary_field_match_term"], r["security_event_file_name"]) for r in ROWS}


def test_the_connector_hardening_rows_are_there() -> None:
    assert ADDED_WITH_CONNECTOR_HARDENING <= _triples()


def test_one_raw_field_per_entity_field_per_event() -> None:
    pairs = [(r["event_name"], r["security_event_file_name"]) for r in ROWS if r["event_name"] != "ioc/primary"]
    assert len(pairs) == len(set(pairs)), "two rows map the same entity field of one event: only one value can land"


def test_spd_maps_its_card_number_only_and_no_victim_pii_or_masked_field() -> None:
    assert [
        (r["raw_data_primary_field_match_term"], r["security_event_file_name"])
        for r in ROWS
        if r["event_name"] == "compromised/spd"
    ] == [("value_bankCard_number", "CreditCard")]
    assert not [r for r in ROWS if any(r["raw_data_primary_field_match_term"].startswith(n) for n in NEVER)]


# Fields the synthetic pages leave null because the API leaves them null (or almost always null); they exist in
# the event and map when the API fills them.
NULL_IN_CANON = {
    ("compromised/account_group", "events_1_cnc_url"),  # rarely populated
    ("compromised/bank_card_group", "events_1_cnc_url"),
    ("compromised/bank_card_group", "events_1_cnc_domain"),
}
# A field under an object the synthetic page leaves null: the flattening holds the parent key, empty, and the event
# still carries the mapped leaf, empty too - it holds a value when the API fills the object.
PARENT_NULL_IN_SYNTHETIC = {("compromised/bank_card_group", "events_1_cnc_ipv4_ip"): "events_1_cnc_ipv4"}

# The shop / source domain and address of the card collections.
CARD_SOURCE_ROWS = {
    ("compromised/masked_card", "cnc_domain", "DestinationDomain"),
    ("compromised/bank_card_group", "events_1_cnc_domain", "DestinationDomain"),
    ("compromised/bank_card_group", "events_1_cnc_ipv4_ip", "DestinationAddress"),
}
# What the platform's ontology screen marks as an artifact, and how it spells the fields.
ARTIFACT_FIELDS = {"DestinationURL", "DestinationDomain", "FileHash", "FileName", "CreditCard", "CVE"}
PLATFORM_FIELDS = ARTIFACT_FIELDS | {"DestinationAddress", "SourceAddress", "SourceHostName", "SourceUserName"}


def test_the_card_source_rows_are_there() -> None:
    assert CARD_SOURCE_ROWS <= _triples() and len(ROWS) == 33


def test_every_entity_field_is_spelled_as_the_platform_spells_it() -> None:
    assert {r["security_event_file_name"] for r in ROWS} <= PLATFORM_FIELDS


# Fields that exist only on records of one `type` (spd mixes identifier kinds in one shape): checked on those.
ONLY_ON_TYPE = {("compromised/spd", "value_bankCard_number"): "Bank Card"}


@pytest.mark.parametrize(
    "row",
    [r for r in ROWS if r["event_name"] in CASE_COLLECTIONS],
    ids=lambda r: f"{r['event_name']}:{r['raw_data_primary_field_match_term']}",
)
def test_every_mapped_field_exists_in_the_event_the_connector_builds(row: dict) -> None:
    field = row["raw_data_primary_field_match_term"]
    events = _events(row["event_name"])
    kind = ONLY_ON_TYPE.get((row["event_name"], field))
    if kind is not None:
        events = [e for e in events if str(e.get("type", "")).lower() == kind.lower()]
        assert events, f"no synthetic {row['event_name']} record of type {kind}"
    parent = PARENT_NULL_IN_SYNTHETIC.get((row["event_name"], field))
    if parent is not None:
        assert all(e[parent] == "" and e[field] == "" for e in events), (
            f"{parent} is not a null object in the synthetic page, or {field} is not an empty field"
        )
        return
    assert all(field in e for e in events), f"{field} is not in the flattened {row['event_name']} event"
    values = [e[field] for e in events if e[field] not in (None, "")]
    if (row["event_name"], field) not in NULL_IN_CANON:
        assert values, f"{field} holds no value on any synthetic {row['event_name']} record"
    assert not any(str(v).startswith("[masked ") or v == "********" for v in values), (
        "a mapped field holds a placeholder"
    )


def test_every_row_has_the_shipped_shape() -> None:
    for row in ROWS:
        assert row["source"] == "Group-IB-TI" and row["product"] == "Group-IB"
        assert (
            row["raw_data_primary_field_comparison_type"] == "equal" and row["transformation_function"] == "to_string"
        )
        assert row["is_artifact"] is (row["security_event_file_name"] in ARTIFACT_FIELDS)


def test_the_docs_tell_a_pre_release_platform_to_fix_its_forum_mapping() -> None:
    """Importing a package does not replace mapping rules a platform already holds, so a platform that had the
    pre-release keeps forum rules reading ``url`` and ``domain``: the customer has to be told."""
    readme = " ".join((INTEGRATION_PATH / "README.md").read_text(encoding="utf-8").split())
    section = readme[readme.index("## Upgrading from a pre-release build") :]
    section = section[: section.index(" ## ", 5)]
    assert "darkweb/forums" in section and "fresh install" in section
    assert "`post_url`" in section and "`forum_host`" in section
    notes = yaml.safe_load((INTEGRATION_PATH / "docs" / "release_notes_full.yaml").read_text(encoding="utf-8"))
    assert any("pre-release" in n["description"] and "post_url" in n["description"] for n in notes)

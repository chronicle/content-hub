"""``core.case_feeds.flatten_record``: a record as the flat event the ontology reads.

The keys and their order are the ones the SDK's ``dict_to_flat`` gives (nested keys joined by ``_``, list items
1-based, the objects of a list numbered before its scalars) - the ontology rows name them. The values differ where
the SDK loses what the API sent: it writes a missing value as the text ``None`` (the ontology then makes an entity
called "None") and writes ``false`` and ``0`` as an empty field.
"""

from __future__ import annotations

import copy

import pytest
from soar_sdk.SiemplifyUtils import dict_to_flat

from group_ib_ti.connectors.ti_collection_connector import EVENT_LIST_LIMIT, truncate_lists
from group_ib_ti.core.case_feeds import CONNECTOR_COLLECTIONS, flatten_record

from ..common import synthetic_records

SHAPES = [
    {},
    {"a": 1, "b": "x"},
    {"a": {"b": {"c": 1}}},
    {"a": {}},
    {"a": []},
    {"a": [1, 2, 3]},
    {"a": [{"x": 1}, {"x": 2}]},
    {"a": [1, {"x": 1}, 2, {"y": {"z": 3}}]},  # the objects of a list are numbered before its scalars
    {"a": [[1, 2], [3]]},
    {"a": [[{"x": 1}], 5, []]},
    {"a": [{}, {"x": 1}]},  # an empty object takes a number and leaves no key
    {"a": [{"x": [{"y": 1}, 2]}]},
    {"a": {"b": [1, {"c": [2, {"d": 3}]}]}},
    {"a": "", "b": None, "c": False, "d": 0, "e": 0.0, "f": True},
    {"a": {"b": None, "c": False, "d": 0}},
    {"a": [None, False, 0, "", {"k": None, "f": False}]},
    {"a_b": 1, "a": {"b": 2}},  # two paths that flatten to one key: the later one wins, as in the SDK
]


def _records() -> list[tuple[str, dict]]:
    found = []
    for collection in CONNECTOR_COLLECTIONS:
        found.extend((collection, truncate_lists(record, EVENT_LIST_LIMIT)) for record in synthetic_records(collection))
    return found


class TestTheKeysAreTheSdks:
    @pytest.mark.parametrize("shape", SHAPES, ids=[str(i) for i in range(len(SHAPES))])
    def test_on_shapes_that_exercise_every_branch(self, shape: dict) -> None:
        assert list(flatten_record(copy.deepcopy(shape))) == list(dict_to_flat(copy.deepcopy(shape)))

    def test_on_every_record_of_every_synthetic_page(self) -> None:
        records = _records()
        assert len(records) > 20
        for collection, record in records:
            assert list(flatten_record(record)) == list(dict_to_flat(copy.deepcopy(record))), collection

    def test_the_record_is_not_changed(self) -> None:
        record = {"a": [1, {"x": [2, {"y": None}]}], "b": {"c": False}}
        before = copy.deepcopy(record)
        flatten_record(record)
        assert record == before


class TestTheValuesAreWhatTheApiSent:
    def test_a_missing_value_is_an_empty_field_never_the_text_none(self) -> None:
        flat = flatten_record({"a": None, "b": {"c": None}, "d": [{"e": None}], "f": [None, 1]})
        assert flat == {"a": "", "b_c": "", "d_1_e": "", "f_1": "", "f_2": 1}

    def test_a_null_object_leaves_its_own_key_empty(self) -> None:
        assert flatten_record({"cnc": None}) == {"cnc": ""}

    def test_false_and_zero_stay(self) -> None:
        flat = flatten_record({"isMasked": False, "count": 0, "ratio": 0.0, "events": [{"isDump": False}, 0, False]})
        assert flat == {
            "isMasked": False,
            "count": 0,
            "ratio": 0.0,
            "events_1_isDump": False,
            "events_2": 0,
            "events_3": False,
        }
        assert flat["isMasked"] is False and flat["count"] == 0 and not isinstance(flat["count"], bool)

    def test_true_and_other_values_are_unchanged(self) -> None:
        assert flatten_record({"a": True, "b": 5, "c": 1.5, "d": "text"}) == {"a": True, "b": 5, "c": 1.5, "d": "text"}

    def test_empty_text_and_empty_containers_are_an_empty_field(self) -> None:
        assert flatten_record({"a": "", "b": [], "c": {}, "d": {"e": []}}) == {"a": "", "b": "", "c": "", "d_e": ""}

    def test_the_text_none_from_the_api_stays_text(self) -> None:
        assert flatten_record({"nickname": "None"}) == {"nickname": "None"}

    def test_every_other_value_equals_the_sdks(self) -> None:
        # Where the SDK did not lose anything, nothing changes.
        for collection, record in _records():
            ours, sdk = flatten_record(record), dict_to_flat(copy.deepcopy(record))
            for key, value in sdk.items():
                if value in ("None", "") or value is None:
                    continue
                assert ours[key] == value, f"{collection}: {key}"

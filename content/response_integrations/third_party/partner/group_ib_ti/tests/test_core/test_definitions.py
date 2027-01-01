"""The YAML definitions must only offer what the code can parse."""

from __future__ import annotations

import json

import yaml

from group_ib_ti.core.endpoints import endpoints_config
from group_ib_ti.core.mapping import mapping_config

from ..common import INTEGRATION_PATH

ACTIONS = INTEGRATION_PATH / "actions"


def test_no_action_offers_a_collection_dropdown_or_the_mapping_parser() -> None:
    # The collection-dropdown actions are gone; `Collections` is a free-text list
    # validated in code against the cap table, and nothing offers "Enable mapping parser" any more.
    # Get TI Record by ID names its free-text parameter `Collection` - a string
    # checked in code, never a dropdown; no other action offers it.
    for action_yaml in ACTIONS.glob("*.yaml"):
        params = {p["name"]: p for p in yaml.safe_load(action_yaml.read_text(encoding="utf-8"))["parameters"]}
        assert "Enable mapping parser" not in params, action_yaml.name
        if "Collection" in params:
            assert action_yaml.name == "get_ti_record.yaml" and params["Collection"]["type"] == "string", (
                action_yaml.name
            )


def test_mapping_and_endpoints_describe_the_same_collections() -> None:
    assert set(mapping_config) == set(endpoints_config["collections"])


def test_result_examples_are_valid_json_without_imei() -> None:
    for action_yaml in ACTIONS.glob("*.yaml"):
        doc = yaml.safe_load(action_yaml.read_text(encoding="utf-8"))
        for meta in doc.get("dynamic_results_metadata") or []:
            example = json.loads((ACTIONS.parent / meta["result_example_path"]).read_text(encoding="utf-8"))
            assert "compromised_imei" not in example, action_yaml.name

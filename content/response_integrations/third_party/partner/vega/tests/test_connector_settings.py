"""The connector's settings: its Vega key, and the two switches that decide when an incident gets its case."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
import yaml
from soar_sdk.SiemplifyUtils import extract_script_param

from vega.tests.sim.modules import connector_module, constants
from vega.tests.sim.secops import ConnectorExecution
from vega.tests.sim.world import Logger

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

    from vega.tests.sim.world import World

CONNECTOR_YAML = Path(__file__).resolve().parents[1] / "connectors" / "Vega Alerts and Incidents Connector.yaml"


def yaml_defaults(path: Path) -> dict[str, str]:
    """Parameter name -> default value, as the text SecOps hands to the script."""
    values: dict[str, str] = {}
    for parameter in yaml.safe_load(path.read_text(encoding="utf-8"))["parameters"]:
        default = parameter.get("default_value")
        if isinstance(default, bool):
            default = "true" if default else "false"
        values[str(parameter["name"])] = "" if default is None else str(default)
    return values


class Execution(ConnectorExecution):
    """The simulator's connector SDK object with an instance's saved parameters, read as the real SDK reads them."""

    def __init__(self, secops: Any, logger: Any, parameters: dict[str, str]) -> None:
        super().__init__(secops, logger)
        self.parameters = dict(parameters)
        self.context.vault_settings = None

    def extract_connector_param(self, param_name: str, default_value: Any = None, **kwargs: Any) -> Any:
        return extract_script_param(
            siemplify=self,
            input_dictionary=self.parameters,
            param_name=param_name,
            default_value=default_value,
            **kwargs,
        )


INSTANCE = {
    constants.PARAM_API_ROOT: "https://api.eu.vega.io",
    constants.PARAM_ACCESS_KEY_ID: "instance-key-id",
    constants.PARAM_ACCESS_KEY: "instance-secret",
    constants.PARAM_VERIFY_SSL: "false",
}


def _read(world: World, **values: object) -> tuple[SingleJson, Execution] | None:
    execution = Execution(world.secops, Logger(), {**yaml_defaults(CONNECTOR_YAML), **values})
    return connector_module._read_params(execution), execution


def test_a_new_connector_needs_no_vega_settings_of_its_own(world: World) -> None:
    world.secops.integration_instances[world.secops.environment] = "instance-7"
    world.secops.integration_configuration["instance-7"] = dict(INSTANCE)
    params, _ = _read(world)
    assert (params["api_root"], params["access_key_id"], params["access_key"], params["verify_ssl"]) == (
        "https://api.eu.vega.io",
        "instance-key-id",
        "instance-secret",
        "false",
    )
    assert params["key_source"] == "instance"


@pytest.mark.parametrize("left_as_shown", ["", "*" * 15])
def test_the_connectors_own_key_wins_and_travels_with_its_own_api_root(world: World, left_as_shown: str) -> None:
    world.secops.integration_instances[world.secops.environment] = "instance-7"
    world.secops.integration_configuration["instance-7"] = dict(INSTANCE)
    params, _ = _read(
        world,
        **{
            constants.PARAM_API_ROOT: "https://api.vega.io",
            constants.PARAM_ACCESS_KEY_ID: "own-id",
            constants.PARAM_ACCESS_KEY: "own-secret",
        },
    )
    assert (params["api_root"], params["access_key_id"], params["key_source"]) == (
        "https://api.vega.io",
        "own-id",
        "own",
    )
    # Asterisks SecOps shows in a password field left as it was count as empty: the instance's key is used.
    params, _ = _read(world, **{constants.PARAM_ACCESS_KEY_ID: left_as_shown, constants.PARAM_ACCESS_KEY: "x"})
    assert params["key_source"] == "instance" and params["api_root"] == "https://api.eu.vega.io"


def test_a_connector_without_a_key_and_without_an_instance_says_what_to_do(world: World) -> None:
    with pytest.raises(Exception, match="Configure that instance, or enter the API Root, Access Key"):
        _read(world)


def test_the_switches_decide_when_an_incident_gets_its_case(world: World) -> None:
    params, _ = _read(world, **{constants.PARAM_ACCESS_KEY_ID: "id", constants.PARAM_ACCESS_KEY: "secret"})
    assert params["incident_investigation_statuses"] == constants.TRIAGED_INVESTIGATION_STATUSES
    assert "BENIGN" not in params["incident_verdicts"]
    params, _ = _read(
        world,
        **{
            constants.PARAM_ACCESS_KEY_ID: "id",
            constants.PARAM_ACCESS_KEY: "secret",
            constants.PARAM_WAIT_FOR_VERDICT: "false",
            constants.PARAM_INCLUDE_BENIGN: "true",
        },
    )
    assert params["incident_investigation_statuses"] == "" and params["incident_verdicts"] == ""


def test_an_instance_not_updated_since_an_earlier_build_keeps_its_lists_and_hears_once_what_changed(
    world: World,
) -> None:
    old = {
        constants.PARAM_ACCESS_KEY_ID: "id",
        constants.PARAM_ACCESS_KEY: "secret",
        constants.PARAM_INCIDENT_INVESTIGATION_STATUSES: "NEW,INVESTIGATING,COMPLETED,FAILED",
        constants.PARAM_INCIDENT_VERDICTS: "MALICIOUS,SUSPICIOUS,INCONCLUSIVE,NA",
    }
    params, _ = _read(world, **old)
    assert params["incident_investigation_statuses"] == "NEW,INVESTIGATING,COMPLETED,FAILED"
    # After Update the two lists are gone and the switches have this version's defaults.
    updated = {
        name: value
        for name, value in old.items()
        if name in (constants.PARAM_ACCESS_KEY_ID, constants.PARAM_ACCESS_KEY)
    }
    params, execution = _read(world, **updated)
    warnings = [line for line in execution.LOGGER.messages("warn") if "switches replaced" in line]
    assert len(warnings) == 1 and "Wait for Vega Verdict is on" in warnings[0]
    assert "Include Benign" not in warnings[0], "benign incidents were left out before and still are"
    _, execution = _read(world, **updated)
    assert not [line for line in execution.LOGGER.messages("warn") if "switches replaced" in line]


def test_alerts_carry_the_signal_severity_and_the_detection_as_rule_generator(world: World) -> None:
    incident = world.vega.add_incident("Account takeover", signals=2, signal_fields={"severity": "LOW"})
    world.run_connector()
    case = world.secops.case_of(incident.id)
    assert {alert.extensions["Severity"] for alert in case.alerts} == {"Low"}
    assert {alert.rule_generator for alert in case.alerts} == {
        world.vega.signals[signal_id].name for signal_id in incident.signal_ids
    }

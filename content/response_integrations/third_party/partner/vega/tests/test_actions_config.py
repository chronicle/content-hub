"""The actions read the integration's settings through the real SDK code, which checks types."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

import pytest
from soar_sdk import SiemplifyUtils

from vega.core.base_action import VegaApiAction

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


class _Soar:
    """What the SDK's ``extract_configuration_param`` does, on a given set of integration values."""

    LOGGER = logging.getLogger("vega-test")

    def __init__(self, values: SingleJson) -> None:
        self._values = values

    def get_configuration(self, provider_name: str) -> SingleJson:
        return dict(self._values)

    def extract_configuration_param(
        self,
        provider_name: str,
        param_name: str,
        default_value: bool | None = None,
        input_type: type[object] = str,
        is_mandatory: bool = False,
        print_value: bool = False,
    ) -> bool | str:
        return SiemplifyUtils.extract_script_param(
            siemplify=self,
            input_dictionary=self.get_configuration(provider_name),
            param_name=param_name,
            default_value=default_value,
            input_type=input_type,
            is_mandatory=is_mandatory,
            print_value=print_value,
        )


class _Action(VegaApiAction):
    def __init__(self, values: SingleJson) -> None:
        self._soar = _Soar(values)

    @property
    def soar_action(self) -> _Soar:
        return self._soar

    def _perform_action(self, _: object = None) -> None:
        return None


@pytest.mark.parametrize(("stored", "expected"), [("true", True), ("True", True), ("false", False), (None, True)])
def test_an_action_reads_its_settings_the_way_the_sdk_allows(stored: str | None, expected: bool) -> None:
    """Found on a real instance: every action but Ping failed with
    "default_value of 'True' doesn't match expected type str"."""
    values = {"API Root": "https://api.vega.io", "Access Key ID": "id", "Access Key": "key"}
    if stored is not None:
        values["Verify SSL"] = stored
    manager = _Action(values)._init_api_clients()
    assert manager.verify_ssl is expected

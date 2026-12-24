"""Reads the integration parameters."""

from __future__ import annotations

from soar_sdk.SiemplifyAction import SiemplifyAction
from TIPCommon.extraction import extract_configuration_param

from .constants import DEFAULT_API_ROOT, INTEGRATION_IDENTIFIER
from .vision_client import VisionClientConfig


def read_config(soar: SiemplifyAction) -> VisionClientConfig:
    """Read the integration instance parameters. The API key is never logged."""

    def param(name: str, mandatory: bool = False, default: object = "", kind: type[object] = str) -> object:
        return extract_configuration_param(
            soar,
            provider_name=INTEGRATION_IDENTIFIER,
            param_name=name,
            is_mandatory=mandatory,
            default_value=default,
            input_type=kind,
            print_value=False,
        )

    return VisionClientConfig(
        api_root=str(param("API Root", mandatory=True, default=DEFAULT_API_ROOT)).strip() or DEFAULT_API_ROOT,
        api_key=str(param("API Key", mandatory=True)),
        verify_ssl=bool(param("Verify SSL", default=True, kind=bool)),
    )

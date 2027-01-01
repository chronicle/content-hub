"""Reads the integration parameters."""

from __future__ import annotations

from typing import TYPE_CHECKING

from TIPCommon.extraction import extract_configuration_param

from .automatio_client import AutomatioClient
from .constants import DEFAULT_API_ROOT, INTEGRATION_IDENTIFIER

if TYPE_CHECKING:
    from soar_sdk.SiemplifyAction import SiemplifyAction


def create_client(soar_action: SiemplifyAction) -> AutomatioClient:
    """Create the API client from the integration instance's parameters. The API key is never logged."""
    api_root = extract_configuration_param(
        soar_action,
        provider_name=INTEGRATION_IDENTIFIER,
        param_name="API Root",
        is_mandatory=True,
        default_value=DEFAULT_API_ROOT,
    )
    api_key = extract_configuration_param(
        soar_action,
        provider_name=INTEGRATION_IDENTIFIER,
        param_name="API Key",
        is_mandatory=True,
        print_value=False,
    )
    verify_ssl = extract_configuration_param(
        soar_action,
        provider_name=INTEGRATION_IDENTIFIER,
        param_name="Verify SSL",
        default_value=True,
        input_type=bool,
    )
    return AutomatioClient(api_root=api_root, api_key=api_key.strip(), verify_ssl=verify_ssl)

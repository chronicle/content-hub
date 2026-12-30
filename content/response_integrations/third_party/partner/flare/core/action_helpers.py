"""Helpers shared by the Flare SOAR actions."""

from __future__ import annotations

from TIPCommon.extraction import extract_configuration_param

from .constants import DEFAULT_FLARE_API_URL, INTEGRATION_NAME
from .FlareManager import FlareManager
from .utils import resolve_action_tenant


def build_manager(siemplify, tenant_override=None) -> FlareManager:
    """
    Create a FlareManager from the integration configuration.

    The API key and tenant come from the integration instance; the optional
    ``Tenant ID`` action parameter selects one tenant when several are configured.
    """
    api_key = extract_configuration_param(
        siemplify,
        provider_name=INTEGRATION_NAME,
        param_name="Flare API Key",
        is_mandatory=True,
    )
    config_tenant = extract_configuration_param(
        siemplify,
        provider_name=INTEGRATION_NAME,
        param_name="Flare Tenant ID",
        is_mandatory=True,
    )
    verify_ssl = extract_configuration_param(
        siemplify,
        provider_name=INTEGRATION_NAME,
        param_name="Verify SSL",
        default_value=True,
        input_type=bool,
    )
    return FlareManager(
        api_key=api_key,
        tenant_id=resolve_action_tenant(config_tenant, tenant_override),
        api_url=DEFAULT_FLARE_API_URL,
        logger_instance=siemplify.LOGGER,
        verify_ssl=verify_ssl,
    )

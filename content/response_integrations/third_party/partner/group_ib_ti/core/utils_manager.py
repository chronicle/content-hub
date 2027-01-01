from __future__ import annotations

from typing import Any

from .adapter import PlaybookAdapter
from .config import Config
from .errors import ParameterError
from .mapping import mapping_config


class GIBConnector:
    def __init__(self, siemplify: Any) -> None:
        self.siemplify = siemplify
        self.api_url = ""  # the configured API URL, once `credentials()` has read it

    def credentials(self, creds: Any = None, verify_ssl: bool | None = None) -> tuple[str, str, str, bool]:
        """``(login, key, url, verify_ssl)`` - read, stripped and checked, from the integration configuration (actions)
        or
        from the connector-level parameters passed in (connectors). Shared by the TI poller below and the IMC poller
        (core/imc.py), which cannot be built through ``PlaybookAdapter``."""
        self.siemplify.LOGGER.info("──── GET USER PARAMS")
        if creds:
            username, api_key, api_url = creds[0], creds[1], creds[2]
        else:
            username = self.siemplify.extract_configuration_param(
                provider_name=Config.PROVIDER_NAME, param_name="API login", print_value=False
            )
            api_key = self.siemplify.extract_configuration_param(
                provider_name=Config.PROVIDER_NAME, param_name="API key", print_value=False
            )
            api_url = self.siemplify.extract_configuration_param(
                provider_name=Config.PROVIDER_NAME, param_name="API URL", print_value=True
            )
            verify_ssl = self.siemplify.extract_configuration_param(
                provider_name=Config.PROVIDER_NAME,
                param_name="Verify SSL",
                default_value=True,
                input_type=bool,
                print_value=True,
            )
        if verify_ssl is None:
            verify_ssl = True
        username = (username or "").strip()
        api_key = (api_key or "").strip()
        api_url = (api_url or "").strip()
        self.api_url = api_url
        missing = [
            name for name, value in (("API login", username), ("API key", api_key), ("API URL", api_url)) if not value
        ]
        if missing:
            raise ParameterError(
                f"{', '.join(missing)} not set. The integration (or connector) parameters must be named exactly "
                "'API login', 'API key' and 'API URL' and have a value."
            )
        self.siemplify.LOGGER.info(
            f"API URL = {api_url}; API login set ({len(username)} characters); API key set ({len(api_key)} characters)"
        )
        return username, api_key, api_url, bool(verify_ssl)

    def init_action_poller(self, creds: Any = None, verify_ssl: bool | None = None) -> Any:
        """Build the TI poller.

        Actions read the credentials and `Verify SSL` from the integration configuration.
        Connectors cannot (the connector SDK has no access to it), so they pass their own
        connector-level parameters in as ``creds=(login, key, url)`` and ``verify_ssl``.
        """
        self.siemplify.LOGGER.info("Provider Name = " + Config.PROVIDER_NAME)

        # TIPCommon used to strip parameter values; the SDK does not. A trailing newline or space pasted with the
        # key is an invisible 401/403, so `credentials()` strips on both paths, refuses a missing value by name
        # (connector parameters are matched by exact name) and logs lengths only - the login is an e-mail.
        username, api_key, api_url, verify_ssl = self.credentials(creds, verify_ssl)

        # Init set up
        gib_creds = {"creds": {"api_key": api_key, "username": username}}

        self.siemplify.LOGGER.info("──── API INITIALIZATION")

        # Get list of available collections, logged as one count line - the list read like a grant list, and it
        # is not one (Ping lists the granted collections).
        collections = [col for col in mapping_config]
        self.siemplify.LOGGER.info("{} mapping-config collection(s) loaded".format(len(collections)))

        # Adapter API initialization
        gib_adapter = PlaybookAdapter(
            gib_creds_dict=gib_creds,
            config_obj=Config,
            collections=collections,
            mapping_config=mapping_config,
            api_url=api_url,
            verify_ssl=verify_ssl,
        )

        # Poller initialization
        poller = gib_adapter.get_poller_object()

        return poller

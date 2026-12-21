"""
Copyright (c) 2025 - present by Group-IB
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import Any

from ciaops import TIPoller

from .adapter_utils import ConfigParser, Validator
from .errors import validate_response
from .transport import CappedTransportMixin

logger = logging.getLogger(__name__)


class GroupIBTIPoller(CappedTransportMixin, TIPoller):
    """``TIPoller`` with the integration's shape guard on every decoded answer.

    Every ciaops call - walks, ``start_cursor``, by-id lookups - goes through ``send_request``, so checking there covers
    them all. Server parameters travel in ``TIRequestParams`` (``risk_score`` on ``ioc/primary`` has a field since
    ciaops
    3.4.0).

    Its transport is ``core.transport``'s: the response byte caps and the run's time budget.
    """

    def send_request(self, endpoint: str, *args: Any, **kwargs: Any) -> Any:
        body = super().send_request(endpoint, *args, **kwargs)
        # Shape guard: a renamed `items` key or a scalar where an object was must fail
        # loudly here, not look like an empty feed or crash three calls later.
        if kwargs.get("decode", True) and isinstance(endpoint, str):
            validate_response(endpoint, body)
        return body


class PlaybookAdapter:
    """
    Group-IB TI Playbook Adapter: builds the configured ``TIPoller`` for a script.
    """

    def __init__(
        self,
        gib_creds_dict: dict[str, Any],
        config_obj: Any,
        collections: list[str],
        mapping_config: dict[str, Any],
        api_url: str | None = None,
        verify_ssl: bool = True,
    ) -> None:
        self._gib_creds_dict = gib_creds_dict
        self._verify_ssl = verify_ssl
        self.config = config_obj
        self.collections = collections

        self._api_url = api_url
        self._mapping_config = mapping_config

        self._cp = ConfigParser()

    def _set_up_poller(self, poller_obj: Any) -> Any:
        # Validate configs
        Validator.validate_keys(self._mapping_config)

        # Get GIB creds
        _gib_creds = self._cp.get_creds(config=self._gib_creds_dict, key="creds")

        # Init mr poller
        if self._api_url:
            _mr_poller = poller_obj(
                username=_gib_creds.USERNAME.value,
                api_key=_gib_creds.API_KEY.value,
                api_url=self._api_url,
            )
        else:
            _mr_poller = poller_obj(username=_gib_creds.USERNAME.value, api_key=_gib_creds.API_KEY.value)

        # One re-read of a body that failed on the routes whose large answers the server closes
        _mr_poller.limit_body_rereads()

        # TLS certificate check follows the integration's `Verify SSL` setting
        _mr_poller.set_verify(bool(self._verify_ssl))

        # Set User-Agent
        _mr_poller.set_product(
            product_type=self.config.PRODUCT_TYPE,
            product_name=self.config.PRODUCT_NAME,
            product_version=self.config.PRODUCT_VERSION,
            integration_name=self.config.INTEGRATION,
            integration_version=self.config.INTEGRATION_VERSION,
        )

        # Set mapping keys for collections
        for col in self.collections:
            keys = self._mapping_config.get(col, None)
            _mr_poller.set_keys(collection_name=col, keys=keys)

        return _mr_poller

    def get_poller_object(self) -> GroupIBTIPoller:
        return self._set_up_poller(poller_obj=GroupIBTIPoller)

    @staticmethod
    def get_default_date(days: int = 3) -> str:
        return (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d")

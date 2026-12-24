"""Run ``secops_cases`` against a canned SecOps API client instead of a platform."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from TIPCommon.rest.custom_types import HttpMethod
from TIPCommon.rest.soar_platform_clients.one_platform_soar_api import OnePlatformSoarApi

from vega.core import secops_cases

if TYPE_CHECKING:
    import pytest

__all__ = ["OnePlatformSoarApi", "use_client"]


def use_client(monkeypatch: pytest.MonkeyPatch, api: Any) -> None:
    """Answer the module's requests from ``api``. The platform is the unified one when ``api`` is its client."""
    unified = isinstance(api, OnePlatformSoarApi)

    def request(soar: Any, method: str, path: str, *, params: Any = None, json: Any = None) -> Any:
        return api._make_request(HttpMethod(method), path, params=params, json_payload=json)

    monkeypatch.setattr(secops_cases, "is_unified_platform", lambda: unified)
    monkeypatch.setattr(secops_cases, "_request", request)

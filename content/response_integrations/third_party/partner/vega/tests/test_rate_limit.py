from types import SimpleNamespace

import pytest

from vega.core.exceptions import VegaRateLimitException
from vega.core.rate_limit import (
    RateLimitController,
    is_rate_limit_error,
    is_rate_limit_message,
    retry_after_from_error,
    retry_after_from_response,
)
from vega.core.VegaManager import VegaClientConfig, VegaManager


class DummySession:
    trust_env = False
    verify = True


def _manager() -> tuple[VegaManager, list[object]]:
    waits: list[int] = []
    manager = VegaManager(
        VegaClientConfig(
            api_root="https://api.vega.io",
            access_key_id="kid",
            access_key="secret",
        ),
        session=DummySession(),
        rate_limiter=RateLimitController(sleeper=lambda seconds: waits.append(seconds)),
        sleeper=lambda seconds: waits.append(seconds),
    )
    manager._jwt = "token"
    return manager, waits


def test_is_rate_limit_message_matches_vega_graphql_body() -> None:
    assert is_rate_limit_message("Rate limit exceeded. Please retry after a brief wait.")
    assert is_rate_limit_message("too many requests")
    assert not is_rate_limit_message("Unknown field labels")


def test_is_rate_limit_error_matches_stable_codes() -> None:
    assert is_rate_limit_error({
        "message": "Rate limit exceeded. Please retry after a brief wait.",
        "extensions": {
            "code": "TooManyRequests",
            "error_code_name": "REQUEST_RATE_LIMITED",
            "retryAfter": 24,
        },
    })
    assert is_rate_limit_error({"code": "TooManyRequests", "message": "busy"})
    assert is_rate_limit_error({"message": "Rate limit exceeded. Please retry after a brief wait."})
    assert not is_rate_limit_error({"message": "Unknown field labels", "extensions": {"code": "GRAPHQL_VALIDATION"}})


def test_retry_after_from_error_and_response() -> None:
    assert (
        retry_after_from_error({
            "extensions": {
                "code": "TooManyRequests",
                "retryAfter": 24,
            }
        })
        == 24
    )
    assert retry_after_from_error({"message": "Rate limit exceeded"}) is None
    response = SimpleNamespace(
        headers={"Retry-After": "17"},
        json=lambda: {"error": {"code": "TooManyRequests", "message": "Rate limit exceeded"}},
    )
    assert retry_after_from_response(response) == 17


def test_graphql_http_200_rate_limit_waits_retry_after_and_retries() -> None:
    manager, waits = _manager()
    payloads = [
        {
            "errors": [
                {
                    "message": "Rate limit exceeded. Please retry after a brief wait.",
                    "extensions": {
                        "code": "TooManyRequests",
                        "error_code_name": "REQUEST_RATE_LIMITED",
                        "retryAfter": 24,
                    },
                }
            ]
        },
        {"data": {"getAlerts": {"alerts": [{"id": "a-1"}]}}},
    ]

    def _request(*_args: object, **_kwargs: object) -> SimpleNamespace:
        return SimpleNamespace(json=lambda: payloads.pop(0), status_code=200)

    manager._request = _request
    data = manager.graphql("query Q { getAlerts { alerts { id } } }")
    assert data == {"getAlerts": {"alerts": [{"id": "a-1"}]}}
    assert waits == [24]


def test_graphql_http_200_rate_limit_falls_back_to_10_seconds() -> None:
    manager, waits = _manager()
    payloads = [
        {"errors": [{"message": "Rate limit exceeded. Please retry after a brief wait."}]},
        {"data": {"getAlerts": {"alerts": [{"id": "a-1"}]}}},
    ]

    def _request(*_args: object, **_kwargs: object) -> SimpleNamespace:
        return SimpleNamespace(json=lambda: payloads.pop(0), status_code=200)

    manager._request = _request
    data = manager.graphql("query Q { getAlerts { alerts { id } } }")
    assert data == {"getAlerts": {"alerts": [{"id": "a-1"}]}}
    assert waits == [10]


def test_graphql_http_200_rate_limit_gives_up_after_max_hits() -> None:
    manager, waits = _manager()

    def _request(*_args: object, **_kwargs: object) -> SimpleNamespace:
        return SimpleNamespace(
            json=lambda: {
                "errors": [
                    {
                        "message": "Rate limit exceeded. Please retry after a brief wait.",
                        "extensions": {"code": "TooManyRequests", "retryAfter": 3},
                    }
                ]
            },
            status_code=200,
        )

    manager._request = _request
    with pytest.raises(VegaRateLimitException):
        manager.graphql("query Q { getAlerts { alerts { id } } }")
    assert waits == [3, 3, 3, 3, 3]

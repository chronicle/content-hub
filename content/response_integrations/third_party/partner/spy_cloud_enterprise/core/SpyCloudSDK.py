from __future__ import annotations

import time
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urljoin

import requests

from .Constants import (
    ENDPOINT_BREACH_CATALOG,
    ENDPOINT_BREACH_DATA_WATCHLIST,
    ENDPOINT_COMPASS_DATA,
    ENDPOINT_PING,
)
from .exceptions import SpyCloudException, SpyCloudInvalidCursorException

DEFAULT_TIMEOUT = 30
DEFAULT_MAX_RETRIES = 4
DEFAULT_BACKOFF_SECONDS = 1.5
DEFAULT_RATE_LIMIT_WAIT_SECONDS = 3.0
DEFAULT_INTER_REQUEST_DELAY_SECONDS = 0.0

RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}


class APIClient:
    """
    API handler class for making HTTP requests with configurable headers and base URL.
    Includes retry, backoff, timeout, and rate-limit handling.
    """

    def __init__(
        self,
        api_key: str,
        base_url: str,
        user_agent: str = "SpyCloud-GoogleSecops/1.0.0",
        timeout: int = DEFAULT_TIMEOUT,
        max_retries: int = DEFAULT_MAX_RETRIES,
        backoff_seconds: float = DEFAULT_BACKOFF_SECONDS,
        rate_limit_wait_seconds: float = DEFAULT_RATE_LIMIT_WAIT_SECONDS,
        inter_request_delay_seconds: float = DEFAULT_INTER_REQUEST_DELAY_SECONDS,
        verify_ssl: bool = True,
    ) -> None:
        if not api_key:
            raise ValueError("API key is required and cannot be empty")

        if not base_url:
            raise ValueError("Base URL is required and cannot be empty")

        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.user_agent = user_agent
        self.timeout = timeout
        self.max_retries = max_retries
        self.backoff_seconds = backoff_seconds
        self.rate_limit_wait_seconds = rate_limit_wait_seconds
        self.inter_request_delay_seconds = inter_request_delay_seconds
        self.verify_ssl = verify_ssl

        self.session = requests.Session()
        self.session.verify = self.verify_ssl
        self._update_headers()

    def _update_headers(self) -> None:
        self.session.headers.update({
            "X-API-Key": self.api_key,
            "User-Agent": self.user_agent,
            "Content-Type": "application/json",
            "Accept": "application/json",
        })

    def set_api_key(self, api_key: str) -> None:
        if not api_key:
            raise ValueError("API key cannot be empty")

        self.api_key = api_key
        self._update_headers()

    def set_user_agent(self, user_agent: str) -> None:
        self.user_agent = user_agent
        self._update_headers()

    def set_base_url(self, base_url: str) -> None:
        if not base_url:
            raise ValueError("Base URL cannot be empty")

        self.base_url = base_url.rstrip("/")

    def _build_url(self, endpoint: str) -> str:
        return urljoin(self.base_url + "/", endpoint.lstrip("/"))

    def _safe_log(self, message: str) -> None:
        """Keep SDK logging concise and safe for connector output."""
        try:
            print(message)
        except Exception:
            pass

    def _get_retry_after_seconds(self, response: requests.Response) -> float | None:
        """Parse the Retry-After header if present.

        Supports either seconds or an HTTP date.
        """
        retry_after = response.headers.get("Retry-After")
        if not retry_after:
            return None

        retry_after = retry_after.strip()

        try:
            seconds = float(retry_after)
            return max(0.0, seconds)
        except ValueError:
            pass

        try:
            retry_dt = parsedate_to_datetime(retry_after)
            if retry_dt is None:
                return None
            seconds = retry_dt.timestamp() - time.time()
            return max(0.0, seconds)
        except Exception:
            return None

    def _calculate_sleep_seconds(
        self,
        attempt_number: int,
        response: requests.Response | None = None,
    ) -> float:
        """Determine how long to wait before a retry."""
        if response is not None and response.status_code == 429:
            retry_after_seconds = self._get_retry_after_seconds(response)
            if retry_after_seconds is not None:
                return max(self.rate_limit_wait_seconds, retry_after_seconds)
            return self.rate_limit_wait_seconds

        # Simple exponential backoff: base * 2^(attempt-1)
        return self.backoff_seconds * (2 ** max(0, attempt_number - 1))

    def _should_retry_response(self, response: requests.Response) -> bool:
        return response.status_code in RETRYABLE_STATUS_CODES

    def _make_request(
        self,
        method: str,
        endpoint: str,
        data: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        **kwargs: Any,
    ) -> requests.Response:
        url = self._build_url(endpoint)

        request_headers = self.session.headers.copy()
        if headers:
            request_headers.update(headers)

        request_timeout = kwargs.pop("timeout", self.timeout)

        last_exception: Exception | None = None
        last_response: requests.Response | None = None

        for attempt in range(1, self.max_retries + 2):
            try:
                if self.inter_request_delay_seconds > 0:
                    time.sleep(self.inter_request_delay_seconds)

                response = self.session.request(
                    method=method.upper(),
                    url=url,
                    json=data,
                    params=params,
                    headers=request_headers,
                    timeout=request_timeout,
                    **kwargs,
                )

                last_response = response

                if not self._should_retry_response(response):
                    return response

                if attempt > self.max_retries:
                    return response

                sleep_seconds = self._calculate_sleep_seconds(attempt_number=attempt, response=response)
                self._safe_log(
                    f"Retrying SpyCloud API request after HTTP {response.status_code} "
                    f"(attempt {attempt}/{self.max_retries}). Sleeping {sleep_seconds:.1f}s."
                )
                time.sleep(sleep_seconds)

            except (requests.Timeout, requests.ConnectionError) as exc:
                last_exception = exc

                if attempt > self.max_retries:
                    break

                sleep_seconds = self._calculate_sleep_seconds(attempt_number=attempt)
                self._safe_log(
                    f"Retrying SpyCloud API request after {exc.__class__.__name__} "
                    f"(attempt {attempt}/{self.max_retries}). Sleeping {sleep_seconds:.1f}s."
                )
                time.sleep(sleep_seconds)

        if last_response is not None:
            return last_response

        raise SpyCloudException(f"Failed to call SpyCloud API after retries: {last_exception}")

    def get(
        self,
        endpoint: str,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        **kwargs: Any,
    ) -> requests.Response:
        """Send a GET request to the SpyCloud API with retries.

        Args:
            endpoint: API endpoint path, relative to the base URL.
            params: Optional query parameters.
            headers: Optional headers merged over the session headers.
            **kwargs: Extra options passed to ``requests``; ``timeout`` overrides the default.

        Returns:
            The HTTP response.
        """
        return self._make_request("GET", endpoint, params=params, headers=headers, **kwargs)

    def post(
        self,
        endpoint: str,
        data: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        **kwargs: Any,
    ) -> requests.Response:
        """Send a POST request to the SpyCloud API with retries.

        Args:
            endpoint: API endpoint path, relative to the base URL.
            data: JSON body to send with the request.
            params: Optional query parameters.
            headers: Optional headers merged over the session headers.
            **kwargs: Extra options passed to ``requests``; ``timeout`` overrides the default.

        Returns:
            The HTTP response.
        """
        return self._make_request("POST", endpoint, data=data, params=params, headers=headers, **kwargs)

    def put(
        self,
        endpoint: str,
        data: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        **kwargs: Any,
    ) -> requests.Response:
        """Send a PUT request to the SpyCloud API with retries.

        Args:
            endpoint: API endpoint path, relative to the base URL.
            data: JSON body to send with the request.
            params: Optional query parameters.
            headers: Optional headers merged over the session headers.
            **kwargs: Extra options passed to ``requests``; ``timeout`` overrides the default.

        Returns:
            The HTTP response.
        """
        return self._make_request("PUT", endpoint, data=data, params=params, headers=headers, **kwargs)

    def delete(
        self,
        endpoint: str,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        **kwargs: Any,
    ) -> requests.Response:
        """Send a DELETE request to the SpyCloud API with retries.

        Args:
            endpoint: API endpoint path, relative to the base URL.
            params: Optional query parameters.
            headers: Optional headers merged over the session headers.
            **kwargs: Extra options passed to ``requests``; ``timeout`` overrides the default.

        Returns:
            The HTTP response.
        """
        return self._make_request("DELETE", endpoint, params=params, headers=headers, **kwargs)

    def patch(
        self,
        endpoint: str,
        data: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        **kwargs: Any,
    ) -> requests.Response:
        """Send a PATCH request to the SpyCloud API with retries.

        Args:
            endpoint: API endpoint path, relative to the base URL.
            data: JSON body to send with the request.
            params: Optional query parameters.
            headers: Optional headers merged over the session headers.
            **kwargs: Extra options passed to ``requests``; ``timeout`` overrides the default.

        Returns:
            The HTTP response.
        """
        return self._make_request("PATCH", endpoint, data=data, params=params, headers=headers, **kwargs)

    def validate_response(self, response: requests.Response, error_msg: str = "An error occurred") -> None:
        """Validate the response and log relevant headers on HTTP errors.

        A 400 that mentions the cursor raises ``SpyCloudInvalidCursorException``
        rather than ``SpyCloudException``: a rejected cursor is recoverable (restart
        the window) whereas other 400s are not, so it is surfaced as a distinct type
        instead of forcing callers to string-match on the message.

        Args:
            response: HTTP response to validate.
            error_msg: Prefix for the raised exception message.
        """
        try:
            response.raise_for_status()
        except requests.HTTPError as error:
            self._log_spycloud_headers(response)

            message = None
            body_text = None

            try:
                json_body = response.json()
                if isinstance(json_body, dict):
                    message = json_body.get("message") or json_body.get("error")
                body_text = str(json_body)
            except Exception:
                try:
                    body_text = response.text
                except Exception:
                    body_text = str(response.content)

            detail = message or body_text or "No response body returned"

            if response.status_code == 400 and "cursor" in str(detail).lower():
                raise SpyCloudInvalidCursorException(f"{error_msg}: {error} {detail}") from error

            raise SpyCloudException(f"{error_msg}: {error} {detail}") from error

    def close(self) -> None:
        self.session.close()

    def __enter__(self) -> APIClient:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def _log_spycloud_headers(self, response: requests.Response) -> None:
        """Print SpyCloud-specific response headers, including rate-limit hints if present.

        Only used on HTTP errors.
        """
        try:
            self._safe_log(f"HTTP Status: {response.status_code}")
            self._safe_log(f"Request URL: {response.request.url}")

            matched = False
            for key, value in response.headers.items():
                key_lower = key.lower()
                if "spycloud" in key_lower or key_lower.startswith("x-") or key_lower == "retry-after":
                    self._safe_log(f"Response Header -> {key}: {value}")
                    matched = True

            if not matched:
                self._safe_log("No SpyCloud-specific response headers were found.")
        except Exception as exc:
            self._safe_log(f"Failed to log headers: {exc}")


class BaseClient:
    """Small common base for clients."""

    def __init__(self, handler: APIClient) -> None:
        self._handler = handler

    def _build_date_params(
        self,
        since: str | None = None,
        until: str | None = None,
        since_modification: str | None = None,
        until_modification: str | None = None,
        additional_params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Build a parameters dictionary with optional publish-time and modification-time filters.

        since / until:
            Standard incremental publish-time window.

        since_modification / until_modification:
            Daily modified-record window used to catch records updated after initial publish,
            such as newly cracked passwords or modified records.
        """
        params: dict[str, Any] = {}

        if since:
            params["since"] = since
        if until:
            params["until"] = until

        if since_modification:
            params["since_modification"] = since_modification
        if until_modification:
            params["until_modification"] = until_modification

        if additional_params:
            params.update(additional_params)

        return params

    def _paginate_page(
        self,
        url: str,
        params: dict[str, Any] | None = None,
        err_msg: str = "Unable to get results",
        start_cursor: str | None = None,
        max_records: int | None = None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        """Fetch a bounded slice of a query using resumable cursor pagination.

        The SpyCloud API returns at most ~1,000 records per request and hands
        back a ``cursor`` to fetch the next page (see integration guide). This
        method fetches pages starting from ``start_cursor`` and stops once
        ``max_records`` is reached (soft cap, checked at page boundaries) or the
        cursor is exhausted.

        :return tuple: ``(results, next_cursor)``. ``next_cursor`` is ``None``
            when the query has been fully drained; otherwise it is the cursor to
            resume from on the next call.
        """
        request_params = dict(params or {})
        results: list[dict[str, Any]] = []

        if start_cursor:
            request_params["cursor"] = start_cursor

        while True:
            response = self._handler.get(url, params=request_params)
            self._handler.validate_response(response, err_msg)

            json_body = response.json() or {}
            page_results = json_body.get("results", []) or []
            results.extend(page_results)

            cursor = json_body.get("cursor")
            if not cursor:
                return results, None

            request_params["cursor"] = cursor

            if max_records is not None and len(results) >= max_records:
                return results, cursor

    def _paginate_results(
        self,
        url: str,
        params: dict[str, Any] | None = None,
        err_msg: str = "Unable to get results",
    ) -> list[dict[str, Any]]:
        """Paginate the results of a request, draining every page.

        :param url (str): The url to send request to
        :param params (dict, optional): The params of the request
        :param err_msg (str): The message to display on error
        :return list: List of results
        """
        results, _ = self._paginate_page(url, params=params, err_msg=err_msg)
        return results


class BreachCatalogClient(BaseClient):
    """Endpoints related to breach catalog."""

    def ping(self) -> bool:
        """Validate API connectivity/authentication with a lightweight catalog request.

        Returns:
            True when the request succeeds.
        """
        response = self._handler.get(ENDPOINT_PING)
        self._handler.validate_response(response, "Unable to connect to SpyCloud breach catalog")
        return True

    def catalog(self, since: str | None = None, until: str | None = None) -> list[dict[str, Any]]:
        """Fetch all breach catalog entries in the given publish-date window.

        Args:
            since: Optional start of the publish-date window.
            until: Optional end of the publish-date window.

        Returns:
            All catalog entries across every result page.
        """
        params = self._build_date_params(since=since, until=until)
        return self._paginate_results(ENDPOINT_BREACH_CATALOG, params)

    def catalog_by_id(self, source_id: Any) -> dict[str, Any] | None:
        """Fetch a single breach catalog entry by its source_id.

        Used for incremental, source_id-scoped enrichment (integration guide
        9.1.2 Option A: cache the catalog locally and join on source_id) instead
        of draining the entire global breach catalog on every connector cycle.
        The global catalog is far larger than any single Watchlist, so this
        keeps enrichment bounded and well inside the SecOps connector timeout.

        Args:
            source_id: SpyCloud breach source ID to look up.

        Returns:
            The catalog entry dict, or None if the source is not found.
        """
        endpoint = "{}/{}".format(ENDPOINT_BREACH_CATALOG, source_id)
        response = self._handler.get(endpoint)
        self._handler.validate_response(response, "Unable to get breach catalog entry {}".format(source_id))
        json_body = response.json() or {}
        results = json_body.get("results") or []
        return results[0] if results else None


class BreachDataClient(BaseClient):
    """Endpoints related to breach data."""

    def watchlist(
        self,
        since: str | None = None,
        until: str | None = None,
        since_modification: str | None = None,
        until_modification: str | None = None,
        severities: list[int] | None = None,
    ) -> list[dict[str, Any]]:
        """Fetch all Watchlist breach records matching the given filters.

        Args:
            since: Optional start of the publish-date window.
            until: Optional end of the publish-date window.
            since_modification: Optional start of the modification-date window.
            until_modification: Optional end of the modification-date window.
            severities: Optional severity values to filter on.

        Returns:
            All matching records across every result page.
        """
        additional_params: dict[str, Any] = {}

        if severities:
            additional_params["severity"] = ",".join(str(x) for x in severities)

        params = self._build_date_params(
            since=since,
            until=until,
            since_modification=since_modification,
            until_modification=until_modification,
            additional_params=additional_params,
        )
        return self._paginate_results(ENDPOINT_BREACH_DATA_WATCHLIST, params)

    def watchlist_page(
        self,
        since: str | None = None,
        until: str | None = None,
        since_modification: str | None = None,
        until_modification: str | None = None,
        severities: list[int] | None = None,
        start_cursor: str | None = None,
        max_records: int | None = None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        """Drain a bounded, resumable slice of the Watchlist query.

        Resumable variant of :meth:`watchlist` for high-volume, once-daily
        modification pulls. Returns ``(records, next_cursor)`` so a caller can
        drain a bounded slice per invocation and resume from ``next_cursor``.

        Args:
            since: Optional start of the publish-date window.
            until: Optional end of the publish-date window.
            since_modification: Optional start of the modification-date window.
            until_modification: Optional end of the modification-date window.
            severities: Optional severity values to filter on.
            start_cursor: Optional cursor to resume pagination from.
            max_records: Optional soft cap on records fetched, checked at page boundaries.

        Returns:
            A ``(records, next_cursor)`` tuple; ``next_cursor`` is None once the query is drained.
        """
        additional_params: dict[str, Any] = {}

        if severities:
            additional_params["severity"] = ",".join(str(x) for x in severities)

        params = self._build_date_params(
            since=since,
            until=until,
            since_modification=since_modification,
            until_modification=until_modification,
            additional_params=additional_params,
        )
        return self._paginate_page(
            ENDPOINT_BREACH_DATA_WATCHLIST,
            params,
            start_cursor=start_cursor,
            max_records=max_records,
        )


class CompassClient(BaseClient):
    """Endpoints related to SpyCloud Compass."""

    @staticmethod
    def _date_only(value: str | None) -> str | None:
        """Normalize Compass date filters to YYYY-MM-DD."""
        if value in (None, ""):
            return value

        text = str(value).strip()
        if len(text) >= 10:
            return text[:10]
        return text

    def data(self, since: str | None = None, until: str | None = None) -> list[dict[str, Any]]:
        """Fetch all Compass records in the given date window.

        Args:
            since: Optional start date; truncated to ``YYYY-MM-DD``.
            until: Optional end date; truncated to ``YYYY-MM-DD``.

        Returns:
            All Compass records across every result page.
        """
        params = self._build_date_params(
            since=self._date_only(since),
            until=self._date_only(until),
        )
        return self._paginate_results(ENDPOINT_COMPASS_DATA, params)


class SpyCloudSDK:
    """Single SDK entrypoint. Expose per-entity clients as attributes."""

    def __init__(
        self,
        api_key: str,
        base_url: str = "https://api.spycloud.io",
        timeout: int = DEFAULT_TIMEOUT,
        max_retries: int = DEFAULT_MAX_RETRIES,
        backoff_seconds: float = DEFAULT_BACKOFF_SECONDS,
        rate_limit_wait_seconds: float = DEFAULT_RATE_LIMIT_WAIT_SECONDS,
        inter_request_delay_seconds: float = DEFAULT_INTER_REQUEST_DELAY_SECONDS,
        verify_ssl: bool = True,
    ) -> None:
        self._handler = APIClient(
            api_key=api_key,
            base_url=base_url,
            timeout=timeout,
            max_retries=max_retries,
            backoff_seconds=backoff_seconds,
            rate_limit_wait_seconds=rate_limit_wait_seconds,
            inter_request_delay_seconds=inter_request_delay_seconds,
            verify_ssl=verify_ssl,
        )
        self._breach_data = BreachDataClient(self._handler)
        self._breach_catalog = BreachCatalogClient(self._handler)
        self._compass = CompassClient(self._handler)
        self._clients: dict[str, BaseClient] = {
            "breach_data": self._breach_data,
            "breach_catalog": self._breach_catalog,
            "compass": self._compass,
        }

    @property
    def breach_data(self) -> BreachDataClient:
        return self._breach_data

    @property
    def breach_catalog(self) -> BreachCatalogClient:
        return self._breach_catalog

    @property
    def compass(self) -> CompassClient:
        return self._compass

    def close(self) -> None:
        self._handler.close()

    def __enter__(self) -> SpyCloudSDK:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def __getattr__(self, name: str) -> Any:
        for client in self._clients.values():
            if hasattr(client, name):
                return getattr(client, name)
        raise AttributeError(f"{self.__class__.__name__!s} has no attribute {name!s}")

"""
Vega HTTP manager: login_machine session JWT + GraphQL /api/v1/query.

Does not import the SecOps SDK.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable
    from types import ModuleType

    import requests
    from requests import Response
    from TIPCommon.types import ChronicleSOAR, SingleJson

from .constants import (
    ALERT_EVENTS_PAGE_SIZE,
    ALERT_ID_LOOKUP_BATCH,
    ALERT_ORIGIN_ANY,
    CREATE_LABEL_MUTATION,
    DEFAULT_HTTP_TIMEOUT,
    ENTITY_TYPE_INCIDENT,
    GET_ALERTS_ANY_ORIGIN_QUERY,
    GET_ALERTS_QUERY,
    GET_INCIDENT_CHANGES_QUERY,
    GET_INCIDENT_FEED_QUERY,
    GET_INCIDENT_TIMELINE_QUERY,
    GET_INCIDENTS_QUERY,
    GRAPHQL_PAGE_SIZE,
    ID_LOOKUP_FROM,
    INCIDENT_ID_LOOKUP_BATCH,
    LABEL_IDS_PER_CALL,
    LIST_LABELS_QUERY,
    LOGIN_PATH,
    MAX_EVENTS_PER_ALERT,
    MERGE_INCIDENTS_MUTATION,
    MODIFY_OBJECT_LABELS_MUTATION,
    MSG_BAD_REQUEST,
    MSG_FORBIDDEN,
    MSG_INVALID_ACCESS_KEY,
    MSG_INVALID_ACCESS_KEY_ID,
    MSG_INVALID_API_ROOT,
    MSG_LOGIN_FAILED,
    MSG_NOT_FOUND,
    MSG_RATE_LIMIT,
    MSG_REDIRECTED,
    MSG_SERVER_ERROR,
    MSG_TIMEOUT,
    OPEN_USER_STATUSES,
    QUERY_PATH,
    RELATED_INCIDENTS_FIELD,
    RELATED_INCIDENTS_PLACEHOLDER,
    RELATED_INCIDENTS_SELECTION,
    SCOPE_FIELD,
    SCOPE_PLACEHOLDER,
    SERVER_ERROR_RETRIES,
    SERVER_ERROR_WAIT_SECONDS,
    TIMELINE_MAX_FETCH,
    TIMELINE_PAGE_SIZE,
    UPDATE_ALERTS_MUTATION,
    UPDATE_INCIDENTS_MUTATION,
)
from .exceptions import (
    NOT_ABOUT_THE_REQUEST,
    VegaBadRequestException,
    VegaConnectionException,
    VegaDeadlineException,
    VegaException,
    VegaForbiddenException,
    VegaNotFoundException,
    VegaRateLimitException,
    VegaTimeoutException,
    VegaUnauthorizedException,
    VegaUnavailableException,
    VegaValidationException,
    mask_emails,
)
from .mapping import is_graphql_alert_id, record_display_id, record_id
from .rate_limit import (
    RateLimitController,
    RequestPacer,
    is_rate_limit_error,
    retry_after_from_error,
    retry_after_from_response,
)
from .session_cache import SessionCache, session_expiry
from .utils import classify_credential_error, normalize_api_root, require_secret, write_log
from .vega_events import read_alerts_events

logger = logging.getLogger(__name__)


def _requests() -> ModuleType:
    import requests

    return requests


# Seconds before a session ends when a script stops using it.
_SESSION_RENEW_SECONDS = 30


@dataclass(frozen=True)
class VegaClientConfig:
    """Connection settings for VegaManager."""

    api_root: str
    access_key_id: str = field(repr=False)
    access_key: str = field(repr=False)
    verify_ssl: bool = True
    timeout: float | tuple[float, float] = DEFAULT_HTTP_TIMEOUT
    requests_per_minute: int = 0


def _same_when_repeated(payload: SingleJson) -> bool:
    """True for an update that leaves the same record when Vega gets it twice: a comment is added each time, and
    Vega may learn from a verdict each time."""
    return not {"comment", "verdict"} & payload.keys()


class VegaManager:
    """Client for Vega login and GraphQL APIs."""

    def __init__(
        self,
        config: VegaClientConfig,
        logger_instance: object = None,
        session: requests.Session | None = None,
        rate_limiter: RateLimitController | None = None,
        sleeper: Callable[[float], None] | None = None,
        clock: Callable[[], float] | None = None,
        soar: ChronicleSOAR | None = None,
    ) -> None:
        self.api_root = normalize_api_root(config.api_root)
        self.access_key_id = require_secret(config.access_key_id, "Access Key ID")
        self.access_key = require_secret(config.access_key, "Access Key")
        self.verify_ssl = bool(config.verify_ssl)
        self.timeout = config.timeout
        self.logger = logger_instance or logger
        self.session = session or _requests().Session()
        self.session.trust_env = False
        self.session.verify = self.verify_ssl
        self.rate_limiter = rate_limiter or RateLimitController(sleeper=sleeper or time.sleep)
        self._sleeper = sleeper or time.sleep
        self._clock = clock or time.monotonic
        self.pacer = RequestPacer(config.requests_per_minute, clock=self._clock, sleeper=self._sleeper)
        # Monotonic time after which no request is started. The owning script sets it.
        self.deadline: float | None = None
        self._jwt: str | None = None
        self._jwt_expiry = 0.0
        # The SecOps script that runs this client keeps the session for the next run (see session_cache).
        self._session_cache = (
            SessionCache(soar, self.api_root, self.access_key_id, self.access_key) if soar is not None else None
        )
        self.last_fetch_truncated = False
        self.relations_supported = True
        self.scope_supported = True
        self.origin_filter_supported = True

    def log(self, level: str, msg: str, *args: object) -> None:
        write_log(self.logger, level, msg, *args)

    def _url(self, path: str) -> str:
        return f"{self.api_root}{path}"

    def _response_error_text(self, response: object) -> str:
        try:
            payload = response.json()
        except Exception:
            return str(getattr(response, "text", "") or "")
        if isinstance(payload, dict):
            error = payload.get("error") or payload.get("errors") or payload.get("message")
            if isinstance(error, dict):
                return str(error.get("message") or error.get("code") or error)
            if isinstance(error, list) and error:
                first = error[0]
                if isinstance(first, dict):
                    return str(first.get("message") or first.get("code") or first)
                return str(first)
            if error:
                return str(error)
            return str(payload)
        return str(payload)

    def _raise_http(self, response: object, path: str = "") -> None:
        status = response.status_code
        if 300 <= status < 400:
            raise VegaConnectionException(MSG_REDIRECTED)
        classified = classify_credential_error(self._response_error_text(response))
        if classified:
            raise VegaUnauthorizedException(classified)
        if path == LOGIN_PATH:
            if status == 400:
                raise VegaUnauthorizedException(MSG_INVALID_ACCESS_KEY_ID)
            if status == 404:
                raise VegaValidationException(MSG_INVALID_API_ROOT)
            if status in (401, 403):
                raise VegaUnauthorizedException(MSG_INVALID_ACCESS_KEY)
            if status >= 500:
                # Vega answers a wrong Access Key with HTTP 500, the same as an outage.
                raise VegaUnauthorizedException(MSG_LOGIN_FAILED)
        if status == 400:
            raise VegaBadRequestException(MSG_BAD_REQUEST)
        if status == 401:
            raise VegaUnauthorizedException(MSG_INVALID_ACCESS_KEY_ID)
        if status == 403:
            raise VegaForbiddenException(MSG_FORBIDDEN)
        if status == 404:
            raise VegaNotFoundException(MSG_NOT_FOUND)
        if status == 429:
            raise VegaRateLimitException(MSG_RATE_LIMIT)
        if status >= 500:
            raise VegaUnavailableException(MSG_SERVER_ERROR)
        raise VegaException("Vega request failed. Please try again.")

    def _send(self, method: str, path: str, **kwargs: object) -> Response:
        requests = _requests()
        kwargs.setdefault("timeout", self.timeout)
        kwargs.setdefault("verify", self.verify_ssl)
        # requests drops only the Authorization header when a redirect leads to another host: the access key of a
        # login and the session header of a query would go along.
        kwargs["allow_redirects"] = False
        self.pacer.wait(self.deadline)
        if self.deadline is not None and self._clock() >= self.deadline:
            raise VegaDeadlineException("The time limit of this run was reached.")
        try:
            return self.session.request(method, self._url(path), **kwargs)
        except requests.Timeout as exc:
            raise VegaTimeoutException(MSG_TIMEOUT) from exc
        except requests.exceptions.SSLError as exc:
            raise VegaValidationException(MSG_INVALID_API_ROOT) from exc
        except requests.ConnectionError as exc:
            raise VegaConnectionException(MSG_INVALID_API_ROOT) from exc
        except requests.RequestException:
            # Not chained: a refused header is quoted in the error, and the access key is sent in one.
            raise VegaConnectionException(MSG_INVALID_API_ROOT) from None

    def _wait_rate_limit(self, source: str, wait_seconds: int | None = None, *, inside_answer: bool = False) -> int:
        remaining = None if self.deadline is None else self.deadline - self._clock()
        refused = self.rate_limiter.on_refusal_inside_answer if inside_answer else self.rate_limiter.on_429
        wait = refused(wait_seconds, remaining_seconds=remaining)
        self.log("warn", "Vega %s rate limit; waiting %s seconds.", source, wait)
        return wait

    def _request(
        self,
        method: str,
        path: str,
        allow_relogin: bool = True,
        apply_success: bool = True,
        retry_server_errors: bool = True,
        **kwargs: object,
    ) -> Response:
        server_attempts = 0
        while True:
            response = self._send(method, path, **kwargs)
            status = response.status_code
            if status == 429:
                self._wait_rate_limit("HTTP 429", retry_after_from_response(response))
                continue
            if status >= 500:
                if path == LOGIN_PATH:
                    self._raise_http(response, path)
                server_attempts += 1
                if retry_server_errors and server_attempts <= SERVER_ERROR_RETRIES:
                    self._sleeper(SERVER_ERROR_WAIT_SECONDS)
                    continue
                self._raise_http(response, path)
            if status == 401 and allow_relogin and path != LOGIN_PATH:
                self._jwt = None
                if self._session_cache:
                    self._session_cache.drop()
                self.login()
                headers = dict(kwargs.get("headers") or {})
                headers.update(self._auth_headers())
                kwargs["headers"] = headers
                allow_relogin = False
                continue
            if not (200 <= status < 300):
                self._raise_http(response, path)
            if apply_success:
                self.rate_limiter.on_success()
            return response

    def _auth_headers(self) -> SingleJson:
        if self._jwt and self._jwt_expiry and time.time() >= self._jwt_expiry - _SESSION_RENEW_SECONDS:
            # A long run outlives its session: a new one before Vega refuses the old.
            self._jwt = None
        if not self._jwt and self._session_cache:
            cached = self._session_cache.get()
            if cached:
                self._jwt, self._jwt_expiry = cached, session_expiry(cached)
        if not self._jwt:
            self.login()
        return {
            "Content-Type": "application/json",
            "JWTSessionToken": self._jwt,
            "X-Vega-Key-Id": self.access_key_id,
        }

    def login(self) -> str:
        """Authenticate with Vega and return a bearer JWT."""
        response = self._request(
            "POST",
            LOGIN_PATH,
            allow_relogin=False,
            headers={
                "Content-Type": "application/json",
                "X-Vega-Key-Id": self.access_key_id,
            },
            json={"access_key": self.access_key},
        )
        try:
            payload = response.json()
        except Exception as exc:
            raise VegaValidationException(MSG_INVALID_API_ROOT) from exc
        token = payload.get("session_jwt") or payload.get("sessionJwt") or payload.get("token")
        if not token:
            raise VegaUnauthorizedException(MSG_INVALID_ACCESS_KEY)
        self._jwt = str(token)
        self._jwt_expiry = session_expiry(self._jwt)
        if self._session_cache:
            self._session_cache.put(self._jwt)
        return self._jwt

    def graphql(
        self, query: str, variables: SingleJson | None = None, *, retry_server_errors: bool = True
    ) -> SingleJson:
        """Execute a GraphQL query/mutation and return the data object.

        A mutation that would add something a second time turns ``retry_server_errors`` off: Vega may have
        done it before the server error came back. The caller reads Vega again before it repeats one.
        """
        while True:
            response = self._request(
                "POST",
                QUERY_PATH,
                headers=self._auth_headers(),
                json={"query": query, "variables": variables or {}},
                apply_success=False,
                retry_server_errors=retry_server_errors,
            )
            try:
                payload = response.json()
            except Exception as parse_error:
                raise VegaUnavailableException("Vega GraphQL returned a non-JSON body.") from parse_error
            if payload.get("errors"):
                first = payload["errors"][0] if payload["errors"] else {}
                if not isinstance(first, dict):
                    first = {"message": first}
                message = first.get("message")
                classified = classify_credential_error(message)
                if classified:
                    raise VegaUnauthorizedException(classified)
                detail = mask_emails(message) or "Vega request failed. Please try again."
                if is_rate_limit_error(first):
                    self._wait_rate_limit("GraphQL", retry_after_from_error(first))
                    continue
                # A stack without incident merging rejects that one field; get_incidents asks again without it.
                expected = (self.relations_supported and RELATED_INCIDENTS_FIELD in detail) or (
                    self.scope_supported and SCOPE_FIELD in detail
                )
                self.log("info" if expected else "error", "Vega GraphQL error: %s", detail)
                extensions = first.get("extensions") if isinstance(first.get("extensions"), dict) else {}
                code = str(extensions.get("error_code_name") or extensions.get("code") or "").upper()
                if "INVALID" in code or "BAD_REQUEST" in code:
                    raise VegaBadRequestException(detail)
                if "ACCESS_DENIED" in code:
                    raise VegaForbiddenException(detail)
                raise VegaException(detail)
            self.rate_limiter.on_success()
            return payload.get("data") or {}

    def test_connection(self) -> bool:
        """Validate API Root, Access Key, and Access Key ID before ingest."""
        # A test checks the key itself, so it never goes by a session another run left behind.
        self._jwt = None
        self.login()
        try:
            self.get_alerts({"limit": 1, "offset": 0}, max_records=1)
        except VegaBadRequestException as exc:
            raise VegaUnauthorizedException(MSG_INVALID_ACCESS_KEY_ID) from exc
        return True

    def _deadline_passed(self, deadline_monotonic: float | None) -> bool:
        if deadline_monotonic is None:
            return False
        return self._clock() >= float(deadline_monotonic)

    def _paged(
        self,
        query: str,
        envelope_key: str,
        records_key: str,
        variables: SingleJson,
        max_records: int,
        deadline_monotonic: float | None = None,
        start_offset: int = 0,
        page_size: int | None = None,
    ) -> list[SingleJson]:
        collected: list[SingleJson] = []
        offset = max(int(start_offset or 0), 0)
        truncated = False
        requested_page = GRAPHQL_PAGE_SIZE if page_size is None else max(int(page_size), 1)
        while True:
            if collected and self._deadline_passed(deadline_monotonic):
                truncated = True
                break
            if len(collected) >= max_records:
                break
            page_limit = min(requested_page, max_records - len(collected))
            page_vars = dict(variables)
            page_vars["limit"] = page_limit
            page_vars["offset"] = offset
            data = self.graphql(query, page_vars)
            envelope = data.get(envelope_key) or {}
            error = envelope.get("error") or envelope.get("errors") or {}
            if isinstance(error, dict) and (error.get("code") or error.get("message")):
                message = error.get("message") or "Vega query failed."
                if is_rate_limit_error(error):
                    self._wait_rate_limit("GraphQL", retry_after_from_error(error), inside_answer=True)
                    continue
                classified = classify_credential_error(message)
                if classified:
                    raise VegaUnauthorizedException(classified)
                raise VegaException(message)
            if isinstance(error, list) and error:
                first = error[0] if isinstance(error[0], dict) else {"message": error[0]}
                message = first.get("message") if isinstance(first, dict) else str(first)
                if is_rate_limit_error(first):
                    self._wait_rate_limit("GraphQL", retry_after_from_error(first), inside_answer=True)
                    continue
                classified = classify_credential_error(message)
                if classified:
                    raise VegaUnauthorizedException(classified)
                raise VegaException(message or "Vega query failed.")
            self.rate_limiter.on_answer()
            records = envelope.get(records_key) or []
            if not records:
                break
            collected.extend(records)
            offset += len(records)
            total = envelope.get("total")
            if total is not None:
                # Vega says how many there are: a page shorter than asked for is not the end.
                try:
                    finished = offset >= int(total)
                except (TypeError, ValueError):
                    finished = len(records) < page_limit
                if finished:
                    break
            elif len(records) < page_limit:
                break
            if self._deadline_passed(deadline_monotonic):
                truncated = True
                break
        self.last_fetch_truncated = truncated
        return collected[:max_records]

    def get_alerts(
        self,
        variables: SingleJson,
        max_records: int,
        deadline_monotonic: float | None = None,
        start_offset: int = 0,
        page_size: int | None = None,
    ) -> list[SingleJson]:
        """Page getAlerts. Pass alertIds to resolve incident-related alerts.

        start_offset resumes a previous scan instead of reading page 0 again.
        page_size is the GraphQL limit. Id lookups use up to 1000.
        """
        self.last_fetch_truncated = False
        return self._paged(
            GET_ALERTS_QUERY,
            "getAlerts",
            "alerts",
            variables,
            max_records,
            deadline_monotonic=deadline_monotonic,
            start_offset=start_offset,
            page_size=page_size,
        )

    def get_alerts_by_ids(self, alert_ids: list[str], *, tolerant: bool = True) -> list[SingleJson]:
        """The full records of these signals, up to 1,000 ids a request.

        Vega answers an id lookup with the signals it finds and says nothing
        about the others, and it leaves out signals of detections in test
        mode unless asked for any origin. Ids that did not come back are
        asked for once more, that way. What is still missing is for the
        caller to handle: this returns only what Vega returned. A stack
        that does not know the origin filter rejects the second request;
        any other failure of it is raised unless ``tolerant``.
        """
        found: list[SingleJson] = []
        window = {"from": ID_LOOKUP_FROM, "updatedFrom": ID_LOOKUP_FROM}
        for start in range(0, len(alert_ids), ALERT_ID_LOOKUP_BATCH):
            batch = alert_ids[start : start + ALERT_ID_LOOKUP_BATCH]
            rows = self.get_alerts({"alertIds": batch, **window}, max_records=len(batch), page_size=len(batch))
            found.extend(row for row in rows if isinstance(row, dict))
            returned = {str(row.get("id") or "").lower() for row in rows if isinstance(row, dict)}
            missing = [item for item in batch if str(item).lower() not in returned]
            if not missing or not self.origin_filter_supported:
                continue
            try:
                again = self._paged(
                    GET_ALERTS_ANY_ORIGIN_QUERY,
                    "getAlerts",
                    "alerts",
                    {"alertIds": missing, "originType": ALERT_ORIGIN_ANY, **window},
                    len(missing),
                    page_size=len(missing),
                )
            except (VegaDeadlineException, VegaRateLimitException, VegaUnavailableException, VegaUnauthorizedException):
                raise
            except VegaException as exc:
                if isinstance(exc, VegaBadRequestException) or "origintype" in str(exc).lower():
                    self.origin_filter_supported = False
                    self.log(
                        "info",
                        "This Vega stack does not take the origin filter; signals it leaves out stay brief: %s",
                        exc,
                    )
                    continue
                if not tolerant:
                    raise
                self.log("warn", "Vega did not answer the second lookup of %s signal(s): %s", len(missing), exc)
                continue
            found.extend(row for row in again if isinstance(row, dict))
        return found

    def _incidents_query(self, lean: bool = False) -> str:
        selection = RELATED_INCIDENTS_SELECTION if self.relations_supported else ""
        query = GET_INCIDENT_FEED_QUERY if lean else GET_INCIDENTS_QUERY
        query = query.replace(SCOPE_PLACEHOLDER, SCOPE_FIELD if self.scope_supported and not lean else "")
        return query.replace(RELATED_INCIDENTS_PLACEHOLDER, selection)

    def get_incidents(
        self,
        variables: SingleJson,
        max_records: int,
        deadline_monotonic: float | None = None,
        start_offset: int = 0,
        page_size: int | None = None,
        lean: bool = False,
    ) -> list[SingleJson]:
        """Page getIncidents and return incident records up to max_records.

        ``lean`` leaves out what only the job and the actions read: comments, assignees, findings, typed
        assets and observables, the investigation plan and skills.
        """
        self.last_fetch_truncated = False

        def _fetch() -> list[SingleJson]:
            return self._paged(
                self._incidents_query(lean),
                "getIncidents",
                "incidents",
                variables,
                max_records,
                deadline_monotonic=deadline_monotonic,
                start_offset=start_offset,
                page_size=page_size,
            )

        for _ in range(3):
            try:
                return _fetch()
            except VegaException as exc:
                # A Vega stack that predates incident merging, or scoped incidents, rejects the whole query for
                # that one field. Ask again without it.
                if self.scope_supported and SCOPE_FIELD in str(exc):
                    self.scope_supported = False
                    continue
                if not self.relations_supported or RELATED_INCIDENTS_FIELD not in str(exc):
                    raise
                self.relations_supported = False
                self.log("warn", "This Vega stack does not expose incident merges; merge handling is off for this run.")
        return _fetch()

    def get_incident_changes(
        self,
        updated_from: str,
        updated_to: str | None = None,
        limit: int = GRAPHQL_PAGE_SIZE,
        offset: int = 0,
    ) -> list[SingleJson]:
        """One page of incidents changed since ``updated_from``, oldest change first."""
        variables: SingleJson = {
            "from": ID_LOOKUP_FROM,
            "updatedFrom": updated_from,
            "sortBy": "UPDATED_AT",
            "sortOrder": "ASC",
        }
        if updated_to:
            variables["updatedTo"] = updated_to
        return self._paged(
            GET_INCIDENT_CHANGES_QUERY,
            "getIncidents",
            "incidents",
            variables,
            max_records=limit,
            start_offset=offset,
            page_size=limit,
        )

    def get_open_incidents_created_until(self, created_to: str, limit: int, offset: int = 0) -> list[SingleJson]:
        """One page of the incidents that are not resolved and were created up to a moment, newest first."""
        return self._paged(
            GET_INCIDENT_CHANGES_QUERY,
            "getIncidents",
            "incidents",
            {
                "from": ID_LOOKUP_FROM,
                "to": created_to,
                "userStatuses": list(OPEN_USER_STATUSES),
                "sortBy": "CREATED_AT",
                "sortOrder": "DESC",
            },
            max_records=limit,
            start_offset=offset,
            page_size=limit,
        )

    def _collect_paged(
        self,
        fetch_page: Callable[[int, int], SingleJson],
        records_key: str,
        page_size: int,
        max_records: int,
        label: str,
        deadline_monotonic: float | None = None,
    ) -> list[SingleJson]:
        collected: list[SingleJson] = []
        offset = 0
        total: int | None = None
        self.last_fetch_truncated = False
        while len(collected) < max_records:
            if collected and self._deadline_passed(deadline_monotonic):
                self.last_fetch_truncated = True
                break
            request_size = min(max(int(page_size or 1), 1), max_records - len(collected))
            try:
                envelope = fetch_page(request_size, offset)
            except NOT_ABOUT_THE_REQUEST:
                raise
            except Exception as exc:
                if collected:
                    self.log("warn", "Stopped paging Vega %s after %s row(s): %s", label, len(collected), exc)
                    break
                raise
            if not isinstance(envelope, dict):
                envelope = {}
            error = envelope.get("error") or {}
            if isinstance(error, dict) and (error.get("code") or error.get("message")):
                if is_rate_limit_error(error):
                    self._wait_rate_limit("GraphQL", retry_after_from_error(error), inside_answer=True)
                    continue
                if collected:
                    self.log(
                        "warn",
                        "Stopped paging Vega %s after %s row(s): %s",
                        label,
                        len(collected),
                        error.get("message") or error.get("code"),
                    )
                    break
                raise VegaException(error.get("message") or f"{label} fetch failed.")
            self.rate_limiter.on_answer()
            records = envelope.get(records_key) or []
            if isinstance(records, dict):
                records = [records]
            if not isinstance(records, list) or not records:
                break
            collected.extend(records)
            offset += len(records)
            page_total = envelope.get("total")
            if page_total is not None:
                try:
                    parsed_total = int(page_total)
                    if parsed_total > 0:
                        total = parsed_total
                except (TypeError, ValueError):
                    pass
            if total is not None and offset >= total:
                break
            if self._deadline_passed(deadline_monotonic):
                self.last_fetch_truncated = True
                break
        return collected[:max_records]

    def get_all_alerts_events(
        self,
        alert_ids: list[str],
        page_size: int = ALERT_EVENTS_PAGE_SIZE,
        max_records: int = MAX_EVENTS_PER_ALERT,
        tolerant: bool = True,
    ) -> dict[str, list[SingleJson]]:
        """The raw events of these signals, per signal (see ``vega_events.read_alerts_events``)."""
        return read_alerts_events(self, alert_ids, page_size=page_size, max_records=max_records, tolerant=tolerant)

    def get_all_alert_events(
        self,
        alert_id: str,
        page_size: int = ALERT_EVENTS_PAGE_SIZE,
        max_records: int = MAX_EVENTS_PER_ALERT,
    ) -> list[SingleJson]:
        """Fetch every event page for one alert id."""
        alert_id = str(alert_id or "").strip()
        if not alert_id:
            return []
        fetched = self.get_all_alerts_events([alert_id], page_size=page_size, max_records=max_records)
        return list(fetched.get(alert_id) or [])

    def get_incident_timeline(
        self,
        incident_id: str,
        limit: int = TIMELINE_PAGE_SIZE,
        offset: int = 0,
    ) -> SingleJson:
        """Return one page of getIncidentTimeline for an incident id."""
        data = self.graphql(
            GET_INCIDENT_TIMELINE_QUERY,
            {"incidentId": incident_id, "limit": limit, "offset": offset},
        )
        envelope = data.get("getIncidentTimeline") or {}
        if not isinstance(envelope, dict):
            return {}
        envelope = dict(envelope)
        events = envelope.get("events") or []
        if isinstance(events, dict):
            events = [events]
        if not isinstance(events, list):
            events = []
        envelope["events"] = [item for item in events if isinstance(item, dict)]
        return envelope

    def get_all_incident_timeline(
        self,
        incident_id: str,
        page_size: int = TIMELINE_PAGE_SIZE,
        deadline_monotonic: float | None = None,
    ) -> list[SingleJson]:
        """Fetch every timeline page for one incident id."""
        return self._collect_paged(
            lambda limit, offset: self.get_incident_timeline(incident_id, limit, offset),
            "events",
            page_size,
            TIMELINE_MAX_FETCH,
            f"incident timeline for {incident_id}",
            deadline_monotonic=deadline_monotonic,
        )

    def get_incident(self, incident_id: str) -> SingleJson:
        """Fetch one incident by GraphQL UUID or human Vega incident id."""
        found = self.get_incidents_by_ids([incident_id])
        lookup = str(incident_id).strip()
        return found.get(lookup) or {}

    def get_incidents_by_ids(
        self,
        incident_ids: list[str],
        *,
        batch_size: int | None = None,
        unanswered: list[str] | None = None,
    ) -> dict[str, SingleJson]:
        """Batch ``getIncidents`` by UUID / human id. Keys match the requested ids.

        An id Vega rejects or does not know is left out of the result. An id
        Vega answers with an error is another matter: the caller must be
        able to tell "Vega has no such incident" from "Vega could not
        answer". Such an id is added to ``unanswered`` when the caller
        passes that list, and raises the error otherwise. It never fails
        the other ids asked for with it: a batch Vega answers with an error
        is halved until the id that causes it stands alone.
        """
        unique = list(dict.fromkeys(str(item or "").strip() for item in incident_ids if str(item or "").strip()))
        if not unique:
            return {}
        size = max(1, int(batch_size or INCIDENT_ID_LOOKUP_BATCH))
        graphql_ids = [item for item in unique if is_graphql_alert_id(item)]
        graphql_set = set(graphql_ids)
        vega_ids = [item for item in unique if item not in graphql_set]
        found: dict[str, SingleJson] = {}

        def _index(records: list[SingleJson], requested: list[str]) -> None:
            by_key: dict[str, SingleJson] = {}
            for record in records or []:
                if not isinstance(record, dict):
                    continue
                keys = {
                    record_id(record, ENTITY_TYPE_INCIDENT),
                    record_display_id(record, ENTITY_TYPE_INCIDENT),
                    str(record.get("vegaUniqueIncidentId") or "").strip(),
                    str(record.get("vegaIncidentId") or "").strip(),
                    str(record.get("incidentId") or "").strip(),
                }
                keys.discard("")
                for key in keys:
                    by_key[key.casefold()] = record
            for req in requested:
                match = by_key.get(req.casefold())
                if match:
                    found[req] = match

        def _ask(var_key: str, batch: list[str]) -> tuple[list[SingleJson], VegaException | None]:
            """The records of one request, and the error when Vega answered this request with one."""
            try:
                return self.get_incidents({var_key: batch, "from": ID_LOOKUP_FROM}, max_records=len(batch)) or [], None
            except NOT_ABOUT_THE_REQUEST:
                raise
            except VegaException as exc:
                self.log("warn", "getIncidents(%s) failed for %s id(s) %s: %s", var_key, len(batch), batch, exc)
                return [], exc

        def _failed(error: VegaException | None) -> bool:
            return error is not None and not isinstance(error, VegaBadRequestException)

        def _give_up(batch: list[str], error: VegaException) -> None:
            if unanswered is None:
                raise error
            unanswered.extend(batch)

        def _lookup(
            var_key: str,
            alt_key: str,
            batch: list[str],
            answer: tuple[list[SingleJson], VegaException | None] | None = None,
        ) -> None:
            records, error = answer or _ask(var_key, batch)
            if error is not None and len(batch) > 1:
                half = len(batch) // 2
                parts = [batch[:half], batch[half:]]
                answers = [_ask(var_key, part) for part in parts]
                if _failed(error) and all(_failed(part_error) for _records, part_error in answers):
                    # Vega answers neither half: this is not one incident's doing, and asking on would
                    # only use up the request budget.
                    _give_up(batch, error)
                    return
                for part, part_answer in zip(parts, answers, strict=True):
                    _lookup(var_key, alt_key, part, part_answer)
                return
            if not records and len(batch) == 1 and not _failed(error):
                # One id Vega does not know under this name may be known under the other.
                records, error = _ask(alt_key, batch)
            if _failed(error):
                _give_up(batch, error)
                return
            _index(records, batch)

        for var_key, alt_key, ids in (
            ("incidentIds", "vegaIncidentIds", graphql_ids),
            ("vegaIncidentIds", "incidentIds", vega_ids),
        ):
            for index in range(0, len(ids), size):
                _lookup(var_key, alt_key, ids[index : index + size])
        return found

    def update_alerts(self, payload: SingleJson) -> SingleJson:
        """Apply an updateAlerts mutation and return the response envelope."""
        data = self.graphql(
            UPDATE_ALERTS_MUTATION, {"input": payload}, retry_server_errors=_same_when_repeated(payload)
        )
        envelope = data.get("updateAlerts") or {}
        error = envelope.get("error") or {}
        if error.get("code") or error.get("message"):
            raise VegaException(error.get("message") or "updateAlerts failed.")
        return envelope

    def update_incidents(self, payload: SingleJson) -> SingleJson:
        """Apply an updateIncidents mutation and return the response envelope."""
        data = self.graphql(
            UPDATE_INCIDENTS_MUTATION, {"input": payload}, retry_server_errors=_same_when_repeated(payload)
        )
        envelope = data.get("updateIncidents") or {}
        errors = envelope.get("errors") or []
        if errors:
            message = errors[0].get("message") if isinstance(errors[0], dict) else str(errors[0])
            raise VegaException(message or "updateIncidents failed.")
        return envelope

    def list_labels(self) -> list[SingleJson]:
        """Every label of the organization: ``{id, name}``. Needs the key's LabelsRead permission."""
        rows = self.graphql(LIST_LABELS_QUERY).get("listLabels") or []
        return [row for row in rows if isinstance(row, dict) and row.get("id") and row.get("name")]

    def create_label(self, name: str) -> SingleJson:
        """Create a label of the organization and return it. Needs LabelsWrite."""
        data = self.graphql(CREATE_LABEL_MUTATION, {"input": {"name": name}}, retry_server_errors=False)
        return data.get("createLabelPublic") or {}

    def modify_incident_labels(self, incident_id: str, label_ids: list[str], *, attach: bool) -> None:
        """Attach labels to an incident, or remove them from it. Needs LabelsWrite."""
        for start in range(0, len(label_ids), LABEL_IDS_PER_CALL):
            self.graphql(
                MODIFY_OBJECT_LABELS_MUTATION,
                {
                    "input": {
                        "objectIds": [incident_id],
                        "objectType": "INCIDENT",
                        "labelIds": list(label_ids[start : start + LABEL_IDS_PER_CALL]),
                        "action": "ATTACH" if attach else "REMOVE",
                    }
                },
            )

    def merge_incidents(self, source_ids: list[str], target_id: str, reason: str = "") -> SingleJson:
        """Merge incidents into an existing target incident and return the merged incident."""
        if not source_ids or not target_id:
            raise VegaValidationException("A merge needs at least one source incident and a target incident.")
        payload: SingleJson = {"ids": list(source_ids), "targetId": target_id}
        if reason:
            payload["reason"] = reason[:2000]
        data = self.graphql(MERGE_INCIDENTS_MUTATION, {"input": payload}, retry_server_errors=False)
        envelope = data.get("mergeIncidents") or {}
        errors = envelope.get("userErrors") or []
        if errors:
            first = errors[0] if isinstance(errors[0], dict) else {"message": str(errors[0])}
            raise VegaException(first.get("message") or first.get("code") or "mergeIncidents failed.")
        return envelope.get("incident") or {}

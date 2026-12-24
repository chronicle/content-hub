"""Read the raw events of Vega signals: ``getAlertsEvents``, paged per signal."""

from __future__ import annotations

from typing import TYPE_CHECKING

from .alert_events_parse import (
    buckets_from_alerts_events,
    dedupe_alert_ids,
    graphql_alert_id,
    optional_int,
)
from .constants import (
    ALERT_EVENTS_ID_BATCH,
    ALERT_EVENTS_PAGE_SIZE,
    GET_ALERT_EVENTS_QUERY,
    MAX_EVENTS_PER_ALERT,
)
from .exceptions import (
    NOT_ABOUT_THE_REQUEST,
    VegaException,
    VegaUnavailableException,
    VegaValidationException,
    mask_emails,
)
from .mapping import normalize_alert_event
from .rate_limit import is_rate_limit_error

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

    from .VegaManager import VegaManager


def _could_not_read(message: str) -> bool:
    """True for the answers Vega gives for one signal's events when the query behind them failed this time.

    "Not found" and "no query results available for this alert type" are not among them: those signals have
    no events to read.
    """
    text = message.lower()
    return "timed out" in text or "could not be retrieved" in text


def _fetch_page(client: VegaManager, alert_ids: list[str], limit: int, offset: int) -> dict[str, SingleJson]:
    """One getAlertsEvents call. UUID ids go in alertIds (max 10)."""
    ids = dedupe_alert_ids(alert_ids)[: max(1, int(ALERT_EVENTS_ID_BATCH))]
    if not ids:
        return {}
    variables: SingleJson = {
        "limit": int(limit),
        "offset": int(offset),
    }
    if all(graphql_alert_id(alert_id) for alert_id in ids):
        variables["alertIds"] = ids
    elif len(ids) == 1:
        variables["alertId"] = ids[0]
    else:
        raise VegaValidationException(
            f"getAlertsEvents alertIds accepts at most {ALERT_EVENTS_ID_BATCH} UUID alert ids."
        )
    data = client.graphql(GET_ALERT_EVENTS_QUERY, variables)
    envelope = data.get("getAlertsEvents") or {}
    if not isinstance(envelope, dict):
        envelope = {}
    return buckets_from_alerts_events(envelope, ids, client.log)


def read_alerts_events(
    client: VegaManager,
    alert_ids: list[str],
    page_size: int = ALERT_EVENTS_PAGE_SIZE,
    max_records: int = MAX_EVENTS_PER_ALERT,
    tolerant: bool = True,
) -> dict[str, list[SingleJson]]:
    """Page getAlertsEvents for many alerts.

    UUID ids are sent in `alertIds` batches of at most 10. Each alert
    receives only the `alerts[]` bucket for its own id. Non-UUID ids are
    fetched one at a time with `alertId` so a human id cannot fail the batch.

    Vega reports a signal whose events it could not read this time (a
    timeout, a failed or throttled query) inside that signal's bucket.
    Unless ``tolerant``, that is raised, and so is any failure after the
    signal's first page: part of a signal's events is never returned as if
    it were all of them. The caller decides whether to ask again or to go
    on with what there is.
    """

    requested = dedupe_alert_ids(alert_ids)
    collected: dict[str, list[SingleJson]] = {alert_id: [] for alert_id in requested}
    if not requested:
        return {}
    page_size = max(int(page_size or 1), 1)
    try:
        record_cap = max(int(max_records), 0)
    except (TypeError, ValueError):
        record_cap = MAX_EVENTS_PER_ALERT
    if record_cap == 0:
        return collected

    batch_size = max(1, int(ALERT_EVENTS_ID_BATCH))
    graphql_ids = [alert_id for alert_id in requested if graphql_alert_id(alert_id)]
    other_ids = [alert_id for alert_id in requested if alert_id not in graphql_ids]
    groups = [graphql_ids[index : index + batch_size] for index in range(0, len(graphql_ids), batch_size)]
    groups.extend([alert_id] for alert_id in other_ids)
    unread: dict[str, str] = {}

    for group in groups:
        if not group:
            continue
        offsets = dict.fromkeys(group, 0)
        finished: set[str] = set()
        while len(finished) < len(group):
            active = [alert_id for alert_id in group if alert_id not in finished]
            offset = min(offsets[alert_id] for alert_id in active)
            page_ids = [alert_id for alert_id in active if offsets[alert_id] == offset][:batch_size]
            remaining = max(record_cap - len(collected[alert_id]) for alert_id in page_ids)
            if remaining <= 0:
                finished.update(page_ids)
                continue
            request_size = min(page_size, remaining)
            try:
                buckets = _fetch_page(client, page_ids, request_size, offset)
            except Exception as exc:
                # With ``tolerant`` the rows read before Vega stopped answering are kept: the caller has already
                # tried on earlier runs and goes on with what there is.
                outage = isinstance(exc, VegaUnavailableException) and tolerant
                if isinstance(exc, NOT_ABOUT_THE_REQUEST) and not outage:
                    raise
                if any(collected[alert_id] for alert_id in page_ids):
                    client.log(
                        "warn",
                        "Stopped paging Vega alert events after a partial batch of %s alert(s).",
                        len(page_ids),
                    )
                    unread.update(dict.fromkeys(page_ids, mask_emails(exc)))
                    finished.update(page_ids)
                    continue
                raise
            for alert_id in page_ids:
                bucket = buckets.get(alert_id) or {}
                error = bucket.get("error") if isinstance(bucket.get("error"), dict) else {}
                message = mask_emails(error.get("message") or error.get("code"))
                if message:
                    if collected[alert_id] or is_rate_limit_error(error) or _could_not_read(message):
                        unread[alert_id] = message
                    if collected[alert_id]:
                        client.log(
                            "warn",
                            "Stopped paging Vega alert events for %s after %s row(s): %s",
                            alert_id,
                            len(collected[alert_id]),
                            message,
                        )
                    else:
                        client.log(
                            "warn",
                            "getAlertsEvents failed for alert %s: %s",
                            alert_id,
                            message,
                        )
                    finished.add(alert_id)
                    continue
                records = bucket.get("results") or []
                if not isinstance(records, list) or not records:
                    finished.add(alert_id)
                    continue
                returned = optional_int(bucket.get("returned"))
                if returned is None or returned <= 0:
                    returned = len(records)
                room = record_cap - len(collected[alert_id])
                collected[alert_id].extend(records[:room])
                offsets[alert_id] += returned
                total = optional_int(bucket.get("total"))
                read_all = total is not None and offsets[alert_id] >= total
                if len(collected[alert_id]) >= record_cap or read_all or returned < request_size:
                    finished.add(alert_id)

    if unread and not tolerant:
        raise VegaException(f"Vega could not read the events of {len(unread)} signal(s): {next(iter(unread.values()))}")
    return {alert_id: [normalize_alert_event(item) for item in collected[alert_id]] for alert_id in requested}

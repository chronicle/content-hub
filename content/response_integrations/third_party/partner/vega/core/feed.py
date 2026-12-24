"""Read Vega incidents in the order they changed, from a saved position."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Callable, Iterator

from .utils import parse_iso_timestamp, time_order

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

FetchPage = Callable[[str, int, int], "list[SingleJson]"]
# Pages of one lastUpdated value after which a run may resume by offset.
_BURST_PAGES = 4


@dataclass(frozen=True)
class FeedPosition:
    """Where to resume: a lastUpdated value and, inside a very large burst only, how far into it.

    ``offset`` counts incidents that share exactly that lastUpdated value and
    ``anchor`` is the id of the last one read. An offset alone stops being
    true as soon as one of those incidents changes again; the anchor is how
    the reader finds its place again.
    """

    updated_from: str
    offset: int = 0
    anchor: str = ""

    def to_json(self) -> SingleJson:
        return {"updated_from": self.updated_from, "offset": self.offset, "anchor": self.anchor}

    @classmethod
    def from_json(cls, raw: object) -> FeedPosition | None:
        if not isinstance(raw, dict) or not str(raw.get("updated_from") or "").strip():
            return None
        try:
            offset = max(int(raw.get("offset") or 0), 0)
        except (TypeError, ValueError):
            offset = 0
        anchor = str(raw.get("anchor") or "")
        return cls(str(raw["updated_from"]).strip(), offset if anchor else 0, anchor)


def _changed_at(incident: SingleJson) -> str:
    """When the incident changed, or "" when that is no time: it must not become the position to read from."""
    value = str(incident.get("lastUpdated") or incident.get("updatedAt") or "").strip()
    return value if parse_iso_timestamp(value) is not None else ""


def _record_id(incident: SingleJson) -> str:
    return str(incident.get("id") or "").strip()


def _same_instant(left: str, right: str) -> bool:
    if left == right:
        return True
    parsed_left, parsed_right = parse_iso_timestamp(left), parse_iso_timestamp(right)
    return parsed_left is not None and parsed_left == parsed_right


def read_changes(
    fetch_page: FetchPage,
    start: FeedPosition,
    page_size: int,
) -> Iterator[tuple[SingleJson, FeedPosition]]:
    """Yield each changed incident with the position to save once it is handled.

    Vega pages by offset, and an offset shifts when an incident changes while
    the pages are read. So every page is asked for by time (updatedFrom is
    inclusive), and an offset is used only to get through more than a page of
    incidents that share one lastUpdated value, as a bulk change produces.

    Inside such a burst, incidents that change again leave it and everything
    after them moves up. Each further request therefore covers the page
    before as well, and the reader continues right after the last incident
    in it that it has already read; when it finds none, it steps back
    further. No incident of the burst is skipped, and an incident read twice
    is harmless: callers handle each one idempotently.

    This relies on one property of Vega: incidents that share a lastUpdated
    value were written by one statement, so none joins that value after the
    reader has paged into it.
    """
    limit = max(int(page_size), 1)
    instant = start.updated_from
    offset = start.offset
    read_here: set[str] = {start.anchor} if start.anchor and start.offset else set()
    while True:
        first = max(offset - limit, 0)
        wanted = offset - first + limit
        raw = [item for item in fetch_page(instant, first, wanted) if isinstance(item, dict)]
        if offset:
            known = [
                index
                for index, item in enumerate(raw)
                if _record_id(item) in read_here and _same_instant(_changed_at(item), instant)
            ]
            if not known and first:
                offset = first
                continue
        for index, incident in enumerate(raw, start=first):
            changed_at = _changed_at(incident) or instant
            if not _same_instant(changed_at, instant):
                yield incident, FeedPosition(changed_at, 0)
                continue
            identifier = _record_id(incident)
            if identifier in read_here:
                continue
            if identifier:
                read_here.add(identifier)
            if identifier and index + 1 >= limit * _BURST_PAGES:
                yield incident, FeedPosition(instant, index + 1, identifier)
            else:
                yield incident, FeedPosition(instant, 0)
        if len(raw) < wanted:
            return
        last = _changed_at(raw[-1])
        # Vega sorts by this time. A page that ends without one, or earlier than it was asked from, cannot be
        # followed: the same pages would come again. The next run continues from the saved position.
        if time_order(last) < time_order(instant) and not _same_instant(last, instant):
            return
        if _same_instant(last, instant):
            offset = first + len(raw)
        else:
            instant, offset = last, 0
            read_here = {_record_id(item) for item in raw if _same_instant(_changed_at(item), last)} - {""}

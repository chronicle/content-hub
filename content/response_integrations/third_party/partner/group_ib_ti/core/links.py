"""Links to the Group-IB portal, and the check a link passes before an analyst is shown it.

A link ends up in an alert's description and source URL or in an insight. It is shown only when the integration can
vouch for it: https, on the portal's host (or, for an action, the host of the configured API URL), with nothing in
it that is not part of an address. A record's link is built from the collection and the record id with the client
library's templates; a ``portalLink`` the record carries is not used for it. This module imports nothing from the
package, so the connectors can use it without loading the actions' code.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any
from urllib.parse import urlsplit

from ciaops.utils import generate_portal_link

PORTAL_HOSTS = frozenset({"tap.group-ib.com"})
LINK_MAX = 512
# An id that may stand in a link or a description as it is: one token, nothing a URL or markup gives a meaning to.
PLAIN_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
# The collections whose portal page is addressed by two values: the fields the library's template names beside `id`.
CHAT_FIELDS: dict[str, tuple[str, ...]] = {
    "compromised/messenger": ("chatStat.id",),
    "compromised/discord": ("channel.id",),
}


def safe_link(link: Any, hosts: frozenset[str]) -> str | None:
    """A portal link fit to be shown: https, on one of ``hosts``, no userinfo, whitespace, quotes or <>, at most
    ``LINK_MAX`` characters; ``None`` otherwise."""
    if not isinstance(link, str) or not link or len(link) > LINK_MAX or not link.startswith("https://"):
        return None
    if any(ch.isspace() or ch in "\"'<>`" or unicodedata.category(ch) in ("Cc", "Cf") for ch in link):
        return None  # nothing that is not printed as it is: no control or direction-changing character
    try:
        parsed = urlsplit(link)
    except ValueError:
        return None
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return None
    return link if (parsed.hostname or "").lower() in hosts else None


def insight_hosts(api_url: Any) -> frozenset[str]:
    """The hosts an insight may link to: the portal, and the host of the API URL the integration is configured
    with (a customer's own installation serves its links from there)."""
    try:
        host = (urlsplit(str(api_url or "")).hostname or "").lower()
    except ValueError:
        host = ""
    return PORTAL_HOSTS | {host} if host else PORTAL_HOSTS


def _plain(value: Any) -> str | None:
    """``value`` as a plain id (a string, or a whole number), or ``None``."""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return None
    text = str(value)
    return text if PLAIN_ID.match(text) else None


def _at(record: Any, path: str) -> Any:
    for key in path.split("."):
        record = record.get(key) if isinstance(record, dict) else None
    return record


def record_portal_link(collection: str, record: dict[str, Any], rid: Any) -> str | None:
    """The portal page of one record, built with the library's template for the collection from the record id (and,
    for the chat collections, the chat's id). A ``portalLink`` the record carries is not used: the built link names
    this record whatever the feed says. ``None`` when the id - or a value the link needs - is not a plain token, or
    the library has no page for the collection: no link is better than one built from a value that could change
    what it points at."""
    plain_id = _plain(rid)
    if plain_id is None:
        return None
    fields = None
    if collection in CHAT_FIELDS:
        fields = {"id": plain_id}
        for path in CHAT_FIELDS[collection]:
            value = _plain(_at(record, path))
            if value is None:
                return None
            fields[path] = value
    try:
        built = generate_portal_link(collection, record_id=plain_id, fields=fields)
    except Exception:  # noqa: BLE001 - a link is a convenience: its failure must never cost the alert
        return None
    return safe_link(built, PORTAL_HOSTS)


def record_description(collection: str, rid: Any, link: str | None) -> str:
    """What an alert says about itself: which Group-IB item it is, and where to open it. Never built from the
    record's body - only from the collection, the id and a link that passed ``safe_link``."""
    plain_id = _plain(rid)
    text = "Group-IB TI {} record".format(collection) + (" {}".format(plain_id) if plain_id else "")
    return text + (" - {}".format(link) if link else "")

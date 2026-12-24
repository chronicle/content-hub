"""Copy comments between a Vega incident and its SecOps case without copying one twice or back.

Neither product gives a comment an id that survives the copy, so a copy is
recognised by where it came from and by its words: a comment the job wrote
on the case starts with ``[Vega]``, one it wrote in Vega with ``[SecOps]``.
A comment is copied when the other side holds fewer copies of its words
than this side holds originals, so two people writing the same sentence
both arrive, and nothing is ever copied back to where it came from.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from .constants import COMMENT_PREFIX_SECOPS, COMMENT_PREFIX_VEGA
from .utils import parse_iso_timestamp

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

_AUTHOR_SEP = " | "
# Vega re-posts the comments of a merged incident on its target as "From INC-AB12C: <text>".
_CARRIED_BY_MERGE = re.compile(r"^From INC-[A-Za-z0-9]+:\s*")


def _own_words(text: str) -> str:
    return _CARRIED_BY_MERGE.sub("", str(text or "").strip(), count=1)


def strip_comment_prefix(text: str) -> str:
    value = _own_words(text)
    for prefix in (COMMENT_PREFIX_VEGA, COMMENT_PREFIX_SECOPS):
        if value.startswith(prefix):
            return value[len(prefix) :].strip()
    return value


def message_for_fingerprint(text: str) -> str:
    """The comment's own words: without the sync prefix and without the author the sync put in front."""
    words = _own_words(text)
    # A comment a person began with "[Vega]" carries the prefix twice once it is copied.
    while (stripped := strip_comment_prefix(words)) != words:
        words = stripped.split(_AUTHOR_SEP, 1)[-1].strip()
    return words


def comment_fingerprint(text: str) -> str:
    return hashlib.sha256(message_for_fingerprint(text).casefold().encode("utf-8")).hexdigest()[:16]


def came_from_secops(text: str) -> bool:
    """True for a Vega comment the job wrote, also after a Vega merge re-posted it on the target incident."""
    return _own_words(text).startswith(COMMENT_PREFIX_SECOPS)


def came_from_vega(text: str) -> bool:
    return str(text or "").strip().startswith(COMMENT_PREFIX_VEGA)


def _author_name(author: object) -> str:
    if isinstance(author, dict):
        for key in ("displayName", "name", "email", "userId"):
            value = str(author.get(key) or "").strip()
            if value:
                return value
        return ""
    return str(author or "").strip()


def _written_at(value: object) -> str:
    """``2026-12-11 14:44 UTC`` from an ISO time or epoch milliseconds, or '' when there is none."""
    moment: datetime | None = None
    if isinstance(value, str) and value.strip().isdigit():
        value = int(value.strip())
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0:
        moment = datetime.fromtimestamp(float(value) / 1000.0, tz=timezone.utc)
    elif isinstance(value, str) and value.strip():
        moment = parse_iso_timestamp(value.strip())
    if moment is None:
        return ""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def comment_time_ms(row: SingleJson | None) -> int:
    """When a Vega or SecOps comment was written, in epoch milliseconds; 0 when the row does not say."""
    row = row or {}
    for key in ("creation_time_unix_time_in_ms", "modification_time_unix_time_in_ms", "addedAt"):
        value = row.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0:
            return int(value)
        if isinstance(value, str) and value.strip():
            if value.strip().isdigit():
                return int(value.strip())
            moment = parse_iso_timestamp(value.strip())
            if moment is not None:
                return int(moment.timestamp() * 1000)
    return 0


def _with_origin(prefix: str, text: str, author: object, written: object) -> str:
    """``[Vega] Dana Levi, 2026-12-11 14:44 UTC | <text>``: the copy is posted later than the original was written."""
    name = _author_name(author).replace(_AUTHOR_SEP.strip(), "/")
    who = ", ".join(part for part in (name, _written_at(written)) if part)
    if not who and _AUTHOR_SEP in text:
        # Without an origin in front, the copy would be read as if the text up to the separator were one.
        who = "Unknown author"
    return f"{prefix} {who}{_AUTHOR_SEP}{text}" if who else f"{prefix} {text}"


def vega_comment_texts(vega_comments: list[SingleJson]) -> list[str]:
    return [str((row or {}).get("text") or "").strip() for row in vega_comments]


def case_comment_texts(case_comments: list[SingleJson]) -> list[str]:
    return [str((row or {}).get("comment") or "").strip() for row in case_comments]


def vega_comments_for_case(
    vega_comments: list[SingleJson],
    case_comments: list[SingleJson],
    already_copied: list[str],
) -> list[tuple[str, str]]:
    """Vega comments still missing on the case, as ``(fingerprint, text to post)``.

    A comment is on the case when the case shows a ``[Vega]`` copy of its
    words, which also covers copies an earlier version made, or when the job
    remembers copying it, which covers a copy an analyst deleted.
    """
    on_case = Counter(comment_fingerprint(text) for text in case_comment_texts(case_comments) if came_from_vega(text))
    remembered = Counter(already_copied)
    originals: Counter[str] = Counter()
    pending: list[tuple[str, str]] = []
    for row in vega_comments:
        text = str((row or {}).get("text") or "").strip()
        if not text or came_from_secops(text):
            continue
        fingerprint = comment_fingerprint(text)
        originals[fingerprint] += 1
        if originals[fingerprint] <= max(on_case[fingerprint], remembered[fingerprint]):
            continue
        body = _with_origin(COMMENT_PREFIX_VEGA, _own_words(text), row.get("addedBy"), row.get("addedAt"))
        pending.append((fingerprint, body))
    return pending


def case_comments_for_vega(
    case_comments: list[SingleJson],
    vega_comments: list[SingleJson],
    already_copied: list[str],
) -> list[tuple[str, str]]:
    """SecOps case comments still missing in Vega, as ``(fingerprint, text to post)``."""
    in_vega = Counter(comment_fingerprint(text) for text in vega_comment_texts(vega_comments) if came_from_secops(text))
    remembered = Counter(already_copied)
    originals: Counter[str] = Counter()
    pending: list[tuple[str, str]] = []
    for row in case_comments:
        text = str((row or {}).get("comment") or "").strip()
        if not text or came_from_vega(text):
            continue
        fingerprint = comment_fingerprint(text)
        originals[fingerprint] += 1
        if originals[fingerprint] <= max(in_vega[fingerprint], remembered[fingerprint]):
            continue
        author = (row or {}).get("creator_full_name") or (row or {}).get("creatorFullName")
        written = (row or {}).get("creation_time_unix_time_in_ms") or (row or {}).get(
            "modification_time_unix_time_in_ms"
        )
        body = _with_origin(COMMENT_PREFIX_SECOPS, strip_comment_prefix(text), author, written)
        pending.append((fingerprint, body))
    return pending

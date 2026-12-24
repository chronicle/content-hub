"""Field-aware masking of Group-IB TI records - applied only when the operator turns ``Mask sensitive data`` on.

The records reach cases and results as delivered by default: the data is the
customer's own and already compromised. The switch, for a compliance requirement (PCI DSS,
GDPR), applies the rules below. Whatever it says, no log line carries a record value, and case titles are built from
``mask_record`` (a card number as BIN + last 4).

The case-shaped collections (``compromised/*``, ``darkweb/forums``, ``osi/public_leak``,
``osi/git_repository``) carry live secrets: plaintext passwords, PANs, CVVs, raw stealer-log lines,
raw forum and chat posts. With the switch on none of that lands in a SOAR case or a result JSON - except a public
leak's dump and its matches, never masked (a public leak is already public). What **is** kept is what the
analyst needs to act: the victim login or e-mail,
the service, the affected host, the cardholder name, the issuer and BIN, the detector categories,
dates, evaluation and ids.

Two layers run on every record:

1. **Per-collection path rules** (``PATH_RULES``) for the carriers that have a collection-specific
   name - the plaintext PAN, identity documents on a cardholder, ``addInfo`` values. (A public leak's body and
   detector matches are never masked: ``UNMASKED_KEYS``.)
2. **A key-name sweep** at every depth, so a copy of a body or a secret under a known name is
   caught wherever it appears - ``repliedMessage.text``, ``edits[].content``,
   ``events[].cardInfo.cvv``, a field that was null yesterday, or the keys the mapping parser
   produces (``cc-number``). ``SECRET_KEYS`` apply to every collection; ``TEXT_KEYS`` only to the
   case-shaped ones, because on ``malware/yara`` / ``malware/signature`` ``content`` *is* the
   deliverable (the rule), not a leaked body.

Values are replaced, never deleted, so the presence of
a CVV or a password stays visible as ``********``. The counts of a git leak (``dataFound``: how many secrets of each
kind were found) are numbers, not secrets, and stay.
"""

from __future__ import annotations

import copy
import re
from typing import Any

from .case_feeds import CASE_COLLECTIONS

SECRET_PLACEHOLDER = "********"
# A text placeholder is the *whole* value: "[masked <field>]", "[masked <field>, N chars]" or "[masked <field>, N
# items]".
# Anything after the closing bracket means the value is not one of ours.
_TEXT_PLACEHOLDER = re.compile(r"^\[masked [^\[\],]+(?:, \d+ (?:chars|items))?\]$")

# Kinds of replacement.
SECRET = "secret"  # -> "********" (list: every element; dict: every value)
TEXT = "text"  # -> "[masked <field>, N chars]" (list: every element; dict: one placeholder)
# the longest run of digit groups -> first 6 + * + last 4; a source-masked value kept; anything else -> "********"
PAN = "pan"
COUNT = "count"  # list -> "[masked <field>, N items]"

# Keys whose value is masked wherever they occur, at any depth.
SECRET_KEYS: frozenset[str] = frozenset({
    "password",
    "passwords",
    "cvv",
    "cvv2",
    "cvc",
    "pin",
    "dump",
    "track",
    "track1",
    "track2",
    "passport",
    "taxNumber",
    # the same carriers under the names core/mapping.py gives them ("Enable mapping parser")
    "card-security-code",
    "card-pin",
})
# Session material stealer logs carry (`additionalData.indexed.cookie` ...): a secret on the case-shaped
# collections only - on malware/config a `token` is the sample's own C2 token, the deliverable.
CASE_SECRET_KEYS: frozenset[str] = frozenset({"cookie", "cookies", "token", "tokens"})
# Keys holding a card number under any shape (raw `cardInfo.number` is a path rule; this is the
# mapped `credit_card.cc-number`).
PAN_KEYS: frozenset[str] = frozenset({"cc-number"})
# `number` is a PAN only under a card object - the path rules name the documented places; this catches the same key
# when the shape drifts (a list of card objects, one level deeper).
PAN_PARENTS: frozenset[str] = frozenset({"cardInfo", "cardinfo", "card"})
# Free-text carriers: post bodies, raw logs, matched snippets and their copies.
TEXT_KEYS: frozenset[str] = frozenset({
    "message",
    "clear_message",
    "ocr_analyser",
    "topic_info",
    "text",
    "translation",
    "translatedMessage",
    "message_translated",
    "content",
    "content_translated",
    "highlight",
    "raw",
    "rawData",
    "rawDataHighlighted",
    "foundValues",
})
# ``addInfo`` keys that are safe (the tenant's own monitored domain and a timestamp).
ADDINFO_SAFE_KEYS: frozenset[str] = frozenset({"emailDomain", "updateTimestampLong"})

# Collection -> [(path, kind)]. Path grammar: ``a.b`` descends into a dict, ``a[]`` iterates a list,
# ``*`` matches every key of a dict.
PATH_RULES: dict[str, list[tuple[str, str]]] = {
    "compromised/account_group": [
        ("password", SECRET),
        ("events[].additionalData.raw", TEXT),
    ],
    "compromised/bank_card_group": [
        ("cardInfo.number", PAN),  # plaintext PAN at group level
        ("events[].cardInfo.number", PAN),
        ("events[].cardInfo.cvv", SECRET),
        ("events[].cardInfo.pin", SECRET),
        ("events[].cardInfo.dump", SECRET),
        ("events[].track", SECRET),
        ("events[].owner.passport", SECRET),
        ("events[].owner.taxNumber", SECRET),
        ("events[].owner.birthday", SECRET),
    ],
    "compromised/masked_card": [
        ("cardInfo.number", PAN),  # BIN + X at source; the rule only fires on a shape change
        ("cardInfo.cvv", SECRET),
        ("cardInfo.pin", SECRET),
        ("cardInfo.dump", SECRET),
        ("track", SECRET),
        ("owner.passport", SECRET),
        ("owner.taxNumber", SECRET),
        ("owner.birthday", SECRET),
    ],
    "compromised/access": [
        ("rawData", TEXT),  # archive manifest naming the victim's files
        ("rawDataHighlighted", TEXT),
    ],
    "compromised/breacheddb": [
        ("password", SECRET),  # list of strings, or null
        ("addInfo.*", SECRET),  # the leak's own columns: phone, dob, passport ... (keys stay)
        ("downloadLinkList", COUNT),  # never fetch, never log, never echo
    ],
    # compromised/spd: the payment identifiers are adversary-side mule instruments and are the
    # point of the feed - no path rule here; with the switch on, a Bank Card record's number is masked
    # by `_typed_rules` and a card-like `value.value` under any type by `_mask_card_like_spd_value`.
    "compromised/spd": [],
    "compromised/messenger": [
        ("message", TEXT),
        ("translatedMessage", TEXT),
        ("edits[].message", TEXT),
        ("edits[].message_translated", TEXT),
        ("highlight", TEXT),
    ],
    "compromised/discord": [
        ("text", TEXT),
        ("translation", TEXT),
        ("edits[].content", TEXT),
        ("edits[].content_translated", TEXT),
        ("highlight", TEXT),
        ("repliedMessage.text", TEXT),
        ("repliedMessage.translation", TEXT),
    ],
    "darkweb/forums": [
        ("message", TEXT),
        ("clear_message", TEXT),
        ("ocr_analyser", TEXT),
        ("topic_info", TEXT),
    ],
    # A public leak is a public dump - `data` (its first 64 KiB on the feed, the full
    # text by id) and `matches` (detector bucket -> category -> [matched values]) are never masked; see UNMASKED_KEYS.
    "osi/public_leak": [],
    "osi/vulnerability": [
        # The exploit elements carry working proof-of-concept code:
        # keep the href, never carry the body into a result or a case.
        ("exploitList[].sourceData", TEXT),
    ],
    "osi/git_repository": [
        ("foundValues", TEXT),
        ("files[].foundValues", TEXT),
        ("files[].revisions[].data", TEXT),  # the matched secret values themselves
        ("files[].revisions[].bind[].data", TEXT),
    ],
    # The by-id route an IMC breachedDb match resolves on: the thin record where `password` and `addInfo`
    # are *lists of strings* (the feed's `compromised/breacheddb` rule `addInfo.*` expects an object and would
    # descend into each string without masking). `email[]` is kept deliberately:
    # it is the pointer's own identity, as on compromised/breacheddb. Its own entry, never an alias.
    "compromised/breached": [
        ("password", SECRET),  # list of strings, or null
        ("addInfo", SECRET),  # list of strings (the leak's PII blob) or an object: every element / value masked
        ("downloadLinkList", COUNT),
    ],
    # An IMC incident: account user e-mails on the rule's author / assignee and the
    # incident's assignee; the customer's own rule text per collection (holds an e-mail address on a breachedDb
    # rule); the generated AI summary (restates victim logins). Ids, counts, enums and dates are kept.
    "imc/incidents": [
        ("incidentRuleRevision.incidentRule.author.email", SECRET),
        ("incidentRuleRevision.incidentRule.assignee.email", SECRET),
        ("assignee.email", SECRET),
        ("incidentRuleRevision.collectionRules.*.query", TEXT),
        ("aiSummary.title", TEXT),
        ("aiSummary.description", TEXT),
    ],
}

# The collections whose free-text carriers (`TEXT_KEYS`) and session material (`CASE_SECRET_KEYS`) are swept: the
# case-shaped feeds the TI Collection Connector polls, plus the two shapes that hold the same classes of
# data without being pollable feeds - the breachedDb by-id route and the IMC incident.
TEXT_SWEEP_COLLECTIONS: frozenset[str] = frozenset(CASE_COLLECTIONS) | {"compromised/breached", "imc/incidents"}


# Top-level keys no rule and no sweep ever touch, per collection - not even with the switch on.
UNMASKED_KEYS: dict[str, tuple[str, ...]] = {"osi/public_leak": ("data", "matches")}

# The curated opposite: paths the TI Collection Connector replaces whatever the switch, applied after
# `maybe_mask` - exploit proof-of-concept bodies are not the customer's data and have no analyst value in a case;
# the `href` stays. Connector only: Search CVE, Search TI and Get TI Record by ID still return the
# bodies with the switch off. `mask_record` and PATH_RULES are unchanged.
REMOVED_PATHS: dict[str, tuple[str, ...]] = {"osi/vulnerability": ("exploitList[].sourceData",)}
REMOVED_PLACEHOLDER = "[removed: proof-of-concept code, {} chars]"
_MASKED_CHARS = re.compile(r"^\[masked [^\[\],]+, (\d+) chars\]$")


def strip_removed(record: Any, collection: str) -> Any:
    """``record`` with every ``REMOVED_PATHS`` value replaced by ``REMOVED_PLACEHOLDER`` - the same text with the switch
    on or off (a masked value's own count is kept). Copies along the path only; the input is not changed. Absence stays
    absence."""
    paths = REMOVED_PATHS.get(collection)
    if not paths or not isinstance(record, dict):
        return record
    out = dict(record)
    for path in paths:
        _remove(out, path.split("."))
    return out


def _remove(node: dict[str, Any], segments: list[str]) -> None:
    head, rest = segments[0], segments[1:]
    iterate = head.endswith("[]")
    key = head[:-2] if iterate else head
    if key not in node:
        return
    value = node[key]
    if not rest:
        if value in (None, "", [], {}):
            return
        masked = _MASKED_CHARS.match(value) if isinstance(value, str) else None
        node[key] = REMOVED_PLACEHOLDER.format(
            masked.group(1) if masked else len(value if isinstance(value, str) else str(value))
        )
        return
    if value in (None, "", [], {}):
        return
    if iterate:
        if not isinstance(value, list):
            # Fail closed - a drifted shape (an object, a string) could hold the body anywhere: replace it whole.
            node[key] = REMOVED_PLACEHOLDER.format(len(value if isinstance(value, str) else str(value)))
            return
        copied = []
        for item in value:
            if isinstance(item, dict):
                item = dict(item)
                _remove(item, rest)
            elif item not in (None, ""):
                # An element that is not an object is replaced; a dict without the key is left as it is.
                item = REMOVED_PLACEHOLDER.format(len(item if isinstance(item, str) else str(item)))
            copied.append(item)
        node[key] = copied
    elif isinstance(value, dict):
        node[key] = dict(value)
        _remove(node[key], rest)


def mask_record(record: Any, collection: str) -> Any:
    """Return a deep copy of ``record`` with every known secret or free-text carrier replaced.

    Works for any collection: one without ``PATH_RULES`` still gets the key-name sweep. The ``UNMASKED_KEYS`` of the
    collection are set aside before and put back after, as delivered.
    """
    if not isinstance(record, dict):
        return record
    safe = copy.deepcopy(record)
    kept = {key: safe.pop(key) for key in UNMASKED_KEYS.get(collection, ()) if key in safe}
    for path, kind in PATH_RULES.get(collection, []):
        _apply(safe, path.split("."), kind)
    for path, kind in _typed_rules(safe, collection):
        _apply(safe, path.split("."), kind)
    _mask_card_like_spd_value(safe, collection)
    _sweep(safe, text=collection in TEXT_SWEEP_COLLECTIONS)
    safe.update(kept)
    return safe


def _mask_card_like_spd_value(record: dict[str, Any], collection: str) -> None:
    """On ``compromised/spd`` a card-like ``value.value``
    (``looks_like_card``: 13-19 digits, a card-network first digit, Luhn-valid) is masked whatever the record's ``type``
    -
    some "Bank Account Number" values are card numbers. The first-digit test keeps the
    account numbers readable that pass Luhn by format. Only ever runs with the switch on."""
    if collection != "compromised/spd" or not isinstance(record.get("value"), dict):
        return
    value = record["value"].get("value")
    if not looks_like_card(value):
        return
    if isinstance(value, str) and not _SEPARATORS.sub("", value).strip().isdigit():
        # A card-like run inside a QR string, wallet or IBAN is masked in place; the
        # rest of the identifier - what the customer screens on - stays. A value that is only the card is masked whole.
        record["value"]["value"] = _PAN_RUN.sub(_mask_card_run, value)
    else:
        record["value"]["value"] = _mask_pan(value)


def _mask_card_run(match: "re.Match[str]") -> str:
    """One ``_PAN_RUN`` match: BIN + stars + last 4 when it is card-like, untouched otherwise."""
    digits = "".join(_DIGITS.findall(match.group(0)))
    if looks_like_card(digits):
        return digits[:6] + "*" * (len(digits) - 10) + digits[-4:]
    return match.group(0)


# -- the switch -----------------------------------------------------------
# The data is the customer's own and already compromised: records reach events and results as
# delivered unless the operator turns masking on - for a compliance requirement (PCI DSS for card data, GDPR for
# personal
# data). On is exactly the masking above. Logs never carry record values either way.
PARAM_MASK = "Mask sensitive data"
MASK_DEFAULT = False


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return total % 10 == 0


# On compromised/spd, Bank Account Number values carry a Luhn check digit by format
# (the card rule fired on about half of them), so Luhn alone
# cannot tell a card from an account number. Card networks start with 2-6 (Mir 2, Amex/JCB/Diners 3, Visa 4,
# Mastercard 2/5, Discover/UnionPay 6); 9 covers national schemes. Account formats starting 0, 1, 7 or 8 stay readable.
CARD_FIRST_DIGITS = "234569"


def looks_like_card(value: Any) -> bool:
    """A card number, whatever ``type`` the record has: any digit run of the PAN rule's own grammar (``_PAN_RUN`` - a
    JSON number, or groups of 4+ separated by space, dot, dash, underscore or slash), or the whole value with its
    separators removed, is 13-19 ASCII digits, starts with a card-network digit (``CARD_FIRST_DIGITS``)
    and is Luhn-valid."""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return False
    text = value if isinstance(value, str) else str(value)
    runs = ["".join(_DIGITS.findall(run)) for run in _PAN_RUN.findall(text)]
    # A card grouped with a short group ("3782 8224 6310 005", "4222 2222 2222 2") is also read as the whole value
    # with its separators removed - only separators, so letters still break it and Luhn still decides.
    runs.append(_SEPARATORS.sub("", text).strip())
    return any(
        13 <= len(d) <= 19 and d.isascii() and d.isdigit() and d[0] in CARD_FIRST_DIGITS and _luhn_ok(d) for d in runs
    )


def title_record(record: Any, collection: str) -> Any:
    """The record a case title, alert name and rule generator are built from (always masked, whatever the switch).
    ``mask_record`` includes the card-like spd rule (for titles, for events and results with the switch on)."""
    return mask_record(record, collection)


def maybe_mask(record: Any, collection: str, mask: bool) -> Any:
    """``record`` masked when the switch is on, as delivered when it is off."""
    return mask_record(record, collection) if mask else record


# `compromised/spd` mixes identifier types in one shape. A Bank Card record's two number fields are masked by type;
# any other type's `value.value` is masked only when it is card-like (`_mask_card_like_spd_value`) - some
# "Bank Account Number" values are card numbers.
_SPD_CARD_RULES = (("value.value", PAN), ("value.bankCard.number", PAN))


def _typed_rules(record: dict[str, Any], collection: str) -> tuple[Any, ...]:
    if collection == "compromised/spd" and str(record.get("type") or "").strip().lower() == "bank card":
        return _SPD_CARD_RULES
    return ()


# -- replacement -----------------------------------------------------------------------------


def _is_placeholder(value: Any) -> bool:
    """Is ``value`` exactly one of our placeholders? A whole-value match, never a prefix test: attacker-authored text
    starting with ``[masked `` or ``********`` must still be masked. Idempotency
    rests on this - the sweep runs after the path rules and a second ``mask_record`` must change nothing."""
    return isinstance(value, str) and (value == SECRET_PLACEHOLDER or _TEXT_PLACEHOLDER.match(value) is not None)


def _replace(value: Any, field: str, kind: str) -> Any:
    if value is None or value == "" or value == [] or value == {}:
        return value  # absence stays visible as absence
    if _is_placeholder(value):
        return value  # idempotent: the sweep runs after the path rules
    if kind == PAN:
        return _mask_pan(value)
    if kind == COUNT:
        if isinstance(value, list):
            return f"[masked {field}, {len(value)} items]"
        return _text_placeholder(value, field)
    if kind == SECRET:
        if isinstance(value, list):
            return [_replace(v, field, SECRET) for v in value]
        if isinstance(value, dict):
            return {k: _replace(v, k, SECRET) for k, v in value.items()}
        return SECRET_PLACEHOLDER
    # TEXT
    if isinstance(value, list):
        return [_replace(v, field, TEXT) for v in value]
    if isinstance(value, dict):
        return f"[masked {field}]"
    return _text_placeholder(value, field)


# A value masked at source is *only* "digits, a run of X/*, digits" (`411111XXXXXX1234`, `411122XXXXXXXXXX`) - an
# `x` or `*` elsewhere in the text (`… exp 12/27`, `… *active*`) must not make a clear PAN look masked.
# 3+ stars/X: our own mask of a 13-digit card is "422222***2222".
_SOURCE_MASK = re.compile(r"^\s*\d{4,6}[Xx*]{3,}\d{0,4}\s*$")
# The card number inside the text: digit groups of four or more, one separator between groups (space, dot, dash,
# underscore, slash). A trailing expiry (`12/27`) has two-digit groups and so is not part of the run.
_PAN_RUN = re.compile(r"\d{4,}(?:[\s.\-_/]\d{4,})*")
_DIGITS = re.compile(r"\d")
_SEPARATORS = re.compile(r"[\s.\-_/]")


def _mask_pan(value: Any) -> Any:
    """A card number as BIN (6) + stars + last 4, whatever format it arrived in.

    A rule that fires only on a value that is all digits once spaces and dashes are dropped would leave the full PAN
    in clear behind dots, slashes, underscores, a trailing expiry or a JSON number.
    So the longest run of digit groups in any text or number is the card number - at most its first 6 and last 4
    survive, and nothing else in the value travels. A value masked at source (``411111XXXXXX1234``,
    ``compromised/masked_card``) is left alone; anything that holds no card number becomes the placeholder.
    """
    if isinstance(value, list):
        return [_mask_pan(v) for v in value]
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return SECRET_PLACEHOLDER
    text = value if isinstance(value, str) else str(value)
    if _SOURCE_MASK.match(text):
        return value  # masked at source: BIN + X/* + last 4
    runs = sorted((("".join(_DIGITS.findall(run)) for run in _PAN_RUN.findall(text))), key=len, reverse=True)
    digits = runs[0] if runs else ""
    whole = _SEPARATORS.sub("", text).strip()
    if len(digits) < 13 and 13 <= len(whole) <= 19 and whole.isascii() and whole.isdigit():
        # A card grouped with short groups ("3782 8224 6310 005") has no 4+-digit run of card length; the
        # longest run would show middle digits. Mask the whole number instead, as BIN + last 4.
        digits = whole
    if len(digits) >= 10:
        return digits[:6] + "*" * (len(digits) - 10) + digits[-4:]
    return SECRET_PLACEHOLDER


def _text_placeholder(value: Any, field: str) -> str:
    text = value if isinstance(value, str) else str(value)
    return f"[masked {field}, {len(text)} chars]"


def _apply(node: Any, segments: list[str], kind: str) -> None:
    """Walk ``segments`` from ``node`` and replace what the last one names.

    A plain segment that meets a list descends into every element (fail-safe: ``cardInfo`` answered as a list of
    card objects still has its ``number`` masked)."""
    if not segments:
        return
    if isinstance(node, list):
        for item in node:
            _apply(item, segments, kind)
        return
    head, rest = segments[0], segments[1:]
    iterate = head.endswith("[]")
    key = head[:-2] if iterate else head

    if not isinstance(node, dict):
        return
    keys = list(node.keys()) if key == "*" else ([key] if key in node else [])
    for k in keys:
        if key == "*" and k in ADDINFO_SAFE_KEYS:
            continue
        value = node[k]
        if iterate:
            if not isinstance(value, list):
                continue
            if rest:
                for item in value:
                    _apply(item, rest, kind)
            else:
                node[k] = _replace(value, k, kind)
        elif rest:
            _apply(value, rest, kind)
        else:
            node[k] = _replace(value, k, kind)


# Objects whose keys name kinds of secret and whose values count them (a git leak's ``dataFound``:
# ``{"password": 2, "api_key": 1}``). A whole number there is a count and stays; anything else is masked as usual.
COUNT_PARENTS = frozenset({"dataFound"})


def _is_count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _sweep(node: Any, *, text: bool, parent: str | None = None) -> None:
    """Replace every value under a known secret (and, with ``text``, free-text) key, at any depth; ``parent`` is the
    key the current object or list sits under (``number`` is a PAN under a card object only; a whole number under
    ``COUNT_PARENTS`` is a count, not a secret)."""
    if isinstance(node, dict):
        for k, v in node.items():
            if parent in COUNT_PARENTS and _is_count(v):
                continue
            if k in SECRET_KEYS or (text and k in CASE_SECRET_KEYS):
                node[k] = _replace(v, k, SECRET)
            elif k in PAN_KEYS or (k == "number" and parent in PAN_PARENTS):
                node[k] = _replace(v, k, PAN)
            elif text and k in TEXT_KEYS:
                node[k] = _replace(v, k, TEXT)
            else:
                _sweep(v, text=text, parent=k)
    elif isinstance(node, list):
        for item in node:
            _sweep(item, text=text, parent=parent)

"""``Get WHOIS``: the ``utils/graph/ip`` and ``utils/graph/domain`` bodies trimmed to WHOIS fields.

The IP answer can weigh 160 KB and carries every field twice (snake_case and camelCase); the domain
answer is snake_case only. Both carry the WHOIS data as ``parsed[]`` lists of
``{"field": <label>, "value": [<str>, ...]}`` (every value a list, even a single one) next to the raw
text (``response`` on a domain, ``values_raw`` on an IP) and a ``values`` map of the same strings. The
labels are whatever the WHOIS server printed - ``CreationDate`` from a registry, ``creation_date`` from
a registrar, ``org-name`` from an RIR - so every label is normalised to one snake_case key
(``normalise_label``) before it is looked up. The registry history (``whois_history`` / ``whoisHistory``) is never
read, written or validated: it buried the analyst, carried the RIR contact objects
and, on one RIR allocation, weighed 108.7 MB.

What an analyst needs is the registrar, the dates, the name servers, the ASN, the country and the
network name. What must not reach a case is the registrant's name, e-mail, phone and address, the
RIR contact objects, ``whois_summary.phone`` and the raw text - so ``parsed[]`` is filtered by an
**allow-list** of keys, never by a deny-list, the history is not read at all, and ``response`` / ``values`` /
``values_raw`` are never read.

``found`` is decided from values, not keys: an invalid IP answers HTTP 200 with every summary field
present and empty. The graph record's own ``created_at`` / ``updated_at`` (when it was indexed) are not
WHOIS dates and are not presented as such - on either kind: a domain's dates come from its ``parsed[]``
labels, an IP has none (``created`` / ``updated`` stay null). The domain's ``dns`` list is projected to the ``{type,
value}`` string
pairs of its A/AAAA/NS/MX/CNAME records (``DNS_TYPES``: SOA and TXT carry mailboxes inside their values and
are dropped); ``dns_list`` is not read. A domain is found when any allow-listed ``parsed[]`` value is present -
the ccTLD registries print their own labels (``Nserver``, ``Changed``, ``Registered on``, ``paid-till`` ...),
mapped by the ``*_KEYS`` tuples. ``found`` reads the **current record** only: an answer whose only content is
history (a reserved-range IP: RIR snapshots over an empty summary) is ``found: false`` with an empty result.
"""

from __future__ import annotations

import re
from typing import Any

from .case_feeds import bound_lists
from .errors import GRAPH_SUMMARY_FIELDS

KIND_IP = "ip"
KIND_DOMAIN = "domain"

# whois_summary fields carried for an IP (phone is not one of them). `validate_response` requires one of them
# on a non-empty summary, so the two lists are one. `descr` and `isp` are free text: on an end-user assignment
# to a natural person they can carry a name or a street address - an accepted residual, named in the README.
SUMMARY_FIELDS = GRAPH_SUMMARY_FIELDS
# Domain parsed[] keys carried, after normalisation, grouped by the WHOIS field they fill. gTLD registries and
# registrars print `CreationDate` / `creation_date`; the ccTLD registries print their own - DENIC `Nserver` /
# `Changed`, Nominet `Registered on` / `Expiry date` / `Last updated`, TCI `nserver` / `paid-till` / `state`.
# Registrant / admin / tech / billing contacts, e-mails, phones and addresses
# are not on the list.
CREATED_KEYS = ("created", "creation_date", "registered_on", "registered", "registration_date")
UPDATED_KEYS = ("updated", "updated_date", "last_updated", "last_update", "changed", "modified", "last_modified")
EXPIRES_KEYS = (
    "expires",
    "expiration_date",
    "expiry_date",
    "expiry",
    "registry_expiry_date",
    "registrar_registration_expiration_date",
    "paid_till",
)
NAME_SERVER_KEYS = ("name_server", "name_servers", "nameserver", "nameservers", "nserver")
STATUS_KEYS = ("status", "domain_status", "state")
# `state` is the TCI (.ru) registry status (`REGISTERED, DELEGATED, VERIFIED`) - but in the python-whois label set the
# graph's history snapshots use, `state` is the registrant's state/province beside `name` / `city` / `address`. A
# `state` value is kept only when every comma-separated token is a registry status word.
_REGISTRY_STATE_WORDS = frozenset({
    "REGISTERED",
    "DELEGATED",
    "VERIFIED",
    "UNVERIFIED",
    "NOT DELEGATED",
    "NOT VERIFIED",
})


def _is_registry_state(value: Any) -> bool:
    tokens = [
        t.strip().upper()
        for v in (value if isinstance(value, list) else [value])
        if isinstance(v, str)
        for t in v.split(",")
    ]
    return bool(tokens) and all(t in _REGISTRY_STATE_WORDS for t in tokens)


PARSED_KEEP: frozenset[str] = frozenset({
    "registrar",
    "registrar_url",
    "registrar_iana_id",
    "registrar_whois_server",
    "whois_server",
    *CREATED_KEYS,
    *UPDATED_KEYS,
    *EXPIRES_KEYS,
    *NAME_SERVER_KEYS,
    *STATUS_KEYS,
    "dnssec",
    "domain",
    "domain_name",
})
# dns[] record types carried. SOA and TXT are not: in DNS presentation format the SOA's responsible-party mailbox
# sits inside the value ("mname rname serial ...") and a TXT record can carry one too (DMARC `rua=mailto:`), so
# the type is allow-listed, not only the element's keys.
DNS_TYPES: frozenset[str] = frozenset({"A", "AAAA", "NS", "MX", "CNAME"})
# The fields an IP's `found` is read from (any non-empty value). A domain is found when any allow-listed
# `parsed[]` value is present: a 200 on utils/graph/domain always means a record exists (an unknown domain
# is a 404), and a ccTLD record may expose only a status and name servers.
FOUND_FIELDS = (
    "registrar",
    "created",
    "updated",
    "expires",
    "name_servers",
    "asn",
    "country",
    "netname",
    "descr",
    "isp",
    "provider",
)
_CAMEL = re.compile(r"([a-z0-9])([A-Z])")
_SEPARATORS = re.compile(r"[\s\-_]+")


def normalise_label(label: str) -> str:
    """``CreationDate`` / ``creation_date`` / ``Creation Date`` / ``org-name`` -> one snake_case key."""
    return _SEPARATORS.sub("_", _CAMEL.sub(r"\1_\2", label.strip())).strip("_").lower()


def _present(value: Any) -> bool:
    return value not in (None, "", [], {})


def _first(body: dict[str, Any], *keys: str) -> Any:
    """The first present value under ``keys`` (snake_case first, camelCase as the fallback)."""
    for key in keys:
        if _present(body.get(key)):
            return body[key]
    return None


def _parsed(entries: Any, keep: frozenset[str]) -> dict[str, Any]:
    """``parsed[]`` as a dict of the allow-listed keys: one-element lists unwrapped, a label seen twice merged into a
    list."""
    out: dict[str, Any] = {}
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        label = entry.get("field", entry.get("key"))  # the API's label key is `field`; `key` is accepted as a fallback
        if not isinstance(label, str):
            continue
        key = normalise_label(label)
        if key not in keep:
            continue
        raw = entry.get("value") if isinstance(entry.get("value"), list) else [entry.get("value")]
        # The platform stores strings and the write-back joins lists: a number becomes text, a nested object or
        # list is not a WHOIS value and is dropped.
        values = [v if isinstance(v, str) else str(v) for v in raw if _present(v) and not isinstance(v, (dict, list))]
        if not values:
            continue
        if key == "state" and not _is_registry_state(values):
            continue  # a registrant's state/province, not a registry status
        if key in out:
            previous = out[key] if isinstance(out[key], list) else [out[key]]
            out[key] = previous + values
        else:
            out[key] = values[0] if len(values) == 1 else values
    return out


def _scalar(value: Any) -> str | list[str] | None:
    """A summary / provider / range field as text: strings kept, numbers and booleans made text, a list reduced to
    its text elements, a nested object dropped - the platform stores strings and the result must never carry a
    Python repr or an unbounded object."""
    if isinstance(value, str):
        return value
    if isinstance(value, (bool, int, float)):
        return str(value)
    if isinstance(value, list):
        return [v if isinstance(v, str) else str(v) for v in value if isinstance(v, (str, bool, int, float))]
    return None


def _as_list(value: Any) -> list[Any]:
    if value in (None, ""):
        return []
    return list(value) if isinstance(value, list) else [value]


def _project_dns(dns: Any) -> list[dict[str, str]]:
    """``dns[]`` as ``{type, value}`` string pairs of the ``DNS_TYPES`` records (type matched case-insensitively,
    written upper-case); anything else - other record types, other labels, non-string values, non-objects - is
    dropped."""
    out = []
    for entry in dns if isinstance(dns, list) else []:
        if not (isinstance(entry, dict) and isinstance(entry.get("type"), str) and isinstance(entry.get("value"), str)):
            continue
        record_type = entry["type"].strip().upper()
        if record_type in DNS_TYPES:
            out.append({"type": record_type, "value": entry["value"]})
    return out


def trim(kind: str, body: Any) -> dict[str, Any]:
    """The WHOIS fields of a ``utils/graph/<kind>`` body, PII dropped, long lists bounded; ``{}`` for a non-object."""
    if not isinstance(body, dict):
        return {}
    if kind == KIND_IP:
        summary = _first(body, "whois_summary", "whoisSummary")
        summary = summary if isinstance(summary, dict) else {}
        return {
            **{field: _scalar(summary.get(field)) for field in SUMMARY_FIELDS},
            "provider": _scalar(body.get("provider")),
            "range": {"start": _scalar(body.get("start")), "end": _scalar(body.get("end"))},
            # Kept for a stable schema; an IP has no registration dates and the record's own stamps are not them.
            "created": None,
            "updated": None,
        }
    entries = (
        [w for w in (body.get("whois") or []) if isinstance(w, dict)] if isinstance(body.get("whois"), list) else []
    )
    parsed: dict[str, Any] = {}
    for entry in entries:  # the first server's answer wins; later ones fill gaps
        for key, value in _parsed(entry.get("parsed"), PARSED_KEEP).items():
            parsed.setdefault(key, value)
    dns = _project_dns(body.get("dns"))
    return {
        "registrar": parsed.get("registrar"),
        "created": _first(parsed, *CREATED_KEYS),
        "updated": _first(parsed, *UPDATED_KEYS),
        "expires": _first(parsed, *EXPIRES_KEYS),
        "name_servers": _as_list(_first(parsed, *NAME_SERVER_KEYS)),
        "status": _as_list(_first(parsed, *STATUS_KEYS)),
        "parsed": parsed,
        "dns": bound_lists(dns),
    }


def is_found(trimmed: dict[str, Any]) -> bool:
    """At least one WHOIS value present - not key presence (an unknown IP answers every key, empty). For a
    domain any allow-listed ``parsed[]`` value counts (a ccTLD record may carry only a status and name servers)."""
    return any(_present(trimmed.get(field)) for field in FOUND_FIELDS) or _present(trimmed.get("parsed"))

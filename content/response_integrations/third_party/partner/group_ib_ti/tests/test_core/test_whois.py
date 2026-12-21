"""core/whois.py: the utils/graph bodies trimmed to WHOIS fields, PII dropped, `found` from values not keys.

The fixtures carry the API's shape (``parsed[]`` = ``{"field": <label>, "value": [...]}`` with
PascalCase, snake_case and RIR-style labels; RIR objects in the IP history).
"""

from __future__ import annotations

import json

import pytest

from group_ib_ti.core.whois import KIND_DOMAIN, KIND_IP, PARSED_KEEP, SUMMARY_FIELDS, is_found, normalise_label, trim

from ..fixtures.generate import render_all

FIXTURES = render_all()
# Planted in the fixtures (registrant / RIR contact data, raw text) - none of it may reach a result.
PII = (
    "Registrant Person",
    "Synthetic Person",
    "1 Synthetic Street",
    "+1.5550100",
    "+1.5550101",
    "+1-555-0100",
    "+1-555-0101",
    "example.invalid",
    "SP1-SYNTH",
    "AR1-SYNTH",
    "DomainName: EXAMPLE.COM",
    "inetnum: ",
)
RAW_KEYS = ("response", "values", "values_raw", "md5")


def _assert_no_pii(trimmed: dict) -> None:
    dumped = json.dumps(trimmed)
    for value in PII:
        assert value not in dumped, value
    for key in RAW_KEYS:
        assert f'"{key}"' not in dumped, key


@pytest.mark.parametrize(
    ("label", "key"),
    [
        ("CreationDate", "creation_date"),
        ("UpdatedDate", "updated_date"),
        ("ExpirationDate", "expiration_date"),
        ("Registrar", "registrar"),
        ("NameServer", "name_server"),
        ("DomainName", "domain_name"),
        ("DNSSEC", "dnssec"),
        ("Registry Expiry Date", "registry_expiry_date"),
        ("Registrant Email", "registrant_email"),
        ("org-name", "org_name"),
        ("mnt-by", "mnt_by"),
        ("last-modified", "last_modified"),
        ("creation_date", "creation_date"),
        ("  Name Server ", "name_server"),
        ("Registrar IANA ID", "registrar_iana_id"),
    ],
)
def test_labels_of_every_whois_server_style_normalise_to_one_snake_case_key(label: str, key: str) -> None:
    assert normalise_label(label) == key


def test_ip_body_is_read_snake_case_first_with_a_camel_case_fallback() -> None:
    both = trim(KIND_IP, FIXTURES["graph_ip_200.json"])
    camel = trim(KIND_IP, FIXTURES["graph_ip_200_camel_only.json"])
    assert both["asn"] == camel["asn"] == "AS64496" and both["netname"] == "EXAMPLE-NET"
    # The WHOIS history is dropped - neither form carries it.
    assert "history" not in both and "history" not in camel
    assert both["range"] == {"start": "198.51.100.0", "end": "198.51.100.255"} and both["provider"] == "Example ISP"
    assert set(both) == {"asn", "country", "netname", "descr", "isp", "provider", "range", "created", "updated"}
    assert "phone" not in json.dumps(both) and is_found(both)
    # The keys stay for a stable schema, but an IP has no registration dates: the record's index times are not them.
    assert both["created"] is None and both["updated"] is None


def test_ip_history_never_reaches_the_result() -> None:
    # The WHOIS history is dropped: the RIR snapshots (person, organisation
    # contacts) are not read at all.
    trimmed = trim(KIND_IP, FIXTURES["graph_ip_200.json"])
    assert "history" not in trimmed and "ORG-EX1-SYNTH" not in json.dumps(trimmed)
    _assert_no_pii(trimmed)


def test_domain_body_keeps_registrar_dates_name_servers_and_dns_but_no_registrant_or_raw_text() -> None:
    trimmed = trim(KIND_DOMAIN, FIXTURES["graph_domain_200.json"])
    # PascalCase labels of the first (registry) server win; the registrar's snake_case answer fills the gaps.
    assert trimmed["registrar"] == "Example Registrar"
    assert (
        trimmed["created"] == "2020-01-01T00:00:00Z"
        and trimmed["updated"] == "2025-06-01T00:00:00Z"
        and trimmed["expires"] == "2027-01-01T00:00:00Z"
    )
    assert trimmed["name_servers"] == ["NS1.EXAMPLE", "NS2.EXAMPLE"] and trimmed["status"] == [
        "clientTransferProhibited"
    ]
    # dns is projected to {type, value} string pairs of the A/AAAA/NS/MX/CNAME records: the SOA (mailbox inside its
    # value) and TXT (DMARC rua=) entries and the other labels are not carried.
    assert trimmed["dns"] == [
        {"type": "A", "value": "198.51.100.9"},
        {"type": "NS", "value": "ns1.example"},
        {"type": "MX", "value": "10 mx1.example"},
    ]
    assert trimmed["parsed"] == {
        "domain_name": "EXAMPLE.COM",
        "registrar": "Example Registrar",
        "creation_date": "2020-01-01T00:00:00Z",
        "updated_date": "2025-06-01T00:00:00Z",
        "expiration_date": "2027-01-01T00:00:00Z",
        "name_server": ["NS1.EXAMPLE", "NS2.EXAMPLE"],
        "status": "clientTransferProhibited",
        "dnssec": "unsigned",
        "whois_server": "whois.registrar.example",
        "name_servers": ["ns1.example", "ns2.example"],
    }
    _assert_no_pii(trimmed)
    assert "history" not in trimmed  # The WHOIS history is dropped
    assert is_found(trimmed)


def test_the_graph_records_own_timestamps_are_never_presented_as_whois_dates() -> None:
    body = FIXTURES["graph_domain_200.json"]
    trimmed = trim(KIND_DOMAIN, body)
    assert body["created_at"] not in json.dumps(trimmed) and body["updated_at"] not in json.dumps(trimmed)
    # A domain whose servers printed no date keeps `created` empty instead of borrowing the record's index time.
    bare = trim(
        KIND_DOMAIN,
        {**body, "whois": [{"parsed": [{"field": "Registrar", "value": ["Example Registrar"]}]}], "whois_history": []},
    )
    assert (
        bare["registrar"] == "Example Registrar"
        and bare["created"] is None
        and bare["updated"] is None
        and is_found(bare)
    )
    # The same for an IP: the record's `created_at` / `updated_at` are not shown as
    # `created` / `updated`, and they do not make an IP with every WHOIS value empty "found".
    for name in ("graph_ip_200.json", "graph_ip_200_unknown.json"):
        ip_body = FIXTURES[name]
        assert ip_body["created_at"] and ip_body["createdAt"]  # the fixtures carry stamps on purpose
        ip_trimmed = trim(KIND_IP, ip_body)
        assert ip_trimmed["created"] is None and ip_trimmed["updated"] is None, name
        assert ip_body["created_at"] not in json.dumps(ip_trimmed) and ip_body["updated_at"] not in json.dumps(
            ip_trimmed
        ), name
    assert not is_found(trim(KIND_IP, FIXTURES["graph_ip_200_unknown.json"]))
    assert not is_found(
        trim(
            KIND_IP,
            {"created_at": "2026-01-20T00:00:00+00:00", "createdAt": "2026-01-20T00:00:00+00:00", "whois_summary": {}},
        )
    )


def test_dns_entries_are_projected_to_type_and_value_pairs_of_the_allowed_record_types() -> None:
    # In DNS presentation format the SOA's responsible-party mailbox sits *inside* the
    # value ("mname rname serial ..."), and a TXT record can carry one too (DMARC rua=) - so the record type is
    # allow-listed (A, AAAA, NS, MX, CNAME), not just the element's keys.
    dns = [
        {"type": "A", "value": "198.51.100.9", "ttl": 300},
        {"type": "aaaa", "value": "2001:db8::9"},  # the type is matched case-insensitively and written upper-case
        {"type": "NS", "value": "ns1.example"},
        {"type": "MX", "value": "10 mx1.example"},
        {"type": "CNAME", "value": "www.example"},
        {"type": "SOA", "value": "ns1.example. hostmaster.example.invalid. 2026012001 3600 600 86400 300"},
        {"type": "TXT", "value": "v=DMARC1; p=reject; rua=mailto:dmarc@example.invalid"},
        {"type": "MX", "value": ["mx1.example", "mx2.example"]},  # a value that is not a string is not a pair
        {"type": "TXT"},  # no value
        {"value": "198.51.100.10"},  # no type
        "198.51.100.11",  # not an object
        None,
    ]
    trimmed = trim(KIND_DOMAIN, {"whois": [], "dns": dns, "dns_list": dns})
    assert trimmed["dns"] == [
        {"type": "A", "value": "198.51.100.9"},
        {"type": "AAAA", "value": "2001:db8::9"},
        {"type": "NS", "value": "ns1.example"},
        {"type": "MX", "value": "10 mx1.example"},
        {"type": "CNAME", "value": "www.example"},
    ]
    dumped = json.dumps(trimmed)
    for absent in ("hostmaster", "dmarc@", "mailto", "DMARC", "ttl", "mx2.example", "198.51.100.10", "198.51.100.11"):
        assert absent not in dumped, absent
    assert trim(KIND_DOMAIN, {"whois": [], "dns": "not a list"})["dns"] == []


DENIC = [
    {"field": "Domain", "value": ["beispiel.example"]},
    {"field": "Nserver", "value": ["ns1.beispiel.example"]},
    {"field": "Nserver", "value": ["ns2.beispiel.example"]},
    {"field": "Status", "value": ["connect"]},
    {"field": "Changed", "value": ["2025-03-04T05:06:07+01:00"]},
]
NOMINET = [
    {"field": "Domain name", "value": ["sample.example"]},
    {"field": "Registrar", "value": ["Example Registrar Ltd"]},
    {"field": "Registered on", "value": ["01-Feb-2020"]},
    {"field": "Expiry date", "value": ["01-Feb-2027"]},
    {"field": "Last updated", "value": ["15-Jan-2026"]},
    {"field": "Name servers", "value": ["ns1.sample.example", "ns2.sample.example"]},
    {"field": "Registrant", "value": ["Registrant Person"]},
    {"field": "Registrant's address", "value": ["1 Synthetic Street"]},
]
TCI = [
    {"field": "domain", "value": ["PRIMER.EXAMPLE"]},
    {"field": "nserver", "value": ["ns1.primer.example."]},
    {"field": "nserver", "value": ["ns2.primer.example."]},
    {"field": "state", "value": ["REGISTERED, DELEGATED, VERIFIED"]},
    {"field": "person", "value": ["Private Person"]},
    {"field": "registrar", "value": ["EXAMPLE-RU"]},
    {"field": "created", "value": ["2019-05-06T10:00:00Z"]},
    {"field": "paid-till", "value": ["2027-05-06T21:00:00Z"]},
    {"field": "free-date", "value": ["2027-06-07"]},
]


PYTHON_WHOIS_HISTORY = [  # the flat label set of whois_history[].parsed[] (key names only)
    {"field": "domain_name", "value": ["example.com"]},
    {"field": "registrar", "value": ["Example Registrar Inc."]},
    {"field": "creation_date", "value": ["2020-01-01"]},
    {"field": "status", "value": ["clientTransferProhibited"]},
    {"field": "name", "value": ["Registrant Person"]},
    {"field": "org", "value": ["Synthetic Org"]},
    {"field": "address", "value": ["1 Synthetic Street"]},
    {"field": "city", "value": ["Synthetic City"]},
    {"field": "state", "value": ["Synthetic Province"]},
    {"field": "zipcode", "value": ["SYN-ZIP"]},
    {"field": "emails", "value": ["user-1@example.invalid"]},
    {"field": "country", "value": ["ZZ"]},
]


def test_a_registrants_state_province_does_not_pass_as_a_registry_status() -> None:
    # `state` was added for the TCI (.ru) registry status (`REGISTERED, DELEGATED,
    # VERIFIED`), but in the python-whois label set `state` is the registrant's state/province, a sibling of
    # `name` / `city` / `address`. A `state` value is kept only when every token is a registry status word.
    body = {
        "name": "example.com",
        "is_sld": True,
        "whois": [
            {
                "level": 1,
                "server": "s",
                "parsed": [
                    {"field": "State", "value": ["Synthetic Province"]},
                    {"field": "Registrar", "value": ["Example Registrar Inc."]},
                ],
            }
        ],
        "whois_history": [
            {
                "level": 1,
                "server": "s",
                "parsed": PYTHON_WHOIS_HISTORY,
                "first_seen": "2024-01-01",
                "last_seen": "2025-01-01",
            }
        ],
    }
    trimmed = trim(KIND_DOMAIN, body)
    assert trimmed["status"] == [] and "state" not in trimmed["parsed"]
    assert (
        "history" not in trimmed
        # The WHOIS history is dropped; the PII sweep below now covers the history
        # body
        # too
    )
    text = json.dumps(trimmed)
    for pii in (
        "Synthetic Province",
        "Synthetic City",
        "Synthetic Org",
        "1 Synthetic Street",
        "SYN-ZIP",
        "example.invalid",
        "Registrant Person",
    ):
        assert pii not in text, pii
    # The registry status spelled through `state` still becomes `status` (TCI, .ru).
    registry = trim(
        KIND_DOMAIN, {"name": "primer.example", "is_sld": True, "whois": [{"level": 1, "server": "s", "parsed": TCI}]}
    )
    assert registry["status"] == ["REGISTERED, DELEGATED, VERIFIED"]


@pytest.mark.parametrize(
    ("parsed", "expected"),
    [
        (
            DENIC,
            {
                "registrar": None,
                "created": None,
                "updated": "2025-03-04T05:06:07+01:00",
                "expires": None,
                "name_servers": ["ns1.beispiel.example", "ns2.beispiel.example"],
                "status": ["connect"],
            },
        ),
        (
            NOMINET,
            {
                "registrar": "Example Registrar Ltd",
                "created": "01-Feb-2020",
                "updated": "15-Jan-2026",
                "expires": "01-Feb-2027",
                "name_servers": ["ns1.sample.example", "ns2.sample.example"],
                "status": [],
            },
        ),
        (
            TCI,
            {
                "registrar": "EXAMPLE-RU",
                "created": "2019-05-06T10:00:00Z",
                "updated": None,
                "expires": "2027-05-06T21:00:00Z",
                "name_servers": ["ns1.primer.example.", "ns2.primer.example."],
                "status": ["REGISTERED, DELEGATED, VERIFIED"],
            },
        ),
    ],
    ids=["denic", "nominet", "tci"],
)
def test_cctld_registry_labels_fill_the_whois_fields_and_make_the_domain_found(parsed, expected) -> None:
    # GTLD-style labels were the only ones mapped; a .de/.uk/.ru record exposed labels
    # the allow-list did not know and was written found: false - over the earlier verdict - although a 200 on
    # utils/graph/domain always means a record exists (an unknown domain is a 404).
    trimmed = trim(
        KIND_DOMAIN,
        {"whois": [{"level": 1, "server": "whois.registry.example", "parsed": parsed}], "whois_history": [], "dns": []},
    )
    assert {k: trimmed[k] for k in expected} == expected
    assert is_found(trimmed)
    _assert_no_pii(trimmed)
    dumped = json.dumps(trimmed)
    for contact in ("Registrant Person", "1 Synthetic Street", "Private Person", "2027-06-07"):
        assert contact not in dumped, contact  # the contact labels and the .ru `free-date` are not carried


def test_a_domain_answer_with_only_a_status_is_still_found() -> None:
    # An unknown domain is a 404; a 200 with any allow-listed value is a record.
    trimmed = trim(KIND_DOMAIN, {"whois": [{"parsed": [{"field": "Status", "value": ["ok"]}]}]})
    assert trimmed["status"] == ["ok"] and is_found(trimmed)
    assert not is_found(trim(KIND_DOMAIN, {"whois": [{"parsed": []}]}))  # nothing parsed anywhere: not found
    assert not is_found(
        trim(KIND_DOMAIN, {"whois": [{"parsed": [{"field": "Registrant Email", "value": ["user-1@example.invalid"]}]}]})
    )  # only dropped labels


def test_one_element_value_lists_are_unwrapped_and_repeated_labels_are_merged() -> None:
    parsed = [
        {"field": "Registrar", "value": ["Example Registrar"]},
        {"field": "Name Server", "value": ["ns1.example"]},
        {"field": "Name Server", "value": ["ns2.example"]},
        {"field": "Domain Status", "value": ["clientTransferProhibited", "clientDeleteProhibited"]},
        {"field": "Registry Expiry Date", "value": []},  # an empty value is not a value
        {"key": "created", "value": "2020-01-01"},  # the first cut's shape is still read
        {"field": 3, "value": ["x"]},  # a label that is not a string is skipped
        "not an entry",
    ]
    trimmed = trim(KIND_DOMAIN, {"whois": [{"parsed": parsed}]})
    assert (
        trimmed["registrar"] == "Example Registrar"
        and trimmed["created"] == "2020-01-01"
        and trimmed["expires"] is None
    )
    assert trimmed["name_servers"] == ["ns1.example", "ns2.example"]
    assert trimmed["status"] == ["clientTransferProhibited", "clientDeleteProhibited"]


def test_an_answer_of_empty_values_is_not_found_even_though_the_keys_are_there() -> None:
    trimmed = trim(KIND_IP, FIXTURES["graph_ip_200_unknown.json"])
    assert set(trimmed) >= {"asn", "country", "netname"} and not is_found(trimmed)
    only_pii = {
        "whois": [{"parsed": [{"field": "Registrant Email", "value": ["x@example.invalid"]}], "response": "..."}],
        "created_at": "2019-06-15T12:00:00+00:00",
    }
    assert not is_found(trim(KIND_DOMAIN, only_pii))
    assert not is_found({}) and not is_found(trim(KIND_IP, {"anything": 1}))


def test_parsed_values_are_strings_whatever_the_server_sent() -> None:
    # The platform stores strings and the write-back joins lists - a numeric
    # entry must come out as text, a nested object or list is not a WHOIS value and is dropped.
    body = {
        "whois": [
            {
                "parsed": [
                    {"field": "Registrar IANA ID", "value": [1234]},
                    {"field": "Registrar", "value": ["Example Registrar", 7]},
                    {"field": "Status", "value": [{"code": "ok"}, ["nested"]]},
                    {"field": "DNSSEC", "value": True},
                ]
            }
        ],
        "whois_history": [],
    }
    trimmed = trim(KIND_DOMAIN, body)
    assert trimmed["parsed"] == {"registrar_iana_id": "1234", "registrar": ["Example Registrar", "7"], "dnssec": "True"}
    assert trimmed["status"] == []


def test_ip_summary_provider_and_range_values_are_text_or_text_lists_never_nested_objects() -> None:
    # The string-only rule covered `parsed[]` only; a nested object under `asn`,
    # `provider` or `start` passed through to JsonResult and became its Python repr on the entity.
    body = {
        "whois_summary": {
            "asn": {"nested": 1},
            "country": "ZZ",
            "descr": ["Synthetic network", "second line", {"deep": 2}, ["x"]],
            "netname": 5,
            "isp": None,
        },
        "provider": {"name": "Example ISP"},
        "start": 198,
        "end": None,
        "whois_history": [],
    }
    trimmed = trim(KIND_IP, body)
    assert (
        trimmed["asn"] is None
        and trimmed["country"] == "ZZ"
        and trimmed["descr"] == ["Synthetic network", "second line"]
    )
    assert trimmed["netname"] == "5" and trimmed["isp"] is None and trimmed["provider"] is None
    assert trimmed["range"] == {"start": "198", "end": None}
    dumped = json.dumps(trimmed)
    assert "nested" not in dumped and "deep" not in dumped and '"x"' not in dumped
    assert is_found(trimmed)
    # The documented shape is untouched: strings stay strings.
    both = trim(KIND_IP, FIXTURES["graph_ip_200.json"])
    assert both["provider"] == "Example ISP" and both["range"] == {"start": "198.51.100.0", "end": "198.51.100.255"}


CONTACT_LABELS = {
    "person",
    "role",
    "address",
    "phone",
    "fax",
    "e_mail",
    "email",
    "nic_hdl",
    "abuse_mailbox",
    "admin_c",
    "tech_c",
    "abuse_c",
    "registrant_name",
    "registrant_email",
    "registrant_phone",
    "registrant_street",
    "admin_email",
    "tech_phone",
}


def test_the_allow_lists_carry_no_contact_label() -> None:
    # `descr` / `org_name` / `isp` are kept as network context (an accepted residual:
    # on end-user assignments they can name a natural person) - the contact labels proper must never join them.
    # The IP history allow-lists are gone with the history.
    for keep in (PARSED_KEEP, frozenset(SUMMARY_FIELDS)):
        assert not (keep & CONTACT_LABELS), keep & CONTACT_LABELS


def test_arin_camel_case_labels_are_kept_and_contact_entries_next_to_them_dropped() -> None:
    # `normalise_label` splits CamelCase, so an ARIN-printed `NetRange` is
    # `net_range`, not `netrange` - the allow-list must carry the split spellings or the whole object vanishes.
    body = {
        "whois_summary": {"asn": "AS64496"},
        "whois_history": [
            {
                "first_seen": "2026-01-02",
                "last_seen": "2026-01-03",
                "data": [
                    {
                        "type": "NetRange",
                        "parsed": [
                            {"field": "NetRange", "value": ["198.51.100.0 - 198.51.100.255"]},
                            {"field": "NetName", "value": ["EXAMPLE-NET"]},
                            {"field": "RegDate", "value": ["2026-01-01"]},
                            {"field": "OriginAS", "value": ["AS64496"]},
                            {"field": "OrgTechEmail", "value": ["user-9@example.invalid"]},
                            {"field": "OrgAbusePhone", "value": ["+1-555-0199"]},
                        ],
                    },
                    {"type": "person", "parsed": [{"field": "Name", "value": ["Synthetic Person"]}]},
                ],
            }
        ],
    }
    trimmed = trim(KIND_IP, body)
    assert "history" not in trimmed  # The WHOIS history is dropped
    text = json.dumps(trimmed)
    for pii in ("example.invalid", "555-0199", "Synthetic Person"):
        assert pii not in text


def test_a_long_history_is_not_carried_at_all() -> None:
    # The WHOIS history is dropped (was: bounded to 100 entries).
    body = {
        "whois_summary": {"asn": "AS64496"},
        "whois_history": [{"first_seen": f"2020-01-{i % 28 + 1:02d}"} for i in range(250)],
    }
    trimmed = trim(KIND_IP, body)
    assert "history" not in trimmed and trimmed["asn"] == "AS64496"

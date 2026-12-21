"""Generate every test fixture from documented response shapes with synthetic values.

Nothing here comes from a live account. Record shapes follow the Group-IB TI API as documented in
the vendor's API reference; every value (ids, cursors, dates, indicators, names, counts) is invented so the
fixtures can live in a public repository.

Regenerate with ``python3 tests/fixtures/generate.py`` from the integration folder.
``tests/test_core/test_fixtures.py`` fails when a file on disk differs from what this produces,
so edit the builders, not the JSON.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
from typing import Any

TI_DIR = pathlib.Path(__file__).resolve().parent / "ti"

# -- synthetic value helpers ----------------------------------------------------------------

SEQ16 = 1700000000000000  # 16-digit cursors (most feeds)
SEQ19 = 1700000000000000000  # 19-digit cursors (account_group, access, bank_card_group)
SEQ13 = 1700000000000  # 13-digit cursors (compromised/spd)


def hexid(label: str, length: int) -> str:
    return hashlib.sha256(f"synthetic:{label}".encode()).hexdigest()[:length]


def sha1(label: str) -> str:
    return hexid(f"sha1:{label}", 40)


def md5(label: str) -> str:
    return hexid(f"md5:{label}", 32)


def sha256(label: str) -> str:
    return hashlib.sha256(f"synthetic:sha256:{label}".encode()).hexdigest()


def day(n: int, hour: int = 10) -> str:
    return f"2026-01-{n:02d}T{hour:02d}:00:00+00:00"


def dayz(n: int, hour: int = 10) -> str:
    return f"2026-01-{n:02d}T{hour:02d}:00:00Z"


def ip(n: int) -> str:
    return f"198.51.100.{n}"


def domain(n: int) -> str:
    return f"ioc-{n:08d}.example"


def email(n: int) -> str:
    return f"user-{n}@example.invalid"


EVAL_RED = {"admiraltyCode": "A2", "credibility": 80, "reliability": 100, "severity": "red", "tlp": "red", "ttl": 90}
EVAL_GREEN = {"admiraltyCode": "F6", "credibility": 0, "reliability": 0, "severity": "green", "tlp": "red", "ttl": 0}
EVAL_AMBER = {
    "admiraltyCode": "C3",
    "credibility": 50,
    "reliability": 50,
    "severity": "orange",
    "tlp": "amber",
    "ttl": 30,
}
MALWARE = [{"name": "SynthStealer", "id": sha1("malware-1"), "stixGuid": "00000000-0000-4000-8000-000000000001"}]
ACTOR = {
    "name": "Synthetic Actor",
    "id": sha1("actor-1"),
    "stixGuid": "00000000-0000-4000-8000-000000000002",
    "isAPT": False,
}


def page(
    items: list[dict], count: int | None = None, seq: int | None = None, order: str = "count,items,seqUpdate"
) -> dict:
    """An ``/updated`` envelope in the requested top-level key order (feeds differ; we parse by key)."""
    seq = seq if seq is not None else (items[-1]["seqUpdate"] if items else 0)
    values = {"count": count if count is not None else len(items), "items": items, "seqUpdate": seq}
    return {key: values[key] for key in order.split(",")}


def seq_list(collection: str, cursor: int) -> dict:
    return {"list": {collection: cursor}}


# -- ioc/primary -----------------------------------------------------------------------------

IOC_EVAL = {"admiraltyCode": "B1", "TLP": "TLP:AMBER", "reliability": 80, "credibility": 100, "TTL": 365}


def ioc_network(n: int, seq: int, *, ip_score: int | None = None, dom: bool = False, url: bool = False) -> dict:
    record = {
        "id": sha1(f"ioc-net-{n}"),
        "seqUpdate": seq,
        "type": "network",
        "dateFirstSeen": dayz(1 + n % 20),
        "dateLastSeen": dayz(2 + n % 20, 22),
        "domain": [{"domain": domain(n)}] if dom else [],
        "url": [{"url": f"http://{domain(n)}/path-{n}", "riskScore": 60}] if url else [],
        "ip": [{"ip": ip(1 + n % 250), **({"riskScore": ip_score} if ip_score is not None else {})}]
        if not dom and not url
        else [],
        "potentialNames": [],
        "malwareList": [{"name": "SynthLoader", "id": sha1("ml-1"), "aliases": []}] if n % 2 else [],
        "threatActorList": [],
        "threatList": [{"name": "synthetic-threat", "title": "Synthetic threat report", "id": sha1("thr-1")}]
        if n % 3 == 0
        else [],
        "tags": [],
        "evaluation": IOC_EVAL,
        "source": "synthetic",
    }
    return record


def ioc_file(n: int, seq: int, score: int = 100) -> dict:
    return {
        "id": sha1(f"ioc-file-{n}"),
        "seqUpdate": seq,
        "type": "file",
        "dateFirstSeen": dayz(1 + n % 20),
        "dateLastSeen": dayz(3 + n % 20, 16),
        "domain": [],
        "url": [],
        "ip": [],
        "potentialNames": [],
        "hash": {"sha1": sha1(f"file-{n}"), "sha256": sha256(f"file-{n}"), "md5": md5(f"file-{n}"), "other": []},
        "riskScore": score,
        "malwareList": [{"name": "SynthRAT", "id": sha1("ml-2"), "aliases": []}],
        "threatActorList": [],
        "threatList": [],
        "tags": [],
        "evaluation": {**IOC_EVAL, "admiraltyCode": "B3", "TTL": 14600},
        "source": "synthetic",
    }


def ioc_paging() -> dict[str, Any]:
    """A 23-record drain in 3 portions (10 + 10 + 3) and the empty terminal page, cursors chained."""
    records = []
    for n in range(23):
        seq = SEQ16 + 100 + n
        records.append(ioc_file(n, seq) if n % 2 else ioc_network(n, seq, ip_score=[95, 0, 70, 30][n % 4]))
    p1, p2, p3 = records[:10], records[10:20], records[20:]
    return {
        "paging_sequence_list_bootstrap.json": seq_list("ioc/primary", SEQ16 + 99),
        "paging_ioc_primary_portion_1.json": page(p1, count=23, order="items,count,seqUpdate"),
        "paging_ioc_primary_portion_2.json": page(p2, count=13, order="items,count,seqUpdate"),
        "paging_ioc_primary_portion_3_final.json": page(p3, count=3, order="items,count,seqUpdate"),
        "paging_ioc_primary_portion_4_empty_terminal.json": page(
            [], count=0, seq=p3[-1]["seqUpdate"], order="items,count,seqUpdate"
        ),
    }


def ioc_pages() -> dict[str, Any]:
    network = [
        ioc_network(1, SEQ16 + 1, dom=True),  # unscored domain
        ioc_network(2, SEQ16 + 2, ip_score=95),
        ioc_network(3, SEQ16 + 3, ip_score=0),
        ioc_network(4, SEQ16 + 4, ip_score=95),
        ioc_network(5, SEQ16 + 5, ip_score=0),
    ]
    files = [ioc_file(n, SEQ16 + 10 + n) for n in range(1, 6)]
    lookup = [ioc_network(1, SEQ16 + 21, dom=True), ioc_network(1, SEQ16 + 22, url=True)]
    for record in lookup:  # the value-lookup page: two records naming the same domain
        record["domain"] = [{"domain": LOOKUP_DOMAIN, "riskScore": 90}]
        record["url"] = [{"url": f"http://{LOOKUP_DOMAIN}/login", "riskScore": 90}]
    return {
        "sequence_list_ioc_primary.json": seq_list("ioc/primary", SEQ16),
        "ioc_primary_network_page.json": page(network, count=5, order="items,count,seqUpdate"),
        "ioc_primary_file_page.json": page(files, count=5, order="items,count,seqUpdate"),
        "ioc_primary_q_quoted_value_lookup_hit.json": page(lookup, count=2, order="items,count,seqUpdate"),
    }


LOOKUP_DOMAIN = domain(1)

# -- enrichment lookups --------------------------------------------------------------

LOOKUP_IP = ip(2)  # ioc_network(1) carries ip(2); scoring_ip_200.json scores it 75
LOOKUP_URL = f"http://{domain(3)}/path-3"  # ioc_network(3, url=True) carries it, element score 60
LOOKUP_HASHES = {"md5": md5("file-4"), "sha1": sha1("file-4"), "sha256": sha256("file-4")}  # ioc_file(4)
LOOKUP_EMAIL = email(1)  # account_group(1).login
LOOKUP_CVE = "CVE-2026-0001"


def vulnerability(n: int, cve: str) -> dict:
    return {
        "id": f"{cve}",
        "seqUpdate": SEQ16 + 7000 + n,
        "type": "cve",
        "bulletinFamily": "NVD",
        "title": f"Synthetic vulnerability {n} in Example Server",
        "description": "Synthetic description.",
        "extDescription": "Synthetic extended description.",
        "published": day(n),
        "datePublished": day(n),
        "modified": day(n + 1),
        "dateModified": day(n + 1),
        "lastseen": day(n + 2),
        "dateLastSeen": day(n + 2),
        "href": f"https://advisories.example/{cve}",
        "reporter": "Example CNA",
        "provider": "",
        "portalLink": "",
        "cvss": {"score": 7.5, "vector": "AV:N/AC:L/Au:N/C:P/I:P/A:P"},
        "extCvss": {
            "base": 7.5,
            "environmental": 7.5,
            "exploitability": 10,
            "impact": 6.5,
            "mImpact": 0,
            "overall": 0,
            "temporal": 7.5,
            "vector": "AV:N/AC:L/Au:N/C:P/I:P/A:P",
        },
        "mergedCvss": 8.1,
        "mergedCvssVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cvssAttackVector": "N",
        "epss": {"cve": cve, "date": day(n + 2), "epss": 0.42, "percentile": 0.97},
        "cveListEpss": [{"cve": cve, "date": day(n + 2), "epss": 0.42, "percentile": 0.97}],
        "cveList": [cve],
        "cpeTable": [
            {
                "vendor": "example",
                "product": "server",
                "version": "1.0",
                "part": "a",
                "edition": "",
                "language": "",
                "other": "",
                "prefix": "",
                "string": "",
                "string23": "cpe:2.3:a:example:server:1.0:*:*:*:*:*:*:*",
                "swEdition": "",
                "targetHw": "",
                "update": "",
                "type": "software",
            }
        ],
        "affectedSoftware": [],
        "cpe": [],
        "softwareMixed": [],
        "hasExploit": True,
        "exploitCount": 1,
        "exploitList": [
            {
                "id": sha1(f"exploit-{n}"),
                "title": f"PoC for {cve}",
                "bulletinFamily": "exploit",
                "type": "githubexploit",
                "href": f"https://github.example/synthetic/{cve}",
                "sourceHref": f"https://github.example/synthetic/{cve}",
                "sourceData": "#!/usr/bin/env python3\nprint('synthetic proof of concept - never real')\n",
                "cvelist": [cve],
                "reporter": "synthetic",
                "modified": day(n + 1),
            }
        ],
        "exploitation": [],
        "seenInTheWild": False,
        "twitter": [],
        "githubLinkList": [],
        "darkweb": [],
        "references": [f"https://advisories.example/{cve}"],
        "threats": [],
        "threatsList": [],
        "timeLineData": [],
        "evaluation": {
            "admiraltyCode": "A1",
            "credibility": 100,
            "reliability": 100,
            "severity": "orange",
            "tlp": "green",
            "ttl": 30,
        },
    }


def lookup_fixtures() -> dict[str, Any]:
    return {
        "ioc_primary_lookup_ip_hit.json": page(
            [ioc_network(1, SEQ16 + 101, ip_score=95)], count=1, order="items,count,seqUpdate"
        ),
        "ioc_primary_lookup_url_hit.json": page(
            [ioc_network(3, SEQ16 + 103, url=True)], count=1, order="items,count,seqUpdate"
        ),
        "ioc_primary_lookup_hash_hit.json": page(
            [ioc_file(4, SEQ16 + 104, score=100)], count=1, order="items,count,seqUpdate"
        ),
        "osi_vulnerability_lookup_page.json": page([vulnerability(1, LOOKUP_CVE)], count=1),
        # The same lookup when the feed also returns a vendor bulletin that merely *lists* the CVE
        # (higher CVSS, its own title, listed first): the verdict must come from the CVE's own record.
        "osi_vulnerability_lookup_mixed_page.json": page(
            [vulnerability_bulletin(2, LOOKUP_CVE), vulnerability(1, LOOKUP_CVE)], count=2
        ),
        # An e-mail hits compromised feeds (one under its legacy /search slug) and a report feed the
        # enrichment skips because it is not case-shaped.
        "search_200_email.json": [
            search_hit("compromised/account_group", 1),
            search_hit("compromised/breached", 1),
            search_hit("apt/threat", 1),
        ],
        # What breacheddb answers q=<email>: it matches by e-mail *domain* too, so one record carries
        # the address and the other only shares its domain (the enrichment must drop it).
        "compromised_breacheddb_lookup_email_page.json": page(
            [breacheddb_with_email(1, LOOKUP_EMAIL), breacheddb(2)], count=2, seq=SEQ19 + 910
        ),  # breacheddb items carry no seqUpdate
    }


def vulnerability_bulletin(n: int, listed_cve: str) -> dict:
    """A vendor advisory record: not a CVE itself, but its ``cveList`` names one."""
    record = vulnerability(n, f"CVE-2026-{n:04d}")
    record.update({
        "id": f"EXAMPLE-SA-2026-{n:03d}",
        "type": "advisory",
        "bulletinFamily": "vendor",
        "title": f"Synthetic vendor advisory {n:03d}",
        "mergedCvss": 9.8,
        "cvss": {"score": 9.8, "vector": "AV:N/AC:L/Au:N/C:C/I:C/A:C"},
        "cveList": [listed_cve, f"CVE-2026-{n:04d}"],
        "hasExploit": False,
        "exploitCount": 0,
        "exploitList": [],
    })
    return record


def breacheddb_with_email(n: int, address: str) -> dict:
    record = breacheddb(n)
    record["email"] = [address] + record["email"]
    return record


# -- cross-collection endpoints ---------------------------------------------------------------

# Every collection the integration maps (core/mapping.py) plus the extra grants a real account
# shows (scoring, admin, IMC, legacy views). tests/test_core/test_fixtures.py checks the first set.
MAPPED_COLLECTIONS = [
    "apt/threat",
    "apt/threat_actor",
    "attacks/ddos",
    "attacks/deface",
    "attacks/phishing_group",
    "attacks/phishing_kit",
    "compromised/access",
    "compromised/account_group",
    "compromised/bank_card_group",
    "compromised/breacheddb",
    "compromised/discord",
    "compromised/masked_card",
    "compromised/messenger",
    "compromised/spd",
    "darkweb/forums",
    "hi/open_threats",
    "hi/threat",
    "hi/threat_actor",
    "ioc/common",
    "malware/cnc",
    "malware/config",
    "malware/malware",
    "malware/signature",
    "malware/yara",
    "osi/git_repository",
    "osi/public_leak",
    "osi/vulnerability",
    "suspicious_ip/open_proxy",
    "suspicious_ip/scanner",
    "suspicious_ip/socks_proxy",
    "suspicious_ip/tor_node",
    "suspicious_ip/vpn",
]
EXTRA_GRANTS = [
    "ioc/primary",
    "ioc/common_v3",
    "apt/threat_v3",
    "hi/threat_v3",
    "hi/analytic",
    "scoring/ip",
    "scoring/domain",
    "imc/incidents",
    "adm/user",
    "compromised/imei",
]
SEQUENCE_LIST_SLUGS = MAPPED_COLLECTIONS + [
    "apt/threat_v3",
    "hi/threat_v3",
    "ioc/common_v3",
    "ioc/primary",
    "compromised/imei",
    "common/threat",
    "osi/git_leak",
]


# Non-feed entries the grant list carries beside the feeds: the WHOIS route sits there with
# `__NO_LABEL__` and no route - `Get WHOIS` reads it to tell a missing grant from an unknown domain.
NON_FEED_GRANTS = ["utils/graph"]


def granted_collections() -> list[dict]:
    return [
        {
            "collection": c,
            "label": c.split("/")[-1].replace("_", " ").title(),
            "route": f"/{c}",
            "huntingRulesUsed": c.startswith("compromised/") or c.startswith("osi/"),
        }
        for c in MAPPED_COLLECTIONS + EXTRA_GRANTS
    ] + [
        {"collection": c, "label": "__NO_LABEL__", "route": "__NO_ROUTE__", "huntingRulesUsed": False}
        for c in NON_FEED_GRANTS
    ]


def sequence_list_all() -> dict:
    # The unscoped form: dated cursors for most feeds, but 1 for ioc/primary (= "start of feed",
    # the reason the connectors use the scoped form) and 0 for the frozen compromised/imei.
    cursors = {slug: SEQ16 + 1000 + i for i, slug in enumerate(sorted(SEQUENCE_LIST_SLUGS))}
    cursors["ioc/primary"] = 1
    cursors["compromised/imei"] = 0
    return {"list": cursors}


def search_hit(api_path: str, count: int) -> dict:
    return {
        "apiPath": api_path,
        "label": api_path.split("/")[-1].replace("_", " ").title(),
        "link": f"https://tap.group-ib.com/{api_path}",
        "count": count,
        "time": 0.42,
        "detailedLinks": None,
    }


def search_results() -> dict[str, Any]:
    # An IP hits many feeds and /search names some under legacy slugs (`_v3`, compromised/breached)
    # that ciaops rejects - the order matters for the "crashes on a legacy slug" characterisation.
    ip_hits = [
        search_hit(p, c)
        for p, c in [
            ("ioc/common", 12),
            ("malware/cnc", 3),
            ("suspicious_ip/tor_node", 1),
            ("apt/threat_v3", 2),
            ("hi/threat_v3", 2),
            ("compromised/breached", 1),
            ("attacks/ddos", 4),
        ]
    ]
    return {
        "search_200_ip.json": ip_hits,
        "search_200_hash.json": [search_hit("ioc/common", 1)],
        "search_200_no_hit.json": None,  # the API answers the JSON literal null
    }


def graph_fixtures() -> dict[str, Any]:
    """``utils/graph/ip|domain`` bodies in the shape the API answers (key names only; every value here is
    invented).

    Both bodies carry WHOIS data as ``parsed[]`` lists of ``{"field": <label>, "value": [<str>, ...]}``
    - every value is a list, even a single one - next to the raw text (``response`` / ``values_raw``)
    and a ``values`` map of the same strings. Labels are whatever the WHOIS server printed: PascalCase
    (``CreationDate``) from a registry, snake_case (``creation_date``) from a registrar, RIR style
    (``org-name``) for an IP. The IP history is a list of RIR snapshots whose ``data[]`` elements are RIR
    objects (``type`` inetnum / organisation / person ...): the person object and the contact labels of
    the organisation object are the PII ``Get WHOIS`` must drop, so they are planted on purpose. The IP
    body carries snake_case and camelCase copies of every field; the domain body is snake_case only.
    The graph record's own ``created_at`` / ``updated_at`` (when and how it was indexed) deliberately
    differ from the registry dates so a test can prove they are never presented as WHOIS dates."""

    def pv(field: str, *values: str) -> dict[str, Any]:
        return {"field": field, "value": list(values)}

    def rir_object(kind: str, parsed: list[dict[str, Any]], n: int) -> dict[str, Any]:
        values = {e["field"]: e["value"] for e in parsed}
        return {
            "first_seen": "2024-01-01",
            "last_seen": "2026-01-01",
            "md5": md5(f"rir-{kind}-{n}"),
            "parsed": parsed,
            "type": kind,
            "values": values,
            "values_raw": {k: "\n".join(f"{k}: {x}" for x in v) for k, v in values.items()},
            "first_appeared": n == 0,
            "last_appeared": True,
            "firstSeen": "2024-01-01",
            "lastSeen": "2026-01-01",
        }

    inetnum = [
        pv("inetnum", f"{ip(0)} - {ip(255)}"),
        pv("netname", "EXAMPLE-NET"),
        pv("descr", "Synthetic network"),
        pv("country", "ZZ"),
        pv("org", "ORG-EX1-SYNTH"),
        pv("admin-c", "SP1-SYNTH"),
        pv("tech-c", "SP1-SYNTH"),
        pv("status", "ASSIGNED PA"),
        pv("mnt-by", "EXAMPLE-MNT"),
        pv("created", "2015-01-01T00:00:00Z"),
        pv("last-modified", "2025-01-01T00:00:00Z"),
        pv("source", "SYNTH"),
    ]
    organisation = [
        pv("organisation", "ORG-EX1-SYNTH"),
        pv("org-name", "Example Organisation"),
        pv("org-type", "LIR"),
        pv("address", "1 Synthetic Street"),
        pv("phone", "+1-555-0100"),
        pv("e-mail", "user-1@example.invalid"),
        pv("abuse-c", "AR1-SYNTH"),
        pv("mnt-by", "EXAMPLE-MNT"),
        pv("source", "SYNTH"),
    ]
    person = [
        pv("person", "Synthetic Person"),
        pv("address", "1 Synthetic Street"),
        pv("phone", "+1-555-0101"),
        pv("e-mail", "user-2@example.invalid"),
        pv("nic-hdl", "SP1-SYNTH"),
        pv("mnt-by", "EXAMPLE-MNT"),
        pv("source", "SYNTH"),
    ]
    whois_ip = {
        "first_seen": "2024-01-01",
        "last_seen": "2026-01-01",
        "data": [
            rir_object("inetnum", inetnum, 0),
            rir_object("organisation", organisation, 1),
            rir_object("person", person, 2),
        ],
    }
    summary = {
        "asn": "AS64496",
        "country": "ZZ",
        "descr": "Synthetic network",
        "isp": "Example ISP",
        "netname": "EXAMPLE-NET",
        "phone": "+1-555-0100",
    }
    # The graph record's own index stamps (the API answers them null for IPs; a filled pair is planted so a
    # test can prove they are never shown as the network's created/updated dates).
    stamps = {"created_at": "2026-01-20T00:00:00+00:00", "updated_at": "2026-01-21T00:00:00+00:00"}
    camel_stamps = {"createdAt": stamps["created_at"], "updatedAt": stamps["updated_at"]}
    snake = {
        "id": ip(1),
        "start": ip(0),
        "end": ip(255),
        "provider": "Example ISP",
        **stamps,
        "whois_history": [whois_ip, whois_ip],
        "whois_summary": summary,
    }
    camel = {**camel_stamps, "whoisHistory": [whois_ip, whois_ip], "whoisSummary": summary}
    empty_summary = {key: "" for key in summary}

    registry = [  # the registry's server prints PascalCase labels
        pv("DomainName", "EXAMPLE.COM"),
        pv("Registrar", "Example Registrar"),
        pv("CreationDate", "2020-01-01T00:00:00Z"),
        pv("UpdatedDate", "2025-06-01T00:00:00Z"),
        pv("ExpirationDate", "2027-01-01T00:00:00Z"),
        pv("NameServer", "NS1.EXAMPLE", "NS2.EXAMPLE"),
        pv("Status", "clientTransferProhibited"),
        pv("DNSSEC", "unsigned"),
        # registrant / admin / tech contacts, present live, never carried into a result
        pv("Registrant Name", "Registrant Person"),
        pv("Registrant Street", "1 Synthetic Street"),
        pv("Registrant Phone", "+1.5550100"),
        pv("Registrant Email", "user-1@example.invalid"),
        pv("Admin Email", "user-2@example.invalid"),
        pv("Tech Phone", "+1.5550101"),
    ]
    # the registrar's server prints snake_case labels; its registrar name differs so a test can see which server won
    registrar = [
        pv("domain_name", "example.com"),
        pv("registrar", "Example Registrar Inc."),
        pv("whois_server", "whois.registrar.example"),
        pv("creation_date", "2020-01-01"),
        pv("updated_date", "2025-06-01"),
        pv("expiration_date", "2027-01-01"),
        pv("name_servers", "ns1.example", "ns2.example"),
        pv("status", "clientTransferProhibited"),
        pv("registrant_email", "user-1@example.invalid"),
        pv("registrant_phone", "+1.5550100"),
    ]

    def whois_entry(level: int, server: str, parsed: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "level": level,
            "server": server,
            "parsed": parsed,
            "response": "\n".join(f"{e['field']}: {x}" for e in parsed for x in e["value"]),
            "checked_at": "2026-01-01T00:00:00Z",
            "checkedAt": True,
            "values": {e["field"]: e["value"] for e in parsed},
        }

    # The history snapshots carry the python-whois label set the API answers (key names only):
    # flat snake_case, and the registrant's contact fields as plain `name` / `org` / `address` / `city` / `state` /
    # `zipcode` / `emails` beside the registry fields - the generic labels an allow-list must still keep out.
    older = [
        pv("domain_name", "example.com"),
        pv("registrar", "Example Registrar Inc."),
        pv("whois_server", "whois.registrar.example"),
        pv("creation_date", "2020-01-01"),
        pv("updated_date", "2024-06-01T00:00:00Z"),
        pv("expiration_date", "2027-01-01"),
        pv("name_servers", "ns1.example", "ns2.example"),
        pv("status", "clientTransferProhibited"),
        pv("name", "Registrant Person"),
        pv("org", "Synthetic Org"),
        pv("address", "1 Synthetic Street"),
        pv("city", "Synthetic City"),
        pv("state", "Synthetic Province"),
        pv("zipcode", "SYN-ZIP"),
        pv("emails", "user-1@example.invalid", "user-3@example.invalid"),
        pv("country", "ZZ"),
    ]
    history = {
        **whois_entry(1, "whois.registry.example", older),
        "checked_at": None,
        "first_seen": "2024-01-01",
        "last_seen": "2025-05-31",
    }
    dns = [
        {"type": "A", "value": ip(9), "ttl": 300},
        {"type": "NS", "value": "ns1.example"},
        {"type": "MX", "value": "10 mx1.example"},
        # DNS presentation format: the SOA's responsible-party mailbox and a DMARC reporting address sit inside the
        # value string - the record type, not only the element's keys, decides what is carried
        {
            "type": "SOA",
            "value": "ns1.example. hostmaster.example.invalid. 2026012001 3600 600 86400 300",
            "serial": 2026012001,
        },
        {"type": "TXT", "value": "v=DMARC1; p=reject; rua=mailto:dmarc@example.invalid"},
    ]
    graph_domain = {
        "id": sha1("graph-domain"),
        "name": "example.com",
        # the graph record's own timestamps - not the registry's dates (CreationDate 2020-01-01)
        "created_at": "2019-06-15T12:00:00+00:00",
        "updated_at": "2026-01-10T00:00:00+00:00",
        "is_sld": True,
        "zone": "com",
        "whois": [
            whois_entry(1, "whois.registry.example", registry),
            whois_entry(2, "whois.registrar.example", registrar),
        ],
        "whois_history": [history, {**history, "first_seen": "2022-01-01", "last_seen": "2023-12-31"}],
        # the element shape of dns / dns_list is not known: SOA and TXT entries
        # with mailboxes inside their values are planted so a test can prove only A/AAAA/NS/MX/CNAME pairs are carried
        "dns": dns,
        "dns_list": dns,
        "netoscope": [],
        "createdAt": "2019-06-15T12:00:00+00:00",
        "updatedAt": "2026-01-10T00:00:00+00:00",
        "isSld": True,
    }
    # What the graph answers for a host name it knows below a registered domain (key names and statuses only):
    # HTTP 200, `is_sld` false, `whois` and `whois_history` empty, and an
    # undocumented `sld` naming the registrable domain. An unknown deeper host is a 404 instead.
    graph_subdomain = {
        "id": sha1("graph-subdomain"),
        "name": "www.example.com",
        "created_at": "2025-03-01T00:00:00+00:00",
        "updated_at": "2026-01-10T00:00:00+00:00",
        "is_sld": False,
        "zone": "com",
        "sld": "example.com",
        "whois": [],
        "whois_history": [],
        "dns": [],
        "dns_list": [],
        "netoscope": [],
        "createdAt": "2025-03-01T00:00:00+00:00",
        "updatedAt": "2026-01-10T00:00:00+00:00",
        "isSld": False,
    }
    return {
        "graph_ip_200.json": {**snake, **camel},
        "graph_ip_200_camel_only.json": {
            "id": ip(1),
            "start": ip(0),
            "end": ip(255),
            "provider": "Example ISP",
            **camel,
        },
        # What an unknown or invalid IP answers: HTTP 200, every field present and empty.
        # (the record's own stamps are filled here too: they must not make an IP without WHOIS data "found")
        "graph_ip_200_unknown.json": {
            "id": ip(1),
            "start": "",
            "end": "",
            "provider": "",
            **stamps,
            "whois_history": [],
            "whois_summary": empty_summary,
            **camel_stamps,
            "whoisHistory": [],
            "whoisSummary": empty_summary,
        },
        "graph_domain_200.json": graph_domain,
        "graph_domain_200_subdomain.json": graph_subdomain,
        "graph_domain_404_no_data.json": {"code": 5, "message": "not found", "details": []},
    }


# -- report feeds (Get Report / Attach Report PDF) -------------------------------------------------
#
# Key sets (key names only): apt/threat and hi/threat
# share 50 keys, the two actor feeds 23, malware/malware 33 (its `portalLink` present but empty), hi/analytic
# 13 with the `file` pointer `{name, hash, mime, size, portalLink, fileData, coverData}`
# (`file.name` = "/<id>/file/<hash>", `file.hash` = sha256 of the downloaded bytes, `file.size` 0).
# Every value is invented.

REPORT_COLLECTIONS = (
    "apt/threat",
    "hi/threat",
    "apt/threat_actor",
    "hi/threat_actor",
    "malware/malware",
    "hi/analytic",
)
REPORT_IDS: dict[str, str] = {c: sha1(f"report-{c}") for c in REPORT_COLLECTIONS}
# A PDF body for the download routes: starts with the magic, a few bytes long, pure ASCII. Not a real report.
PDF_BODY = (
    "%PDF-1.4\n% synthetic Group-IB TI report body - not a real document\n1 0 obj\n<< /Type /Catalog "
    ">>\nendobj\n%%EOF\n"
)
NOT_PDF_BODY = "<html><head><title>Sign in</title></head><body>session expired (synthetic)</body></html>"
PDF_SHA256 = hashlib.sha256(PDF_BODY.encode()).hexdigest()
ANALYTIC_FILE_NAME = f"/{REPORT_IDS['hi/analytic']}/file/{PDF_SHA256}"


def threat_report(collection: str) -> dict:
    rid = REPORT_IDS[collection]
    kind = "APT" if collection.startswith("apt/") else "cybercrime"
    return {
        "id": rid,
        "oldId": hexid(f"old-{collection}", 24),
        "reportNumber": "SYN-0001",
        "type": "threat",
        "title": f"Synthetic {kind} campaign report",
        "shortTitle": f"Synthetic {kind} report",
        "description": "Synthetic analyst-authored description of a campaign. Nothing here is real.",
        "shortDescription": "Synthetic short description.",
        "datePublished": day(5),
        "dateFirstSeen": day(1),
        "dateLastSeen": day(4),
        "createdAt": dayz(5),
        "updatedAt": dayz(6),
        "seqUpdate": SEQ16 + 700,
        "seqPublish": SEQ16 + 690,
        "techSeqUpdate": SEQ16 + 701,
        "evaluation": EVAL_AMBER,
        "threatActor": ACTOR,
        "relatedThreatActors": [],
        "malwareList": MALWARE,
        "toolList": [],
        "indicators": [
            {
                "params": {"ipv4": [ip(7)]},
                "dateFirstSeen": day(1),
                "dateLastSeen": day(4),
                "deleted": False,
                "id": sha1(f"ind-{collection}"),
            }
        ],
        "indicatorsIds": [sha1(f"ind-{collection}")],
        "indicatorRelationships": [],
        "indicatorMalwareRelationships": [],
        "indicatorToolRelationships": [],
        "unreliableIndicators": [],
        "unreliableIndicatorsRelations": [],
        "hasIocs": True,
        "countries": ["ZZ"],
        "regions": ["Synthetic Region"],
        "sectors": ["Synthetic sector"],
        "langs": ["en"],
        "labels": [],
        "cveList": ["CVE-2026-0001"],
        "mitreMatrix": {},
        "fraudMatrix": {},
        "expertise": [],
        # The targeting and actor-contact fields that are populated on most live records -
        # threat-intel content that reaches the result by design, synthetic here.
        "contacts": [
            {"type": "jabber", "value": "synth-actor@example.invalid"},
            {"type": "telegram", "value": "@user-7"},
        ],
        "forumsAccounts": [
            {
                "forum": "synthetic-forum.example",
                "nickname": "user-7",
                "url": "https://synthetic-forum.example/u/user-7",
            }
        ],
        "files": [],
        "sourceList": [],
        "sources": [],
        "targetDomain": ["victim.example", "payments.victim.example"],
        "targetedCompany": ["Synthetic Victim Corp"],
        "targetedPartnersAndClients": ["Synthetic Partner Ltd"],
        "isPublished": True,
        "isTailored": False,
        "isAutogen": False,
        "displayOptions": {},
    }


def actor_profile(collection: str) -> dict:
    rid = REPORT_IDS[collection]
    return {
        "id": rid,
        "oldId": hexid(f"old-{collection}", 24),
        "name": "Synthetic Actor",
        "aliases": ["SynthGroup"],
        "country": ["ZZ"],
        "description": "Synthetic actor profile. Nothing here is real.",
        "goals": ["Synthetic goal"],
        "roles": ["synthetic"],
        "isAPT": collection.startswith("apt/"),
        "hasIocs": True,
        "labels": [],
        "langs": ["en"],
        "spokenOnLangs": ["en"],
        "createdAt": dayz(2),
        "updatedAt": dayz(6),
        "seqUpdate": SEQ16 + 710,
        "techSeqUpdate": SEQ16 + 711,
        "files": [],
        "linkedAttackPatterns": [],
        "stat": {},
        "threatLandscapeOptions": {},
        "addedToThreatLandscapeFor": [],
        "displayOptions": {},
    }


def malware_report() -> dict:
    rid = REPORT_IDS["malware/malware"]
    return {
        "id": rid,
        "name": "SynthStealer",
        "aliases": ["SynthLoader"],
        "malwareAliasList": [],
        "category": "Stealer",
        "class": "stealer",
        "description": "Synthetic malware family report. Nothing here is real.",
        "shortDescription": "Synthetic stealer.",
        "geoRegion": ["Synthetic Region"],
        "sourceCountry": "ZZ",
        "platform": ["windows"],
        "langs": ["en"],
        "threatLevel": "high",
        "portalLink": "",  # present but empty on the live record
        "updatedAt": dayz(6),
        "seqUpdate": SEQ16 + 720,
        "sequenceId": SEQ16 + 721,
        "isPublished": True,
        "attachedFile": None,
        "taList": [ACTOR["name"]],
        "threatActorList": [ACTOR],
        "mitreMatrix": {},
        "linkedAttackPatterns": [],
        "linkedMalware": [],
        "deletedIocList": [],
        "fileIocIdList": [],
        "fileIocList": [],
        "networkIocIdList": [],
        "networkIocList": [],
        "signatureIdList": [],
        "signatureSidList": [],
        "yaraIdList": [],
        "yaraIdentifierList": [],
    }


def analytic_report() -> dict:
    rid = REPORT_IDS["hi/analytic"]
    descriptor = {
        "name": ANALYTIC_FILE_NAME,
        "hash": PDF_SHA256,
        "mime": "application/pdf",
        "size": 0,
        "portalLink": f"https://tap.group-ib.com/api/v2/hi/analytic{ANALYTIC_FILE_NAME}",
        "fileData": None,
        "coverData": None,
    }
    return {
        "id": rid,
        "oldId": hexid("old-hi/analytic", 24),
        "companyId": hexid("company", 24),
        "type": "pdf",
        "title": "Synthetic intelligence insights - January 2026",
        "description": "Synthetic report summary. Nothing here is real.",
        "datePublished": day(3),
        "langs": ["en"],
        "displayOptions": {},
        "seqUpdate": SEQ16 + 730,
        "evaluation": {
            "admiraltyCode": "A1",
            "credibility": 100,
            "reliability": 100,
            "severity": "green",
            "tlp": "amber",
            "ttl": None,
        },
        "file": descriptor,
        "cover": {
            **descriptor,
            "name": f"/{rid}/cover/{hexid('cover', 64)}",
            "hash": hexid("cover", 64),
            "mime": "image/png",
        },
    }


def report_fixtures() -> dict[str, Any]:
    out: dict[str, Any] = {
        f"report_{c.replace('/', '_')}.json": (threat_report(c) if c.endswith("/threat") else actor_profile(c))
        for c in ("apt/threat", "hi/threat", "apt/threat_actor", "hi/threat_actor")
    }
    out["report_malware_malware.json"] = malware_report()
    out["report_hi_analytic.json"] = analytic_report()
    # The download routes' bodies, kept as text in one JSON file: a PDF body (magic + a few bytes) and a body
    # that is not a PDF (the Content-Type lies live, so the magic decides).
    out["report_pdf_bodies.json"] = {
        "pdf": PDF_BODY,
        "not_pdf": NOT_PDF_BODY,
        "sha256": PDF_SHA256,
        "analytic_file_name": ANALYTIC_FILE_NAME,
    }
    return out


def scoring_fixtures() -> dict[str, Any]:
    return {
        "scoring_ip_200.json": {
            "items": {ip(1): {"ip": ip(1), "riskScore": 25}, ip(2): {"ip": ip(2), "riskScore": 75}}
        },
        "scoring_domain_200.json": {
            "items": {
                "example.com": {"domain": "example.com", "riskScore": 0},
                "example.net": {"domain": "example.net", "riskScore": 100},
            }
        },
    }


# -- case-shaped collections (TI Collection Connector) ---------------------------------------


def account_group(n: int) -> dict:
    return {
        "id": sha1(f"acc-{n}"),
        "login": email(n),
        "password": f"Synthetic-Pass-{n}!",
        "dateFirstSeen": day(n),
        "dateLastSeen": day(n + 1, 9),
        "dateFirstCompromised": day(n),
        "dateLastCompromised": day(n),
        "port": None,
        "parsedLogin": {"domain": "example.invalid", "ip": None},
        "service": {
            "domain": f"service-{n}.example",
            "ip": None,
            "url": f"https://service-{n}.example/login",
            "host": f"service-{n}.example",
        },
        "events": [
            {
                "id": sha1(f"acc-ev-{n}"),
                "oldId": None,
                "stixGuid": "00000000-0000-4000-8000-00000000010" + str(n),
                "cnc": {"cnc": "", "domain": None, "ipv4": None, "ipv6": None, "url": None},
                "client": {
                    "ipv4": {
                        "ip": ip(10 + n),
                        "asn": "AS64496",
                        "provider": "Example ISP",
                        "city": "Exampleville",
                        "region": "EX",
                        "countryCode": "ZZ",
                        "countryName": "Zedland",
                    },
                    "ipv6": None,
                },
                "source": {"id": f"https://messenger.example/synthetic-{n}", "type": "TG Bot", "idType": "url"},
                "person": None,
                "malware": MALWARE[0],
                "threatActor": ACTOR,
                "dateDetected": day(n),
                "dateCompromised": day(n),
                "additionalData": {
                    "indexed": {
                        "arch": None,
                        "av": "Example AV",
                        "bssid": None,
                        "build": "10.0",
                        "city": None,
                        "country": "ZZ",
                        "domain": "CORP",
                        "guid": f"GUID-{n}",
                        "hwid": f"HWID-{n}",
                        "locale": "en-US",
                        "malware_path": "C:\\Users\\Public\\run.exe",
                        "os_clear": None,
                        "os_raw": "Windows 10",
                        "pcname": f"DESKTOP-SYN{n}",
                        "screen": "1920x1080",
                        "stealer_version": None,
                        "username": None,
                        "utc": "+00:00",
                        "zip": None,
                    },
                    "raw": f"SOFT: Example Browser URL: https://service-{n}.example/login USER: {email(n)} PASS: "
                    f"Synthetic-Pass-{n}!",
                },
            }
        ],
        "eventCount": 1,
        "evaluation": EVAL_RED if n % 2 else EVAL_GREEN,
        "displayOptions": {"isFavourite": False, "isHidden": False},
        "malware": [],
        "threatActor": [],
        "source": [],
        "sourceType": [],
        "sourceId": [],
        "portalLink": f"https://tap.group-ib.com/cd/accounts?id={sha1(f'acc-{n}')}",
        "seqUpdate": SEQ19 + n * 100,
    }


def bank_card_group(n: int) -> dict:
    pan = f"4000{n:04d}00000{n:03d}"  # 16 digits, synthetic
    return {
        "id": sha1(f"card-{n}"),
        "seqUpdate": SEQ19 + 500 + n,
        "cardInfo": {
            "number": pan,
            "bin": [pan[:6], pan[:7], pan[:8], pan[:9], pan[:10]],
            "issuer": {"issuer": "Example Bank", "countryCode": "ZZ"},
            "system": "VISA",
            "type": "CREDIT",
            "category": "CREDIT",
        },
        "eventCount": 1,
        "events": [
            {
                "id": sha1(f"card-ev-{n}"),
                "cardInfo": {
                    "number": None,
                    "cvv": "123",
                    "pin": None,
                    "dump": None,
                    "validThru": "12/27",
                    "validThruDate": "2027-12-01",
                },
                "track": [],
                "owner": {
                    "address": None,
                    "birthday": "1990-01-01",
                    "countryCode": "ZZ",
                    "email": None,
                    "name": "Synthetic Holder",
                    "passport": "P0000000",
                    "phone": None,
                    "region": None,
                    "state": None,
                    "taxNumber": None,
                    "zip": None,
                }
                if n % 2
                else None,
                "cnc": {"cnc": "", "domain": None, "ipv4": None, "ipv6": None, "url": None},
                "malware": {"name": "Phishing", "id": sha1("ml-3"), "stixGuid": None},
                "threatActor": None,
                "client": None,
                "price": None,
                "source": {"id": f"https://messenger.example/synthetic-cards-{n}", "type": "Telegram", "idType": "url"},
                "isDump": False,
                "isExpired": False,
                "dateCompromised": day(n),
                "dateDetected": day(n + 1),
                "externalId": None,
                "oldId": None,
            }
        ],
        "dateFirstSeen": day(n),
        "dateLastSeen": day(n + 1),
        "dateFirstCompromised": day(n),
        "dateLastCompromised": day(n, 18),
        "evaluation": EVAL_RED,
        "isMasked": False,
        "silentInsert": False,
        "malware": [],
        "threatActor": [],
        "source": [],
        "sourceId": [],
        "sourceType": [],
        "stixGuid": "00000000-0000-4000-8000-00000000020" + str(n),
        "baseName": None,
        "serviceCode": None,
        "displayOptions": {"isFavourite": False},
    }


def _masked_card_cnc_ipv4(n: int) -> dict:
    """The shop's address object: `ip` is set on some records only - set on two of three
    synthetic records (TEST-NET-1), null on the third; the live key set carries `countryName` too."""
    ip = None if n % 3 == 0 else f"192.0.2.{10 + n}"
    return {
        "ip": ip,
        "asn": None,
        "provider": None,
        "countryCode": None,
        "countryName": None,
        "city": None,
        "region": None,
    }


def masked_card(n: int) -> dict:
    return {
        "id": sha1(f"mcard-{n}"),
        "seqUpdate": SEQ16 + 600 + n,
        "baseName": f"synthetic-dump-{n}",
        "cardInfo": {
            "number": "400000XXXXXXXXXX",
            "bin": ["400000"],
            "cvv": None,
            "pin": None,
            "dump": None,
            "issuer": {"issuer": "Example Bank", "countryCode": "ZZ", "countryName": "Zedland"},
            "system": "VISA",
            "category": "CREDIT",
            "type": "CREDIT",
            "validThru": "11/28",
            "validThruDate": "2028-11-01",
        },
        "cnc": {
            "cnc": "synthetic-shop.onion",
            "domain": "synthetic-shop.onion",
            "ipv4": _masked_card_cnc_ipv4(n),
            "ipv6": None,
            "url": "http://synthetic-shop.onion",
        },
        "sourceLink": "http://synthetic-shop.onion",
        "sourceType": "Card shop",
        "dateCompromised": day(n),
        "dateDetected": day(n + 2),
        "owner": {
            "name": "Synthetic Holder",
            "zip": "00***",
            "countryCode": "ZZ",
            "state": "EX",
            "address": None,
            "birthday": None,
            "city": None,
            "email": None,
            "passport": None,
            "phone": None,
            "taxNumber": None,
        },
        "malware": {"name": "SyntheticShop", "id": sha1("ml-4"), "stixGuid": None},
        "threatActor": {**ACTOR, "country": "ZZ"},
        "price": {"currency": "USD", "value": 12.5},
        "isDump": False,
        "isExpired": False,
        "isMasked": False,
        "track": None,
        "client": None,
        "evaluation": {**EVAL_RED, "reliability": 90},
        "displayOptions": {"isFavourite": False},
    }


def access(n: int) -> dict:
    return {
        "id": sha1(f"access-{n}"),
        "type": "Logs",
        "accessType": None,
        "cms": None,
        "dateCompromised": day(n),
        "dateDetected": day(n + 1),
        "description": None,
        "industries": [],
        "price": {"currency": "USD", "value": 10},
        "seqUpdate": SEQ19 + 700 + n,
        "techSeqUpdate": None,
        "sourceDbId": f"src-{n}",
        "sourceLink": None,
        "malware": {"name": "synthstealer", "id": sha1("ml-5")},
        "cnc": {
            "cnc": "synthetic-market.example",
            "domain": "synthetic-market.example",
            "url": "https://synthetic-market.example:443",
            "port": 443,
            "proto": "https",
            "ipv6": None,
            "ipv4": {
                "ip": ip(200),
                "asn": "AS64496",
                "provider": "Example CDN",
                "region": None,
                "countryCode": "ZZ",
                "city": None,
            },
        },
        "target": {
            "host": f"host-{n}.corp.example",
            "domain": "corp.example",
            "ipv4": None,
            "ipv6": None,
            "provider": None,
            "device": {
                "os": "Windows 11",
                "browser": "Example Browser",
                "userAgent": None,
                "systemName": None,
                "description": None,
            },
            "geo": {"country": None, "region": None, "state": None, "city": None, "zip": None},
        },
        "sourceInfo": {"name": "synthetic-market", "externalId": f"ext-{n}", "seller": "synthetic-seller"},
        "rawData": '<ul id="dirList"><li>Cookies</li><li>Autofill</li><li>Browsers/Example/passwords.txt</li></ul>',
        "rawDataHighlighted": '<ul id="dirList"><li><b>Cookies</b></li></ul>',
        "evaluation": {**EVAL_RED, "ttl": 30},
        "displayOptions": {"isFavourite": False, "isHidden": False, "isIgnore": False},
    }


def breacheddb(n: int) -> dict:
    return {
        "id": [md5(f"breach-{n}")],
        "leakName": "Synthetic Collection #1",
        "description": "A synthetic combolist.",
        "leakPublished": "2025-06-01T00:00:00+00:00",
        "authors": ["synthetic-publisher"],
        "email": [email(100 + n)] + ([email(200 + n)] if n % 2 else []),
        "password": [f"Synthetic-Pass-{n}"] if n % 2 else None,
        "addInfo": {
            "emailDomain": ["example.invalid"],
            "updateTimestampLong": 1735689600000,
            "phone": "+1-555-0100",
            "dob": "1990-01-01",
        },
        "downloadLinkList": ["https://synthetic.invalid/dump-1", "https://synthetic.invalid/dump-2"],
        "reaperMessageId": md5(f"reaper-{n}"),
        "evaluation": {
            "admiraltyCode": "C3",
            "credibility": 60,
            "reliability": 60,
            "severity": "green",
            "tlp": "amber",
        },
        "uploadTime": day(n),
        "updateTime": day(n + 1),
    }


def spd(n: int) -> dict:
    kinds = [
        ("Cryptocurrency Wallet", "0xSYNTHETIC000000000000000000000000000" + f"{n:03d}", None),
        (
            "Bank Card",
            f"5100{n:04d}0000{n:04d}",
            {
                "bin": "510000",
                "number": f"5100{n:04d}0000{n:04d}",
                "system": "MASTERCARD",
                "type": "DEBIT",
                "issuer": {"countryCode": "ZZ", "name": "Example Bank"},
            },
        ),
        ("IBAN", f"ZZ00SYNT0000000000{n:02d}", None),
    ]
    kind, value, card = kinds[n % 3]
    return {
        "id": sha1(f"spd-{n}"),
        "type": kind,
        "serviceType": "ExampleWallet",
        "services": ["ExampleWallet"],
        "value": {
            "value": value,
            "email": None,
            "bankCard": card,
            "iban": {
                "account": value,
                "bankCode": "SYNT",
                "bankName": "Example Bank",
                "bic": "SYNTZZ00",
                "countryCode": "ZZ",
            }
            if kind == "IBAN"
            else None,
        },
        "ownerName": "Synthetic Beneficiary" if n % 2 else None,
        "ownerNames": ["Synthetic Beneficiary"] if n % 2 else [],
        "country": ["ZZ"],
        "illegalScore": 100,
        "tags": ["Casino", "E-Wallet"],
        "sources": [{"name": "synthetic-casino.example", "type": "Gambling website"}],
        "events": [
            {
                "compromisedAt": day(n),
                "detectedAt": day(n + 1),
                "source": {"name": "synthetic-casino.example", "type": "Gambling website"},
                "tags": ["Casino"],
                "illegalScore": 100,
                "ownerName": "Synthetic Beneficiary" if n % 2 else None,
                "service": "ExampleWallet",
                "malware": [],
                "threatActor": [],
            }
        ],
        "malware": [],
        "threatActor": [],
        "evaluation": {**EVAL_RED, "tlp": "amber", "ttl": 30},
        "createdAt": day(n),
        "firstSeenAt": day(n),
        "lastSeenAt": day(n + 1),
        "displayOptions": {"isFavourite": False},
        "seqUpdate": SEQ13 + 800 + n,
    }


def messenger(n: int) -> dict:
    return {
        "id": sha1(f"tg-{n}"),
        "seqUpdate": SEQ16 + 900 + n,
        "messageId": str(1000 + n),
        "messageTs": dayz(n, 12),
        "lastEditTs": None,
        "name": f"synthetic_channel_{n}",
        "message": f"Synthetic post {n}: fresh logs, DM for price. example-{n}@example.invalid:Pass{n}",
        "translatedMessage": "",
        "author": {
            "id": f"{900000000 + n}",
            "userName": f"synth_user_{n}",
            "firstName": "Syn",
            "lastName": "Thetic",
            "avatar": "",
            "type": "user",
        },
        "chatStat": {
            "id": f"{-100000000000 - n}",
            "name": f"synthetic_channel_{n}",
            "title": f"Synthetic Channel {n}",
            "about": "Synthetic test channel",
            "type": "channel",
            "avatar": "",
            "messageNum": 1234,
            "userNum": 567,
            "firstMessageDate": dayz(1),
            "lastMessageDate": dayz(n, 12),
        },
        "media": {"name": "", "type": "", "size": 0},
        "edits": [],
        "repliedMessage": None,
        "isReply": False,
        "deleted": "",
        "highlight": None,
        "selected": False,
    }


def discord(n: int) -> dict:
    return {
        "id": f"{1100000000000000000 + n}",
        "text": f"Synthetic Discord message {n} with a combo example-{n}@example.invalid:Pass{n}",
        "translation": "",
        "ts": dayz(n, 13),
        "repliedMessage": None,
        "highlight": None,
        "edits": None,
        "deleted": "",
        "media": None,
        "rules": [1, -2, 3],
        "channel": {
            "id": f"{1200000000000000000 + n}",
            "name": f"synthetic-channel-{n}",
            "server": "Synthetic Server",
            "serverId": None,
            "avatar": md5(f"avatar-{n}"),
            "description": None,
            "stat": {
                "id": f"{1200000000000000000 + n}",
                "name": f"synthetic-channel-{n}",
                "firstMessageDate": dayz(1),
                "lastMessageDate": dayz(n, 13),
                "messageNum": "100",
                "userNum": "50",
            },
            "parsedCounters": None,
            "displayOptions": {"favouriteForCompanies": None, "hideForCompanies": None},
        },
        "author": {
            "id": f"{1300000000000000000 + n}",
            "name": f"synth_user_{n}",
            "discriminator": "0001",
            "avatar": md5(f"av-{n}"),
        },
        "seqUpdate": SEQ16 + 1000 + n,
    }


FORUM_BASES = (
    "http://synthetic-forum.example/forum/",
    "https://synthetic-forum.example/",
    "https://synthetic-forum.example",
)


def forums(n: int) -> dict:
    return {
        "id": md5(f"forum-{n}"),
        "message": f"Synthetic forum post {n}: selling access to corp.example",
        "clear_message": f"Synthetic forum post {n}: selling access to corp.example",
        "message_hash": md5(f"forum-body-{n}"),
        "message_len": 48,
        "lang": ["English"],
        "message_lang": None,
        "topic": f"Synthetic thread {n}",
        "topicHash": md5(f"topic-{n}"),
        "topic_info": None,
        "thread_id": str(5000 + n),
        "first_post": n == 1,
        "last_post": "",
        "forum": "synthetic-forum.example",
        "forum_path_tree": ["Marketplace", "Access"],
        # The feed's shape: `domain` is the base address the post was collected from, `url` the rest.
        "domain": FORUM_BASES[n % len(FORUM_BASES)],
        "url": f"threads/{5000 + n}" if n % 2 else f"index.php?topic={5000 + n}",
        "nickname": f"synth_actor_{n}",
        "nicknameUrl": "",
        "categories": ["Sale", "Access", "Example Tenant"],
        "datetime": dayz(n, 14),
        "uploadTime": dayz(n + 1),
        "updateDatetimeAlert": dayz(n + 1),
        "isFavorite": False,
        "isHidden": False,
        "ocr_analyser": None,
        "evaluation": None,
        "seqUpdate": SEQ16 + 1100 + n,
    }


def public_leak(n: int) -> dict:
    return {
        "id": sha1(f"leak-{n}"),
        "hash": sha1(f"leak-body-{n}"),
        "seqUpdate": SEQ16 + 1200 + n,
        "created": day(n),
        "updated": day(n + 1),
        "language": "text",
        "size": 4096,
        "type": "paste",
        "data": f"Synthetic leaked file {n}\nuser-{n}@example.invalid:Pass{n}\napi_key=SYNTHETIC-KEY-{n}\n" * 20,
        "displayOptions": {"isFavourite": False, "isHidden": False},
        "evaluation": {**EVAL_AMBER, "severity": ["green", "orange"][n % 2]},
        "bind": [{"id": sha1(f"bind-{n}"), "type": "domain", "key": "example.invalid", "ruleValue": "example.invalid"}],
        "linkList": [
            {
                "link": f"https://paste.example/{sha1(f'paste-{n}')[:8]}",
                "source": "paste.example",
                "title": f"Synthetic paste {n}",
                "author": "synthetic-author",
                "hash": sha1(f"link-{n}"),
                "size": 4096,
                "dateDetected": day(n),
                "datePublished": day(n),
                "dateExpired": "",
                "sequenceUpdate": SEQ16 + 1200 + n,
                "type": "paste",
            }
        ],
        "matches": {
            "commonKeywords": {"password": [f"Pass{n}"], "api_key": [f"SYNTHETIC-KEY-{n}"]},
            "email": {"email": [email(n)]},
        },
        # The server cuts `data` at 64 KB and flags it; 15 keys in all.
        "dataTruncated": False,
    }


def git_repository(n: int) -> dict:
    file_eval = {
        "admiraltyCode": "A6",
        "credibility": 30,
        "reliability": 100,
        "severity": "orange",
        "tlp": "amber",
        "ttl": 30,
    }
    return {
        "id": sha1(f"git-{n}"),
        "name": f"https://github.example/synthetic-org/repo-{n}",
        "source": "GitHub",
        "dateCreated": "2025-01-01",
        "dateDetected": f"2026-01-{n:02d}",
        "dateUpdated": f"2026-01-{n + 1:02d}",
        "seqUpdate": SEQ16 + 1300 + n,
        "evaluation": {**EVAL_AMBER, "severity": ["green", "orange", "red"][n % 3]},
        "dataFound": {"password": 2, "api_key": 1},
        "matchesType": ["keyword", "domain"],
        "rules": {"CMP1": "CMP1"},
        "relations": {"CMP1": "CMP1"},
        "numberOf": {"contributors": 1, "files": 1},
        "contributors": [
            {"authorEmail": email(300 + n), "authorEmailDomain": "example.invalid", "authorName": "Synthetic Committer"}
        ],
        "files": [
            {
                "id": sha1(f"git-file-{n}"),
                "fileId": sha1(f"blob-{n}"),
                "name": "config/settings.py",
                "url": f"https://github.example/synthetic-org/repo-{n}/blob/main/config/settings.py",
                "source": "GitHub",
                "dateCreated": "2025-01-01",
                "dateDetected": f"2026-01-{n:02d}",
                "dateUpdated": f"2026-01-{n:02d}",
                "seqUpdate": SEQ16 + 1300 + n,
                "evaluation": file_eval,
                "rules": {"CMP1": "CMP1"},
                "matchesType": ["keyword"],
                "matchesTypeCount": {"keyword": 3},
                "dataFound": ["password", "api_key"],
                "foundValues": [f"SYNTHETIC-KEY-{n}", f"Pass{n}"],
                "content": None,
                "fullDataFileId": None,
                "revisions": [
                    {
                        "hash": sha1(f"rev-{n}"),
                        "fileId": sha1(f"blob-{n}"),
                        "fileDiffId": None,
                        "data": {
                            "commonKeywords": {
                                "api_key": [f"SYNTHETIC-KEY-{n}"],
                                "password": [f"Pass{n}"],
                                "bearer": None,
                            }
                        },
                        "bind": [
                            {
                                "bindBy": "CMP",
                                "data": f"SYNTHETIC-KEY-{n}",
                                "type": "keyword",
                                "companyId": 1,
                                "ruleId": 1,
                            }
                        ],
                        "info": {
                            "authorEmail": email(300 + n),
                            "authorName": "Synthetic Committer",
                            "timestamp": 1735689600,
                        },
                    }
                ],
                "deleted": 0,
                "useful": 1,
            }
        ],
        "companyId": [1],
        "foundValues": [],
        "company": None,
        "favouriteForCompanies": [],
        "hideForCompanies": [],
        "isFavourite": False,
        "isHidden": False,
    }


# collection -> (builder, cursor, envelope key order, item count)
CASE_FEEDS: dict[str, tuple] = {
    "compromised/account_group": (account_group, SEQ19, "count,seqUpdate,items", 3),
    "compromised/bank_card_group": (bank_card_group, SEQ19 + 500, "count,items,seqUpdate,settings", 3),
    "compromised/masked_card": (masked_card, SEQ16 + 600, "count,items,seqUpdate,settings", 3),
    "compromised/access": (access, SEQ19 + 700, "count,seqUpdate,items", 3),
    "compromised/breacheddb": (breacheddb, SEQ16 + 750, "count,items,seqUpdate", 3),
    "compromised/spd": (spd, SEQ13 + 800, "count,seqUpdate,items", 3),
    "compromised/messenger": (messenger, SEQ16 + 900, "count,items,seqUpdate,settings", 3),
    "compromised/discord": (discord, SEQ16 + 1000, "items,count,settings,seqUpdate", 2),
    "darkweb/forums": (forums, SEQ16 + 1100, "count,items,seqUpdate", 3),
    "osi/public_leak": (public_leak, SEQ16 + 1200, "count,seqUpdate,items", 2),
    "osi/git_repository": (git_repository, SEQ16 + 1300, "settings,items,count,seqUpdate", 3),
}


def case_feed_fixtures() -> dict[str, Any]:
    out: dict[str, Any] = {}
    for collection, (builder, cursor, order, n_items) in CASE_FEEDS.items():
        slug = collection.replace("/", "_")
        items = [builder(n) for n in range(1, n_items + 1)]
        # compromised/breacheddb items carry no seqUpdate; the envelope cursor is synthetic.
        seq = items[-1].get("seqUpdate", cursor + n_items)
        values = {
            "count": n_items,
            "items": items,
            "seqUpdate": seq,
            "settings": {"search": {"tags": [], "sorts": ["seqUpdate"]}},
        }
        out[f"sequence_list_{slug}.json"] = seq_list(collection, cursor)
        out[f"updated_{slug}_page.json"] = {key: values[key] for key in order.split(",")}
    return out


# -- IMC: incidents, matches, resolved records ------------------------------------
#
# Shapes (key names and types only): an incident is an 11-key object, a page
# `{incidents[], nextSyncToken}` (a 42-character base64url token on a non-empty page, the sent token echoed on an
# empty delta, "" on a first pull that matches nothing), a match page `{matches[{matchInfo{idInIncident,
# collectionItemId, status, matchedAt}}], nextPageToken?}` (the key is absent on the terminal page). Personal data is
# planted where live records carry it - the rule author's e-mail, an e-mail in the breachedDb rule query and in
# the AI summary - so the masking tests prove the drop. Ids are UUIDs derived from labels, tokens are derived from
# labels: never a real identifier, never a real token.

IMC_COLLECTIONS = (
    "vulnerability",
    "compromisedAccount",
    "compromisedCard",
    "compromisedMaskedCard",
    "compromisedShop",
    "darkWeb",
    "breachedDb",
    "suspiciousPayment",
    "publicLeak",
    "threat",
    "gitLeak",
)
IMC_RULE_AUTHOR_EMAIL = email(50)
IMC_RULE_QUERY_EMAIL = email(60)
IMC_SUMMARY_EMAIL = email(61)
IMC_ASSIGNEE_EMAIL = email(62)


def uuid_of(label: str) -> str:
    """A canonical version-4 UUID derived from ``label`` (the API's incident and rule ids are UUIDs)."""
    import uuid

    return str(uuid.UUID(bytes=hashlib.sha256(f"synthetic:uuid:{label}".encode()).digest()[:16], version=4))


def token_of(label: str) -> str:
    """A 42-character unpadded base64url string derived from ``label`` - the length of a live syncToken, no real
    content."""
    import base64

    return (
        base64
        .urlsafe_b64encode(hashlib.sha256(f"synthetic:token:{label}".encode()).digest()[:31])
        .decode("ascii")
        .rstrip("=")
    )


IMC_INCIDENT_IDS = {n: uuid_of(f"incident-{n}") for n in range(1, 4)}
IMC_RULE_IDS = {n: uuid_of(f"rule-{n}") for n in range(1, 4)}
IMC_PAGE_TOKEN = token_of("page-1")
IMC_MATCH_PAGE_TOKEN = token_of("matches-vulnerability-1")
# The TI records the match pointers resolve to - the existing case-feed builders' ids, so the resolution tests
# reuse `account_group(n)`, `forums(n)`, `vulnerability(n, cve)` and `threat_report("hi/threat")`.
IMC_POINTERS: dict[str, list[str]] = {
    "compromisedAccount": [sha1("acc-1"), sha1("acc-2")],
    "vulnerability": [f"CVE-2026-000{n}" for n in range(1, 6)],
    "darkWeb": [md5("forum-1")],
    "threat": [REPORT_IDS["hi/threat"]],
    "breachedDb": [md5("breach-1")],
}
# The incidents' per-collection counts (one incident fires on two collections).
IMC_COUNTS = {1: {"compromisedAccount": 2, "breachedDb": 1}, 2: {"vulnerability": 5}, 3: {"darkWeb": 1, "threat": 1}}


def imc_user(n: int, address: str) -> dict:
    return {"id": str(100000 + n), "email": address}


def imc_rule(n: int, *, priority: int, scoring: int, collections: dict[str, int], assignee: dict | None) -> dict:
    return {
        "id": IMC_RULE_IDS[n],
        "name": f"Synthetic rule {n}",
        "description": f"Synthetic rule {n} description.",
        "priority": priority,
        "scoring": scoring,
        "tags": ["synthetic", f"rule-{n}"],
        "createdAt": dayz(1),
        "updatedAt": dayz(2),
        "author": imc_user(50, IMC_RULE_AUTHOR_EMAIL),
        "assignee": assignee,
    }


def imc_collection_rules(collections: dict[str, int]) -> dict:
    rules: dict[str, Any] = {key: None for key in IMC_COLLECTIONS}
    for key in collections:
        query = f"email:{IMC_RULE_QUERY_EMAIL}" if key == "breachedDb" else f"synthetic {key} query for Example Tenant"
        rules[key] = {"query": query}
    return rules


def imc_incident(
    n: int,
    *,
    status: str = "INCIDENT_STATUS_TO_DO",
    priority: int = 1,
    scoring: int = 100,
    ai_summary: bool = True,
    assignee: bool = False,
    is_current: bool = True,
) -> dict:
    counts = IMC_COUNTS[n]
    by_collection = {key: counts.get(key, 0) for key in IMC_COLLECTIONS}
    assignee_block = imc_user(62, IMC_ASSIGNEE_EMAIL) if assignee else None
    return {
        "id": IMC_INCIDENT_IDS[n],
        "status": status,
        "number": n,
        "windowStart": dayz(10 + n, 0),
        "windowEnd": dayz(10 + n, 12),
        "matchCounts": {"total": sum(counts.values()), "byCollection": by_collection},
        "incidentRuleRevision": {
            "id": uuid_of(f"revision-{n}"),
            "incidentRuleId": IMC_RULE_IDS[n],
            "versionNumber": 2,
            "isCurrent": is_current,
            "createdAt": dayz(1),
            "collectionRules": imc_collection_rules(counts),
            "incidentRule": imc_rule(
                n, priority=priority, scoring=scoring, collections=counts, assignee=assignee_block
            ),
        },
        "assignee": assignee_block,
        "aiSummary": {
            "title": f"Synthetic summary {n}: credentials of {IMC_SUMMARY_EMAIL} exposed",
            "description": f"Synthetic AI summary {n}. The login {IMC_SUMMARY_EMAIL} of Example Tenant appeared in a "
            f"stealer log. Nothing here is real.",
            "level": "LEVEL_HIGH",
        }
        if ai_summary
        else None,
        # updatedAt a few seconds after createdAt, distinct per incident (the sync axis; the live feed re-stamps in
        # bulk)
        "createdAt": dayz(10 + n, 13),
        "updatedAt": f"2026-01-{10 + n:02d}T13:00:{10 * n:02d}Z",
    }


def imc_page(incidents: list[dict], next_sync_token: str) -> dict:
    return {"incidents": incidents, "nextSyncToken": next_sync_token}


def imc_match(collection: str, pointer: str, n: int) -> dict:
    import base64

    id_in_incident = (
        base64
        .urlsafe_b64encode(json.dumps({"timestamp": 1767000000 + n, "seq_no": n}).encode())
        .decode("ascii")
        .rstrip("=")
    )
    return {
        "matchInfo": {
            "idInIncident": id_in_incident,
            "collectionItemId": pointer,
            "status": "RULE_MATCH_STATUS_NEW",
            "matchedAt": dayz(10, 6 + n),
        }
    }


def imc_matches_page(collection: str, pointers: list[str], next_page_token: str | None = None, offset: int = 0) -> dict:
    body: dict[str, Any] = {
        "matches": [imc_match(collection, pointer, offset + i) for i, pointer in enumerate(pointers)]
    }
    if next_page_token is not None:  # the terminal page has no key at all - not null, not ""
        body["nextPageToken"] = next_page_token
    return body


def breached(n: int) -> dict:
    """The thin eight-key record ``compromised/breached/<id>`` answers (a reconstructed shape: `id` is a list, `email`,
    `password` and `addInfo` lists). `password[]` and `addInfo[]` are planted: a
    benign fixture would hide an unmasked PII blob."""
    return {
        "id": [md5(f"breach-{n}")],
        "email": [email(100 + n)],
        "password": [f"Synthetic-Pass-B{n}!"],
        "addInfo": [f"Synthetic PII blob B{n}: phone +1-555-0100, dob 1990-01-01"],
        "evaluation": None,
        "leakName": "Synthetic Collection #1",
        "updateTime": day(n + 1),
        "uploadTime": day(n),
    }


def imc_fixtures() -> dict[str, Any]:
    incidents = [
        imc_incident(1),
        imc_incident(
            2,
            status="INCIDENT_STATUS_RESOLVED",
            priority=5,
            scoring=60,
            ai_summary=False,
            assignee=True,
            is_current=False,
        ),
        imc_incident(3, status="INCIDENT_STATUS_PROCESSING", priority=2, scoring=90),
    ]
    return {
        "imc_incidents_page.json": imc_page(incidents, IMC_PAGE_TOKEN),
        "imc_incidents_empty_delta.json": imc_page([], IMC_PAGE_TOKEN),
        "imc_incidents_nothing_matches.json": imc_page([], ""),
        "imc_incident_by_id.json": incidents[0],
        "imc_matches_compromisedAccount_page1.json": imc_matches_page(
            "compromisedAccount", IMC_POINTERS["compromisedAccount"]
        ),
        "imc_matches_vulnerability_page1.json": imc_matches_page(
            "vulnerability", IMC_POINTERS["vulnerability"][:3], IMC_MATCH_PAGE_TOKEN
        ),
        "imc_matches_vulnerability_last_page.json": imc_matches_page(
            "vulnerability", IMC_POINTERS["vulnerability"][3:], offset=3
        ),
        "imc_matches_breachedDb_page1.json": imc_matches_page("breachedDb", IMC_POINTERS["breachedDb"]),
        "imc_matches_darkWeb_page1.json": imc_matches_page("darkWeb", IMC_POINTERS["darkWeb"]),
        "imc_matches_threat_page1.json": imc_matches_page("threat", IMC_POINTERS["threat"]),
        "imc_matches_empty.json": {"matches": []},
        "imc_error_bad_sync_token_400.json": {
            "code": 3,
            "message": "decode sync token: keyset: invalid token: length 12, want 31",
            "details": [],
        },
        "imc_error_not_found_404.json": {"code": 5, "message": "not found", "details": []},
        "resolved_compromised_breached.json": breached(1),
    }


# -- assembly --------------------------------------------------------------------------------


# -- Search TI target feeds ---------------------------------------------------------------
#
# One page per collection Search TI asks directly, keyed by the entity kind whose lookup value the records carry
# (LOOKUP_IP / LOOKUP_DOMAIN / the sha256 of LOOKUP_HASHES). Field names follow the API reference of each feed
# (malware-c2, susp-tor, susp-scanner, susp-open-proxy, susp-socks-proxy, susp-vpn, susp-ddos, susp-deface,
# susp-phishing, malware-config, malware-phishing-kit, ta-hi-reports, ta-apt-reports, ta-open-threats); only the
# keys the action reads or that carry the value are present. Every value is invented.


def _suspicious_ip(feed: str, address: str, n: int, **extra) -> dict:
    return {
        "id": address,
        "seqUpdate": SEQ16 + 800 + n,
        "ipv4": {"ip": address, "countryCode": "ZZ", "asn": None},
        "dateFirstSeen": day(1),
        "dateLastSeen": day(3 + n),
        "dateDetected": day(1),
        "source": f"synthetic-{feed}",
        "evaluation": EVAL_GREEN,
        "portalLink": None,
        **extra,
    }


def _target_report(collection: str, n: int, indicator: dict, *, apt: bool) -> dict:
    report = threat_report(collection)
    report.update({
        "id": sha1(f"search-report-{collection}-{n}"),
        "oldId": None,
        "shortTitle": "",
        "title": f"Synthetic {'APT' if apt else 'cybercrime'} campaign {n}",
        "seqUpdate": SEQ16 + 820 + n,
        "threatActor": {
            **ACTOR,
            "name": f"Synthetic Actor {n}",
            "id": sha1(f"search-actor-{collection}-{n}"),
            "isAPT": apt,
        },
        "indicators": [
            {
                "params": indicator,
                "dateFirstSeen": day(1),
                "dateLastSeen": day(4),
                "deleted": False,
                "id": sha1(f"search-ind-{collection}-{n}"),
            }
        ],
        "indicatorsIds": [sha1(f"search-ind-{collection}-{n}")],
    })
    return report


def search_target_fixtures() -> dict[str, Any]:
    address, name, digest = LOOKUP_IP, LOOKUP_DOMAIN, LOOKUP_HASHES["sha256"]
    ioc_for_ip = []
    for n in range(1, 4):  # one ioc/primary record per URL hosted on the address, as the feed has it
        record = ioc_network(1, SEQ16 + 840 + n, ip_score=95)
        record.update({
            "id": sha1(f"search-ioc-ip-{n}"),
            "ip": [{"ip": address, "riskScore": 95}],
            "url": [{"url": f"http://{domain(20 + n)}/bin-{n}", "riskScore": 95}],
            "malwareList": [{"name": "SynthLoader", "id": sha1("ml-1"), "aliases": []}],
            "dateFirstSeen": dayz(n),
            "dateLastSeen": dayz(10 + n, 22),
            "source": "Synthetic Intel",
        })
        ioc_for_ip.append(record)
    by_ip = {
        "ioc/primary": page(ioc_for_ip, count=3),
        "malware/cnc": page(
            [
                {
                    "id": sha1("search-cnc-1"),
                    "seqUpdate": SEQ16 + 801,
                    "cnc": f"http://{domain(8)}/gate",
                    "url": f"http://{domain(8)}/gate",
                    "domain": domain(8),
                    "ipv4": [{"ip": address, "countryCode": "ZZ"}],
                    "ipv6": [],
                    "malwareList": MALWARE,
                    "threatActor": None,
                    "platform": None,
                    "dateDetected": day(1),
                    "dateFirstSeen": day(1),
                    "dateLastSeen": day(6),
                }
            ],
            count=1,
        ),
        "hi/threat": page(
            [_target_report("hi/threat", n, {"ipv4": [address]}, apt=False) for n in range(1, 5)], count=4
        ),
        "apt/threat": page([_target_report("apt/threat", 1, {"ipv4": [address]}, apt=True)], count=1),
        "suspicious_ip/scanner": page(
            [_suspicious_ip("scanner", address, 1, categories=["Brute-Force", "port-scan"], sources=[])], count=1
        ),
        "suspicious_ip/tor_node": page([_suspicious_ip("tor_node", address, 2, nodes=[])], count=1),
        "suspicious_ip/open_proxy": page(
            [_suspicious_ip("open_proxy", address, 3, port=8080, type="http", sources=["synthetic-list"])], count=1
        ),
        "suspicious_ip/socks_proxy": page([_suspicious_ip("socks_proxy", address, 4)], count=1),
        "suspicious_ip/vpn": page(
            [_suspicious_ip("vpn", address, 5, names=["SynthVPN"], types=["commercial"])], count=1
        ),
        "hi/open_threats": page(
            [
                {
                    "id": sha1("search-open-1"),
                    "seqUpdate": SEQ16 + 806,
                    "title": "Synthetic open-source post",
                    "datePublished": day(2),
                    "indicators": [{"params": {"ipv4": [address]}, "id": sha1("search-open-ind-1")}],
                    "sourceUrl": "https://blog.example/post-1",
                }
            ],
            count=1,
        ),
        "attacks/deface": page(
            [
                {
                    "id": sha1("search-deface-ip-1"),
                    "seqUpdate": SEQ16 + 807,
                    "date": day(5),
                    "url": "http://defaced.example/",
                    "targetDomain": "defaced.example",
                    "targetIp": {"ip": address, "countryCode": "ZZ", "provider": "Synthetic Hosting"},
                    "threatActor": {"name": "synth-defacer", "id": sha1("defacer-1")},
                }
            ],
            count=1,
        ),
        "attacks/ddos": page(
            [
                {
                    "id": sha1("search-ddos-1"),
                    "seqUpdate": SEQ16 + 808,
                    "dateBegin": day(4),
                    "dateEnd": day(4, 11),
                    "dateReg": day(4),
                    "duration": 3600,
                    "protocol": "udp",
                    "type": "synthetic-flood",
                    "target": {"ipv4": {"ip": address, "countryCode": "ZZ"}, "port": 53, "domain": None},
                    "threatActor": None,
                    "malware": None,
                    "cnc": None,
                }
            ],
            count=1,
        ),
    }
    by_domain = {
        "attacks/phishing_group": page(
            [
                {
                    "id": sha1("search-phish-1"),
                    "seqUpdate": SEQ16 + 811,
                    "domain": name,
                    "brand": "Synthetic Brand",
                    "objective": "Login harvest",
                    "status": "active",
                    "date": {
                        "added": day(2),
                        "detected": day(2),
                        "updated": day(3),
                        "blocked": None,
                        "blockedIndexed": None,
                    },
                    "phishing": [{"url": f"http://{name}/login", "status": "active"}],
                    "ip": [{"ip": ip(9), "countryCode": "ZZ"}],
                    "countPhishing": 1,
                }
            ],
            count=1,
        ),
        "attacks/deface": page(
            [
                {
                    "id": sha1("search-deface-1"),
                    "seqUpdate": SEQ16 + 812,
                    "date": day(5),
                    "url": f"http://{name}/",
                    "targetDomain": name,
                    "targetIp": {"ip": ip(9), "countryCode": "ZZ", "provider": "Synthetic Hosting"},
                    "threatActor": {"name": "synth-defacer", "id": sha1("defacer-1")},
                }
            ],
            count=1,
        ),
    }
    by_hash = {
        "malware/config": page(
            [
                {
                    "id": sha1("search-config-1"),
                    "seqUpdate": SEQ16 + 813,
                    "malware": {"name": "SynthLoader", "id": sha1("ml-1")},
                    "file": [
                        {
                            "sha256": digest,
                            "md5": LOOKUP_HASHES["md5"],
                            "sha1": LOOKUP_HASHES["sha1"],
                            "name": "sample.bin",
                        }
                    ],
                    "dateFirstSeen": "2026-01-02",
                    "dateLastSeen": "2026-01-09",
                }
            ],
            count=1,
        ),
        "attacks/phishing_kit": page(
            [
                {
                    "id": sha1("search-kit-1"),
                    "seqUpdate": SEQ16 + 814,
                    "hash": digest,
                    "dateDetected": dayz(1),
                    "dateFirstSeen": dayz(1),
                    "dateLastSeen": dayz(4),
                    "emails": [],
                    "downloadedFrom": [],
                }
            ],
            count=1,
        ),
    }
    return {"search_ti_target_pages.json": {"ip": by_ip, "domain": by_domain, "hash": by_hash}}


def render_all() -> dict[str, Any]:
    fixtures: dict[str, Any] = {
        "granted_collections.json": granted_collections(),
        "sequence_list_all.json": sequence_list_all(),
        "sequence_list_malware_cnc.json": seq_list("malware/cnc", SEQ16 + 50),
    }
    for part in (
        ioc_paging(),
        ioc_pages(),
        lookup_fixtures(),
        search_results(),
        graph_fixtures(),
        report_fixtures(),
        scoring_fixtures(),
        case_feed_fixtures(),
        imc_fixtures(),
        search_target_fixtures(),
    ):
        fixtures.update(part)
    return fixtures


def dumps(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"


def main() -> None:
    TI_DIR.mkdir(parents=True, exist_ok=True)
    for name, body in render_all().items():
        (TI_DIR / name).write_text(dumps(body), encoding="utf-8")
    print(f"wrote {len(render_all())} fixtures to {TI_DIR}")


if __name__ == "__main__":
    main()

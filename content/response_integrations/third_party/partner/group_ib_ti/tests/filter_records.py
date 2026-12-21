"""Synthetic records and a mock server filter for the connector filter tests.

Every value is synthetic: CVE-like ids use the year 0000 (``CVE-0000-00001``), which no real CVE carries; hosts are
``example`` / ``.invalid``; addresses are TEST-NET. Nothing here comes from a live record.
"""

from __future__ import annotations

VULN = "osi/vulnerability"
ACC = "compromised/account_group"
BREACHED = "compromised/breacheddb"
SPD = "compromised/spd"
BASE = 1_790_000_000_000_000
# A synthetic proof-of-concept body: it must never reach an event, a title or a log line.
POC = "#!/bin/sh\necho PLANTED-POC-BODY-b11\n"
TITLE_PLANT = "Synthetic advisory"

# The connector parameter names (each says its collection) and their YAML defaults.
P_CRED = "Account Credential Source"
P_PCA = "Account Probable Corporate Access Only"
P_PWD = "Breached DB Only With Password"
P_SPD = "SPD Type"
P_EXPLOIT = "Vulnerability Only With Exploit"
P_CVSS = "Vulnerability Minimum CVSS"
FILTER_DEFAULTS = {P_CRED: "All", P_PCA: "false", P_PWD: "false", P_SPD: "", P_EXPLOIT: "true", P_CVSS: ""}

# The 40 top-level keys present on every hunting-view record, and the three present together on the scored
# majority only.
VULN_KEYS_ALWAYS = frozenset({
    "affectedSoftware",
    "bulletinFamily",
    "cpe",
    "cpeTable",
    "cveList",
    "cveListEpss",
    "cvssAttackVector",
    "darkweb",
    "dateLastSeen",
    "dateModified",
    "datePublished",
    "description",
    "displayOptions",
    "epss",
    "exploitCount",
    "exploitList",
    "exploitation",
    "extDescription",
    "githubLinkList",
    "hasExploit",
    "href",
    "id",
    "lastseen",
    "mergedCvss",
    "mergedCvssVector",
    "modified",
    "portalLink",
    "provider",
    "published",
    "references",
    "reporter",
    "seenInTheWild",
    "seqUpdate",
    "softwareMixed",
    "threats",
    "threatsList",
    "timeLineData",
    "title",
    "twitter",
    "type",
})
VULN_KEYS_OPTIONAL = frozenset({"cvss", "extCvss", "evaluation"})


def vuln(
    n: int,
    seq: int,
    *,
    cvss: float = 7.5,
    exploit: bool = True,
    rid: str | None = None,
    cves: list | None = None,
    cpes: int = 30,
) -> dict:
    """One synthetic osi/vulnerability record carrying all 40 always-present keys; ``cvss`` 0 = the unscored minority
    (no ``cvss`` / ``extCvss`` / ``evaluation``, ``mergedCvss`` 0)."""
    rid = rid or f"CVE-0000-{n:05d}"
    record = {
        "id": rid,
        "seqUpdate": seq,
        "type": "cve",
        "bulletinFamily": "NVD",
        "title": f"{TITLE_PLANT} {n} in Example Server",
        "description": "Synthetic description.",
        "extDescription": "Synthetic extended description.",
        "published": "2026-01-01T10:00:00+00:00",
        "datePublished": "2026-01-01T10:00:00+00:00",
        "modified": "2026-01-02T10:00:00+00:00",
        "dateModified": "2026-01-02T10:00:00+00:00",
        "lastseen": "2026-01-03T10:00:00+00:00",
        "dateLastSeen": "2026-01-03T10:00:00+00:00",
        "href": f"https://advisories.example/{rid}",
        "reporter": "Example CNA",
        "provider": "",
        "portalLink": f"https://tap.example.invalid/vulnerability?id={rid}",
        "mergedCvss": cvss,
        "mergedCvssVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" if cvss else "",
        "cvssAttackVector": "N",
        "epss": {"cve": rid, "date": "2026-01-03T10:00:00+00:00", "epss": 0.42, "percentile": 0.97},
        "cveListEpss": [],
        "cveList": list(cves) if cves is not None else [rid],
        "cpeTable": [{"string23": f"cpe:2.3:a:example:server:{i}:*:*:*:*:*:*:*"} for i in range(cpes)],
        "affectedSoftware": [],
        "cpe": [],
        "softwareMixed": [],
        "hasExploit": exploit,
        "exploitCount": 1 if exploit else 0,
        "exploitList": (
            [
                {
                    "id": f"exploit-{n}",
                    "title": "Synthetic exploit",
                    "type": "githubexploit",
                    "href": f"https://exploits.example/{n}",
                    "sourceData": POC,
                }
            ]
            if exploit
            else []
        ),
        "exploitation": [],
        "seenInTheWild": False,
        "twitter": [],
        "githubLinkList": [],
        "darkweb": [],
        "references": [f"https://advisories.example/{rid}"],
        "threats": [],
        "threatsList": [],
        "timeLineData": [],
        "displayOptions": {},
    }
    if cvss:
        record["cvss"] = {"score": cvss, "vector": "AV:N/AC:L/Au:N/C:P/I:P/A:P"}
        record["extCvss"] = {"base": cvss}
        record["evaluation"] = {
            "severity": "orange",
            "tlp": "green",
            "admiraltyCode": "A1",
            "credibility": 100,
            "reliability": 100,
        }
    return record


def account(rid: str, seq: int) -> dict:
    return {"id": rid, "seqUpdate": seq, "login": f"{rid}@masked.invalid", "service": {"domain": "mail.example.com"}}


def breached(n: int, seq: int, *, password: bool = False) -> dict:
    return {
        "id": [f"bdb-{n}"],
        "seqUpdate": seq,
        "leakName": "example-leak",
        "email": [f"user{n}@example.invalid"],
        "password": ["x"] if password else None,
    }


def spd(n: int, seq: int, kind: str) -> dict:
    return {"id": f"spd-{n}", "seqUpdate": seq, "type": kind, "value": {"value": f"EXAMPLE-{n}"}}


def server_filter(params: dict, record: dict) -> bool:
    """What the live server does with the filters: exact, and ``apply_has_exploit=0`` is the complement."""
    exploit = params.get("apply_has_exploit")
    if exploit == "1" and not record.get("hasExploit"):
        return False
    if exploit == "0" and record.get("hasExploit"):
        return False
    q = params.get("q") or ""
    if q.startswith("cvss_score:>="):
        if not float(record.get("mergedCvss") or 0) >= float(q.split(">=", 1)[1]):
            return False
    kind = params.get("type")
    if kind and str(record.get("type", "")).lower() != kind.lower():
        return False
    if params.get("has_password") == "1" and not record.get("password"):
        return False
    return True

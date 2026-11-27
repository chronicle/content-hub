"""Verify Label mapping against repo-root event.json Get Event examples."""
from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

from ..core.event_type_field_mapping import map_event_type_fields

EVENT_JSON = Path(__file__).resolve().parents[6] / "event.json"


def _bundle() -> dict:
    return json.loads(EVENT_JSON.read_text())


def _prepare(bundle: dict, key: str, event: dict) -> dict:
    prepared = deepcopy(event)
    expands = bundle.get("_expand_examples") or {}
    if key == "stealer_log":
        prepared["credentials"] = expands.get("stealer_log_credentials")
        prepared["cookies"] = expands.get("stealer_log_cookies")
    elif key == "ransomleak":
        prepared["associated_events"] = expands.get("ransomleak_associated_events")
        prepared["leaked_files"] = expands.get("ransomleak_leaked_files")
    elif key == "driller_source_code":
        prepared["secrets"] = expands.get("source_code_secrets")
    elif key == "source_code_secret":
        prepared["parent"] = bundle["driller_source_code"]
    return prepared


def test_event_json_examples_map_to_md_labels() -> None:
    bundle = _bundle()
    expected = {
        "leaked_credential": {
            "Identity": "analyst@example.com",
            "Password or hash": "Example-Passw0rd!",
            "Source": "URL Login Pass",
            "Source ID": "url_login_pass",
        },
        "valid_credential": {
            "Identity": "analyst@example.com",
            "Credential hash": "9f2c4e1ab37d5c80",
            "IdP integration ID": "00000000-0000-0000-0000-000000000001",
        },
        "mitigated_credential": {
            "Action taken by IdP (raw value)": "disable_account",
        },
        "stealer_log": {
            "Malware family": "Lumastealer",
            "Device user": "desktop-user",
            "Hostname": "DESKTOP-EXAMPLE",
            "Site URL (text, not a link)": "https://login.example.com/",
            "Username": "analyst@example.com",
            "Domain": ".example.com",
            "Ran with admin rights": "Yes",
        },
        "bot": {
            "Listing name": "EXAMPLE-BOT-01",
            "Price": "10 usd",
            "Seller ID": "A1B2C3",
        },
        "ransomleak": {
            "Victim organization": "Example Corp",
            "Other victim domains": "example.net",
            "Associated event": "Example Corp - part 1 of 3",
            "Files": "91004",
            "File path": "/finance/2026/examplebudget.xlsx",
        },
        "cc": {
            "Cardholder": "Cardholder Example",
            "Data included in the leak": "CVV, Phone",
        },
        "forum_post": {
            "Topic": "Fresh corporate access",
            "Forum section": "Marketplace > Access",
        },
        "forum_topic": {"Tags": "access, rdp", "Category": "Access"},
        "forum_profile": {"Rank": "Senior member", "Posts": "412"},
        "seller": {"Rating": "4.8 (312 ratings)", "Transactions": "1204"},
        "listing": {
            "Classified as": "Identity fraud, Hacking",
            "Listing type": "Data",
            "Price": "38.0 eur",
            "Escrow required": "Yes",
        },
        "chat_message": {
            "Channel or group": "example-leaks-chat",
            "Conversation ID": "end_index",
            "Forwarded": "Yes",
            "Forwarded from": "example_source",
        },
        "blog_post": {
            "Post URL (text)": "http://blog.example.onion/posts/42",
        },
        "paste": {"Syntax": "ini", "Author": "example_actor"},
        "driller_source_code": {
            "Repository": "example-org/example-app",
            "Secrets detected": "Yes",
            "Secret type": "aws_access_key",
            "Commit, kind": "4e1d0c9, code",
        },
        "source_code_secret": {
            "Secret type": "aws_access_key",
            "Repository": "example-org/example-app",
            "Lines": "14 to 14",
            "Commit": "4e1d0c9",
        },
        "driller_forum_post": {
            "Question": "Why does myAPI call fail?",
            "Site": "stackoverflow.com",
        },
        "driller_forum_topic": {"Tags": "python, requests"},
        "driller_google": {
            "File name, type": "pricing-2026.pdf, pdf",
            "Host": "files.example.net",
        },
        "social_media_account": {
            "Username": "examplecorp_support",
            "Platform": "X",
        },
        "lookalike": {
            "Lookalike domain (text, not a link)": "examp1e-login.com",
            "Imitates": "example.com",
        },
        "service": {
            "IP address, port": "198.51.100.7, 8443",
            "Network owner, ASN": "Example Hosting, AS64500",
            "Possible vulnerabilities (CVE, plain text)": (
                "CVE-2024-0001, CVE-2024-0002"
            ),
        },
        "bucket": {
            "Bucket host": "example-backups.s3.amazonaws.com",
            "Provider": "AWS",
        },
        "bucket_object": {
            "File URL (text)": (
                "https://example-backups.s3.amazonaws.com/db/export.sql"
            ),
        },
        "docker_repository": {"Pulls": "15200", "Stars": "12"},
        "docker_image": {
            "Tags": "example/example-app:latest, example/example-app:1.4.2",
            "Platform": "linux/amd64",
        },
        "experimental": {
            "Attributes": "language: en",
            "Source": "example_source",
        },
    }

    failures: list[str] = []
    for key, expectations in expected.items():
        event = _prepare(bundle, key, bundle[key])
        mapped = map_event_type_fields(event)
        assert mapped, f"{key}: mapper returned no labels"
        for label, want in expectations.items():
            got = mapped.get(label)
            if got != want:
                failures.append(f"{key}.{label}: want {want!r} got {got!r}")

    # lookalike update types dump every data key
    lookalike_update = _prepare(
        bundle, "lookalike_update_generic", bundle["lookalike_update_generic"]
    )
    update_mapped = map_event_type_fields(lookalike_update)
    if update_mapped.get("domain") != "examp1e-login.com":
        failures.append(
            "domain_certificate.domain: "
            f"want 'examp1e-login.com' got {update_mapped.get('domain')!r}"
        )
    if update_mapped.get("any_key") != "any value":
        failures.append(
            "domain_certificate.any_key: "
            f"want 'any value' got {update_mapped.get('any_key')!r}"
        )

    assert not failures, "\n".join(failures)

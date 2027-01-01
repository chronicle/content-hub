"""The fixtures on disk are exactly what tests/fixtures/generate.py produces - synthetic, no captures."""

from __future__ import annotations

import json
import re

import pytest

from group_ib_ti.core.case_feeds import CASE_COLLECTIONS
from group_ib_ti.core.mapping import mapping_config
from group_ib_ti.core.scoring import _embedded_ipv4, internal_ip_reason

from ..core.product import TI_FIXTURES
from ..fixtures import generate

GENERATED = generate.render_all()


def test_every_fixture_on_disk_is_generated_and_up_to_date() -> None:
    on_disk = {p.name for p in TI_FIXTURES.glob("*.json")}
    assert on_disk == set(GENERATED), (
        "fixtures differ from the generator; run `python3 tests/fixtures/generate.py` "
        f"(only on disk: {on_disk - set(GENERATED)}, only generated: {set(GENERATED) - on_disk})"
    )
    for name, body in GENERATED.items():
        assert json.loads((TI_FIXTURES / name).read_text(encoding="utf-8")) == body, f"{name} is stale: regenerate"


def test_generator_is_deterministic() -> None:
    assert generate.render_all() == GENERATED


def test_generator_covers_every_mapped_and_case_shaped_collection() -> None:
    granted = {g["collection"] for g in GENERATED["granted_collections.json"]}
    assert set(mapping_config) <= granted
    for collection in CASE_COLLECTIONS:
        slug = collection.replace("/", "_")
        assert f"updated_{slug}_page.json" in GENERATED and f"sequence_list_{slug}.json" in GENERATED


@pytest.mark.parametrize("name", sorted(GENERATED))
def test_no_real_looking_values(name: str) -> None:
    # Public repo: every e-mail, host and IP in a fixture must be from a reserved/example range.
    text = json.dumps(GENERATED[name])
    for address in re.findall(r"[\w.+-]+@([\w.-]+\.\w+)", text):
        assert address in {"example.invalid", "example.com"}, f"{name}: e-mail domain {address}"
    for host in re.findall(r"https?://([\w.-]+)", text):
        assert host.endswith((".example", ".invalid", ".onion")) or host == "tap.group-ib.com", f"{name}: host {host}"
    for ip in re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", text):
        assert ip.startswith(("198.51.100.", "192.0.2.", "203.0.113.")), f"{name}: IP {ip}"
    for ip6 in _ipv6_literals(text):
        assert ip6.startswith(DOCUMENTATION_V6), f"{name}: IPv6 {ip6}"


# IPv6 space that is documentation (RFC 3849 2001:db8::/32, RFC 9637 3fff::/20) or never routes - the only IPv6 a
# fixture or a test may spell out.
DOCUMENTATION_V6 = ("2001:db8:", "3fff:", "::", "fe80:", "fc00:", "fd00:", "fec0:", "ff02:", "ff0e:")
_V6 = re.compile(r"(?<![\w:.-])([0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7})(?![\w:])", re.IGNORECASE)


def _ipv6_literals(text: str) -> list[str]:
    """Every literal in ``text`` that parses as an IPv6 address, in its canonical (compressed, lower-case) spelling, so
    an expanded or upper-case form is judged by the address it names (times of day and ``1:8:`` offsets do not
    parse)."""
    import ipaddress

    out = []
    for candidate in _V6.findall(text):
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if address.version == 6:
            out.append(str(address))
    return out


# Host names the shipped code, docs and tests may spell out: the reserved names (RFC 2606/6761), the product's own host,
# and a bare two-label public suffix named as such (`co.uk`). Everything else under a real TLD is a real organisation's
# name. `example.co.uk` is not a reserved name either, and the allow-list must anchor on label boundaries - a suffix
# test would let `myexample.com` and `evil<product>.com` through.
_ALLOWED_HOSTS = frozenset({"example.com", "example.net", "example.org", "group-ib.com", "co.uk"})
_ALLOWED_PARENTS = frozenset({
    "example",
    "invalid",
    "test",
    "onion",
    "example.com",
    "example.net",
    "example.org",
    "group-ib.com",
})
_HOST = re.compile(
    r"(?<![\w/@.-])((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:com|net|org|uk|de|ru|io|co|biz|me|tv|ly|fr|it|nl|eu|us|ch|se|jp|cn|br|in|au|ca))(?![\w-]|\.[a-z0-9])",
    re.IGNORECASE,
)


def _host_allowed(host: str) -> bool:
    """Exact match on an allowed name, or a label-boundary child of an allowed parent (never a plain suffix test)."""
    host = host.lower()
    return host in _ALLOWED_HOSTS or any(host.endswith("." + parent) for parent in _ALLOWED_PARENTS)


def offending_hosts(text: str) -> list[str]:
    """Every host name in ``text`` under a real TLD that is not a reserved name or the product's own host."""
    return [host.lower() for host in _HOST.findall(text) if not _host_allowed(host)]


@pytest.mark.parametrize(
    ("planted", "reported"),
    [
        ("see myexample.com for details", ["myexample.com"]),  # a suffix test let this through
        ("evilgroup-ib.com", ["evilgroup-ib.com"]),
        ("shop.notexample.org", ["shop.notexample.org"]),
        (
            "mail.example.co.uk -> example.co.uk",
            ["mail.example.co.uk", "example.co.uk"],
        ),  # under a live public suffix, not reserved
        ("www.example.com, example.net and tap.group-ib.com", []),
        ("`co.uk` is a public suffix; host.example and a.b.test are reserved", []),
    ],
)
def test_the_host_sweep_reports_only_unreserved_names(planted: str, reported: list[str]) -> None:
    assert offending_hosts(planted) == reported


def test_no_real_host_names_in_the_shipped_code_docs_and_tests() -> None:
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    files = [
        *root.joinpath("core").rglob("*.py"),
        *root.joinpath("actions").glob("*.py"),
        *root.joinpath("actions").glob("*.yaml"),
        *root.joinpath("connectors").glob("*.py"),
        *root.joinpath("connectors").glob("*.yaml"),
        root / "README.md",
        root / "docs/release_notes_full.yaml",
        root / "release_notes.yaml",
        *root.joinpath("tests").rglob("*.py"),
        *root.joinpath("tests", "fixtures", "ti").glob("*.json"),
        *root.joinpath("resources").glob("*.json"),  # the JSON result examples ship
    ]
    # The full notes stay in the development repository: swept where they exist. Any other file has to exist.
    files = [path for path in files if path.name != "release_notes_full.yaml" or path.exists()]
    here = Path(__file__).resolve()  # this file plants offenders on purpose, to test the sweep
    offenders = [
        f"{path.relative_to(root)}: {host}"
        for path in sorted(files)
        if path.resolve() != here
        for host in offending_hosts(path.read_text(encoding="utf-8"))
    ]
    assert offenders == [], offenders


_RESERVED_MAIL_DOMAINS = ("example.com", "example.net", "example.org")
_RESERVED_MAIL_TLDS = (".example", ".invalid", ".test")


def _reserved_mailbox(address: str) -> bool:
    domain = address.rsplit("@", 1)[-1].lower()
    return (
        domain in _RESERVED_MAIL_DOMAINS
        or domain.endswith(_RESERVED_MAIL_TLDS)
        or any(domain.endswith("." + d) for d in _RESERVED_MAIL_DOMAINS)
    )


def test_no_definition_default_is_a_mailbox_at_a_real_domain() -> None:
    # Every connector's `API login` defaulted to an address at the vendor's real
    # domain
    # (a live mailbox for all the repo can tell). The host sweep skips e-mail domains on purpose (it would flag every
    # reserved address), so the definitions' parameter defaults get their own check: a default that is an e-mail address
    # must be at a reserved name.
    from pathlib import Path

    import yaml

    root = Path(__file__).resolve().parents[2]
    offenders = []
    for path in sorted([
        *root.joinpath("actions").glob("*.yaml"),
        *root.joinpath("connectors").glob("*.yaml"),
        root / "definition.yaml",
    ]):
        if not path.exists():
            continue
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for param in doc.get("parameters", []) or []:
            value = str(param.get("default_value") or "")
            if "@" in value and not _reserved_mailbox(value):
                offenders.append(f"{path.relative_to(root)}: {param.get('name')}")
    assert offenders == [], offenders


def test_no_real_looking_addresses_in_the_test_sources() -> None:
    # The fixtures are generated; the tests and their helpers are hand-written, so they get the same sweep: every IP
    # literal must be from a documentation range or be non-routable (the private/internal rows the skip tests use).
    import ipaddress
    from pathlib import Path

    allowed_v4 = ("198.51.100.", "192.0.2.", "203.0.113.")
    for path in sorted(Path(__file__).resolve().parents[1].rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        for ip in re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", text):
            try:
                address = ipaddress.ip_address(ip)
            except ValueError:
                continue
            assert ip.startswith(allowed_v4) or not address.is_global or address.is_multicast, f"{path.name}: IPv4 {ip}"
        for ip6 in _ipv6_literals(text):
            # Documentation prefixes, the project's own internal classes (the skip-rule rows: NAT64 local-use, discard,
            # 6to4 / IPv4-compatible / NAT64 forms of a private IPv4) or an embedded IPv4 from a documentation range
            # - judged as an address, never as a spelling.
            address = ipaddress.ip_address(ip6)
            embedded = _embedded_ipv4(address)
            assert (
                ip6.startswith(DOCUMENTATION_V6)
                or internal_ip_reason(ip6) is not None
                or (embedded is not None and str(embedded).startswith(allowed_v4))
            ), f"{path.name}: IPv6 {ip6}"


def test_no_real_mailbox_in_the_json_result_examples() -> None:
    # The examples ship as files under resources/: an address in one is on a reserved domain.
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    offenders = [
        f"{path.name}: {address}"
        for path in sorted(root.joinpath("resources").glob("*.json"))
        for address in re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", path.read_text(encoding="utf-8"))
        if not _reserved_mailbox(address)
    ]
    assert offenders == [], offenders

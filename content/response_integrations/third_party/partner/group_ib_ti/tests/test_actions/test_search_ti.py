"""Search TI: /search then one bounded, filtered pull per collection it names; no entity write-back.

Every row of the state machine has a test here: per-collection 403/404/400/5xx/drop
are notes (pending when nothing matched), 401/429/timeout/TLS/wrong shape fail the run, the slice of
the time budget is checked before every pull, compromised and tokenising feeds are pulled only when
named, `Search tag` needs exactly one collection, and `search_count` is informational.
"""

from __future__ import annotations

import json
import re

import pytest
import requests
import yaml
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from group_ib_ti.actions import search_ti
from group_ib_ti.core.enrichment import (
    FILTERED_PAGE_CAP_PAGES,
    PHISHING_GROUP,
    _query_form,
    _search_queries,
    _token_matcher,
    detect,
    url_host,
)
from group_ib_ti.core.feed import FEED_LIMITS

from ..common import INTEGRATION_PATH, EntityType, full_description, result_example
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI, load_fixture
from ..core.session import GroupIBTISession, query_params
from ..fixtures.generate import LOOKUP_DOMAIN, LOOKUP_HASHES, LOOKUP_IP, LOOKUP_URL
from .enrich_helpers import (  # The /search path is behind the option
    EXPIRED_DEADLINE,
    FakeClock,
    deadline_in,
    entity,
    lookups,
)
from .enrich_helpers import run_with_global_search as run

pytestmark = pytest.mark.usefixtures("search_path_only")  # See tests/test_actions/conftest.py

HASH = LOOKUP_HASHES["sha256"]
PLANT = "PLANTED-SECRET-7f3a"
SEARCH_KEYS = {
    "entity",
    "value",
    "entity_type",
    "found",
    "collections",
    "reports",
    "records",
    "notes",
}  # Reports[] added
SUMMARY_KEYS = {"entity_type", "total", "searched", "found", "skipped", "pending"}


def _rec(n: int, **fields) -> dict:
    return {"id": f"rec-{n:04d}", "seqUpdate": 1_700_000_000_000_000 + n, **fields}


def _page(records: list[dict]) -> dict:
    return {"count": len(records), "items": records, "seqUpdate": records[-1]["seqUpdate"] if records else 0}


def _hits(*pairs: tuple[str, int]) -> list[dict]:
    return [
        {"apiPath": path, "count": count, "label": path, "link": f"https://tap.group-ib.com/{path}"}
        for path, count in pairs
    ]


ROW_BASE_KEYS = (
    "collection",
    "pulled",
    "records",
    "search_count",
)  # `via` and `status` are pinned in test_search_ti_targets.py


def _rows(item: dict) -> list[dict]:
    """The result's collections[] without `via` and `status`."""
    return [{key: row[key] for key in ROW_BASE_KEYS} for row in item["collections"]]


def _collection(item: dict, slug: str) -> dict:
    return next(c for c in _rows(item) if c["collection"] == slug)


def _requests(gib_session: GroupIBTISession) -> list[tuple[str, str]]:
    """``(path, q)`` of every request, in order."""
    # Every run starts with one user/granted_collections read - left out here, pinned in
    # test_search_ti_targets.py.
    return [
        (r.request.url.path, query_params(r.request).get("q", ""))
        for r in gib_session.request_history
        if not r.request.url.path.endswith("/user/granted_collections")
    ]


class TestSearchTI:
    # -- happy paths ---------------------------------------------------------------------------

    def test_a_hash_is_searched_on_ioc_primary_with_the_quoted_form_and_nothing_is_written_to_the_entity(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        gib.set_search_result(HASH, load_fixture("search_200_hash.json"))  # the legacy slug ioc/common
        gib.set_updated_pages("ioc/primary", [load_fixture("ioc_primary_lookup_hash_hit.json")])

        run(search_ti, [create_entity(HASH.upper(), EntityType.FILEHASH)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
        item = entity(action_output)
        assert set(item) == SEARCH_KEYS
        assert item["entity_type"] == "hash" and item["value"] == HASH and item["found"] is True
        assert _rows(item) == [{"collection": "ioc/primary", "pulled": True, "records": 1, "search_count": 1}]
        assert item["records"]["ioc/primary"][0]["hash"]["sha256"] == HASH and item["notes"] == []
        summary = results.json_output.json_result["summary"]
        assert set(summary) == SUMMARY_KEYS
        assert summary == {"entity_type": "search", "total": 1, "searched": 1, "found": 1, "skipped": [], "pending": []}
        assert _requests(gib_session) == [
            ("/api/v2/search", HASH),
            ("/api/v2/ioc/primary/updated", f'"{HASH}"'),
            ("/api/v2/ioc/primary/updated", f'"{HASH}"'),
        ]
        # A search is a pivot, not a verdict: no property, no update_entities.
        # `Create insight` defaults to true on Search TI - one insight per looked-up entity.
        assert platform.updated_entities == [] and [w.lower() for w, _, _ in platform.insights] == [HASH.lower()]
        assert "Searched 1 of 1" in results.output_message and "1 found" in results.output_message

    def test_an_ip_pulls_every_named_collection_bare_cheap_first_translating_legacy_slugs_and_leaves_compromised_out(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # Live: an IP hits many feeds under legacy slugs (apt/threat_v3, hi/threat_v3, compromised/breached).
        gib.set_search_result(LOOKUP_IP, load_fixture("search_200_ip.json"))
        gib.set_updated_pages("ioc/primary", [load_fixture("ioc_primary_lookup_ip_hit.json")])
        gib.set_updated_pages(
            "malware/cnc", [_page([_rec(1, cnc=f"http://{LOOKUP_IP}/gate", ipv4=[{"ip": LOOKUP_IP}])])]
        )
        gib.set_updated_pages("suspicious_ip/tor_node", [_page([_rec(2, ipv4={"ip": LOOKUP_IP})])])

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        item = entity(action_output)
        assert item["found"] is True
        pulled = [(path, q) for path, q in _requests(gib_session) if path.endswith("/updated")]
        # ioc/primary quoted, everything else bare; one request per empty feed, two per feed with a page.
        assert [p for p, _ in pulled] == ["/api/v2/ioc/primary/updated"] * 2 + ["/api/v2/malware/cnc/updated"] * 2 + [
            "/api/v2/suspicious_ip/tor_node/updated"
        ] * 2 + ["/api/v2/apt/threat/updated", "/api/v2/hi/threat/updated", "/api/v2/attacks/ddos/updated"]
        assert pulled[0][1] == f'"{LOOKUP_IP}"' and {q for p, q in pulled if "ioc/primary" not in p} == {LOOKUP_IP}
        assert "compromised" not in " ".join(p for p, _ in pulled)
        by_slug = {c["collection"]: c for c in _rows(item)}
        assert by_slug["ioc/primary"] == {"collection": "ioc/primary", "pulled": True, "records": 1, "search_count": 12}
        assert by_slug["apt/threat"] == {"collection": "apt/threat", "pulled": True, "records": 0, "search_count": 2}
        assert by_slug["compromised/breacheddb"] == {
            "collection": "compromised/breacheddb",
            "pulled": False,
            "records": 0,
            "search_count": 1,
        }
        assert any(
            "compromised/breacheddb" in n and "Search Compromised Email" in n and "Collections" in n
            for n in item["notes"]
        )
        assert set(item["records"]) == {"ioc/primary", "malware/cnc", "suspicious_ip/tor_node"}

    @pytest.mark.parametrize(
        ("value", "entity_type", "kept", "dropped"),
        [
            (
                LOOKUP_IP,
                EntityType.ADDRESS,
                [f"http://{LOOKUP_IP}/x", f"{LOOKUP_IP}:8080", LOOKUP_IP],
                [f"{LOOKUP_IP}0", f"1{LOOKUP_IP}", LOOKUP_IP.rsplit(".", 1)[0]],
            ),
            (
                LOOKUP_DOMAIN,
                EntityType.HOSTNAME,
                [LOOKUP_DOMAIN.upper(), f"https://{LOOKUP_DOMAIN}/login"],
                [f"sub.{LOOKUP_DOMAIN}", f"{LOOKUP_DOMAIN}.test", f"x{LOOKUP_DOMAIN}"],
            ),
            (LOOKUP_URL, EntityType.URL, [LOOKUP_URL, f"see {LOOKUP_URL} here"], [f"{LOOKUP_URL}2", f"{LOOKUP_URL}-b"]),
            (
                HASH,
                EntityType.FILEHASH,
                [HASH, HASH.upper()],
                [HASH[:-1] + ("0" if HASH[-1] != "0" else "1"), "a" + HASH],
            ),
        ],
    )
    def test_only_records_carrying_the_value_as_a_whole_token_are_kept(
        self, value, entity_type, kept, dropped, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # /search `count` is token matches; the pull is filtered to the records that really hold the value.
        # A value with a colon (the URL) goes to /search quoted - the bare form answers null.
        gib.set_search_result(f'"{value}"' if ":" in value else value, _hits(("malware/cnc", 99)))
        records = [_rec(n, cnc=text) for n, text in enumerate(kept + dropped, start=1)]
        gib.set_updated_pages("malware/cnc", [_page(records)])

        run(search_ti, [create_entity(value, entity_type)])

        item = entity(action_output)
        assert item["found"] is True
        assert [r["cnc"] for r in item["records"]["malware/cnc"]] == kept
        assert _collection(item, "malware/cnc") == {
            "collection": "malware/cnc",
            "pulled": True,
            "records": len(kept),
            "search_count": 99,
        }

    @pytest.mark.parametrize(
        ("value", "text", "matches"),
        [
            # An IPv6 value is bounded by colons too: a longer colon-joined string is another address.
            ("2001:db8::1", '{"ip": "2001:db8::1"}', True),
            ("2001:db8::1", "seen at 2001:db8::1 today", True),
            ("2001:db8::1", "fe80:2001:db8::1", False),
            ("2001:db8::1", "2001:db8::1:abcd", False),
            ("2001:db8::1", "[2001:db8::1]:8080", True),  # a bracketed host with a port is the same address
            # A colon-free value keeps the old boundaries: a port suffix is the same host.
            ("host.example", "host.example:8080", True),
            ("host.example", "xhost.example", False),
            ("198.51.100.2", "198.51.100.2:443", True),
        ],
    )
    def test_the_whole_token_matcher_bounds_a_colon_value_on_colons(self, value, text, matches) -> None:
        assert _token_matcher(value)({"k": text}) is matches

    # -- query forms -------------
    # A bare q= with a colon reads as <field>:<term>: /search answers null for a URL with a path or an IPv6, the
    # feeds answer 400 (500 on darkweb/forums, a silent 0 on osi/git_repository). Quoted, every route answered 200
    # and matched exactly. attacks/phishing_group is the exception: phishing[].url is not searchable by q= in
    # either form - the URL's host matches, bare or quoted.

    @pytest.mark.parametrize(
        ("kind", "value", "expected"),
        [
            ("ip", LOOKUP_IP, [LOOKUP_IP]),
            ("domain", LOOKUP_DOMAIN, [LOOKUP_DOMAIN]),
            ("hash", HASH, [HASH]),
            ("ip", "2001:db8::1", ['"2001:db8::1"']),
            ("url", LOOKUP_URL, [f'"{LOOKUP_URL}"', url_host(LOOKUP_URL)]),
            ("url", "http://host.example", ['"http://host.example"', "host.example"]),
            (
                "url",
                "host.example/path",
                ["host.example/path"],
            ),  # no scheme: no colon and url_host finds no host - searched as entered
            (
                "url",
                "http://[2001:db8::5]/gate",
                ['"http://[2001:db8::5]/gate"', '"2001:db8::5"'],
            ),  # an IPv6-literal host is a colon value too
            (
                "url",
                "http://bücher.example/x",
                ['"http://bücher.example/x"', "xn--bcher-kva.example"],
            ),  # the host in its punycode form
            (
                "url",
                "http://straße.example/x",
                ['"http://straße.example/x"'],
            ),  # a host IDNA cannot round-trip: no host form
        ],
    )
    def test_search_queries_quote_colon_values_and_add_the_host_of_a_url(self, kind, value, expected) -> None:
        assert _search_queries(kind, value) == expected

    @pytest.mark.parametrize(
        ("slug", "kind", "value", "tag", "expected"),
        [
            ("malware/cnc", "ip", LOOKUP_IP, None, LOOKUP_IP),  # no colon: bare, as before
            ("malware/cnc", "domain", LOOKUP_DOMAIN, None, LOOKUP_DOMAIN),
            ("ioc/primary", "ip", LOOKUP_IP, None, f'"{LOOKUP_IP}"'),  # ioc/primary always quoted
            ("malware/cnc", "url", LOOKUP_URL, None, f'"{LOOKUP_URL}"'),
            ("hi/threat", "ip", "2001:db8::1", None, '"2001:db8::1"'),
            ("ioc/primary", "url", LOOKUP_URL, None, f'"{LOOKUP_URL}"'),
            (PHISHING_GROUP, "url", LOOKUP_URL, None, url_host(LOOKUP_URL)),  # the host, bare
            (PHISHING_GROUP, "domain", LOOKUP_DOMAIN, None, LOOKUP_DOMAIN),  # only a URL is turned into its host
            (PHISHING_GROUP, "ip", "2001:db8::1", None, '"2001:db8::1"'),
            (
                PHISHING_GROUP,
                "url",
                "http://[2001:db8::5]/gate",
                None,
                '"2001:db8::5"',
            ),  # the host, quoted when it holds a colon
            (
                PHISHING_GROUP,
                "url",
                "http://bücher.example/x",
                None,
                "xn--bcher-kva.example",
            ),  # the host, punycode
            (
                PHISHING_GROUP,
                "url",
                "http://straße.example/x",
                None,
                '"http://straße.example/x"',
            ),  # no usable host: the URL as entered, quoted
            ("malware/cnc", "ip", LOOKUP_IP, "ipv4.ip", f"ipv4.ip:{LOOKUP_IP}"),  # Search tag wins
        ],
    )
    def test_query_form_per_collection(self, slug, kind, value, tag, expected) -> None:
        assert _query_form(slug, kind, value, tag) == expected

    @pytest.mark.parametrize(
        ("identifier", "expected"),
        [
            (
                "2001:0DB8:0000:0000:0000:0000:0000:0001",
                "2001:db8::1",
            ),  # expanded, upper-case
            ("2001:DB8::1", "2001:db8::1"),
            ("2001:db8::1%eth0", "2001:db8::1"),  # a scope id never reaches the API
            (" 2001:db8::1 ", "2001:db8::1"),
            ("198.51.100.1", "198.51.100.1"),  # IPv4 unchanged
            # Dual-stack servers log IPv4 clients as `::ffff:a.b.c.d`; the canonical
            # IPv6 text of that is hex (`::ffff:cb00:7105`), which no feed holds - the IPv4 inside is the value.
            ("::ffff:203.0.113.5", "203.0.113.5"),
            ("::FFFF:198.51.100.7", "198.51.100.7"),
            ("198.051.100.001", None),  # leading zeros: not an address (ipaddress rejects them)
            ("198.51.100.0/24", None),  # a range is skipped
        ],
    )
    def test_detect_canonicalises_an_ip(self, identifier, expected) -> None:
        assert detect("ip", identifier) == expected

    @pytest.mark.parametrize(
        ("identifier", "expected"),
        [
            ("example.com", "example.com"),
            ("Example.COM.", "example.com"),  # case and trailing dot: the graph ignores case, answers 404 to the dot
            ("xn--bcher-kva.example", "xn--bcher-kva.example"),  # already punycode: sent as it is
            ("bücher.example", "xn--bcher-kva.example"),  # IDNA 2003 and 2008 agree on this one
            # Python's codec is IDNA 2003, which *maps* characters IDNA 2008 (the
            # registries) rejects or keeps - `ß` -> `ss`, a zero-width joiner dropped, a final sigma folded - so the
            # value would be looked up, scored and attributed as a different, existing domain. A name the codec cannot
            # round-trip is not a domain for this integration.
            ("straße.example", None),
            ("a‍b.example", None),
            ("τελος.example", None),
        ],
    )
    def test_detect_normalises_a_domain_and_skips_a_name_idna_cannot_round_trip(self, identifier, expected) -> None:
        assert detect("domain", identifier) == expected

    @pytest.mark.parametrize(
        ("identifier", "expected"),
        [
            ("http://user:secret@site.example/path", "http://site.example/path"),
            ("https://user:secret@site.example:8443/p?q=1#f", "https://site.example:8443/p?q=1#f"),  # the port stays
            ("https://user@site.example/", "https://site.example/"),
            (LOOKUP_URL, LOOKUP_URL),  # no credentials: as entered
        ],
    )
    def test_detect_strips_the_credentials_from_a_url(self, identifier, expected) -> None:
        # Phishing triage carries URLs with userinfo; the secret must not go to the
        # API.
        assert detect("url", identifier) == expected

    def test_credentials_in_a_url_are_never_sent_and_the_record_still_matches(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        stripped = "http://site.example/path"
        gib.set_search_result(f'"{stripped}"', _hits(("malware/cnc", 1)))
        gib.set_updated_pages("malware/cnc", [_page([_rec(1, cnc=stripped)])])

        run(search_ti, [create_entity("http://user:secret@site.example/path", EntityType.URL)])

        item = entity(action_output)
        assert (
            item["entity"] == "http://user:secret@site.example/path"
            and item["value"] == stripped
            and item["found"] is True
        )
        assert [r["cnc"] for r in item["records"]["malware/cnc"]] == [stripped]
        sent = " ".join(
            f"{str(r.request.url)} {query_params(r.request).get('q', '')}" for r in gib_session.request_history
        )
        assert "secret" not in sent and "user:" not in sent and "user@" not in sent
        assert "secret" not in json.dumps(item["records"]) and "secret" not in json.dumps(item["notes"])

    def test_a_filtered_pull_without_a_platform_deadline_stops_at_the_page_cap(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # Without a platform deadline (the SDK default is 0) the only bound on a
        # filtered pull was the feed itself - a value with many token matches and no whole-token hit paged it all.
        gib.set_search_result(LOOKUP_IP, _hits(("apt/threat", 5000)))
        pages = [
            _page([_rec(n * 10 + i, text=f"{LOOKUP_IP}0") for i in range(10)])
            for n in range(FILTERED_PAGE_CAP_PAGES + 5)
        ]
        gib.set_updated_pages(
            "apt/threat", pages
        )  # full pages (apt/threat pages at 10) that never hold the value whole

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert len(lookups(gib_session, "apt/threat")) == FILTERED_PAGE_CAP_PAGES
        # Nothing matched and the collection was not fully searched: the answer is unknown, not "not found" - the
        # entity is pending (so not in `entities`), and a run whose only entity reached no result ends FAILED; the
        # pending reason names the cap and the page count.
        assert (
            results.json_output.json_result["summary"]["pending"] == [LOOKUP_IP]
            and results.json_output.json_result["entities"] == []
        )
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert "page cap" in results.output_message and f"{FILTERED_PAGE_CAP_PAGES} page" in results.output_message
        assert "time budget" not in results.output_message

    def test_the_denied_pull_summary_line_names_the_page_cap_as_a_reason(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # The run message's "could not be searched" line counted page-cap notes but its
        # bracketed reasons named only 403/404/400/5xx - an operator reading run history could not tell what happened.
        gib.set_search_result(LOOKUP_IP, _hits(("apt/threat", 5000), ("malware/cnc", 1)))
        pages = [
            _page([_rec(n * 10 + i, text=f"{LOOKUP_IP}0") for i in range(10)])
            for n in range(FILTERED_PAGE_CAP_PAGES + 5)
        ]
        gib.set_updated_pages("apt/threat", pages)
        gib.set_updated_pages(
            "malware/cnc", [_page([_rec(1, text=LOOKUP_IP)])]
        )  # a real hit elsewhere: the entity is found

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED
        assert "1 collection pull(s) could not be searched" in results.output_message
        assert "page cap" in results.output_message, results.output_message

    def test_a_name_idna_cannot_round_trip_is_skipped_and_never_sent(
        self, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        names = ["straße.example", "a‍b.example", "τελος.example"]
        run(search_ti, [create_entity(v, EntityType.HOSTNAME) for v in names])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and gib_session.request_history == []
        assert (
            results.json_output.json_result["summary"]["skipped"] == names
            and results.json_output.json_result["entities"] == []
        )

    def test_a_url_with_an_idn_host_searches_and_pulls_the_host_in_its_punycode_form(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # The feeds hold the ASCII form, so a U-label host form found nothing.
        url, host = "http://bücher.example/x", "xn--bcher-kva.example"
        gib.set_search_result(f'"{url}"', None)
        gib.set_search_result(host, _hits((PHISHING_GROUP, 1)))
        gib.set_updated_pages(PHISHING_GROUP, [_page([_rec(1, domain=host, phishing=[{"url": f"http://{host}/p"}])])])

        run(search_ti, [create_entity(url, EntityType.URL)])

        assert [q for p, q in _requests(gib_session) if p.endswith("/search")] == [f'"{url}"', host]
        assert lookups(gib_session, PHISHING_GROUP) == [host] * 2
        item = entity(action_output)
        assert item["found"] is True and _rows(item) == [
            {"collection": PHISHING_GROUP, "pulled": True, "records": 1, "search_count": 1}
        ]

    def test_a_non_canonical_ipv6_is_searched_and_matched_in_its_canonical_form(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # The record holds `2001:db8::1`; the entity was exported expanded and
        # upper-case.
        # Searched verbatim, the whole-token matcher dropped every record and the entity ended found: false - a false
        # "not found".
        gib.set_search_result('"2001:db8::1"', _hits(("malware/cnc", 1)))
        gib.set_updated_pages(
            "malware/cnc", [_page([_rec(1, cnc="http://[2001:db8::1]/gate", ipv6=[{"ip": "2001:db8::1"}])])]
        )

        run(search_ti, [create_entity("2001:0DB8:0000:0000:0000:0000:0000:0001", EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        item = results.json_output.json_result["entities"][0]
        assert (
            item["entity"] == "2001:0DB8:0000:0000:0000:0000:0000:0001"
            and item["value"] == "2001:db8::1"
            and item["found"] is True
        )
        assert _collection(item, "malware/cnc")["records"] == 1
        assert (
            _requests(gib_session)
            == [("/api/v2/search", '"2001:db8::1"')] + [("/api/v2/malware/cnc/updated", '"2001:db8::1"')] * 2
        )  # page + terminal page

    def test_an_ipv4_mapped_ipv6_is_searched_and_matched_as_the_ipv4(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # `::ffff:<ipv4>` canonicalised to hex found nothing on a green run.
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1)))
        gib.set_updated_pages(
            "malware/cnc", [_page([_rec(1, cnc=f"http://{LOOKUP_IP}/gate", ipv4=[{"ip": LOOKUP_IP}])])]
        )

        run(search_ti, [create_entity(f"::ffff:{LOOKUP_IP}", EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        item = results.json_output.json_result["entities"][0]
        assert item["entity"] == f"::ffff:{LOOKUP_IP}" and item["value"] == LOOKUP_IP and item["found"] is True
        assert _collection(item, "malware/cnc")["records"] == 1
        assert (
            _requests(gib_session) == [("/api/v2/search", LOOKUP_IP)] + [("/api/v2/malware/cnc/updated", LOOKUP_IP)] * 2
        )  # bare: an IPv4

    def test_ipv4_domain_and_hash_values_are_still_searched_and_pulled_bare(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        for value in (LOOKUP_IP, LOOKUP_DOMAIN, HASH):
            gib.set_search_result(value, _hits(("malware/cnc", 1)))

        run(
            search_ti,
            [
                create_entity(LOOKUP_IP, EntityType.ADDRESS),
                create_entity(LOOKUP_DOMAIN, EntityType.HOSTNAME),
                create_entity(HASH, EntityType.FILEHASH),
            ],
        )

        assert [q for p, q in _requests(gib_session) if p.endswith("/search")] == [
            LOOKUP_IP,
            LOOKUP_DOMAIN,
            HASH,
        ]  # one /search each, bare
        assert lookups(gib_session, "malware/cnc") == [
            LOOKUP_IP,
            LOOKUP_DOMAIN,
            HASH,
        ]  # bare pulls, one request per empty feed

    def test_a_url_is_searched_quoted_as_entered_and_by_its_host_and_phishing_group_is_pulled_by_host(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # The 4.0-era test sent the bare URL to /search and asserted
        # "as entered, not by its host". Live, the bare form answers null; the quoted form names the collections and the
        # host names attacks/phishing_group. Every collection but phishing_group is still pulled with the URL as
        # entered.
        host = url_host(LOOKUP_URL)
        gib.set_search_result(f'"{LOOKUP_URL}"', _hits(("ioc/common", 1), ("malware/cnc", 1), ("hi/threat", 1)))
        gib.set_search_result(host, _hits((PHISHING_GROUP, 2), ("malware/cnc", 3)))
        gib.set_updated_pages("ioc/primary", [load_fixture("ioc_primary_lookup_url_hit.json")])
        gib.set_updated_pages("malware/cnc", [_page([_rec(1, cnc=LOOKUP_URL)])])
        gib.set_updated_pages("hi/threat", [_page([_rec(2, indicators=[{"params": {"url": LOOKUP_URL}}])])])
        gib.set_updated_pages(
            PHISHING_GROUP,
            [
                _page([
                    _rec(3, domain=host, phishing=[{"url": f"http://{host}/another-page"}]),
                    _rec(4, domain="other.example", phishing=[{"url": f"http://x{host}/"}]),
                ])
            ],
        )

        run(search_ti, [create_entity(LOOKUP_URL, EntityType.URL)])

        assert _requests(gib_session)[:2] == [("/api/v2/search", f'"{LOOKUP_URL}"'), ("/api/v2/search", host)]
        assert lookups(gib_session, "ioc/primary") == [f'"{LOOKUP_URL}"'] * 2
        assert (
            lookups(gib_session, "malware/cnc") == [f'"{LOOKUP_URL}"'] * 2
            and lookups(gib_session, "hi/threat") == [f'"{LOOKUP_URL}"'] * 2
        )
        assert lookups(gib_session, PHISHING_GROUP) == [host] * 2  # the host, bare: phishing[].url is not searchable
        item = entity(action_output)
        assert item["found"] is True and set(item["records"]) == {
            "ioc/primary",
            "malware/cnc",
            "hi/threat",
            PHISHING_GROUP,
        }
        by_slug = {c["collection"]: c for c in _rows(item)}
        assert (
            by_slug["malware/cnc"]["search_count"] == 3
        )  # the two /search answers merge by the larger count, not the sum
        assert by_slug[PHISHING_GROUP] == {
            "collection": PHISHING_GROUP,
            "pulled": True,
            "records": 1,
            "search_count": 2,
        }
        assert [r["id"] for r in item["records"][PHISHING_GROUP]] == [
            "rec-0003"
        ]  # the host as a whole token, not `x<host>`
        assert [r["id"] for r in item["records"]["malware/cnc"]] == ["rec-0001"]

    def test_a_url_named_only_by_its_host_search_is_still_pulled(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # Live: a phishing URL's quoted /search can answer null while the host names attacks/phishing_group.
        host = url_host(LOOKUP_URL)
        gib.set_search_result(f'"{LOOKUP_URL}"', None)
        gib.set_search_result(host, _hits((PHISHING_GROUP, 1)))
        gib.set_updated_pages(PHISHING_GROUP, [_page([_rec(1, domain=host)])])

        run(search_ti, [create_entity(LOOKUP_URL, EntityType.URL)])

        item = entity(action_output)
        assert item["found"] is True and _rows(item) == [
            {"collection": PHISHING_GROUP, "pulled": True, "records": 1, "search_count": 1}
        ]

    def test_a_url_named_only_by_its_quoted_search_is_still_pulled(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(f'"{LOOKUP_URL}"', _hits(("malware/cnc", 1)))
        gib.set_search_result(url_host(LOOKUP_URL), None)
        gib.set_updated_pages("malware/cnc", [_page([_rec(1, cnc=LOOKUP_URL)])])

        run(search_ti, [create_entity(LOOKUP_URL, EntityType.URL)])

        item = entity(action_output)
        assert item["found"] is True and _rows(item) == [
            {"collection": "malware/cnc", "pulled": True, "records": 1, "search_count": 1}
        ]

    def test_an_ipv6_is_searched_and_pulled_quoted_and_matched_as_a_whole_token(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        v6 = "2001:db8::1"
        gib.set_search_result(f'"{v6}"', _hits(("malware/cnc", 1), ("suspicious_ip/scanner", 1)))
        gib.set_updated_pages("malware/cnc", [_page([_rec(1, ipv6=[{"ip": v6}])])])
        gib.set_updated_pages(
            "suspicious_ip/scanner", [_page([_rec(2, ipv6={"ip": v6}), _rec(3, ipv6={"ip": f"{v6}0"})])]
        )

        run(search_ti, [create_entity(v6, EntityType.ADDRESS)])

        assert [q for p, q in _requests(gib_session) if p.endswith("/search")] == [
            f'"{v6}"'
        ]  # one /search, quoted, no host form
        assert (
            lookups(gib_session, "malware/cnc") == [f'"{v6}"'] * 2
            and lookups(gib_session, "suspicious_ip/scanner") == [f'"{v6}"'] * 2
        )
        item = entity(action_output)
        assert item["found"] is True and [r["id"] for r in item["records"]["suspicious_ip/scanner"]] == ["rec-0002"]

    def test_a_failure_on_the_second_search_call_of_a_url_is_a_note_and_the_first_answer_is_used(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # /search is the optional step; its 5xx is a note on the entity, never a failed run nor a pending entity.
        # What the answered form named is still pulled.
        gib.set_search_result(f'"{LOOKUP_URL}"', _hits(("malware/cnc", 1)))
        gib.fail("search", 503, "<html>bad gateway</html>", after=1)  # the host form

        run(search_ti, [create_entity(LOOKUP_URL, EntityType.URL)])

        results = action_output.results
        assert (
            results.execution_state.value == EXECUTION_STATE_COMPLETED
            and results.json_output.json_result["summary"]["pending"] == []
        )
        item = entity(action_output)
        assert any(
            n.startswith("Group-IB /search did not answer (HTTP 503") and "bad gateway" not in n for n in item["notes"]
        )
        assert _collection(item, "malware/cnc")["pulled"] is True

    def test_a_400_on_the_second_search_call_of_a_url_leaves_the_entity_pending_with_the_fixed_text(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.set_search_result(f'"{LOOKUP_URL}"', _hits(("malware/cnc", 1)))
        gib.fail(
            "search", 400, {"code": 400, "message": "cannot parse SERVER-SAID-7a1"}, after=1, times=1
        )  # the host form only
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1)))
        gib.set_updated_pages("malware/cnc", [_page([_rec(1, cnc=LOOKUP_IP)])])

        run(search_ti, [create_entity(LOOKUP_URL, EntityType.URL), create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        result = results.json_output.json_result
        # A /search 400 is a note with the fixed text, never a pending entity. The server's text still reaches nothing.
        assert [e["entity"] for e in result["entities"]] == [LOOKUP_URL, LOOKUP_IP] and result["summary"][
            "pending"
        ] == []
        assert any("/search rejected the query (HTTP 400)" in n for n in result["entities"][0]["notes"])
        assert "SERVER-SAID-7a1" not in results.output_message and "SERVER-SAID-7a1" not in json.dumps(result)

    def test_a_per_collection_400_never_echoes_the_servers_parse_message(
        self, caplog: pytest.LogCaptureFixture, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # Live, the 400 envelopes of attacks/phishing_kit and malware/cnc echo part of the query value:
        # `query: parse string: invalid query: 1:8: unexpected token "<value fragment>"`.
        server_text = (
            "prepare search query: prepare search filter: not valid\nvalidation query string: parse string: "
            'invalid query: 1:8: unexpected token "SERVER-TOKEN-9c"'
        )
        gib.set_search_result(f'"{LOOKUP_URL}"', _hits(("malware/cnc", 1)))
        gib.fail_sequence(
            "updated", [(400, {"code": 400, "message": server_text}), (400, {"code": 400, "message": server_text})]
        )

        with caplog.at_level("INFO"):
            run(search_ti, [create_entity(LOOKUP_URL, EntityType.URL)])

        results = action_output.results
        assert (
            results.execution_state.value == EXECUTION_STATE_FAILED
            and "answered HTTP 400 twice" in results.output_message
        )
        assert "SERVER-TOKEN-9c" not in results.output_message and "unexpected token" not in results.output_message
        assert "SERVER-TOKEN-9c" not in json.dumps(results.json_output.json_result)
        assert "SERVER-TOKEN-9c" not in caplog.text and LOOKUP_URL not in caplog.text

    @pytest.mark.parametrize("named", [False, True], ids=["default", "named in Collections"])
    def test_search_count_is_summed_over_merged_slugs_and_never_presented_as_a_match_count(
        self, named, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # compromised/breached and compromised/breacheddb are two indexes of one collection (17 vs 17,113
        # hits for one domain): one entry, the counts summed, the records only from the pull.
        gib.set_search_result(LOOKUP_DOMAIN, _hits(("compromised/breached", 17), ("compromised/breacheddb", 17113)))
        gib.set_updated_pages(
            "compromised/breacheddb",
            [_page([_rec(1, email=[f"a@{LOOKUP_DOMAIN}"], password=["x"]), _rec(2, email=["b@other.example"])])],
        )

        # Masking is opt-in - turned on here so the record's shape is pinned with its placeholders.
        run(
            search_ti,
            [create_entity(LOOKUP_DOMAIN, EntityType.HOSTNAME)],
            {"Collections": "compromised/breacheddb", "Mask sensitive data": "true"} if named else {},
        )

        item = entity(action_output)
        assert _rows(item) == [
            {
                "collection": "compromised/breacheddb",
                "pulled": named,
                "records": 1 if named else 0,
                "search_count": 17130,
            }
        ]
        assert item["found"] is named and "17130" not in action_output.results.output_message
        if named:
            assert item["records"]["compromised/breacheddb"][0]["password"] == ["********"]
        assert "token matches" in full_description("Search TI")  # the yaml carries the short form (build limit)

    def test_tokenising_feeds_are_not_pulled_by_default(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # malware/signature splits the value on punctuation: pulled only on request, filtered.
        gib.set_search_result(LOOKUP_DOMAIN, _hits(("malware/signature", 5), ("ioc/common", 1)))

        run(search_ti, [create_entity(LOOKUP_DOMAIN, EntityType.HOSTNAME)])

        item = entity(action_output)
        assert _collection(item, "malware/signature") == {
            "collection": "malware/signature",
            "pulled": False,
            "records": 0,
            "search_count": 5,
        }
        assert any("malware/signature" in n and "tokenises" in n and "Collections" in n for n in item["notes"])
        assert not any(p.startswith("/api/v2/malware/signature") for p, _ in _requests(gib_session))

    def test_a_tokenising_feed_named_in_collections_is_pulled_bare_and_filtered(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.set_search_result(LOOKUP_DOMAIN, _hits(("malware/signature", 5), ("ioc/common", 1)))
        gib.set_updated_pages(
            "malware/signature",
            [_page([_rec(1, content=f'rule x {{ strings: $a = "{LOOKUP_DOMAIN}" }}'), _rec(2, content="rule y")])],
        )

        run(search_ti, [create_entity(LOOKUP_DOMAIN, EntityType.HOSTNAME)], {"Collections": "malware/signature"})

        item = entity(action_output)
        assert _collection(item, "malware/signature") == {
            "collection": "malware/signature",
            "pulled": True,
            "records": 1,
            "search_count": 5,
        }
        assert lookups(gib_session, "malware/signature") == [LOOKUP_DOMAIN] * 2  # bare, the page and the terminal page
        assert item["records"]["malware/signature"][0]["content"].startswith(
            "rule x"
        )  # the rule is the deliverable, not a leaked body

    def test_compromised_collections_are_pulled_only_when_named_and_masking_follows_the_switch_for_them_too(
        self, caplog: pytest.LogCaptureFixture, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # The mask on compromised/* is not forced - the data is the customer's own; with the switch off every record
        # arrives as delivered, and no log line carries it.
        gib.set_search_result(LOOKUP_DOMAIN, _hits(("compromised/account_group", 2), ("darkweb/forums", 1)))
        gib.set_updated_pages(
            "compromised/account_group",
            [_page([_rec(1, login=f"user@{LOOKUP_DOMAIN}", password=PLANT, service={"domain": LOOKUP_DOMAIN})])],
        )
        gib.set_updated_pages("darkweb/forums", [_page([_rec(2, topic=LOOKUP_DOMAIN, message=PLANT)])])

        with caplog.at_level("DEBUG"):
            run(
                search_ti,
                [create_entity(LOOKUP_DOMAIN, EntityType.HOSTNAME)],
                {"Collections": "compromised/account_group, darkweb/forums", "Mask sensitive data": "false"},
            )

        item = entity(action_output)
        assert item["records"]["compromised/account_group"][0]["password"] == PLANT
        assert item["records"]["darkweb/forums"][0]["message"] == PLANT
        assert (
            "Mask sensitive data: off" in caplog.text
            and "Mask sensitive data is OFF" not in caplog.text
            and PLANT not in caplog.text
        )
        assert not any("masked regardless" in n for n in item["notes"])

    def test_records_outside_compromised_are_masked_when_the_switch_is_on(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # The 4.0 search actions had this test. Masking is opt-in, so the switch is turned on here; the default-off
        # delivery is pinned in test_masking_switch_actions.py.
        pan, password = "4000 0000 0000 0002", "hunter2-" + PLANT
        gib.set_search_result(LOOKUP_DOMAIN, _hits(("darkweb/forums", 1), ("osi/public_leak", 1)))
        gib.set_updated_pages(
            "darkweb/forums",
            [_page([_rec(1, topic=LOOKUP_DOMAIN, message=f"dump for {LOOKUP_DOMAIN}: {pan} pass {password}")])],
        )
        # A public leak's dump and matches are never masked, so the leak record carries its own values and must arrive
        # with them; the forum post keeps pinning the switch.
        leak_dump, leak_match = f"{LOOKUP_DOMAIN}\nleak-dump-line", "leak-match-value"
        gib.set_updated_pages(
            "osi/public_leak",
            [_page([_rec(2, title=LOOKUP_DOMAIN, data=leak_dump, matches={"card": {"pan": [leak_match]}})])],
        )

        run(
            search_ti, [create_entity(LOOKUP_DOMAIN, EntityType.HOSTNAME)], {"Mask sensitive data": "true"}
        )  # both feeds pulled, Mask on

        item = entity(action_output)
        dumped = json.dumps(item["records"])
        assert item["found"] is True and {c["collection"] for c in item["collections"] if c["records"]} == {
            "darkweb/forums",
            "osi/public_leak",
        }
        assert pan not in dumped and password not in dumped and PLANT not in dumped
        assert json.dumps(leak_dump) in dumped and leak_match in dumped
        assert PLANT not in action_output.results.output_message

    def test_the_collections_parameter_narrows_the_pull_and_notes_what_search_named(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1), ("suspicious_ip/tor_node", 1)))
        gib.set_updated_pages("malware/cnc", [_page([_rec(1, cnc=LOOKUP_IP)])])

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Collections": "malware/cnc"})

        item = entity(action_output)
        assert [c["collection"] for c in item["collections"]] == ["malware/cnc", "suspicious_ip/tor_node"]
        assert _collection(item, "suspicious_ip/tor_node")["pulled"] is False
        assert any("suspicious_ip/tor_node named by /search, not in Collections" == n for n in item["notes"])
        assert {p for p, _ in _requests(gib_session) if p.endswith("/updated")} == {"/api/v2/malware/cnc/updated"}

    def test_a_collection_in_collections_is_pulled_whatever_search_named(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # Collections is the list of collections to search, pulled directly - not a filter on what /search named.
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1)))

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Collections": "suspicious_ip/tor_node"})

        item = entity(action_output)
        assert item["found"] is False and _collection(item, "malware/cnc")["pulled"] is False
        assert _collection(item, "suspicious_ip/tor_node") == {
            "collection": "suspicious_ip/tor_node",
            "pulled": True,
            "records": 0,
            "search_count": None,
        }
        assert (
            not any("/search did not name" in n for n in item["notes"])
            and "malware/cnc named by /search, not in Collections" in item["notes"]
        )
        assert [p for p, _ in _requests(gib_session) if p.endswith("/updated")] == [
            "/api/v2/suspicious_ip/tor_node/updated"
        ]

    # -- parameters ----------------------------------------------------------------------------

    @pytest.mark.parametrize("collections", ["", "malware/cnc, suspicious_ip/tor_node"])
    def test_search_tag_requires_exactly_one_collection(
        self, collections, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Collections": collections, "Search tag": "ip"})

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert (
            "Search tag" in results.output_message
            and "Collections" in results.output_message
            and "exactly one" in results.output_message
        )
        assert gib_session.request_history == []

    def test_search_tag_with_one_collection_sends_the_field_form(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1)))
        gib.set_updated_pages("malware/cnc", [_page([_rec(1, ipv4=[{"ip": LOOKUP_IP}])])])

        run(
            search_ti,
            [create_entity(LOOKUP_IP, EntityType.ADDRESS)],
            {"Collections": "malware/cnc", "Search tag": "ipv4.ip"},
        )

        assert lookups(gib_session, "malware/cnc") == [f"ipv4.ip:{LOOKUP_IP}"] * 2
        assert entity(action_output)["found"] is True

    def test_an_unknown_collection_is_a_bad_parameter_and_the_allow_list_is_the_cap_table(
        self, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Collections": "compromised/mule"})

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert "compromised/mule" in results.output_message and "Collections" in results.output_message
        assert all(slug in results.output_message for slug in FEED_LIMITS) and gib_session.request_history == []

    def test_legacy_slugs_in_collections_are_translated(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.set_search_result(HASH, _hits(("ioc/common", 1)))
        gib.set_updated_pages("ioc/primary", [load_fixture("ioc_primary_lookup_hash_hit.json")])

        run(search_ti, [create_entity(HASH, EntityType.FILEHASH)], {"Collections": " ioc/common ,"})

        assert entity(action_output)["found"] is True and lookups(gib_session, "ioc/primary") == [f'"{HASH}"'] * 2

    @pytest.mark.parametrize("bad", ["0", "501", "ten"])
    def test_max_records_is_validated_before_any_request(
        self, bad, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Max records": bad})

        assert action_output.results.execution_state.value == EXECUTION_STATE_FAILED
        assert "Max records" in action_output.results.output_message and gib_session.request_history == []

    def test_max_records_bounds_each_collection_and_duplicates_count_once(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 9)))
        same = _rec(1, cnc=LOOKUP_IP)
        gib.set_updated_pages(
            "malware/cnc", [_page([same, dict(same), _rec(2, cnc=LOOKUP_IP), _rec(3, cnc=LOOKUP_IP)])]
        )

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Max records": "2"})

        item = entity(action_output)
        assert [r["id"] for r in item["records"]["malware/cnc"]] == ["rec-0001", "rec-0002"]
        assert _collection(item, "malware/cnc")["records"] == 2

    # -- entities ------------------------------------------------------------------------------

    def test_private_and_internal_values_are_not_searched(
        self, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        run(
            search_ti,
            [create_entity("10.0.0.1", EntityType.ADDRESS), create_entity("intranet.local", EntityType.HOSTNAME)],
        )

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False
        result = results.json_output.json_result
        assert [e["found"] for e in result["entities"]] == [False, False]
        assert all(any(n.startswith("not searched:") for n in e["notes"]) for e in result["entities"])
        assert result["summary"]["searched"] == 0 and result["summary"]["total"] == 2
        assert gib_session.request_history == []

    def test_internal_ipv6_values_are_not_searched_but_a_global_ipv6_is(
        self, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        # Loopback, link-local, ULA, unspecified and IPv4-mapped private addresses -
        # as an
        # Address or as a URL's host - never reach /search. 2001:db8::/32 is global here (Python's `is_private`
        # disagrees).
        internal = [
            create_entity(v, EntityType.ADDRESS) for v in ("::1", "fe80::1", "fd00::5", "::", "::ffff:10.0.0.1")
        ]
        internal.append(create_entity("http://[fd00::5]/x", EntityType.URL))
        run(search_ti, internal + [create_entity("2001:db8::1", EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED
        result = results.json_output.json_result
        for item in result["entities"][:6]:
            assert item["found"] is False and any(
                n.startswith("not searched:") and "private" in n for n in item["notes"]
            ), item
        searches = [
            query_params(r.request).get("q")
            for r in gib_session.request_history
            if r.request.url.path.endswith("/search")
        ]
        assert (
            searches == ['"2001:db8::1"'] and result["summary"]["searched"] == 1
        )  # quoted: a bare colon is field syntax

    def test_an_ipv6_address_hiding_an_internal_ipv4_is_not_searched(
        self, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        # A NAT64 or 6to4 form of a private IPv4, the local-use NAT64 prefix and the
        # discard prefix are internal identifiers - they never reach /search.
        run(
            search_ti,
            [
                create_entity(v, EntityType.ADDRESS)
                for v in ("64:ff9b:1::a00:1", "64:ff9b::10.0.0.1", "2002:a00:1::1", "::10.0.0.1", "100::1")
            ],
        )

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED
        for item in results.json_output.json_result["entities"]:
            assert item["found"] is False and any(
                n.startswith("not searched:") and "private" in n for n in item["notes"]
            ), item
        assert [r for r in gib_session.request_history if r.request.url.path.endswith("/search")] == []

    def test_a_cidr_range_is_not_an_address_it_is_skipped_and_never_sent(
        self, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        # `validators.ipv4/ipv6` accept CIDR, `ipaddress.ip_address` does not, so a
        # range
        # slipped past the internal-address gate ("not an IP address" is not "private") and went out to /search.
        ranges = ["10.0.0.0/8", "192.168.1.5/32", "fd00::1/128", "198.51.100.0/24"]
        run(search_ti, [create_entity(v, EntityType.ADDRESS) for v in ranges])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and gib_session.request_history == []
        assert (
            results.json_output.json_result["summary"]["skipped"] == ranges
            and results.json_output.json_result["entities"] == []
        )
        assert "Skipped 4 entities that are not an IoC" in results.output_message

    def test_multicast_and_site_local_ipv6_are_internal_too(
        self, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        run(search_ti, [create_entity(v, EntityType.ADDRESS) for v in ("ff02::1", "fec0::1", "224.0.0.1")])

        assert gib_session.request_history == []
        for item in action_output.results.json_output.json_result["entities"]:
            assert item["found"] is False and any(
                n.startswith("not searched:") and "private" in n for n in item["notes"]
            ), item

    def test_entities_that_are_not_iocs_are_skipped(
        self, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        run(
            search_ti,
            [create_entity("user-1@example.invalid", EntityType.USER), create_entity("CVE-2026-0001", EntityType.CVE)],
        )

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED
        assert results.json_output.json_result["summary"]["skipped"] == ["user-1@example.invalid", "CVE-2026-0001"]
        assert "Skipped 2 entities that are not an IoC" in results.output_message and gib_session.request_history == []

    def test_no_hit_search_null_is_not_found(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        gib.set_search_result(LOOKUP_IP, None)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False
        item = entity(action_output)
        assert item["found"] is False and _rows(item) == [] and item["records"] == {} and item["notes"] == []

    # -- /search failures ----------------------------------------------------------------------

    def test_a_search_answer_with_no_usable_hit_is_a_wrong_shape(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(LOOKUP_IP, [{"path": "ioc/common", "count": 1}])

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert "search answered list[1]" in results.output_message and "apiPath" in results.output_message
        assert "ioc/common" not in results.output_message  # key names and types, never values

    def test_a_search_answer_with_one_bad_hit_beside_good_ones_skips_it(
        self, caplog: pytest.LogCaptureFixture, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(LOOKUP_IP, [{"apiPath": ["not", "a", "string"], "count": 1}] + _hits(("malware/cnc", 1)))
        gib.set_updated_pages("malware/cnc", [_page([_rec(1, cnc=LOOKUP_IP)])])

        with caplog.at_level("INFO"):
            run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        assert entity(action_output)["found"] is True and "without a string apiPath" in caplog.text

    def test_a_search_400_leaves_the_entity_pending_with_a_fixed_message_and_no_server_text(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        second = "198.51.100.77"
        gib.set_search_result(second, _hits(("malware/cnc", 1)))
        gib.set_updated_pages("malware/cnc", [_page([_rec(1, cnc=second)])])
        gib.fail("search", 400, {"code": 400, "message": "cannot parse SERVER-SAID-7a1"}, times=1)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS), create_entity(second, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        result = results.json_output.json_result
        # The fixed message is a note on the entity, which is done.
        assert [e["entity"] for e in result["entities"]] == [LOOKUP_IP, second] and result["summary"]["pending"] == []
        assert any("/search rejected the query (HTTP 400)" in n for n in result["entities"][0]["notes"])
        assert "SERVER-SAID-7a1" not in results.output_message and "SERVER-SAID-7a1" not in json.dumps(result)

    def test_a_search_400_on_the_only_entity_is_a_note_not_a_failed_run(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # The optional /search never decides the verdict. That a run which concluded nothing never reads
        # "nothing found" is pinned on the target pulls (test_search_ti_targets.py).
        gib.fail("search", 400, {"code": 400, "message": "bad"})

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert (
            results.execution_state.value == EXECUTION_STATE_COMPLETED
            and results.json_output.json_result["summary"]["pending"] == []
        )
        assert any("/search rejected the query (HTTP 400)" in n for n in entity(action_output)["notes"])

    def test_a_search_404_is_an_api_url_failure(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        gib.fail("search", 404, {"code": 404, "message": "Not Found"})

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and "API URL" in results.output_message

    # -- per-collection failures after /search answered --------------------------------------

    def test_a_403_on_one_collection_is_a_note_and_the_others_are_still_pulled(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(LOOKUP_IP, _hits(("ioc/common", 1), ("malware/cnc", 1)))
        gib.set_updated_pages("malware/cnc", [_page([_rec(1, cnc=LOOKUP_IP)])])
        gib.fail("updated", 403, {"code": 403, "message": "Forbidden"}, times=1)  # ioc/primary goes first

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        item = entity(action_output)
        assert item["found"] is True and _collection(item, "ioc/primary") == {
            "collection": "ioc/primary",
            "pulled": True,
            "records": 0,
            "search_count": 1,
        }
        assert any(
            n.startswith("ioc/primary answered HTTP 403 (not granted") and n.endswith(": not searched")
            for n in item["notes"]
        )
        assert (
            "1 collection pull(s) could not be searched" in results.output_message
            and "rejected the credentials" not in results.output_message
        )

    def test_a_404_on_one_collection_after_search_answered_is_a_note_not_an_api_url_failure(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(LOOKUP_IP, _hits(("ioc/common", 1), ("malware/cnc", 1)))
        gib.set_updated_pages("malware/cnc", [_page([_rec(1, cnc=LOOKUP_IP)])])
        gib.fail("updated", 404, {"code": 404, "message": "Not Found"}, times=1)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        item = entity(action_output)
        assert any(
            "ioc/primary answered HTTP 404" in n and "not available at this API" in n and n.endswith(": not searched")
            for n in item["notes"]
        )
        assert "API URL" not in results.output_message and item["found"] is True

    @pytest.mark.parametrize(
        ("arrange", "phrase"),
        [
            (
                lambda gib: gib.fail("updated", 503, "<html>bad gateway</html>", times=1),
                "did not answer (HTTP 503 after the SDK's retries)",
            ),
            (
                lambda gib: gib.fail("updated", 500, {"code": 500, "message": "boom"}, times=1),
                "did not answer (HTTP 500 after the SDK's retries)",
            ),
            (lambda gib: gib.drop_connection("updated"), "did not answer (connection failed)"),  # No retry claim
        ],
        ids=["503", "500", "drop"],
    )
    def test_a_5xx_or_dropped_connection_on_one_collection_is_a_note_and_the_entity_is_pending_when_nothing_matched(
        self, arrange, phrase, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # The SDK already spent its six retries on this collection; failing the whole run over one of up
        # to 16 collections is the worse outcome. Nothing matched elsewhere, so the answer is unknown.
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1)))
        arrange(gib)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED  # the only entity reached no result
        result = results.json_output.json_result
        assert result["entities"] == [] and result["summary"]["pending"] == [LOOKUP_IP]
        assert (
            "No entity reached a result" in results.output_message
            and f"{phrase}: not searched - re-run" in results.output_message
        )
        assert "Traceback" not in results.output_message and platform.updated_entities == []

    def test_a_5xx_on_one_collection_beside_a_match_elsewhere_completes_with_the_note(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(LOOKUP_IP, _hits(("ioc/common", 1), ("malware/cnc", 1)))
        gib.set_updated_pages("malware/cnc", [_page([_rec(1, cnc=LOOKUP_IP)])])
        gib.fail("updated", 503, "<html>bad gateway</html>", times=1)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        item = entity(action_output)
        assert item["found"] is True and any(
            n == "ioc/primary did not answer (HTTP 503 after the SDK's retries): not searched - re-run"
            for n in item["notes"]
        )
        assert "1 collection pull(s) could not be searched" in results.output_message

    @pytest.mark.parametrize(
        ("exc", "phrase"),
        [
            (requests.exceptions.ReadTimeout("synthetic read timeout"), "timeout"),
            (requests.exceptions.SSLError("certificate verify failed"), "TLS handshake"),
        ],
    )
    def test_a_timeout_or_tls_failure_on_a_collection_fails_the_run(
        self, exc, phrase, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1), ("suspicious_ip/tor_node", 1)))
        gib.raise_on("updated", exc)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and phrase in results.output_message
        assert gib.calls("updated") == 1 and "Traceback" not in results.output_message

    @pytest.mark.parametrize(
        ("status", "body", "phrase"),
        [
            (401, {"code": 1, "message": "Unauthorized"}, "rejected the credentials"),
            (429, {"code": 9, "message": "Too many"}, "unavailable (HTTP 429)"),
            (200, {"count": 0, "seqUpdate": 1}, "instead of an object with an 'items' list"),
        ],
        ids=["401", "429", "wrong shape"],
    )
    def test_a_401_429_or_wrong_shape_on_a_collection_fails_the_run(
        self, status, body, phrase, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1)))
        gib.fail("updated", status, body)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and phrase in results.output_message

    def test_a_first_page_400_is_retried_once_and_then_answers(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1)))
        gib.fail_sequence("updated", [(400, ""), (200, _page([_rec(1, cnc=LOOKUP_IP)]))])

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        assert (
            entity(action_output)["found"] is True and len(lookups(gib_session, "malware/cnc")) == 3
        )  # 400, page, terminal page

    def test_two_first_page_400s_are_a_note_and_pending_without_a_match(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1)))
        gib.fail_sequence("updated", [(400, ""), (400, "")])

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        # The pending reason names the class (the slug stripped: one entry per class), not a value.
        assert "answered HTTP 400 twice" in results.output_message and results.json_output.json_result["summary"][
            "pending"
        ] == [LOOKUP_IP]

    def test_a_400_after_a_page_keeps_the_records_as_partial(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 1)
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 2)))
        # malware/cnc is paged tie-safe, so a full page that is one cursor position is read again larger before it is
        # delivered. The mock sequence follows that request order: the page, its larger re-read (two positions, so it
        # is delivered), then the 400 on the next page.
        first = _page([_rec(1, cnc=LOOKUP_IP)])
        gib.fail_sequence(
            "updated", [(200, first), (200, _page([_rec(1, cnc=LOOKUP_IP), _rec(2, cnc="203.0.113.77")])), (400, "")]
        )

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Max records": "5"})

        item = entity(action_output)
        assert item["found"] is True and _collection(item, "malware/cnc")["records"] == 1
        assert any(n.startswith("partial: malware/cnc answered HTTP 400") for n in item["notes"])

    # -- time budget ---------------------------------------------------------------------------

    def test_a_slice_spent_before_the_next_collection_stops_the_entity_as_partial(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        clock = FakeClock()
        monkeypatch.setattr("group_ib_ti.core.enrichment._clock", clock)
        monkeypatch.setattr("group_ib_ti.core.feed._clock", clock)
        gib.on_updated = clock.ticker(70)  # every feed request costs more than the 60 s budget
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1), ("suspicious_ip/tor_node", 1), ("attacks/ddos", 1)))
        gib.set_updated_pages("malware/cnc", [_page([_rec(1, cnc=LOOKUP_IP)])])

        run(
            search_ti,
            [create_entity(LOOKUP_IP, EntityType.ADDRESS)],
            {"Max records": "1"},
            input_context=deadline_in(100),
        )

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED
        item = entity(action_output)
        assert (
            item["found"] is True and len(gib.updated_requests) == 1
        )  # the bound stops malware/cnc after one page; nothing else is started
        # Attacks/ddos kept nothing, so no row and no note
        # names it.
        assert any(
            n.startswith("partial: the time budget was spent before") and "suspicious_ip/tor_node" in n
            for n in item["notes"]
        )
        assert not any("attacks/ddos" in n for n in item["notes"])
        assert [c["pulled"] for c in item["collections"]] == [True, False]

    def test_a_slice_spent_before_the_next_collection_with_nothing_seen_is_done_naming_what_was_not_searched(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        clock = FakeClock()
        monkeypatch.setattr("group_ib_ti.core.enrichment._clock", clock)
        monkeypatch.setattr("group_ib_ti.core.feed._clock", clock)
        gib.on_updated = clock.ticker(70)
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1), ("suspicious_ip/tor_node", 1)))

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], input_context=deadline_in(100))

        results = action_output.results
        # A slice spent part-way ends the entity with what was searched, naming the rest. A collection that failed
        # still leaves it pending.
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED
        assert results.json_output.json_result["summary"]["pending"] == [] and len(gib.updated_requests) == 1
        item = entity(action_output)
        assert (
            item["found"] is False
            and "not searched (time budget): suspicious_ip/tor_node - list them in Collections to search them"
            in item["notes"]
        )

    def test_entities_not_started_within_the_budget_are_pending(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        second = "198.51.100.77"
        for value in (LOOKUP_IP, second):
            gib.set_search_result(value, None)

        run(
            search_ti,
            [create_entity(LOOKUP_IP, EntityType.ADDRESS), create_entity(second, EntityType.ADDRESS)],
            input_context=EXPIRED_DEADLINE,
        )

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED
        assert [e["entity"] for e in results.json_output.json_result["entities"]] == [LOOKUP_IP]
        assert (
            results.json_output.json_result["summary"]["pending"] == [second]
            and "not started within the time budget" in results.output_message
        )

    # -- run-level -----------------------------------------------------------------------------

    def test_a_mid_run_failure_keeps_the_results_of_earlier_entities(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        second = "198.51.100.77"
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1)))
        gib.set_updated_pages("malware/cnc", [_page([_rec(1, cnc=LOOKUP_IP)])])
        # A /search 5xx is a note now, so the run-level failure here is a 401 - the pin is unchanged.
        gib.fail("search", 401, "<html>unauthorized</html>", after=1)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS), create_entity(second, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert (
            "rejected the credentials (HTTP 401)" in results.output_message
            and "Results for 1 of 2 entities were kept" in results.output_message
        )
        result = results.json_output.json_result
        assert [e["entity"] for e in result["entities"]] == [LOOKUP_IP] and result["summary"]["pending"] == [second]

    def test_an_oversized_result_drops_the_records_and_says_so(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        monkeypatch.setattr("group_ib_ti.core.enrichment.RESULT_SIZE_SHARE", 1e-9)
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1)))
        gib.set_updated_pages("malware/cnc", [_page([_rec(1, cnc=LOOKUP_IP)])])

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        item = entity(action_output)
        assert item["found"] is True and item["records"] == {} and any("records omitted" in n for n in item["notes"])
        assert _collection(item, "malware/cnc")["records"] == 1

    def test_no_entity_identifier_reaches_the_log(
        self, caplog: pytest.LogCaptureFixture, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1)))
        gib.set_updated_pages("malware/cnc", [_page([_rec(1, cnc=LOOKUP_IP)])])

        with caplog.at_level("INFO"):  # Nothing identifying at INFO (urllib3 prints the query string at DEBUG)
            run(
                search_ti,
                [
                    create_entity(LOOKUP_IP, EntityType.ADDRESS),
                    create_entity("user-1@example.invalid", EntityType.USER),
                ],
            )

        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        assert (
            LOOKUP_IP not in caplog.text
            and "user-1@example.invalid" not in caplog.text
            and "analyst@example.com" not in caplog.text
        )


def test_the_definition_declares_the_parameters_and_the_stable_schema() -> None:
    doc = yaml.safe_load((INTEGRATION_PATH / "actions" / "search_ti.yaml").read_text(encoding="utf-8"))
    assert doc["name"] == "Search TI" and doc["script_result_name"] == "is_success"
    params = {p["name"]: p for p in doc["parameters"]}
    # Search TI has `Create insight` (default true) and `Also ask global search` (default false - /search is not
    # asked on defaults).
    assert set(params) == {
        "Collections",
        "Also ask global search",
        "Search tag",
        "Max records",
        "Mask sensitive data",
        "Create insight",
    }
    assert (
        str(params["Also ask global search"]["default_value"]).lower() == "false"
        and params["Also ask global search"]["type"] == "boolean"
    )
    # The switch defaults off; the description names what may require it on.
    assert (
        params["Max records"]["default_value"] == "10"
        and str(params["Mask sensitive data"]["default_value"]).lower() == "false"
    )
    assert (
        "PCI DSS" in params["Mask sensitive data"]["description"]
        and "exactly one" in params["Search tag"]["description"]
    )
    example = json.loads(result_example(doc))
    assert set(example["summary"]) == SUMMARY_KEYS and example["summary"]["entity_type"] == "search"
    for row in example["entities"]:
        assert set(row) == SEARCH_KEYS
        for collection in row["collections"]:
            assert set(collection) == {
                "collection",
                "pulled",
                "records",
                "search_count",
                "via",
                "status",
            }
    assert not re.search(r"\d{1,3}(?:\.\d{1,3}){3}", json.dumps(example)) or "198.51.100." in json.dumps(example)


def test_the_legacy_search_and_async_actions_are_gone() -> None:
    for stem in (
        "get_ti_search_info",
        "get_ti_search_info_by_collection",
        "get_collection_info_async",
        "get_graph_info",
    ):
        assert (
            not (INTEGRATION_PATH / "actions" / f"{stem}.py").exists()
            and not (INTEGRATION_PATH / "actions" / f"{stem}.yaml").exists()
        ), stem

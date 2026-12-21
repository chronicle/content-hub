"""``core.links``: the Group-IB portal link of a record, and the check every link passes before it is shown.

A link is shown to an analyst (an alert's description and source URL, an insight), so it is either one the
integration can vouch for - https, on the portal's host, nothing in it that is not an address - or it is not shown.
"""

from __future__ import annotations

import pytest

from group_ib_ti.core.case_feeds import CONNECTOR_COLLECTIONS, record_id
from group_ib_ti.core.links import PORTAL_HOSTS, record_description, record_portal_link, safe_link

from ..common import synthetic_records

PORTAL = "https://tap.group-ib.com/"


class TestALinkThatMayBeShown:
    @pytest.mark.parametrize(
        "link",
        [
            "http://tap.group-ib.com/cd/accounts?id=a1",  # not https
            "https://tap.group-ib.com.evil.example/x",
            "https://evil.example/tap.group-ib.com",
            "https://user:pass@tap.group-ib.com/x",
            "https://tap.group-ib.com/x y",
            'https://tap.group-ib.com/x"onmouseover="',
            "https://tap.group-ib.com/<script>",
            "javascript:alert(1)",
            "data:text/html,x",
            "https://tap.group-ib.com/" + "a" * 600,
            "https://tap.group-ib.com/x\x00y",
            "https://tap.group-ib.com/x\x7f",
            "https://tap.group-ib.com/x#\u202egnp.exe",  # a direction override: shown reversed
            "https://tap.group-ib.com/x\u200b",
            "",
            None,
            42,
        ],
    )
    def test_anything_else_is_not(self, link) -> None:
        assert safe_link(link, PORTAL_HOSTS) is None

    def test_a_portal_address_is(self) -> None:
        assert safe_link(PORTAL + "cd/accounts?id=a1", PORTAL_HOSTS) == PORTAL + "cd/accounts?id=a1"


class TestTheLinkOfARecord:
    @pytest.mark.parametrize("collection", sorted(CONNECTOR_COLLECTIONS))
    def test_every_collection_the_connector_reads_has_one(self, collection: str) -> None:
        profile = CONNECTOR_COLLECTIONS[collection]
        for record in synthetic_records(collection):
            rid = record_id(profile, record)
            link = record_portal_link(collection, record, rid)
            assert link is not None and link.startswith(PORTAL), collection
            assert safe_link(link, PORTAL_HOSTS) == link
            assert rid.split(":")[-1] in link or rid in link, collection

    @pytest.mark.parametrize(
        "own",
        [
            "https://tap.group-ib.com/logout?next=https://evil.example",  # on the portal's host, another page
            "https://tap.group-ib.com/cd/accounts?id=another",
            "https://evil.example/x",
            "javascript:alert(1)",
            "https://user:pw@tap.group-ib.com/x",
            "",
            None,
        ],
    )
    def test_the_link_is_always_the_built_one_whatever_the_record_carries(self, own) -> None:
        link = record_portal_link("compromised/account_group", {"portalLink": own}, "a1")
        assert link == PORTAL + "cd/accounts?id=a1"

    @pytest.mark.parametrize("rid", ["", None, "a b", "a&x=<y>", "a#frag", "x" * 200, ["a1"], {"id": "a1"}, True])
    def test_an_id_that_is_not_a_plain_token_gives_no_link(self, rid) -> None:
        assert record_portal_link("compromised/account_group", {}, rid) is None

    @pytest.mark.parametrize(
        ("collection", "record"),
        [
            ("compromised/messenger", {"chatStat": {"id": "1&x=<y>"}}),
            ("compromised/messenger", {"chatStat": {"id": None}}),
            ("compromised/messenger", {}),
            ("compromised/discord", {"channel": {"id": "7 or 1=1"}}),
            ("compromised/discord", {"channel": None}),
        ],
    )
    def test_a_chat_record_without_a_usable_chat_id_gives_no_link(self, collection: str, record: dict) -> None:
        assert record_portal_link(collection, record, "abc123") is None

    def test_a_collection_the_library_has_no_page_for_gives_no_link(self) -> None:
        assert record_portal_link("no/such_collection", {}, "a1") is None


class TestTheDescriptionOfAnAlert:
    def test_it_names_the_collection_the_id_and_the_link(self) -> None:
        text = record_description("darkweb/forums", "abc123", PORTAL + "ta/darkweb?id=abc123")
        assert text == "Group-IB TI darkweb/forums record abc123 - " + PORTAL + "ta/darkweb?id=abc123"

    def test_without_a_link_it_still_names_the_record(self) -> None:
        assert record_description("darkweb/forums", "abc123", None) == "Group-IB TI darkweb/forums record abc123"

    @pytest.mark.parametrize("rid", ["a b<script>", "", None, "x" * 200])
    def test_an_id_that_is_not_a_plain_token_is_left_out(self, rid) -> None:
        assert record_description("darkweb/forums", rid, None) == "Group-IB TI darkweb/forums record"


class TestTheHostsAnInsightMayLinkTo:
    def test_the_portal_and_the_host_of_the_configured_api_url(self) -> None:
        from group_ib_ti.core.links import insight_hosts

        assert insight_hosts("https://ti.customer.example/api/v2/") == PORTAL_HOSTS | {"ti.customer.example"}

    @pytest.mark.parametrize("url", ["", None, "not a url", "https://"])
    def test_an_api_url_without_a_host_adds_nothing(self, url) -> None:
        from group_ib_ti.core.links import insight_hosts

        assert insight_hosts(url) == PORTAL_HOSTS


def test_the_connector_object_keeps_the_api_url_it_read() -> None:
    import types

    from group_ib_ti.core.utils_manager import GIBConnector

    siemplify = types.SimpleNamespace(LOGGER=types.SimpleNamespace(info=lambda *a, **k: None))
    connector = GIBConnector(siemplify)
    assert connector.api_url == ""
    connector.credentials(("analyst@example.com", "key", " https://ti.customer.example/api/v2/ "), True)
    assert connector.api_url == "https://ti.customer.example/api/v2/"

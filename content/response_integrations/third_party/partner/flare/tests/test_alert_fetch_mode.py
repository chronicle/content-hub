from __future__ import annotations

from ..core.FlareManager import FlareManager
from ..core.IngestionPipeline import IngestionPipeline, normalize_fetch_mode, risks_to_severities
from .core.product import Flare


_ALL_SEVERITIES = [
    {"key": "info", "label": "info"},
    {"key": "low", "label": "low"},
    {"key": "medium", "label": "medium"},
    {"key": "high", "label": "high"},
    {"key": "critical", "label": "critical"},
]
_ALL_SOURCE_TYPES = [
    {"key": "leak", "label": "leak"},
    {"key": "listing", "label": "listing"},
    {"key": "blog_post", "label": "blog_post"},
]


class _StubFlare:
    def __init__(self, alerts: list, pages: dict, *, full_catalog: bool = False) -> None:
        self.alerts = alerts
        self.pages = pages
        self.full_catalog = full_catalog
        self.identifier_calls: list = []
        self.event_calls: list = []

    def list_alert_rules(self) -> list:
        return self.alerts

    def fetch_identifier_events_page(self, identifier_id, **kwargs) -> dict:
        self.identifier_calls.append((str(identifier_id), kwargs))
        page = self.pages.get(str(identifier_id), {"items": [], "next": None})
        if isinstance(page, list):
            calls = sum(1 for called_id, _kwargs in self.identifier_calls if called_id == str(identifier_id))
            return page[min(calls - 1, len(page) - 1)]
        return page

    def fetch_events_page(self, **kwargs) -> dict:
        self.event_calls.append(kwargs)
        page = getattr(self, "tenant_page", None)
        if isinstance(page, dict):
            return page
        return {"items": [], "next": None}

    def enrich_event(self, event: dict) -> dict:
        return event

    def list_severity_options(self) -> list:
        if self.full_catalog:
            return list(_ALL_SEVERITIES)
        return [{"key": "high", "label": "high"}, {"key": "critical", "label": "critical"}]

    def list_source_type_options(self) -> list:
        if self.full_catalog:
            return list(_ALL_SOURCE_TYPES)
        return [{"key": "leak", "label": "leak"}, {"key": "listing", "label": "listing"}]


def _pipeline(stub: _StubFlare) -> IngestionPipeline:
    return IngestionPipeline(
        flare_manager=stub,
        tenant_id=747671,
        severity_filter="high,critical",
        source_types_filter="leak,listing",
        ingest_full_event=False,
        backfill_range_days="0",
        max_events=5,
        fetch_mode="Alerts",
    )


class TestFetchMode:
    def test_risks_map_to_severity_names(self) -> None:
        assert risks_to_severities([2, 3, 4, 5]) == ["low", "medium", "high", "critical"]
        assert normalize_fetch_mode("Events") == "events"
        assert normalize_fetch_mode("Alerts") == "alerts"

    def test_alerts_mode_searches_each_identifier_feed(self) -> None:
        stub = _StubFlare(
            alerts=[
                {
                    "id": 436059,
                    "name": "test ",
                    "tenant_id": 747671,
                    "feed_definition": {"type": "identifier", "id": 23077811},
                    "search_types": ["leak", "listing"],
                    "risks": [4, 5],
                    "alert_channel": {
                        "id": 218400,
                        "name": "Flare Test Channel",
                        "type": "jira",
                    },
                },
                {
                    "tenant_id": 747671,
                    "feed_definition": {"type": "group", "id": 9},
                    "search_types": ["paste"],
                    "risks": [1],
                },
                {
                    "tenant_id": 1,
                    "feed_definition": {"type": "identifier", "id": 99},
                    "search_types": ["bot"],
                    "risks": [5],
                },
            ],
            pages={
                "23077811": {
                    "items": [{"metadata": {"uid": "listing/src/1", "matched_at": "2026-01-01T00:00:00Z"}}],
                    "next": None,
                }
            },
        )
        summary = _pipeline(stub).run({})

        assert summary["fetched"] == 1
        assert summary["findings"][0]["metadata"]["uid"] == "listing/src/1"
        assert len(stub.identifier_calls) == 1
        identifier_id, kwargs = stub.identifier_calls[0]
        assert identifier_id == "23077811"
        assert kwargs["severities"] == ["high", "critical"]
        assert kwargs["source_types"] == ["leak", "listing"]
        assert summary["findings"][0]["_flare_alert_rule"] == {
            "alert_id": 436059,
            "alert_name": "test ",
            "alert_channel_id": 218400,
            "alert_channel_name": "Flare Test Channel",
            "alert_channel_type": "jira",
            "search_types": ["leak", "listing"],
            "risks": [4, 5],
        }
        assert "436059" in summary["checkpoint"]["alert_feeds"]
        assert "99" not in summary["checkpoint"]["alert_feeds"]

    def test_empty_connector_filters_match_events_mode(self) -> None:
        """Blank UI filters stay the full catalog in Events mode.

        Alerts mode sends the alert rule's risks and search_types when the
        connector filters are blank.
        """
        alerts = [
            {
                "id": 436059,
                "name": "test ",
                "tenant_id": 747671,
                "feed_definition": {"type": "identifier", "id": 23077811},
                "search_types": ["leak"],
                "risks": [5],
            }
        ]
        pages = {"23077811": {"items": [], "next": None}}
        alerts_stub = _StubFlare(alerts, pages, full_catalog=True)
        events_stub = _StubFlare(alerts, pages, full_catalog=True)
        common = dict(
            tenant_id=747671,
            severity_filter="",
            source_types_filter="",
            ingest_full_event=False,
            backfill_range_days="0",
            max_events=5,
        )
        IngestionPipeline(flare_manager=alerts_stub, fetch_mode="Alerts", **common).run({})
        IngestionPipeline(flare_manager=events_stub, fetch_mode="Events", **common).run({})

        _identifier_id, alert_kwargs = alerts_stub.identifier_calls[0]
        event_kwargs = events_stub.event_calls[0]
        assert event_kwargs["severities"] == ["info", "low", "medium", "high", "critical"]
        assert event_kwargs["source_types"] == ["leak", "listing", "blog_post"]
        assert alert_kwargs["severities"] == ["critical"]
        assert alert_kwargs["source_types"] == ["leak"]

    def test_alerts_mode_ignores_connector_severity_filter(self) -> None:
        """Connector Severity Filter is discarded; each alert's risks are used."""
        stub = _StubFlare(
            alerts=[
                {
                    "id": 436059,
                    "tenant_id": 747671,
                    "feed_definition": {"type": "identifier", "id": 23077811},
                    "search_types": ["listing"],
                    "risks": [2, 3, 4, 5],
                },
                {
                    "id": 437914,
                    "tenant_id": 747671,
                    "feed_definition": {"type": "identifier", "id": 22419757},
                    "search_types": ["listing"],
                    "risks": [5],
                },
            ],
            pages={
                "23077811": {"items": [], "next": None},
                "22419757": {"items": [], "next": None},
            },
            full_catalog=True,
        )
        IngestionPipeline(
            flare_manager=stub,
            tenant_id=747671,
            severity_filter="info,high",
            source_types_filter="listing",
            ingest_full_event=False,
            backfill_range_days="0",
            fetch_mode="Alerts",
        ).run({})

        assert len(stub.identifier_calls) == 2
        by_id = {call[0]: call[1] for call in stub.identifier_calls}
        assert by_id["23077811"]["severities"] == ["low", "medium", "high", "critical"]
        assert by_id["23077811"]["source_types"] == ["listing"]
        assert by_id["22419757"]["severities"] == ["critical"]
        assert by_id["22419757"]["source_types"] == ["listing"]

    def test_alerts_mode_ignores_connector_source_types_filter(self) -> None:
        """Connector Source Types Filter is discarded; alert search_types are used."""
        stub = _StubFlare(
            alerts=[
                {
                    "id": 436059,
                    "tenant_id": 747671,
                    "feed_definition": {"type": "identifier", "id": 23077811},
                    "search_types": ["listing", "bot"],
                    "risks": [5],
                },
            ],
            pages={"23077811": {"items": [], "next": None}},
            full_catalog=True,
        )
        stub.list_source_type_options = lambda: [
            {"key": "listing", "label": "listing"},
            {"key": "paste", "label": "paste"},
            {"key": "bot", "label": "bot"},
        ]
        IngestionPipeline(
            flare_manager=stub,
            tenant_id=747671,
            severity_filter="critical",
            source_types_filter="listing,paste",
            ingest_full_event=False,
            backfill_range_days="0",
            fetch_mode="Alerts",
        ).run({})

        assert len(stub.identifier_calls) == 1
        assert stub.identifier_calls[0][1]["source_types"] == ["listing", "bot"]
        assert stub.identifier_calls[0][1]["severities"] == ["critical"]

    def test_empty_filters_send_alert_risks_and_search_types(self) -> None:
        """Blank severity and category filters send the alert rule values."""
        alert_types = [
            "ad",
            "blog_post",
            "bot",
            "forum_post",
            "listing",
            "stealer_log",
        ]
        stub = _StubFlare(
            alerts=[
                {
                    "id": 445042,
                    "tenant_id": 747671,
                    "feed_definition": {"type": "identifier", "id": 23077811},
                    "search_types": alert_types,
                    "risks": [2, 3, 4, 5],
                },
            ],
            pages={"23077811": {"items": [], "next": None}},
            full_catalog=True,
        )
        IngestionPipeline(
            flare_manager=stub,
            tenant_id=747671,
            severity_filter="",
            source_types_filter="",
            ingest_full_event=False,
            backfill_range_days="0",
            fetch_mode="Alerts",
        ).run({})

        assert len(stub.identifier_calls) == 1
        assert stub.identifier_calls[0][1]["source_types"] == alert_types
        assert stub.identifier_calls[0][1]["severities"] == [
            "low",
            "medium",
            "high",
            "critical",
        ]

    def test_tenant_alert_uses_the_tenant_feed(self) -> None:
        """A tenant rule with a null id searches the tenant event feed."""
        search_types = ["listing", "bot"]
        stub = _StubFlare(
            alerts=[
                {
                    "id": 445042,
                    "name": "Alert_tenant",
                    "tenant_id": 747671,
                    "feed_definition": {"type": "tenant", "id": None},
                    "search_types": search_types,
                    "risks": [2, 3, 4],
                }
            ],
            pages={},
            full_catalog=True,
        )
        stub.tenant_page = {"items": [], "next": None}
        IngestionPipeline(
            flare_manager=stub,
            tenant_id=747671,
            severity_filter="info,critical",
            source_types_filter="paste",
            ingest_full_event=False,
            backfill_range_days="0",
            fetch_mode="Alerts",
        ).run({})

        assert stub.identifier_calls == []
        assert len(stub.event_calls) == 1
        # Connector filters ignored; risks [2,3,4] → low, medium, high.
        assert stub.event_calls[0]["severities"] == ["low", "medium", "high"]
        assert stub.event_calls[0]["source_types"] == search_types

    def test_later_alert_drops_events_already_fetched(self) -> None:
        """An event UID collected from an earlier alert is not enriched again."""
        shared = {"metadata": {"uid": "listing/src/same", "matched_at": "2026-01-01T00:00:00Z"}}
        identifier_only = {
            "metadata": {"uid": "listing/src/identifier", "matched_at": "2026-01-01T00:01:00Z"}
        }
        tenant_only = {
            "metadata": {"uid": "listing/src/tenant", "matched_at": "2026-01-01T00:02:00Z"}
        }
        stub = _StubFlare(
            alerts=[
                {
                    "id": 436059,
                    "tenant_id": 747671,
                    "feed_definition": {"type": "identifier", "id": 23077811},
                    "search_types": ["listing"],
                    "risks": [2, 3, 4, 5],
                },
                {
                    "id": 437914,
                    "tenant_id": 747671,
                    "feed_definition": {"type": "identifier", "id": 22419757},
                    "search_types": ["listing"],
                    "risks": [5],
                },
                {
                    "id": 445042,
                    "tenant_id": 747671,
                    "feed_definition": {"type": "tenant", "id": None},
                    "search_types": ["listing", "bot"],
                    "risks": [1, 2, 3, 4, 5],
                },
            ],
            pages={
                "23077811": {"items": [shared, identifier_only], "next": None},
            },
            full_catalog=True,
        )
        stub.tenant_page = {"items": [shared, tenant_only], "next": None}
        enriched = []

        def _enrich(event):
            enriched.append(event["metadata"]["uid"])
            return event

        stub.enrich_event = _enrich
        summary = IngestionPipeline(
            flare_manager=stub,
            tenant_id=747671,
            severity_filter="high,medium,low",
            source_types_filter="",
            ingest_full_event=True,
            backfill_range_days="0",
            fetch_mode="Alerts",
        ).run({})

        # Connector filters ignored, so both identifier alerts run (not only
        # those that overlap the Severity Filter).
        assert [call_id for call_id, _kwargs in stub.identifier_calls] == [
            "23077811",
            "22419757",
        ]
        assert len(stub.event_calls) == 1
        assert enriched == [
            "listing/src/same",
            "listing/src/identifier",
            "listing/src/tenant",
        ]
        assert [event["metadata"]["uid"] for event in summary["findings"]] == enriched
        assert summary["findings"][0]["_flare_alert_rule"]["alert_id"] == 436059
        assert summary["findings"][2]["_flare_alert_rule"]["alert_id"] == 445042
        assert "436059" in summary["checkpoint"]["alert_feeds"]
        assert "437914" in summary["checkpoint"]["alert_feeds"]
        assert "445042" in summary["checkpoint"]["alert_feeds"]

    def test_run_collects_every_page_before_packaging(self) -> None:
        stub = _StubFlare(
            alerts=[
                {
                    "id": 436059,
                    "tenant_id": 747671,
                    "feed_definition": {"type": "identifier", "id": 23077811},
                    "search_types": ["leak"],
                    "risks": [5],
                }
            ],
            pages={
                "23077811": [
                    {
                        "items": [
                            {"metadata": {"uid": "listing/src/1", "matched_at": "2026-01-01T00:00:00Z"}}
                        ],
                        "next": "cursor-2",
                    },
                    {
                        "items": [
                            {"metadata": {"uid": "listing/src/2", "matched_at": "2026-01-01T00:01:00Z"}}
                        ],
                        "next": None,
                    },
                ]
            },
            full_catalog=True,
        )
        summary = IngestionPipeline(
            flare_manager=stub,
            tenant_id=747671,
            severity_filter="",
            source_types_filter="",
            ingest_full_event=False,
            backfill_range_days="0",
            fetch_mode="Alerts",
        ).run({})

        assert summary["fetched"] == 2
        assert len(stub.identifier_calls) == 2
        assert stub.identifier_calls[1][1]["from_token"] == "cursor-2"
        assert summary["checkpoint"]["alert_feeds"]["436059"]["last_next_token"] == ""

    def test_timeout_keeps_the_cursor_for_the_next_run(self) -> None:
        stub = _StubFlare(
            alerts=[
                {
                    "id": 436059,
                    "tenant_id": 747671,
                    "feed_definition": {"type": "identifier", "id": 23077811},
                    "search_types": ["leak"],
                    "risks": [5],
                }
            ],
            pages={"23077811": {"items": [], "next": None}},
            full_catalog=True,
        )
        summary = IngestionPipeline(
            flare_manager=stub,
            tenant_id=747671,
            severity_filter="",
            source_types_filter="",
            ingest_full_event=False,
            backfill_range_days="0",
            fetch_mode="Alerts",
            deadline_monotonic=0,
        ).run(
            {
                "alert_feeds": {
                    "436059": {
                        "last_next_token": "cursor-2",
                        "last_processed_timestamp": "2026-01-01T00:00:00Z",
                    }
                }
            }
        )

        assert summary["fetched"] == 0
        assert stub.identifier_calls == []
        assert summary["checkpoint"]["alert_feeds"]["436059"]["last_next_token"] == "cursor-2"

    def test_no_alert_rules_returns_a_clear_message(self) -> None:
        stub = _StubFlare(alerts=[], pages={}, full_catalog=True)
        summary = IngestionPipeline(
            flare_manager=stub,
            tenant_id=747671,
            severity_filter="",
            source_types_filter="",
            ingest_full_event=False,
            backfill_range_days="0",
            fetch_mode="Alerts",
        ).run({})

        assert summary["fetched"] == 0
        assert summary["findings"] == []
        assert stub.identifier_calls == []
        assert "No alert rules were found" in summary["message"]

    def test_list_alert_rules_pages_with_next_cursor(self, flare: Flare) -> None:
        flare.set_pages(
            "GET",
            r"^/firework/v4/alerts/$",
            [
                {"items": [{"id": 1}], "next": "cursor-1"},
                {"items": [{"id": 2}], "next": None},
            ],
        )
        items = FlareManager(api_key="key", tenant_id=747671).list_alert_rules()

        assert [item["id"] for item in items] == [1, 2]
        assert flare.history[1].params["from"] == "cursor-1"
        assert flare.history[0].params["order_type"] == "asc"

    def test_identifier_feed_sends_alert_filters(self, flare: Flare) -> None:
        flare.set_response(
            "POST",
            r"^/firework/v4/events/identifiers/23077811/_search$",
            {"items": [], "next": None},
        )
        FlareManager(api_key="key", tenant_id=747671).fetch_identifier_events_page(
            23077811,
            severities=["low", "high"],
            source_types=["leak"],
        )

        assert flare.last.method == "POST"
        assert flare.last.path == "/firework/v4/events/identifiers/23077811/_search"
        assert flare.last.json["filters"] == {
            "severity": ["low", "high"],
            "type": ["leak"],
        }

from __future__ import annotations


class Config:
    # Set application name
    PROVIDER_NAME = "Group-IB TI"

    # Set up product metadata
    PRODUCT_TYPE = "SOAR"
    PRODUCT_NAME = "Google_Chronicle"
    PRODUCT_VERSION = "unknown"
    INTEGRATION = "Group-IB_TI_Chronicle"
    # Must equal `version` in pyproject.toml (tests/test_core/test_config.py enforces it); both feed
    # the User-Agent Group-IB support reads during triage.
    INTEGRATION_VERSION = "5.0"

    # Seconds between feed requests of the connectors' own walk (core/feed.FeedWalk). The TI API allows 1 request/s per
    # feed; ciaops 3.4.0 paces its own walks at the same second (3.2.1's default was 10 s).
    API_RATE_LIMIT_DELAY = 1.0

    # Set up Google Chronicle variables
    # - Alert
    GC_ALERT_VENDOR = "Group-IB"
    GC_ALERT_PRODUCT = "Group-IB"
    # Every alert's rule_generator starts with this; playbooks trigger on the prefix
    # (`startswith`), not on an exact match, because the rest of the string is per record.
    GC_RULE_GENERATOR_PREFIX = "Group-IB TI"
    # - Ping
    GC_PING = "Ping"
    # - Connector to create cases from the case-shaped collections
    GC_COLLECTION_CONNECTOR_SCRIPT_NAME = "TI Collection Connector"
    CONNECTOR_MAX_RECORDS_PER_RUN = 200
    CONNECTOR_PORTION_LIMIT = 100  # further clamped by core.feed.FEED_LIMITS per collection
    # - Connector over ioc/primary (fallback for tenants without Group-IB SIEM ingestion)
    GC_IOC_CONNECTOR_SCRIPT_NAME = "TI IoC Connector"
    IOC_CONNECTOR_MAX_RECORDS_PER_RUN = 500  # the feed carries ~3,000 records/day
    # - Graph API (was Get-Graph-Info)
    GC_GET_WHOIS_SCRIPT_NAME = "Get WHOIS"
    # - Search API (was Get-TI-Search-Info and Get-TI-Search-Info-By-Collection)
    GC_SEARCH_TI_SCRIPT_NAME = "Search TI"
    # - Enrichment actions
    GC_ENRICH_IOC_SCRIPT_NAME = "Enrich IoC"
    GC_GET_RISK_SCORE_SCRIPT_NAME = "Get Risk Score"
    GC_SEARCH_COMPROMISED_EMAIL_SCRIPT_NAME = "Search Compromised Email"
    GC_SEARCH_CVE_SCRIPT_NAME = "Search CVE"
    GC_SUMMARIZE_IOC_SCRIPT_NAME = "Summarize IoC"
    GC_GET_TI_RECORD_SCRIPT_NAME = "Get TI Record by ID"
    # - One report by id, and its PDF as an attachment.
    GC_GET_REPORT_SCRIPT_NAME = "Get Report"
    GC_ATTACH_REPORT_PDF_SCRIPT_NAME = "Attach Report PDF"
    # - The Incident Management Center - one connector, three actions.
    GC_IMC_CONNECTOR_SCRIPT_NAME = "TI IMC Incidents Connector"
    IMC_CONNECTOR_MAX_INCIDENTS_PER_RUN = 100  # the server page; a smaller value cannot be honoured
    GC_GET_IMC_INCIDENT_SCRIPT_NAME = "Get IMC Incident"
    GC_LIST_IMC_MATCHES_SCRIPT_NAME = "List IMC Incident Matches"
    GC_RESOLVE_IMC_MATCHES_SCRIPT_NAME = "Resolve IMC Matches"

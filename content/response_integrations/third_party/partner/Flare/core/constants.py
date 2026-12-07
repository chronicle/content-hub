"""Shared constants for the Flare - Google SecOps integration."""
from __future__ import annotations

INTEGRATION_NAME = "Flare"
DEVICE_PRODUCT = "Flare"
PRODUCT_NAME = "Flare"
# Distinct marker so SOAR alerts can be verified as connector-sourced.
# Also used as AlertInfo.rule_generator for closed-case remediation lookup.
VENDOR_NAME = "Flare"

# Action script names
PING_SCRIPT_NAME = f"{INTEGRATION_NAME} - Ping"
GET_EVENT_DETAILS_SCRIPT_NAME = f"{INTEGRATION_NAME} - Get Event Details"
GET_EVENT_FIELD_DETAILS_SCRIPT_NAME = f"{INTEGRATION_NAME} - Get Event Field Details"
GET_EVENT_AI_INSIGHTS_SCRIPT_NAME = f"{INTEGRATION_NAME} - Get Event AI Insights"
EXECUTE_EVENT_ACTION_SCRIPT_NAME = f"{INTEGRATION_NAME} - Execute Event Action"
EXPLAIN_IDENTIFIER_MATCH_SCRIPT_NAME = f"{INTEGRATION_NAME} - Explain Identifier Match"
SEARCH_GLOBAL_DATA_SCRIPT_NAME = f"{INTEGRATION_NAME} - Search Global Data"
GET_GLOBAL_SEARCH_QUOTA_SCRIPT_NAME = f"{INTEGRATION_NAME} - Get Global Search Quota"
LIST_IDENTIFIERS_SCRIPT_NAME = f"{INTEGRATION_NAME} - List Identifiers"
GET_IDENTIFIER_DETAILS_SCRIPT_NAME = f"{INTEGRATION_NAME} - Get Identifier Details"
SET_IDENTIFIER_STATUS_SCRIPT_NAME = f"{INTEGRATION_NAME} - Set Identifier Status"
LIST_ALERTS_SCRIPT_NAME = f"{INTEGRATION_NAME} - List Alerts"
GET_ALERT_DETAILS_SCRIPT_NAME = f"{INTEGRATION_NAME} - Get Alert Details"
LIST_ALERT_CHANNELS_SCRIPT_NAME = f"{INTEGRATION_NAME} - List Alert Channels"
LIST_ENTITIES_SCRIPT_NAME = f"{INTEGRATION_NAME} - List Entities"
GET_ENTITY_DETAILS_SCRIPT_NAME = f"{INTEGRATION_NAME} - Get Entity Details"
EXECUTE_CREDENTIAL_ACTION_SCRIPT_NAME = f"{INTEGRATION_NAME} - Execute Credential Action"
UPDATE_TENANT_METADATA_SCRIPT_NAME = f"{INTEGRATION_NAME} - Update Tenant Metadata"
LIST_ENTITY_RELATIONS_SCRIPT_NAME = f"{INTEGRATION_NAME} - List Entity Relations"

# Connector
THREAT_FINDINGS_CONNECTOR_NAME = "Flare Connector"
CHECKPOINT_PROPERTY_KEY = "flare_ingestion_checkpoint"
REMEDIATION_PROPERTY_KEY = "flare_remediation_state"

# Flare API endpoints
ENDPOINT_EVENTS_SEARCH = "/firework/v4/events/tenant/_search"
ENDPOINT_IDENTIFIER_FEED = "/firework/v4/events/identifiers/{identifier_id}/_search"
ENDPOINT_EVENTS_DETAIL = "/firework/v4/events/"
ENDPOINT_EVENT_ACTIONS = "/firework/v4/events/actions"
ENDPOINT_FILTER_SEVERITIES = "/firework/v4/events/filters/severities"
ENDPOINT_FILTER_TYPES = "/firework/v4/events/filters/types"
ENDPOINT_TENANTS = "/firework/v2/me/tenants"
# Paths verified against https://api.docs.flare.io OpenAPI; one-line corrections.
ENDPOINT_EVENTS_EXPAND = "/firework/v4/events/_expand"
ENDPOINT_EVENTS_AI_ASSISTANCE = "/firework/v2/activities/{index}/{source}/{id}/ai_assistance"
ENDPOINT_EVENTS_EXPLAIN_IDENTIFIER = (
    "/firework/v4/events/identifiers/{identifier_id}/_explain"
)
ENDPOINT_GLOBAL_SEARCH = "/firework/v4/events/global/_search"
ENDPOINT_GLOBAL_SEARCH_QUOTA = "/firework/v4/events/global/_search/quota"
ENDPOINT_IDENTIFIERS = "/firework/v4/identifiers/"
ENDPOINT_ALERTS = "/firework/v4/alerts/"
ENDPOINT_ALERT_CHANNELS = "/firework/v4/alerts/channels"
ENDPOINT_ASSET_ALERTS = "/firework/v2/assets/{asset_id}/alerts"
ENDPOINT_ASSET_TOGGLE = "/firework/v2/assets/{asset_id}/toggle"
ENDPOINT_ENTITIES_LIST = "/firework/v4/entities/global/_search"
ENDPOINT_ENTITIES = "/firework/v4/entities/"
ENDPOINT_EVENTS_CREDENTIAL_ACTIONS = "/firework/v4/credentials/actions"
ENDPOINT_EVENTS_TENANT_METADATA = "/firework/v4/events/tenant/metadata"
ENDPOINT_ENTITIES_RELATIONS = "/firework/v4/entities/{entity_id}/relations"

# Action inputs
EVENT_ACTION_TYPES = ("remediate", "ignore", "unignore", "unremediate")
EVENT_FIELD_EXPAND_OPTIONS = (
    "credentials",
    "cookies",
    "associated_events",
    "leaked_files",
    "leaked_file_extensions",
    "secrets",
    "secret_types",
)
IDENTIFIER_TYPE_OPTIONS = (
    "bin",
    "ip",
    "keyword",
    "azure_tenant",
    "domain",
    "search_query",
    "github_repository",
    "secret",
    "identity",
)
MAX_EVENT_ACTION_TARGETS = 10
DEFAULT_MAX_RECORDS = 50
HARD_MAX_RECORDS = 1000
OFFSET_PAGE_SIZE = 100

DEFAULT_FLARE_API_URL = "https://api.flare.io"
DEFAULT_FLARE_APP_URL = "https://app.flare.io"
DEFAULT_FLARE_DOCS_URL = "https://flare.io"
DEFAULT_FLARE_ACTION_BATCH_SIZE = 10
DEFAULT_FLARE_PAGE_SIZE = 10
# (connect timeout seconds, read timeout seconds) for outbound Flare HTTP.
DEFAULT_HTTP_TIMEOUT = (10, 60)
# SOAR SDK HTTP fallbacks (CaseFullDetails, closed-case lookups, etc.).
DEFAULT_SDK_HTTP_TIMEOUT = (10, 60)
# Closed-case search used by auto-remediate. Title is the case name, not rule_generator.
SOAR_CASE_SEARCH_PATH = "external/v1/search/CaseSearchEverything"
SOAR_CASE_DETAILS_PATH = "external/v1/cases/GetCaseFullDetails/{case_id}"
SOAR_SEARCH_PAGE_SIZE = 50
SOAR_TIME_RANGE_MODIFIED = 1
SOAR_DETAILS_GET_CAP = 25
# Overlap when querying closed cases so SOAR indexing lag cannot drop a close
# that happened near the previous checkpoint. Deduped via processed_alerts.
REMEDIATION_CLOSE_LOOKBACK_SECONDS = 300
MAX_BACKFILL_RANGE_DAYS = 180
MAX_FLARE_PAGE_SIZE = 10
# Package / integration release version (keep defs in sync).
INTEGRATION_VERSION = 2.15
# Sent on every Flare HTTP request (session default headers).
USER_AGENT = f"Flare-Google-SecOps-SOAR/{INTEGRATION_VERSION}"

# Jobs
UPDATE_CASE_DESCRIPTION_SCRIPT_NAME = f"{INTEGRATION_NAME} - Update Case Description"
UPDATE_CASE_DESCRIPTION_IDENTIFIER = "Flare_UpdateCaseDescription"
TEST_UPDATE_CASE_DESCRIPTION_BY_FIELDS_SCRIPT_NAME = (
    f"{INTEGRATION_NAME} - Test Update Case Description By Fields"
)
TEST_UPDATE_CASE_DESCRIPTION_BY_FIELDS_IDENTIFIER = (
    "Flare_TestUpdateCaseDescriptionByFields"
)
CASES_SYNC_LIMIT = 50
SEVERITY_OPTIONS = ("info", "low", "medium", "high", "critical")
# Alert rule risks[] on GET /firework/v4/alerts/ (1 = info … 5 = critical).
RISK_ID_TO_SEVERITY = {
    1: "info",
    2: "low",
    3: "medium",
    4: "high",
    5: "critical",
}
FETCH_MODE_EVENTS = "events"
FETCH_MODE_ALERTS = "alerts"
SEVERITY_TO_ALERT_PRIORITY = {
    "critical": 100,
    "high": 80,
    "medium": 60,
    "low": 40,
    "info": 20,
}
# Human labels for Flare event types and feed filter categories.
# Used for Source Types UI / tags — not alert names.
MD_TYPE_LABEL = {
    # Event types
    "leaked_credential": "Leaked credential",
    "valid_credential": "Valid credential",
    "invalid_credential": "Invalid credential",
    "mitigated_credential": "Mitigated credential",
    "stealer_log": "Stealer log",
    "bot": "Bot for sale",
    "ransomleak": "Ransomware leak",
    "cc": "Credit card",
    "forum_post": "Forum post",
    "forum_topic": "Forum topic",
    "forum_profile": "Forum profile",
    "seller": "Market seller",
    "listing": "Market listing",
    "chat_message": "Chat message",
    "blog_post": "Blog post",
    "paste": "Paste",
    "driller": "Source code",
    "driller_source_code": "Source code",
    "source_code_secret": "Secret in source code",
    "driller_forum_post": "Stack Exchange post",
    "driller_forum_topic": "Stack Exchange question",
    "driller_google": "Google result",
    "social_media_account": "Social media account",
    "lookalike": "Lookalike domain",
    "domain": "Lookalike domain",
    "domain_title": "Lookalike update",
    "domain_certificate": "Lookalike update",
    "domain_favicon": "Lookalike update",
    "domain_dns_records": "Lookalike update",
    "domain_ip_address": "Lookalike update",
    "domain_screenshot": "Lookalike update",
    "domain_whois_rdap": "Lookalike update",
    "service": "Exposed service",
    "bucket": "Exposed bucket",
    "bucket_object": "Exposed bucket file",
    "docker_repository": "Docker repository",
    "docker_image": "Docker image",
    "experimental": "Experimental",
    # Feed filter categories (query 1 filters.type)
    "infected_devices": "Stealer log",
    "financial_data": "Credit card",
    "forum_content": "Forum post",
    "profile": "Forum profile",
    "blog_content": "Blog post",
    "source_code": "Source code",
    "google": "Google result",
    "social_media": "Social media account",
    "buckets": "Exposed bucket",
}

# HTTP status codes
BAD_REQUEST = 400
UNAUTHORIZED = 401
FORBIDDEN = 403
NOT_FOUND = 404
TOO_MANY_REQUESTS = 429
SERVER_ERROR = 500

# https://api.docs.flare.io/concepts/rate-limits-and-quotas
# Limits are per organization. Search and basic are independent buckets.
# Stay slightly under Flare's caps so concurrent connector + playbook processes
# on the same host still fit after cross-process pacing.
FLARE_BASIC_REQUESTS_PER_SECOND = 3
FLARE_SEARCH_REQUESTS_PER_SECOND = 0.85
# Flare: on HTTP 429, wait 10 seconds before retrying.
FLARE_RATE_LIMIT_RETRY_WAIT_SECONDS = 10
FLARE_HTTP_RETRIES = 5
# Extra application-level 429 attempts after urllib3 retries are exhausted.
FLARE_RATE_LIMIT_APP_RETRIES = 3
# Entities search can return more than the connector event page size per call.
FLARE_ENTITIES_PAGE_SIZE = 50

# Operator-facing Flare HTTP messages (shared by manager + utils).
MSG_BAD_REQUEST = (
    "Invalid request to Flare. Check the connector filters and try again."
)
MSG_UNAUTHORIZED = (
    "Invalid API Key. Please check your credentials and try again."
)
MSG_FORBIDDEN = (
    "Access denied for this Flare Tenant ID. "
    "Verify the tenant ID and API key permissions."
)
MSG_NOT_FOUND = (
    "Requested Flare resource was not found. Verify the tenant ID and filters."
)
MSG_RATE_LIMIT = (
    "Flare rate limit reached after retries. Wait a moment and try again "
    "(Flare allows 4 basic requests/second and 1 search request/second per organization)."
)
MSG_SERVER_ERROR = (
    "Flare service is temporarily unavailable. Please try again later."
)

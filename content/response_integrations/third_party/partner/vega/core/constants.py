"""Shared constants for the Vega Google SecOps integration."""

from __future__ import annotations

INTEGRATION_NAME = "Vega"
DEVICE_PRODUCT = "Vega"
PRODUCT_NAME = "Vega"
VENDOR_NAME = "Vega"
ENTITY_TYPE_ALERT = "Alert"
ENTITY_TYPE_INCIDENT = "Incident"
SOAR_ALERT_TYPE_ALERT = "Vega Alert"
SOAR_ALERT_TYPE_INCIDENT = "Vega Incident"
SOAR_ALERT_TYPE_ALERT_EVENT = "Vega Alert Event"
SOAR_META_KEY = "_soar_meta"

PING_SCRIPT_NAME = f"{INTEGRATION_NAME} - Ping"
GET_ALERT_EVENTS_SCRIPT_NAME = f"{INTEGRATION_NAME} - Get Alert Events"
GET_INCIDENT_TIMELINE_SCRIPT_NAME = f"{INTEGRATION_NAME} - Get Incident Timeline"
GET_INCIDENT_DETAILS_SCRIPT_NAME = f"{INTEGRATION_NAME} - Get Incident Details"
UPDATE_ALERT_SCRIPT_NAME = f"{INTEGRATION_NAME} - Update Alert"
UPDATE_INCIDENT_SCRIPT_NAME = f"{INTEGRATION_NAME} - Update Incident"
APPLY_VEGA_LABELS_SCRIPT_NAME = f"{INTEGRATION_NAME} - Apply Vega Labels as Tags"
EXTRACT_RESET_PASSWORD_USER_SCRIPT_NAME = f"{INTEGRATION_NAME} - Extract Reset Password User"
GENERATE_RANDOM_PASSWORD_SCRIPT_NAME = f"{INTEGRATION_NAME} - Generate Random Password"
ADD_CASE_COMMENT_SCRIPT_NAME = f"{INTEGRATION_NAME} - Add Case Comment"
DEFAULT_PASSWORD_LENGTH = 16
MIN_PASSWORD_LENGTH = 12
# Avoid quotes, backslashes, and brackets so the value is safe in playbook JSON.
PASSWORD_SYMBOLS = "!@#$%^&*-_=+"

CONNECTOR_NAME = "Vega Alerts and Incidents Connector"
CHECKPOINT_PROPERTY_KEY = "vega_ingestion_checkpoint"

DEFAULT_API_ROOT = "https://api.vega.io"
LOGIN_PATH = "/api/v1/login_machine"
QUERY_PATH = "/api/v1/query"

DEFAULT_HTTP_TIMEOUT = (10, 60)
LOOKBACK_MIN = 1
LOOKBACK_MAX = 60
BACKFILL_MIN = 0
BACKFILL_MAX = 365
GRAPHQL_PAGE_SIZE = 50
ALERT_EVENTS_PAGE_SIZE = 100
ALERT_EVENTS_MAX_FETCH = 2500
# getAlertsEvents(alertIds) accepts at most this many ids per request.
ALERT_EVENTS_ID_BATCH = 10
# Default/cap for Max Events in Alert (connector param). Ingest stops paging
# getAlertsEvents at this value so it does not download 2500 rows to keep N.
MAX_EVENTS_PER_ALERT_DEFAULT = 50
MAX_EVENTS_PER_ALERT_MIN = 0
MAX_EVENTS_PER_ALERT_MAX = 200
# Kept for callers that still import the old name; prefer the connector param.
MAX_EVENTS_PER_ALERT = MAX_EVENTS_PER_ALERT_MAX
NESTED_RELATED_KEY = "nested_related_alerts"
SYNC_RESOLVED_STATUS = "RESOLVED"
# Jobs
SYNC_ALERTS_SCRIPT_NAME: str = f"{INTEGRATION_NAME} - Sync Alerts"
SYNC_ALERTS_IDENTIFIER: str = "Vega_SyncAlerts"
SYNC_ALERTS_TAG = "Vega"
VEGA_VERDICT_TAG_PREFIX = "Vega Verdict: "
# Case context: first Sync Alerts touch populated case priority from Vega.
CASE_PRIORITY_SEEDED_CONTEXT_KEY = "vega_case_priority_seeded"
CASE_ASSIGNEE_SEEDED_CONTEXT_KEY = "vega_case_assignee_seeded"
CASE_COMMENTS_SEEDED_CONTEXT_KEY = "vega_case_comments_seeded"
CASE_STATUS_SEEDED_CONTEXT_KEY = "vega_case_status_seeded"
# Last Vega incident lastUpdated/updatedAt (ms) for which we wrote a case insight.
CASE_INSIGHT_INCIDENT_UPDATED_MS_KEY = "vega_case_insight_incident_updated_ms"
# Set when Sync Alerts pushes SecOps close → Vega RESOLVED; blocks echo close back.
CASE_STATUS_CLOSED_FROM_SECOPS_CONTEXT_KEY = "vega_case_status_closed_from_secops"
# JSON list of label names both sides held after the last label sync (removal detection).
CASE_LABELS_SYNCED_CONTEXT_KEY = "vega_case_labels_synced"
LABEL_SYNC_CATEGORY_NAME = "Google SecOps"
LABEL_SYNC_COLOR = "BLUE"
CASES_SYNC_LIMIT = 50
# Sync Alerts stops starting new work after this, so it saves its watermark
# before SecOps kills the job (PythonProcess timeout, ~1229s on current tenants).
SYNC_JOB_TIME_BUDGET_SECONDS = 900
# Soft cap for Sync Alerts time-window getIncidents(updatedFrom) discovery.
VEGA_SYNC_RECENT_MAX = 1000
# getIncidents(incidentIds / vegaIncidentIds) batch size for Sync Alerts.
INCIDENT_ID_LOOKUP_BATCH = 100
# Escalation status rank for top-N signal selection (lower = first).
ESCALATION_RANK = {
    "ESCALATED": 0,
    "NOT_ESCALATED": 1,
    "FAILED": 2,
    "SKIPPED": 3,
}
# getAlerts(alertIds) accepts up to 1000 ids, and limit may be 1000.
ALERT_ID_LOOKUP_BATCH = 1000
# getAlerts(alertIds) for incident metadata. One request may carry this many
# UUIDs; the response is still paged with limit/offset.
ALERT_METADATA_ID_BATCH = 1000
TIMELINE_PAGE_SIZE = 100
TIMELINE_MAX_FETCH = 2500
TEST_RUN_MAX_FETCH = 5
MAX_CONSECUTIVE_429 = 6
RATE_LIMIT_FALLBACK_WAIT_SECONDS = 10
# Leave this much time to package cases and write the checkpoint before
# SecOps kills the connector (PythonProcessTimeout).
INGEST_STOP_BUFFER_SECONDS = 90
SERVER_ERROR_RETRIES = 3
SERVER_ERROR_WAIT_SECONDS = 2
INGESTED_ID_CAP = 5000
# Max Alerts in Case (signals per incident). SecOps hard cap is 90.
MAX_ALERTS_IN_CASE_DEFAULT = 30
MAX_ALERTS_IN_CASE_MIN = 1
MAX_ALERTS_IN_CASE_MAX = 90
# Legacy alias used by older related-batch code paths.
MAX_ALERTS_PER_CASE = MAX_ALERTS_IN_CASE_MAX
RELATED_BATCH_VERSION = 6
# getAlerts(alertIds) needs a time bound; related alerts can be older than the
# ingest window, so ID lookups use this createdAt/updatedAt floor.
ALERT_ID_LOOKUP_FROM = "2015-01-01T00:00:00.000Z"
INCIDENT_ID_LOOKUP_FROM = "2024-01-01T00:00:00.000Z"
PYTHON_PROCESS_TIMEOUT_DEFAULT = "930"

INTEGRATION_VERSION = 4
DOCUMENTATION_LINK = "https://vega.io"

PARAM_ENVIRONMENT_NAME = "Environment Name"
PARAM_API_ROOT = "API Root"
PARAM_ACCESS_KEY_ID = "Access Key ID"
PARAM_ACCESS_KEY = "Access Key"
PARAM_VERIFY_SSL = "Verify SSL"
PARAM_MAX_HOURS_BACKWARDS = "Max Hours Backwards"
MAX_HOURS_BACKWARDS_MIN = 0
MAX_HOURS_BACKWARDS_MAX = 8760
PARAM_VEGA_CLOSE_REASON_MAPPING = "Vega Close Reason Mapping"
PARAM_LOOKBACK = "Fetch Lookback Minutes"
PARAM_BACKFILL = "Backfill Days"
PARAM_INCIDENT_SEVERITIES = "Incident Severities to Fetch"
PARAM_INCIDENT_USER_STATUSES = "Incident User Statuses to Fetch"
PARAM_INCIDENT_INVESTIGATION_STATUSES = "Incident Investigation Statuses to Fetch"
PARAM_INCIDENT_VERDICTS = "Incident Verdicts to Fetch"
PARAM_MAX_EVENTS_IN_ALERT = "Max Events in Alert"
PARAM_MAX_ALERTS_IN_CASE = "Max Alerts in Case"
# Job UI "Max Alerts in Case" → tipcommon camel_to_snake_case (spaces stripped first).
MAX_ALERTS_IN_CASE_PARAM_ATTR = "max_alertsin_case"
PARAM_PYTHON_TIMEOUT = "PythonProcessTimeout"
PYTHON_TIMEOUT_MIN = 30
PYTHON_TIMEOUT_MAX = 3600

SEVERITY_OPTIONS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
INCIDENT_USER_STATUS_OPTIONS = ("OPEN", "IN REVIEW", "ON HOLD", "RESOLVED")
INCIDENT_INVESTIGATION_STATUS_OPTIONS = (
    "NEW",
    "INVESTIGATING",
    "COMPLETED",
    "FAILED",
)
VERDICT_OPTIONS = ("MALICIOUS", "SUSPICIOUS", "BENIGN", "INCONCLUSIVE", "NA")

SEVERITY_TO_ALERT_PRIORITY = {
    "CRITICAL": 100,
    "HIGH": 80,
    "MEDIUM": 60,
    "LOW": 40,
}
ALERT_PRIORITY_TO_SEVERITY = {value: key for key, value in SEVERITY_TO_ALERT_PRIORITY.items()}
SEVERITY_SYNC_TO_SECOPS = "to_secops"
SEVERITY_SYNC_TO_VEGA = "to_vega"
# Job UI "Severity (Bidirectional)" → camel_to_snake_case keeps the parentheses.
SEVERITY_BIDIRECTIONAL_PARAM_ATTR = "severity(_bidirectional)"
ASSIGNEE_BIDIRECTIONAL_PARAM_ATTR = "assignee(_bidirectional)"
COMMENTS_BIDIRECTIONAL_PARAM_ATTR = "comments(_bidirectional)"
STATUS_BIDIRECTIONAL_PARAM_ATTR = "status(_bidirectional)"
LABELS_BIDIRECTIONAL_PARAM_ATTR = "labels(_bidirectional)"
# Job UI "Vega Close Reason Mapping" → camel_to_snake_case.
VEGA_CLOSE_REASON_MAPPING_PARAM_ATTR = "vega_close_reason_mapping"
DEFAULT_VEGA_CLOSE_REASON_MAPPING_JSON = (
    '{"MALICIOUS":"Malicious","BENIGN":"NotMalicious","*":"Inconclusive"}'
)
COMMENT_PREFIX_VEGA = "[Vega]"
COMMENT_PREFIX_SECOPS = "[SecOps]"
STATUS_CLOSE_ROOT_CAUSE = "Other"
STATUS_CLOSE_ROOT_CAUSE_UNKNOWN = "Unknown"
STATUS_CLOSE_ROOT_CAUSE_INCONCLUSIVE = "No clear conclusion"
STATUS_CLOSE_REASON = "Closed by Vega Sync"  # legacy; Vega→SecOps now uses verdict map
STATUS_CLOSE_COMMENT = "Resolved in Vega"
STATUS_REOPEN_COMMENT_SECOPS = "[SecOps] Case reopened."
STATUS_REOPEN_COMMENT_VEGA = "[Vega] Incident reopened."

MSG_UNAUTHORIZED = "The Access Key or Access Key ID is incorrect. Check both values and try again."
MSG_INVALID_ACCESS_KEY = "The Access Key is incorrect. Enter a valid Access Key and try again."
MSG_INVALID_ACCESS_KEY_ID = "The Access Key ID is incorrect. Enter a valid Access Key ID and try again."
MSG_INVALID_API_ROOT = (
    "The API Root is incorrect or unreachable. Enter a valid Vega HTTPS URL, for example https://api.vega.io."
)
MSG_FORBIDDEN = "Access denied by Vega. Verify the Access Key permissions."
MSG_BAD_REQUEST = "Invalid request to Vega. Check filters and identifiers."
MSG_NOT_FOUND = "Requested Vega resource was not found."
MSG_RATE_LIMIT = "Vega rate limit reached. Wait and try again."
MSG_SERVER_ERROR = "Vega is temporarily unavailable. Try again later."
MSG_TIMEOUT = "Connection to Vega timed out. Check the API Root and network access, then try again."
MSG_UNREACHABLE = MSG_INVALID_API_ROOT

# getAlerts used by ingest. Arguments match what the connector sends. Extra
# unused args (sortBy, originType, alertNames, ...) are omitted: unknown
# arguments reject the whole query. AlertInfo fields including vegaAlertId
# and labels are valid here (they are not valid on IncidentAlertSummary).
GET_ALERTS_QUERY = """
query GetAlerts(
  $alertIds: [ID!],
  $vegaAlertIds: [String!],
  $alertSeverities: [AlertSeverity!],
  $statuses: [AlertStatus!],
  $alertVerdicts: [AlertVerdict!],
  $hasRelatedIncidents: Boolean,
  $from: Time,
  $to: Time,
  $updatedFrom: Time,
  $updatedTo: Time,
  $limit: Int,
  $offset: Int
) {
  getAlerts(
    alertIds: $alertIds,
    vegaAlertIds: $vegaAlertIds,
    alertSeverities: $alertSeverities,
    statuses: $statuses,
    alertVerdicts: $alertVerdicts,
    hasRelatedIncidents: $hasRelatedIncidents,
    from: $from,
    to: $to,
    updatedFrom: $updatedFrom,
    updatedTo: $updatedTo,
    limit: $limit,
    offset: $offset
  ) {
    alerts {
      id
      vegaAlertId
      detectionId
      name
      description
      severity
      status
      assignee { userId displayName email }
      assignees { userId displayName email }
      dataSources
      createdAt
      updatedAt
      mitre { mitreTactics mitreTechniques }
      relatedIncidents { incidentId name }
      detectionSource
      detectionDescription
      detectionQuery
      eventCount
      isTestMode
      verdict
      verdictReasoning
      escalation {
        status
        reasoning
        determinedAt
        incident { incidentId name }
      }
      dedupCount
      comments { text addedBy addedAt }
      labels { id categoryId name color usageCount }
      skills { id name version }
      actors { field values }
      targets { field values }
      href
    }
    total
    limit
    offset
    error { code message }
  }
}
""".strip()

# Light getAlerts by id for Sync Alerts insight Top Signals links (id + href only).
GET_ALERT_LINKS_QUERY = """
query GetAlertLinks(
  $alertIds: [ID!],
  $vegaAlertIds: [String!],
  $from: Time,
  $updatedFrom: Time,
  $limit: Int,
  $offset: Int
) {
  getAlerts(
    alertIds: $alertIds,
    vegaAlertIds: $vegaAlertIds,
    from: $from,
    updatedFrom: $updatedFrom,
    limit: $limit,
    offset: $offset
  ) {
    alerts {
      id
      vegaAlertId
      href
    }
    total
    limit
    offset
    error { code message }
  }
}
""".strip()

# Incident list used by the Yes path. Nested `alerts` is IncidentAlertSummary
# (alertId, name, createdAt only). Do not add `vegaAlertId`, `labels`, or `href`
# there: Vega rejects those fields and getIncidents returns no incidents at all.
# Related-alert href / vegaAlertId / labels come from getAlerts, not this nested
# selection.
GET_INCIDENTS_QUERY = """
query GetIncidents(
  $incidentNames: [String!],
  $nameContains: String,
  $incidentIds: [ID!],
  $vegaIncidentIds: [String!],
  $severities: [IncidentSeverity!],
  $investigationStatuses: [IncidentInvestigationStatusPublic!],
  $userStatuses: [IncidentUserStatusPublic!],
  $verdicts: [IncidentVerdictPublic!],
  $assets: [String!],
  $from: Time,
  $to: Time,
  $updatedFrom: Time,
  $updatedTo: Time,
  $sortBy: IncidentSortFieldPublic,
  $sortOrder: SortOrderPublic,
  $limit: Int,
  $offset: Int
) {
  getIncidents(
    incidentNames: $incidentNames,
    nameContains: $nameContains,
    incidentIds: $incidentIds,
    vegaIncidentIds: $vegaIncidentIds,
    severities: $severities,
    investigationStatuses: $investigationStatuses,
    userStatuses: $userStatuses,
    verdicts: $verdicts,
    assets: $assets,
    from: $from,
    to: $to,
    updatedFrom: $updatedFrom,
    updatedTo: $updatedTo,
    sortBy: $sortBy,
    sortOrder: $sortOrder,
    limit: $limit,
    offset: $offset
  ) {
    incidents {
      id
      vegaUniqueIncidentId
      name
      createdBy
      createdAt
      lastUpdated
      severity
      investigationStatus
      userStatus
      dataSources
      verdict
      verdictReasoning
      assignee { userId displayName email }
      assignees { userId displayName email }
      comments { text addedBy addedAt }
      incidentSummary
      incidentFindings
      typedAssets { value type }
      typedObservables { value type }
      alertsCount
      alerts { alertId name createdAt }
      recommendedActions { name description actionKey targetParams }
      investigationPlan {
        stepName
        stepConclusion
        cells { cellName query queryId }
      }
      labels { id categoryId name color usageCount }
      skills { id name version }
      link
      href
    }
    total
    limit
    offset
    error { code message }
  }
}
""".strip()

GET_ALERT_EVENTS_QUERY = """
query GetAlertsEvents($alertId: ID, $alertIds: [ID!], $limit: Int, $offset: Int) {
  getAlertsEvents(alertId: $alertId, alertIds: $alertIds, limit: $limit, offset: $offset) {
    total
    limit
    offset
    results
    error { code message }
    alerts {
      alertId
      total
      results
      error { code message }
    }
  }
}
""".strip()

GET_INCIDENT_TIMELINE_QUERY = """
query GetIncidentTimeline($incidentId: ID!, $limit: Int, $offset: Int) {
  getIncidentTimeline(incidentId: $incidentId, limit: $limit, offset: $offset) {
    events {
      id
      timestamp
      summary
      dataSources
      assets
      observables
      alert { alertId name createdAt }
    }
    total
    limit
    offset
    error { code message }
  }
}
""".strip()

UPDATE_ALERTS_MUTATION = """
mutation UpdateAlerts($input: UpdateAlertsInput!) {
  updateAlerts(input: $input) {
    alerts {
      id
      vegaAlertId
      severity
      status
      verdict
      verdictReasoning
      assignee { userId displayName email }
      assignees { userId displayName email }
      comments { text addedBy addedAt }
    }
    error { code message }
  }
}
""".strip()

UPDATE_INCIDENTS_MUTATION = """
mutation UpdateIncidents($input: UpdateIncidentsInput!) {
  updateIncidents(input: $input) {
    incidents {
      incidentId
      incidentName
      investigationStatus
      userStatus
      assignee { userId displayName email }
      assignees { userId displayName email }
      verdict
      verdictReasoning
      updatedAt
    }
    errors { code message }
  }
}
""".strip()

# Close-sync only sets alert status / incident userStatus. Selection is
# identifiers plus those fields and errors.
UPDATE_ALERTS_STATUS_MUTATION = """
mutation UpdateAlertsStatus($input: UpdateAlertsInput!) {
  updateAlerts(input: $input) {
    alerts { id vegaAlertId status }
    error { code message }
  }
}
""".strip()

UPDATE_INCIDENTS_STATUS_MUTATION = """
mutation UpdateIncidentsStatus($input: UpdateIncidentsInput!) {
  updateIncidents(input: $input) {
    incidents { incidentId investigationStatus userStatus }
    errors { code message }
  }
}
""".strip()

LIST_LABELS_QUERY = "query ListLabels { listLabels { id categoryId name color usageCount } }"

CREATE_LABEL_MUTATION = """
mutation CreateLabelPublic($input: CreateLabelPublicInput!) {
  createLabelPublic(input: $input) { id categoryId name color usageCount }
}
""".strip()

LIST_LABEL_CATEGORIES_QUERY = "query ListLabelCategories { listLabelCategories { id name } }"

CREATE_LABEL_CATEGORY_MUTATION = """
mutation CreateLabelCategoryPublic($input: CreateLabelCategoryPublicInput!) {
  createLabelCategoryPublic(input: $input) { id name }
}
""".strip()

MODIFY_OBJECT_LABELS_MUTATION = """
mutation ModifyObjectLabels($input: ModifyObjectLabelsInput!) {
  modifyObjectLabels(input: $input) {
    objectIds objectType labelIds action
    userErrors { code message path }
  }
}
""".strip()

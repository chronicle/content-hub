"""Shared constants for the Vega Google SecOps integration."""

from __future__ import annotations

INTEGRATION_NAME = "Vega"
DEVICE_PRODUCT = "Vega"
VENDOR_NAME = "Vega"
ENTITY_TYPE_ALERT = "Alert"
ENTITY_TYPE_INCIDENT = "Incident"
SOAR_ALERT_TYPE_ALERT = "Vega Alert"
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

LOGIN_PATH = "/api/v1/login_machine"
QUERY_PATH = "/api/v1/query"

DEFAULT_HTTP_TIMEOUT = (10, 60)
LOOKBACK_MIN = 1
LOOKBACK_MAX = 60
LOOKBACK_DEFAULT = 5
BACKFILL_MIN = 0
BACKFILL_MAX = 365
BACKFILL_DEFAULT = 1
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
SYNC_RESOLVED_STATUS = "RESOLVED"
# Jobs
SYNC_ALERTS_SCRIPT_NAME: str = f"{INTEGRATION_NAME} - Sync Cases"
SYNC_ALERTS_IDENTIFIER: str = "Vega_SyncAlerts"
SYNC_ALERTS_TAG = "Vega"
# Case custom fields the job fills where the platform has custom fields: name, type, options.
CUSTOM_FIELD_INCIDENT_ID = "Vega Incident ID"
CUSTOM_FIELD_VERDICT = "Vega Verdict"
CUSTOM_FIELD_SEVERITY = "Vega Severity"
CUSTOM_FIELD_DATA_SOURCES = "Vega Data Sources"
CUSTOM_FIELD_CREATED = "Vega Created"
CUSTOM_FIELD_SCOPE = "Vega Scope"
# The scope every incident has where an organization does not use scoped incidents.
GLOBAL_SCOPE = "Global"
VERDICT_INVESTIGATING = "Investigating"
VERDICT_NONE = "No verdict"
VERDICT_MALICIOUS_LABEL = "Malicious"
VERDICT_FIELD_OPTIONS = (
    VERDICT_MALICIOUS_LABEL,
    "Suspicious",
    "Inconclusive",
    "Benign",
    VERDICT_INVESTIGATING,
    VERDICT_NONE,
)
SEVERITY_FIELD_OPTIONS = ("Critical", "High", "Medium", "Low")
CUSTOM_FIELDS = (
    (CUSTOM_FIELD_INCIDENT_ID, "FREE_TEXT", (), "The Vega incident this case stands for, as Vega shows it (INC-...)."),
    (
        CUSTOM_FIELD_VERDICT,
        "LIST",
        VERDICT_FIELD_OPTIONS,
        "The verdict of the Vega incident. Kept current by the Vega Sync Cases job.",
    ),
    (
        CUSTOM_FIELD_SEVERITY,
        "LIST",
        SEVERITY_FIELD_OPTIONS,
        "The severity of the Vega incident, as Vega set it. The case priority also takes the verdict into account.",
    ),
    (
        CUSTOM_FIELD_DATA_SOURCES,
        "FREE_TEXT",
        (),
        "The data sources of the Vega incident's signals. Kept current by the Vega Sync Cases job.",
    ),
    (
        CUSTOM_FIELD_CREATED,
        "DATE_TIME",
        (),
        "When Vega created the incident. The case can be created later: SecOps creates it when the connector "
        "first sends it.",
    ),
)
# Created only once the job meets an incident outside the Global scope: without scoped incidents it would say
# Global on every case.
SCOPE_CUSTOM_FIELD = (
    CUSTOM_FIELD_SCOPE,
    "FREE_TEXT",
    (),
    "The Vega scope of the incident: which part of the organization it belongs to.",
)
# The public API exposes one verdict: the analyst's when set, else the AI's.
VEGA_VERDICT_TAG_PREFIX = "Vega Verdict: "
# An older prefix of the verdict tag; a tag that carries it is removed from a case on sight.
LEGACY_VERDICT_TAG_PREFIX = "Vega AI: "
CASES_SYNC_LIMIT = 50
# SecOps's own setting for how many alerts it groups into one case.
ALERT_GROUPING_REOPEN_PATH = (
    "/moduleSettings/AlertGroupingSettings/properties/AllowReopenCasesForSourceGroupingIdentifier"
)
ALERT_GROUPING_LIMIT_PATH = "/moduleSettings/AlertGroupingSettings/properties/MaxAGroupingForAlerts"
# getIncidents(incidentIds / vegaIncidentIds) batch size for Sync Cases.
INCIDENT_ID_LOOKUP_BATCH = 100
# Escalation status rank for top-N signal selection (lower = first).
ESCALATION_RANK = {
    "ESCALATED": 0,
    "NOT_ESCALATED": 1,
    "FAILED": 2,
    "SKIPPED": 3,
}
# getAlerts(alertIds) accepts up to 1000 ids a request. A page of full signal records is kept far smaller:
# Vega resolves parts of each record one row at a time.
ALERT_ID_LOOKUP_BATCH = 100
TIMELINE_PAGE_SIZE = 100
TIMELINE_MAX_FETCH = 2500
TEST_RUN_MAX_FETCH = 5
MAX_CONSECUTIVE_429 = 6
RATE_LIMIT_FALLBACK_WAIT_SECONDS = 10
RATE_LIMIT_MAX_WAIT_SECONDS = 60
# Vega allows 100 requests a minute for the whole organization, shared by
# every access key. The connector and the job each keep to this share, so
# together they leave room for the customer's other Vega API clients.
CONNECTOR_REQUESTS_PER_MINUTE = 30
JOB_REQUESTS_PER_MINUTE = 30
# Seconds the Sync Cases job may run before it stops and saves its place.
JOB_TIME_BUDGET_SECONDS = 50
# An incident whose AI investigation has not finished is held back, but
# never longer than this, and never when it is CRITICAL.
INVESTIGATION_MAX_WAIT_MINUTES = 15
INVESTIGATION_HOLD_LOOKBACK_DAYS = 30
INVESTIGATION_HOLD_MAX_INCIDENTS = 1000
PENDING_INVESTIGATION_STATUSES = ("NEW", "INVESTIGATING")
CLOSED_USER_STATUSES = ("RESOLVED", "MERGED")
OPEN_USER_STATUSES = ("OPEN", "IN_REVIEW", "ON_HOLD")
MERGED_USER_STATUS = "MERGED"
RELATION_MERGED_INTO = "MERGED_INTO"
RELATION_MERGED_FROM = "MERGED_FROM"
# Incidents the connector remembers. One entry is about 200 characters, and
# SecOps limits a connector context value to 3,000,000 characters.
CHECKPOINT_MAX_INCIDENTS = 10000
CHECKPOINT_MAX_CHARS = 2_400_000
# Incidents dropped from that memory leave a 10-character key behind, so the
# connector still knows they have a case.
CHECKPOINT_FORGOTTEN_MAX = 40000
# Days the checkpoint stays readable by version 1.0 after an upgrade, for a rollback.
LEGACY_STATE_KEEP_DAYS = 30
# The job re-reads this much of Vega's change feed on every run, for a
# change that Vega commits late with an earlier lastUpdated.
JOB_FEED_OVERLAP_SECONDS = 120
CHECKPOINT_VERSION = 2
# Tracked cases whose Vega comments are re-read on each job run. Vega does
# not move an incident's lastUpdated when a comment is added.
COMMENT_SWEEP_BATCH = 50
# Closed cases stay tracked this long so a reopen in Vega still reaches them.
CLOSED_CASE_TRACK_DAYS = 30
CASE_SYNC_STATE_CONTEXT_KEY = "vega_sync_state"
JOB_INDEX_CONTEXT_KEY = "vega_case_index"
# After Vega refuses a label change (the key's role lacks LabelsRead or LabelsWrite), the job waits this long
# before it asks again, so a missing permission costs one request and one warning an hour, not one a minute.
LABELS_RETRY_MINUTES = 60
LABELS_REFUSED_INDEX_KEY = "labels_refused"
# Cases with tags still owed to Vega that one run takes up again once Vega may accept them.
OWED_LABELS_BATCH = 25
# Vega takes at most 100 label ids in one modifyObjectLabels call.
LABEL_IDS_PER_CALL = 100
SYNCED_COMMENT_MEMORY = 300
CASE_DESCRIPTION_MAX_CHARS = 1000
CASE_TITLE_MAX_CHARS = 200
# SecOps keeps at most 25,000 characters of one event field.
EVENT_FIELD_MAX_CHARS = 24000
# Leave this much time to package cases and write the checkpoint before
# SecOps kills the connector (PythonProcessTimeout).
INGEST_STOP_BUFFER_SECONDS = 90
# A run stops before the next incident once it holds this many alerts, and the next run goes on from there. After
# a quiet night or a long backfill SecOps gets them in portions, and none is dropped for coming in a burst.
INGEST_MAX_ALERTS_PER_RUN = 500
SERVER_ERROR_RETRIES = 3
SERVER_ERROR_WAIT_SECONDS = 2
# Max Alerts in Case (signals per incident). SecOps groups at most 90 alerts into a case, 20 unless an
# administrator raised it; the connector reads the instance's own limit and stays within it.
MAX_ALERTS_IN_CASE_DEFAULT = 90
MAX_ALERTS_IN_CASE_MIN = 1
MAX_ALERTS_IN_CASE_MAX = 90
SECOPS_DEFAULT_ALERTS_PER_CASE = 20
ALERT_LIMIT_PROPERTY_KEY = "vega_secops_alert_limit"
# The two incident lists of an instance saved before Wait for Vega Verdict and Include Benign Incidents existed.
LEGACY_FILTERS_PROPERTY_KEY = "vega_legacy_incident_filters"
# getAlerts(alertIds) needs a time bound; related alerts can be older than the
# ingest window, so ID lookups use this createdAt/updatedAt floor.
ALERT_ID_LOOKUP_FROM = "2015-01-01T00:00:00.000Z"
# getIncidents hides anything created more than 30 days ago unless a time
# bound is sent, also when it is asked for ids. Lookups by id send this.
ID_LOOKUP_FROM = ALERT_ID_LOOKUP_FROM
PYTHON_PROCESS_TIMEOUT_DEFAULT = "300"


PARAM_API_ROOT = "API Root"
DEFAULT_API_ROOT = "https://api.vega.io"
PARAM_ACCESS_KEY_ID = "Access Key ID"
PARAM_ACCESS_KEY = "Access Key"
PARAM_VERIFY_SSL = "Verify SSL"
PARAM_LOOKBACK = "Fetch Lookback Minutes"
PARAM_BACKFILL = "Backfill Days"
PARAM_INCIDENT_SEVERITIES = "Incident Severities to Fetch"
PARAM_INCIDENT_USER_STATUSES = "Incident User Statuses to Fetch"
PARAM_INCIDENT_INVESTIGATION_STATUSES = "Incident Investigation Statuses to Fetch"
PARAM_INCIDENT_VERDICTS = "Incident Verdicts to Fetch"
PARAM_WAIT_FOR_VERDICT = "Wait for Vega Verdict"
PARAM_INCLUDE_BENIGN = "Include Benign Incidents"
# What the two switches mean for the incident filters underneath them.
TRIAGED_INVESTIGATION_STATUSES = "COMPLETED,FAILED"
VERDICTS_WITHOUT_BENIGN = "MALICIOUS,SUSPICIOUS,INCONCLUSIVE,NA"
PARAM_MAX_EVENTS_IN_ALERT = "Max Events in Alert"
PARAM_GROUPING_VERIFIED = "Alert Grouping Verified"
GROUPING_CHECK_PROPERTY_KEY = "vega_secops_grouping_check"
# Runs the connector goes on after SecOps confirmed the grouping rule and then stops answering the check.
GROUPING_CHECK_GRACE_RUNS = 60
PARAM_MAX_ALERTS_IN_CASE = "Max Alerts in Case"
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
PRIORITY_INFORMATIVE, PRIORITY_LOW, PRIORITY_MEDIUM, PRIORITY_HIGH, PRIORITY_CRITICAL = -1, 40, 60, 80, 100
PRIORITY_NAMES = {
    PRIORITY_INFORMATIVE: "Informative",
    PRIORITY_LOW: "Low",
    PRIORITY_MEDIUM: "Medium",
    PRIORITY_HIGH: "High",
    PRIORITY_CRITICAL: "Critical",
}
# The priority of a case, by Vega verdict and then by Vega severity: (high or critical, low or medium).
# An incident without a verdict keeps the priority of its severity.
VERDICT_PRIORITY = {
    "MALICIOUS": (PRIORITY_CRITICAL, PRIORITY_HIGH),
    "SUSPICIOUS": (PRIORITY_HIGH, PRIORITY_MEDIUM),
    "INCONCLUSIVE": (PRIORITY_MEDIUM, PRIORITY_MEDIUM),
    "BENIGN": (PRIORITY_INFORMATIVE, PRIORITY_INFORMATIVE),
}
# Job parameters as TIPCommon exposes them: the name in snake case. Each
# two-way switch lists its current name first, then an older name of the
# same switch, so a job instance that still has that parameter keeps its choice.
ASSIGNEE_BIDIRECTIONAL_PARAM_ATTR = ("sync_assignee_both_ways", "assignee(_bidirectional)")
COMMENTS_BIDIRECTIONAL_PARAM_ATTR = ("sync_comments_both_ways", "comments(_bidirectional)")
STATUS_BIDIRECTIONAL_PARAM_ATTR = ("sync_status_both_ways", "status(_bidirectional)")
TAGS_BIDIRECTIONAL_PARAM_ATTR = ("sync_tags_both_ways",)
MERGE_VEGA_INCIDENTS_PARAM_ATTR = "merge_vega_incidents"
CREATE_VEGA_SETTINGS_PARAM_ATTR = "create_vega_settings"
# Job UI "Vega Close Reason Mapping" → camel_to_snake_case.
COMMENT_PREFIX_VEGA = "[Vega]"
COMMENT_PREFIX_SECOPS = "[SecOps]"
STATUS_CLOSE_ROOT_CAUSE = "Other"
STATUS_CLOSE_ROOT_CAUSE_UNKNOWN = "Unknown"
STATUS_CLOSE_ROOT_CAUSE_INCONCLUSIVE = "No clear conclusion"

MSG_UNAUTHORIZED = "The Access Key or Access Key ID is incorrect. Check both values and try again."
MSG_INVALID_ACCESS_KEY = "The Access Key is incorrect. Enter a valid Access Key and try again."
MSG_INVALID_ACCESS_KEY_ID = "The Access Key ID is incorrect. Enter a valid Access Key ID and try again."
MSG_INVALID_API_ROOT = (
    "The API Root is incorrect or unreachable. Enter a valid Vega HTTPS URL, for example https://api.vega.io."
)
MSG_REDIRECTED = (
    "The API Root answered with a redirect, which is not followed so that the Access Key goes nowhere else. Enter the "
    "address of the Vega API itself, for example https://api.vega.io."
)
MSG_LOGIN_FAILED = (
    "Vega did not accept the Access Key, or Vega is temporarily unavailable. "
    "Check the Access Key and the Access Key ID, then try again."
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
def _variant(query: str, *changes: tuple[str, str]) -> str:
    """The query with each text replaced. A text that is not in it exactly once stops the import, so that an edit
    of the query cannot leave a variant unchanged without anyone noticing."""
    for old, new in changes:
        if query.count(old) != 1:
            raise ValueError(f"a query variant expects this text exactly once: {old!r}")
        query = query.replace(old, new)
    return query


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

# The same query with Vega's origin filter. Vega answers an id lookup without the signals of detections in
# test mode unless it is asked for any origin. A stack that does not know the argument rejects the whole
# query, so it is only sent for ids the plain query did not return.
GET_ALERTS_ANY_ORIGIN_QUERY = _variant(
    GET_ALERTS_QUERY,
    ("  $offset: Int\n)", "  $offset: Int,\n  $originType: AlertOriginType\n)"),
    ("    offset: $offset\n  )", "    offset: $offset,\n    originType: $originType\n  )"),
)
ALERT_ORIGIN_ANY = "ANY"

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
      assets
      observables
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
      __SCOPE__
      __RELATED_INCIDENTS__
    }
    total
    limit
    offset
    error { code message }
  }
}
""".strip()

# What the connector does not read from an incident. Vega resolves most of these one row at a time, and the
# connector reads its feed again on every run.
_FEED_UNUSED_SELECTIONS = (
    "      assignee { userId displayName email }\n",
    "      assignees { userId displayName email }\n",
    "      comments { text addedBy addedAt }\n",
    "      incidentFindings\n",
    "      typedAssets { value type }\n",
    "      typedObservables { value type }\n",
    "      investigationPlan {\n        stepName\n        stepConclusion\n"
    "        cells { cellName query queryId }\n      }\n",
    "      skills { id name version }\n",
)
GET_INCIDENT_FEED_QUERY = _variant(GET_INCIDENTS_QUERY, *((selection, "") for selection in _FEED_UNUSED_SELECTIONS))
RELATED_INCIDENTS_FIELD = "relatedIncidents"
# resolvedAt is older than relatedIncidents in Vega's API, so a stack that has the second has the first.
RELATED_INCIDENTS_SELECTION = f"{RELATED_INCIDENTS_FIELD} {{ id vegaUniqueIncidentId name relation }} resolvedAt"
RELATED_INCIDENTS_PLACEHOLDER = "__RELATED_INCIDENTS__"
# Newer than the rest of the incident: a stack without it rejects the query, which is then asked without it.
SCOPE_FIELD = "scopeName"
SCOPE_PLACEHOLDER = "__SCOPE__"

# The change feed asks only for what tells a change apart. The full query
# resolves comments and labels one row at a time on Vega's side.
GET_INCIDENT_CHANGES_QUERY = """
query GetIncidentChanges(
  $from: Time,
  $to: Time,
  $userStatuses: [IncidentUserStatusPublic!],
  $updatedFrom: Time,
  $updatedTo: Time,
  $sortBy: IncidentSortFieldPublic,
  $sortOrder: SortOrderPublic,
  $limit: Int,
  $offset: Int
) {
  getIncidents(
    from: $from,
    to: $to,
    userStatuses: $userStatuses,
    updatedFrom: $updatedFrom,
    updatedTo: $updatedTo,
    sortBy: $sortBy,
    sortOrder: $sortOrder,
    limit: $limit,
    offset: $offset
  ) {
    incidents { id vegaUniqueIncidentId lastUpdated userStatus createdAt }
    total
    limit
    offset
    error { code message }
  }
}
""".strip()

LIST_LABELS_QUERY = "query ListLabels { listLabels { id name } }"

CREATE_LABEL_MUTATION = """
mutation CreateLabel($input: CreateLabelPublicInput!) {
  createLabelPublic(input: $input) { id name }
}
""".strip()

MODIFY_OBJECT_LABELS_MUTATION = """
mutation ModifyObjectLabels($input: ModifyObjectLabelsInput!) {
  modifyObjectLabels(input: $input) { objectIds labelIds action }
}
""".strip()

MERGE_INCIDENTS_MUTATION = """
mutation MergeIncidents($input: MergeIncidentsInput!) {
  mergeIncidents(input: $input) {
    incident { id vegaUniqueIncidentId alertsCount mergedIncidentIds }
    userErrors { code message path }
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

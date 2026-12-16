# Fetch Via Alerts: Logic and Flow (platform-generic)

This document describes how **Fetch Via Alerts** works in the Flare connector
(`core/IngestionPipeline.py`, `core/FlareManager.py`) and how to implement the same behavior on any
platform that can run a scheduled poller (SIEM app, SOAR connector, serverless function, cron worker, and so on).

Platform-specific pieces (scheduler, secret storage, checkpoint storage, event sink) are described as
abstract components in section 7, with a mapping table to common platforms.

## 1. What "Fetch Via Alerts" means

Flare has two ways to read events for a tenant:

| Mode | Source | Filters come from |
| --- | --- | --- |
| **Fetch Via Events** (default) | One tenant-wide feed: `POST /firework/v4/events/tenant/_search` | Poller settings: Severity, Source Types |
| **Fetch Via Alerts** | One feed **per alert rule**. The endpoint depends on the rule's `feed_definition` (see below). | Each alert rule's own `risks` and `search_types` |

In Alerts mode the Flare **alert rules** (configured in the Flare UI) decide *what* is ingested.
The poller's Severity / Source Types settings are **ignored**. Every ingested event is stamped with
the alert rule that produced it (id, name, channel, search types, risks).

### Which events endpoint is used per alert rule

The endpoint is chosen from the alert rule's `feed_definition` returned by `GET /firework/v4/alerts/`:

| `feed_definition.type` | `feed_definition.id` | Feed kind | Events endpoint |
| --- | --- | --- | --- |
| `identifier` | a number (for example `23077811`) | `identifier` | `POST /firework/v4/events/identifiers/{identifier_id}/_search` |
| `tenant` | `null` | `tenant` | `POST /firework/v4/events/tenant/_search` (same endpoint as Fetch Via Events) |
| `group` | any | skipped | not polled |

Example `tenant` rule from the alerts API:

```json
{
  "id": 445042,
  "name": "Alert_tenant",
  "feed_definition": {"type": "tenant", "id": null},
  "search_types": ["ad", "blog_post", "bot", "..."],
  "risks": [1, 2, 3, 4, 5]
}
```

For a `tenant` rule the tenant search is called with **that rule's** `risks` (mapped to severities) and
`search_types`, not the poller's Severity / Source Types settings. Events are still stamped with that rule's
alert fields and tracked with that rule's own checkpoint (`alert_feeds["445042"]`).

## 2. Flare API calls used

| Purpose | Method and path | Notes |
| --- | --- | --- |
| Auth | `POST /tokens/generate` | API key to bearer token. Refresh once on HTTP 401. |
| List alert rules | `GET /firework/v4/alerts/?size=10&order_type=asc&from=<cursor>` | Page with the response `next` value sent back as `from`. |
| Identifier event feed | `POST /firework/v4/events/identifiers/{identifier_id}/_search` | Used for rules whose `feed_definition.type == "identifier"` (id is set). |
| Tenant event feed | `POST /firework/v4/events/tenant/_search` | Used for rules whose `feed_definition.type == "tenant"` and `feed_definition.id` is `null`. |
| Event detail (optional) | `GET /firework/v4/events/?uid=<url-encoded uid>` | Only when "Ingest Full Event" is enabled; only the `data` block is merged onto the search event. |

Send the tenant scope the same way the existing Events mode does. Respect Flare rate limits
(basic 4/s, search 1/s) and retry HTTP 429 after 10 seconds.

### Search request body (both feeds)

```json
{
  "size": 10,
  "order": "asc",
  "from": "<cursor from previous page, optional>",
  "filters": {
    "matched_at": {"gt": "2026-12-01T00:00:00Z"},
    "severity": ["high", "critical"],
    "type": ["leaked_credential", "lookalike"]
  }
}
```

- `size` max is 10.
- `order` is always `asc` so the watermark only moves forward.
- First page of a run uses `matched_at.gt = watermark`. During initial backfill use `matched_at.gte = backfill start`.
- Response: `{"items": [...], "next": "<cursor or null>"}`.

## 3. Alert rule selection

Call `GET /firework/v4/alerts/` and keep only rules that satisfy all of the following:

1. `tenant_id` is empty **or** equals the configured tenant.
2. `feed_definition.type` is one of:
   - `identifier` with a non-empty `feed_definition.id`: feed kind `identifier`
   - `tenant` with no `feed_definition.id`: feed kind `tenant`
3. `feed_definition.type == "group"` rules are **skipped** (log how many were ignored).

For each kept rule build a record:

```text
rule_key           = str(alert.id)            # fallback: identifier_id
feed_kind          = "identifier" | "tenant"
identifier_id      = feed_definition.id
alert_id           = alert.id
alert_name         = alert.name
alert_channel_id   = alert_channel.id
alert_channel_name = alert_channel.name
alert_channel_type = alert_channel.type
search_types       = unique non-empty alert.search_types
risks              = unique non-empty alert.risks   (numeric 1-5)
```

### Risk id to severity mapping

| Risk id | Flare severity |
| --- | --- |
| 1 | info |
| 2 | low |
| 3 | medium |
| 4 | high |
| 5 | critical |

A rule is **skipped** when it has no `risks` or no `search_types` (after mapping).

## 4. End-to-end flow (one poll run)

```text
START run
  |
  |-- load checkpoint (state) from the checkpoint store
  |-- list alert rules  -> select eligible rules  (section 3)
  |       \-- no rules?  log message, save state, END run
  |
  |-- seen_uids = {}            # per-run dedupe across rules
  |-- remaining = max_events    # optional per-run cap
  |
  |-- FOR each rule (rule_key, rule):
  |      |-- stop if remaining <= 0 or past deadline
  |      |-- severities   = map(rule.risks)
  |      |-- source_types = rule.search_types
  |      |-- skip rule if severities or source_types is empty
  |      |-- feed_state   = state.alert_feeds[rule_key]  (own watermark + cursor)
  |      |
  |      |-- drain_feed(feed_state, fetch_page, severities, source_types, remaining, seen_uids)
  |      |       \-- see section 5
  |      |
  |      |-- stamp every returned event with _flare_alert_rule = {alert_id, alert_name,
  |      |        alert_channel_id/name/type, search_types, risks}
  |      |-- append events to findings
  |      \-- remaining = max_events - len(findings)
  |
  |-- state.alert_feeds = updated per-rule states
  |-- hand findings to the event sink (section 6)
  \-- save state, END run
```

Save state only after the sink has accepted the findings, so a failed delivery is retried on the next run.

## 5. `drain_feed`: paging one rule's feed

```text
cursor     = feed_state.last_next_token            # resume cursor, may be empty
watermark  = feed_state.last_processed_timestamp   # last event matched_at ingested
backfill   = feed_state.initial_backfill_start     # set once on first run

mode = "resume_cursor" if cursor else "incremental" if watermark else "initial_backfill"

LOOP:
    stop if remaining reached or past deadline
    if watermark and no cursor:  start_date = watermark ; op = "gt"
    else:                        start_date = backfill  ; op = "gte"

    page = fetch_page(from=cursor, size=10, severities, source_types, start_date, op)
    items = page.items ; next = page.next
    if next: cursor = next

    if no items:
        feed_state.last_next_token = ""
        persist watermark if we collected anything
        BREAK

    trim items to remaining room
    drop items whose metadata.uid is in seen_uids         # counted as skipped duplicates
    optionally attach Get Event data via GET /events/?uid= # Ingest Full Event: data only
    add uid to seen_uids ; append to findings

    watermark = max(matched_at over this page)            # keep sub-second precision
    feed_state.last_next_token = cursor
    feed_state.last_processed_timestamp = watermark       # advance even if all items were duplicates

    if no next: feed_state.last_next_token = "" ; BREAK
```

Key rules:

- **Each rule has its own checkpoint** (`alert_feeds[rule_key]`): `last_next_token`, `last_processed_timestamp`, `initial_backfill_start`.
- Watermark is the Flare `matched_at` of the newest ingested event, **not** wall-clock time.
- Advance the checkpoint after every page so a timeout resumes from the saved cursor.
- Stop early before the platform's execution time limit (the connector reserves a 90 s buffer).
- Changing settings (backfill, severity, types) never resets the watermark. Backfill days only seed the first run (`today - N days at 00:00` in the chosen timezone, or "now" when N = 0; N is 0-180).
- The same Flare event can match more than one rule. Dedupe by `metadata.uid` within a run. The first rule that returns it wins and its alert-rule stamp is used.

## 6. Output: the normalized event record

Whatever the destination (SIEM index, SOAR case, queue, database, file), emit one record per finding.
Recommended fields:

| Field | Source |
| --- | --- |
| `timestamp` | event `matched_at` (fallback `estimated_created_at`) |
| `flare_uid` | `metadata.uid` |
| `flare_url` | `metadata.flare_url` |
| `event_type` | `metadata.type` / `event_type` |
| `severity` | `metadata.severity` |
| `tenant_id` | configured tenant |
| `fetch_mode` | `alerts` |
| `alert_id`, `alert_name` | `_flare_alert_rule` |
| `alert_channel_id`, `alert_channel_name`, `alert_channel_type` | `_flare_alert_rule` |
| `search_types`, `risks` | `_flare_alert_rule` (comma separated) |
| `raw` | the full (optionally enriched) Flare event JSON |

The event title and the type-specific labelled fields (for example `Identity`, `Password or hash`,
`Lookalike domain (text, not a link)`) are defined in `FLARE_FIELD_LABEL_MAPPING_SPEC.md`. Title priority is
the per-event-type schema first, then feed-item `title` / `data.title`; labels are added per `event_type`
before the common fields above.

Tag each record with a source/origin value (for example `flare:alerts`) and keep `fetch_mode` so Events and
Alerts mode data can be told apart downstream.

## 7. Implementation design

### Components to provide on the target platform

| Component | Role | Examples |
| --- | --- | --- |
| Scheduler | Runs the poll at a fixed interval | Modular input interval, cron, cloud scheduler, SOAR connector cycle |
| Secret store | Holds the Flare API key | Platform credential store, vault, environment secret |
| Checkpoint store | Persists per-rule state between runs | KV store, checkpoint file, database table, object storage |
| Event sink | Receives normalized records | SIEM index, SOAR ingestion API, message queue, webhook |
| Logger | Run summaries and skip reasons | Platform logging facility |

### Settings

| Parameter | Type | Description |
| --- | --- | --- |
| `fetch_mode` | `events` or `alerts` | Selects the pipeline. Alerts mode ignores severity / source type. |
| `api_key` | secret | Stored in the platform's secret store. |
| `tenant_id` | int | Flare tenant. |
| `severity_filter` | csv | Events mode only. |
| `source_types_filter` | csv | Events mode only. |
| `backfill_days` | int 0-180 | First run only. |
| `ingest_full_event` | bool | Attach only the Get Event `data` block from `GET /events/?uid=`. |
| `max_events_per_run` | int | Optional cap per execution. |
| `interval` | seconds | Poll frequency. |

### Checkpoint storage

Keep one state document per poller instance + tenant:

```json
{
  "fetch_mode": "alerts",
  "alert_feeds": {
    "437914": {
      "last_next_token": "",
      "last_processed_timestamp": "2026-12-10T08:15:30.123456Z",
      "initial_backfill_start": "2026-12-03T18:30:00Z",
      "_config": {"fetch_mode": "alerts", "identifier_id": "22419757", "alert_id": 437914}
    }
  }
}
```

If the Flare alert rule is deleted, its `alert_feeds` entry can be left or pruned; it is no longer used.
If a new alert rule appears, it starts with an initial backfill using the configured backfill days.

### Runtime notes

- Only an HTTP client, date/time handling and JSON are needed. The reference code uses `requests` and the
  Python standard library; port the same logic to the platform's language if it is not Python.
- Run at most one instance per poller + tenant at a time, or the per-rule checkpoints will race.

### Platform mapping examples

| Abstract component | SIEM modular input | SOAR connector | Generic worker |
| --- | --- | --- | --- |
| Scheduler | Input interval | Connector run cycle | cron / cloud scheduler |
| Secret store | Platform credential store | Connector password parameter | vault / env secret |
| Checkpoint store | Checkpoint dir / KV store | Connector context | database / object store |
| Event sink | Indexed events with origin tag | Alert packaging into cases | queue / webhook / file |

## 8. Reference pseudocode (Python)

```python
RISK_TO_SEVERITY = {1: "info", 2: "low", 3: "medium", 4: "high", 5: "critical"}

def select_rules(alerts, tenant_id):
    selected, skipped_groups = {}, 0
    for alert in alerts:
        if alert.get("tenant_id") not in (None, "") and int(alert["tenant_id"]) != tenant_id:
            continue
        feed = alert.get("feed_definition") or {}
        ftype = str(feed.get("type") or "").lower()
        if ftype == "group":
            skipped_groups += 1
            continue
        if ftype == "tenant" and feed.get("id") in (None, ""):
            kind, ident = "tenant", None
        elif ftype == "identifier" and feed.get("id") not in (None, ""):
            kind, ident = "identifier", str(feed["id"])
        else:
            continue
        key = str(alert.get("id") or ident)
        channel = alert.get("alert_channel") or {}
        selected[key] = {
            "feed_kind": kind, "identifier_id": ident,
            "alert_id": alert.get("id"), "alert_name": alert.get("name"),
            "alert_channel_id": channel.get("id"),
            "alert_channel_name": channel.get("name"),
            "alert_channel_type": channel.get("type"),
            "search_types": dedupe(alert.get("search_types")),
            "risks": dedupe(alert.get("risks")),
        }
    return selected, skipped_groups


def run_alerts_mode(client, state, cfg):
    rules, skipped = select_rules(client.list_alert_rules(), cfg.tenant_id)
    feeds = state.setdefault("alert_feeds", {})
    findings, seen, remaining = [], set(), cfg.max_events

    for key, rule in rules.items():
        if remaining is not None and remaining <= 0 or past_deadline():
            break
        severities = [RISK_TO_SEVERITY[r] for r in rule["risks"] if r in RISK_TO_SEVERITY]
        types = rule["search_types"]
        if not severities or not types:
            continue

        fetch_page = (client.fetch_tenant_events_page if rule["feed_kind"] == "tenant"
                      else partial(client.fetch_identifier_events_page, rule["identifier_id"]))
        feed_state = feeds.setdefault(key, {})
        events = drain_feed(feed_state, fetch_page, severities, types, remaining, seen, cfg)

        stamp = {k: rule[k] for k in (
            "alert_id", "alert_name", "alert_channel_id",
            "alert_channel_name", "alert_channel_type", "search_types", "risks")}
        for event in events:
            event["_flare_alert_rule"] = stamp
            findings.append(event)
        if remaining is not None:
            remaining = cfg.max_events - len(findings)

    state["fetch_mode"] = "alerts"
    return findings, state
```

## 9. Edge cases and behavior to preserve

| Case | Behavior |
| --- | --- |
| No eligible rules | Log a clear message, return no events, keep state. |
| Only group rules exist | Same as above and mention how many group rules were ignored. |
| Rule has no risks or search types | Skip that rule and log it. |
| Event matches several rules | Keep the first copy, drop later ones (dedupe on `metadata.uid`). |
| Run hits time limit | Stop, save per-rule cursor/watermark, resume next run. |
| Run hits `max_events` | Stop, keep remaining pages for next run via cursor. |
| Settings changed | Do not reset watermark. Only log that the config changed. |
| HTTP 401 | Refresh token once and retry. |
| HTTP 429 | Wait 10 s and retry. |
| Switching Events to Alerts | Alerts mode keeps its own state under `alert_feeds`; the Events watermark is untouched. |
| Tenant rule (`type: tenant`, `id: null`) | Poll `POST /events/tenant/_search` with that rule's risks and search types. Do not call the identifier endpoint (there is no id). |
| Tenant rule overlaps identifier rules | The tenant feed can return events already returned by identifier rules. Dedupe by `metadata.uid`; the earlier rule's stamp is kept. |
| Sink delivery fails | Do not advance the checkpoint; the next run re-fetches and dedupes downstream by `flare_uid`. |

## 10. Test checklist

1. Tenant with two identifier rules (different `risks` / `search_types`) returns events for each rule only.
2. Same event matching both rules is ingested once.
3. A group rule is skipped and logged.
4. A `tenant` rule with `id: null` calls `/events/tenant/_search` (not the identifier endpoint) using its own risks and search types.
5. A rule with empty `risks` is skipped.
6. Second run ingests only events newer than each rule's watermark.
7. Run interrupted mid-feed resumes from the saved cursor without duplicates.
8. Severity / Source Types settings are ignored in Alerts mode.
9. Ingested events carry `alert_id`, `alert_name`, channel fields, `search_types`, `risks`.
10. 429 and 401 are retried as described.

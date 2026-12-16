# Flare Event Title and Field Label Mapping — Implementation Spec

Platform-generic specification for turning a raw Flare event (JSON) into:

1. a **display title**, and
2. an ordered set of **labelled fields** (`Label -> value`) chosen by the event type.

Hand this file to an implementer (human or AI agent). It is independent of any SIEM/SOAR platform.
The reference implementation is `core/AlertPackager.py` (`_title`, `_md_title_for_event`) and
`core/event_type_field_mapping.py` (`map_event_type_fields`) in this integration.

---

## 1. Input and output contract

**Input:** one Flare event object, as returned by the feed search (`POST /firework/v4/events/...`) and/or
Get Event (`GET /firework/v4/events/?uid=<uid>`). Typical shape:

```json
{
  "event_type": "leaked_credential",
  "title": null,
  "metadata": {"uid": "...", "type": "leaked_credential", "severity": "high",
               "matched_at": "...", "estimated_created_at": "...", "flare_url": "..."},
  "identifiers": [{"id": 1, "name": "example.com"}],
  "highlights": {},
  "tenant_metadata": {"severity": {"original": "...", "override": "..."}, "tags": [], "notes": ""},
  "data": { "...type specific..." }
}
```

**Output:**

```json
{
  "title": "Leaked credential: analyst@example.com (URL Login Pass)",
  "event_type": "leaked_credential",
  "labels": {
    "Identity": "analyst@example.com",
    "Password or hash": "Example-Passw0rd!",
    "Source": "URL Login Pass",
    "Imported into Flare": "2026-11-16T13:00:00Z"
  }
}
```

`labels` is an **ordered map** (insertion order = display order). Emit the labels **before** any other
field of the stored event so they are what a user sees first.

---

## 2. Title resolution (priority order)

Resolve the title with the first non-empty candidate. A candidate is "empty" when it is null, missing, or
only whitespace.

| Priority | Source | Notes |
| --- | --- | --- |
| 1 | Type template (section 6) | Built from `data.*` fields per event type. This is the primary alert title. |
| 2 | Feed-item title | Top-level `title`, then `data.title`, then `metadata.title`, then `data.name`. Used when the template is empty or the type is unknown. |
| 3 | Unknown type fallback | `"<event type with underscores as spaces>: "` when no feed-item title exists. |

Rules:

- Trim whitespace. Never stringify objects.
- In a type template, a **missing placeholder becomes an empty string** (example: `Forum topic: ` when
  `data.title` is absent). Do not drop the prefix and do not insert `null`/`None`.
- The type template wins even when a feed `title` or `data.title` is present.
  Example: a `listing` with `data.title = "Fresh logs"` gets title `Market listing: Fresh logs`, not `Fresh logs`.
- Some templates intentionally include `data.title` (for example `forum_topic`, `listing`, `paste`,
  `driller_source_code`); that is still the schema, not a separate priority.
- If the platform needs a stable rule/case name, use `Flare-<feed title>` when a feed-item title exists
  (`title` / `data.title`), otherwise `Flare`. Do not use the template title for this name.

---

## 3. Event type resolution

```text
raw = event.event_type  or  event.metadata.type  or  "unknown"
type = normalize(raw)
```

Normalization:

- `domain` (search feed category) -> `lookalike`.
- `driller` -> treated the same as `driller_source_code`.
- Anything in the lookalike update set (`domain_title`, `domain_certificate`, `domain_favicon`,
  `domain_dns_records`, `domain_ip_address`, `domain_screenshot`, `domain_whois_rdap`) is a "lookalike update"
  (section 6.11).
- **Never** use `data.type` to pick the type. On source code events it is the resource/secret kind
  (`code`, `aws_access_key`), not the event type.

If no mapper exists for `type`, return `labels = {}` and use the unknown-type title fallback.

---

## 4. Label rules (apply to every type)

1. **Path-presence rule:** emit a Label only when its JSON path exists on the event.
   - Path exists but value is `null` / empty -> emit the Label with value `""`.
   - Path does not exist -> do not emit the Label.
2. **Value formatting:**
   - string -> trimmed string
   - number -> decimal string
   - boolean -> `Yes` / `No`
   - list of scalars -> comma-separated non-empty items (`a, b, c`)
   - object / list of objects -> `""` unless a row below defines a specific rendering (key-value list)
   - key-value list -> one line per key: `key: value` (nested object/list values rendered as sorted-key JSON)
3. **Combined fields** (`A + B`) -> join the non-empty parts with a single space, unless a separator is given
   (`", "`, `"/"`, ...).
4. **Data lookup fallbacks** for `data.<a>.<b>`: first the nested path, then the dotted key `"a.b"` inside
   `data`, then top-level `data_a_b`, then top-level `data.a.b`. `data` itself may be nested under `event`,
   `activity` or `result` in some Get Event wrappers.
5. **Highlight fallback:** for `forum_post` (Post content), `listing` (Description) and `chat_message` (Message),
   when `data.content` is missing use the first `highlights.content` / `highlights.description` /
   `highlights.message` snippet with `<mark>` tags removed.
6. **True-flag labels:** a field defined as "true flags" lists the label of every flag whose value is exactly
   `true`, in the listed order, comma-separated. If the parent object exists but no flag is true, emit `""`.
7. **Expand data:** rows marked *Expand* come from `GET /firework/v4/events/_expand?uid=<uid>&field=<field>&size=1000`
   (page with `next` as `from`). Place the expand response on the event as `_flare_expand.<field>` (or
   `<field>.items`). Multiple items are comma-joined per Label. If the expand data is not available, omit those Labels.
8. **Plain text only:** URLs for illicit communities, lookalike domains, services, buckets, IPs and pastes must be
   shown as text, never as links, and never fetched or previewed.
9. **Order:** Labels are emitted in the order listed in each type table.

---

## 5. Common (type independent) fields

Added **after** the Labels. Emit only when the source exists.

| Field name | Source |
| --- | --- |
| `flare_uid` | `metadata.uid` |
| `flare_url` | `metadata.flare_url` (else `https://app.flare.io/#/<uid>`) |
| `name` | resolved title (section 2) |
| `event_type` | resolved type (section 3) |
| `severity` | `metadata.severity`, else `data.severity`, else `info` (lowercase). Do **not** use `tenant_metadata.severity` (an object). |
| `status` | event status (open / remediated / ignored) |
| `tenant_id` | tenant the event was fetched for |
| `matched_at`, `estimated_created_at` | `metadata.*` |
| `description` | short summary built from the event |
| `source_name`, `source_id` | `data.source.name`, `data.source.id` |
| `category` | `data.context.category_name` |
| `tags`, `notes` | `tenant_metadata.tags` (comma-joined), `tenant_metadata.notes` |
| `identifier_id`, `identifier_name` | first of `identifiers[]` |
| `alert_id`, `alert_name`, `alert_channel_id`, `alert_channel_name`, `alert_channel_type`, `search_types`, `risks` | only when the event was fetched via an alert rule (Fetch Via Alerts) |
| `details` | full raw event JSON as a string |

Keep these feed-only fields with the event: `tenant_metadata`, `identifiers`, `highlights`, `title`.

---

## 6. Per event type schema

Notation: `data.x.y` is a JSON path. Template placeholders use `{path}`.
"Feed" is the `filters.type` value to search with; "Calls" lists extra API calls needed for the Labels.
Title is the priority 1 type template (section 2).

### 6.1 Credentials

#### `leaked_credential`
- Feed: untyped query. Calls: Get Event.
- Title: `Leaked credential: {data.identity_name} ({data.source.name})`
- Note: `data.password` is a hash when Flare has no cleartext; show as given.

| Label | Path |
| --- | --- |
| Identity | `data.identity_name` |
| Password or hash | `data.password` |
| Source | `data.source.name` |
| Imported into Flare | `data.imported_at` |
| Source ID | `data.source.id` |

#### `valid_credential`, `invalid_credential`
- Feed: `valid_credential` / `invalid_credential`. Calls: Get Event. No password field.
- Title: `Valid credential: {data.identity_name}` / `Invalid credential: {data.identity_name}`

| Label | Path |
| --- | --- |
| Identity | `data.identity_name` |
| Credential hash | `data.credential_hash` |
| IdP integration ID | `data.tenant_integration_id` |

#### `mitigated_credential`
- Feed: `mitigated_credential`. Calls: Get Event.
- Title: `Mitigated credential: {data.identity_name} (action taken: {data.mitigation_action})`

| Label | Path |
| --- | --- |
| Identity | `data.identity_name` |
| Action taken by IdP (raw value) | `data.mitigation_action` |
| Credential hash | `data.credential_hash` |
| IdP integration ID | `data.tenant_integration_id` |

### 6.2 Infected devices

#### `stealer_log`
- Feed: `infected_devices`. Calls: Get Event; Expand `credentials`; Expand `cookies`.
- Title: `Stealer log: {data.malware_information.malware_family} infection, user {data.victim_information.username}`

| Label | Path |
| --- | --- |
| Malware family | `data.malware_information.malware_family` |
| Infected at | `data.malware_information.infected_at` |
| Device user | `data.victim_information.username` |
| Site URL (text, not a link) | Expand `credentials` `items[].url` |
| Username | Expand `credentials` `items[].username` |
| Password | Expand `credentials` `items[].password` |
| App | Expand `credentials` `items[].application` |
| Domain | Expand `cookies` `items[].host_key` |
| Name | Expand `cookies` `items[].name` |
| Value | Expand `cookies` `items[].value` |
| Expires | Expand `cookies` `items[].expires_utc` |
| Hostname | entry of `data.victim_information.hardware` starting with `HOSTNAME:` (omit if none) |
| IP address | `data.victim_information.ip_address` |
| Country | `data.victim_information.country_code` |
| Operating system | `data.victim_information.os` |
| Antivirus | `data.victim_information.anti_viruses` (list, comma-joined) |
| Ran with admin rights | `data.victim_information.process_elevation` |
| Malware file path | `data.malware_information.file_location` |

#### `bot`
- Feed: `infected_devices`. Calls: Get Event.
- Title: `Bot for sale: {data.victim_information.country_code}, {data.victim_information.os}, {data.price} {data.currency}`

| Label | Path |
| --- | --- |
| Listing name | `data.name` |
| Price | `data.price` + `data.currency` |
| Listing URL (text, not a link) | `data.url` |
| Malware installed at | `data.victim_information.installed_at` |
| Country | `data.victim_information.country_code` |
| Operating system | `data.victim_information.os` |
| Internet provider | `data.victim_information.isp` |
| Location | `data.victim_information.location` |
| Seller ID | `data.actor.id` |

### 6.3 Ransomware and financial data

#### `ransomleak`
- Feed: `ransomleak`. Calls: Get Event; optional Expand `associated_events`; optional Expand `leaked_files`.
- Title: `Ransomware leak: {data.victim_information.name}`

| Label | Path |
| --- | --- |
| Victim organization | `data.victim_information.name` |
| Victim domain | `data.victim_information.domain` |
| Other victim domains | `data.victim_information.alternative_domains` (list) |
| Industry | `data.victim_information.industry` |
| Employees | `data.victim_information.employee_count` |
| Country | `data.victim_information.country` |
| Post title | `data.title` |
| Leak post URL (text, not a link) | `data.url` |
| Post content (plain text) | `data.content` |
| Associated event | Expand `associated_events` `items[].title` |
| Created | Expand `associated_events` `items[].metadata.estimated_created_at` |
| Files | Expand `leaked_files` `total_count` |
| View in Flare (link) | Expand `associated_events` `items[].metadata.flare_url` |
| File path | Expand `leaked_files` `items[].filepath` |
| Size (KB, MB or GB) | Expand `leaked_files` `items[].size` |
| File date | Expand `leaked_files` `items[].created_at` |

#### `cc`
- Feed: `financial_data`. Calls: Get Event.
- Title: `Credit card: {data.brand} {data.bin}, {data.bank}`

| Label | Path |
| --- | --- |
| Cardholder | `data.owner` |
| BIN | `data.bin` |
| Card brand | `data.brand` |
| Issuing bank | `data.bank` |
| Expires (MM/YYYY) | `data.expiration` |
| Issuing country | `data.country` |
| State code | `data.state_code` |
| Postal code | `data.zip` |
| Data included in the leak | true flags, in order: `has_cvv` CVV, `has_date_of_birth` Date of birth, `has_mother_maiden_name` Mother's maiden name, `has_phone` Phone, `has_pin` PIN, `has_ssn` SSN, `has_track_1` Track 1, `has_vbv` VBV (all read from `data.*`) |

### 6.4 Illicit communities

#### `forum_post`
- Feed: `forum_content`. Title: `Forum post: {data.context.topic_title}`

| Label | Path |
| --- | --- |
| Post content | `data.content` (highlight fallback) |
| Author | `data.actor.name` |
| Topic | `data.context.topic_title` |
| Forum section | `data.context.category_path_name` |
| Posted at | `data.posted_at` |
| Post URL (text) | `data.url` |
| Category | `data.context.category_name` |
| Author ID | `data.actor.id` |
| Topic ID | `data.context.topic_id` |

#### `forum_topic`
- Feed: `forum_content`. Title: `Forum topic: {data.title}`

| Label | Path |
| --- | --- |
| First post | `data.first_post_preview` |
| Author | `data.actor.name` |
| Category | `data.category_name` |
| Tags | `data.tags` (list) |
| Created at | `data.posted_at` |
| Last reply at | `data.last_reply_at` |
| Topic URL (text) | `data.url` |
| Author ID | `data.actor.id` |

#### `forum_profile`
- Feed: `profile`. Title: `Forum profile: {data.username}`

| Label | Path |
| --- | --- |
| Username | `data.username` |
| Rank | `data.title` |
| Posts | `data.posts_count` |
| Registered at | `data.registered_at` |
| Last active at | `data.last_active_at` |
| Profile URL (text) | `data.url` |
| Actor name | `data.actor.name` |
| Actor ID | `data.actor.id` |

#### `seller`
- Feed: `profile`. Title: `Market seller: {data.username}`

| Label | Path |
| --- | --- |
| Seller description | `data.about` |
| Seller | `data.username` |
| Rating | `{data.rating} ({data.ratings_count} ratings)`; only the present part when one is missing; `""` when both are empty |
| Transactions | `data.transactions_count` |
| Seller since | `data.created_at` |
| Last active at | `data.last_active_at` |
| Seller URL (text) | `data.url` |
| Actor name | `data.actor.name` |
| Actor ID | `data.actor.id` |

#### `listing`
- Feed: `listing`. Title: `Market listing: {data.title}`

| Label | Path |
| --- | --- |
| Description | `data.content` (highlight fallback) |
| Classified as | true flags of `data.classification.classes`: `is_carding` Carding, `is_bypass` Bypass, `is_ident_fraud` Identity fraud, `is_doc_fraud` Document fraud, `is_phishing` Phishing, `is_money_xfer` Money transfer, `is_cashout` Cash-out, `is_virt_currency` Virtual currency, `is_hacking` Hacking, `is_misc_financial` Other financial |
| Listing type | true flags of `data.classification.types`: `is_guide` Guide, `is_service` Service, `is_software` Software, `is_hardware` Hardware, `is_data` Data |
| Price | `data.price` + `data.currency` |
| Seller | `data.actor.name` |
| Market category | `data.context.category_name` |
| In stock | `data.stock_count` |
| Escrow required | `data.escrow` (Yes/No) |
| Listing URL (text) | `data.url` |
| Ships from | `data.ship_from` (list) |
| Ships to | `data.ship_to` (list) |
| Seller ID | `data.actor.id` |

#### `chat_message`
- Feed: `chat_message`. Title: `Chat message in {data.context.conversation_name}`

| Label | Path |
| --- | --- |
| Message | `data.content` (highlight fallback) |
| Author | `data.actor.name` |
| Channel or group | `data.context.conversation_name` |
| Posted at | `data.posted_at` |
| Forwarded | `data.was_forwarded` (Yes/No) |
| Forwarded from | `data.forward_info.forwarded_from_username` (only when forwarded) |
| Forwarded message time | `data.forward_info.forwarded_message_time` |
| Parent UID | `data.parent_context.parent_uid` |
| Author ID | `data.actor.id` |
| Conversation ID | `data.context.conversation_id` |

#### `blog_post`
- Feed: `blog_content`. Title: `Blog post: {data.description}`

| Label | Path |
| --- | --- |
| Posted at | `data.posted_at` |
| Post URL (text) | `data.url` |
| Post content | `data.content` |

### 6.5 Open web and source code

#### `paste`
- Feed: `paste`. Title: `Paste: {data.title}`

| Label | Path |
| --- | --- |
| Paste content (in full) | `data.content` |
| Author | `data.actor.name` |
| Expires at | `data.expires_at` |
| Paste URL (text, not a link) | `data.url` |
| Syntax | `data.syntax` |
| Author ID | `data.actor.id` |

#### `driller_source_code` (alias `driller`)
- Feed: `source_code`. Calls: Get Event; Expand `secrets`.
- Title: `Source code: {data.repository}, {data.title}`

| Label | Path |
| --- | --- |
| Repository | `data.repository` |
| File or resource | `data.title` |
| Source URL | `data.url` |
| Secrets detected | `data.contains_secrets` (Yes/No) |
| Secret type | Expand `secrets` `items[].secret_type` |
| Severity (1 to 5) | Expand `secrets` `items[].secret_severity` |
| Secret (as shown in Flare) | Expand `secrets` `items[].obfuscated_content` |
| Secret hash | Expand `secrets` `items[].secret_hash` |
| Author | `data.actor.name` |
| Commit, kind | `data.sha`, `data.type` joined with `", "` |
| Created at | `data.created_at` |
| Code (monospace) | `data.content` |
| Author ID | `data.actor.id` |

#### `source_code_secret`
- Feed: `source_code`. Calls: Get Event, then Get Event on `data.parent_uid` (the "parent").
- Title: `Secret in source code: {data.type} in {parent data.repository}`

| Label | Path |
| --- | --- |
| Secret type | `data.type` (secret event) |
| Repository | parent `data.repository` |
| File or resource | parent `data.title` |
| Lines | `data.position.start_line` + `" to "` + `data.position.end_line` (single value when one is missing) |
| Source URL | parent `data.url` |
| Code (monospace) | parent `data.content` |
| Author | parent `data.actor.name` |
| Commit | parent `data.sha` |
| Created at | parent `data.created_at` |

#### `driller_forum_post` (Stack Exchange post)
- Feed: `source_code`. Title: `Stack Exchange post: {data.topic_title}`

| Label | Path |
| --- | --- |
| Post content | `data.content` |
| Site | `data.site` |
| Question | `data.topic_title` |
| Author | `data.actor.name` |
| Posted at | `data.created_at` |
| Post URL | `data.url` |
| Topic ID | `data.topic_id` |
| Author ID | `data.actor.id` |

#### `driller_forum_topic` (Stack Exchange question)
- Feed: `source_code`. Title: `Stack Exchange question: {data.title}`

| Label | Path |
| --- | --- |
| Site | `data.site` |
| Tags | `data.tags` (list) |
| Author | `data.actor.name` |
| Posted at | `data.created_at` |
| Question URL | `data.url` |
| Author ID | `data.actor.id` |

#### `driller_google`
- Feed: `google`. Title: `Google result: {data.title}`

| Label | Path |
| --- | --- |
| Resource URL | `data.url` |
| Host | `data.host` |
| File name, type | `data.filename`, then `data.filetypes` (list), joined with `", "` |
| Search query | `data.search_query` |
| Extracted content | `data.content` |
| Browser URL | `data.browser_url` |
| Search URL | `data.search_url` |

#### `social_media_account`
- Feed: `social_media`. Title: `Social media account: {data.username} on {data.site}`

| Label | Path |
| --- | --- |
| Username | `data.username` |
| Platform | `data.site` |
| Profile URL | `data.url` |

### 6.6 Exposed infrastructure and domains

#### `lookalike` (search feed category `domain`)
- Feed: `domain`. Title: `Lookalike domain: {data.domain} (imitates {data.identifier_domains})`
  (`identifier_domains` list is comma-joined.)

| Label | Path |
| --- | --- |
| Lookalike domain (text, not a link) | `data.domain` |
| Imitates | `data.identifier_domains` (list) |
| Registered at | `data.registered_at` |
| Certificate issuer | `data.issuer` |
| Certificate subject | `data.subject` |
| Feed | `data.feed` |
| Certificate data | `data.cert_data` rendered as a key-value list |

#### Lookalike updates: `domain_title`, `domain_certificate`, `domain_favicon`, `domain_dns_records`, `domain_ip_address`, `domain_screenshot`, `domain_whois_rdap`
- Feed: `domain`. Title: `Lookalike update ({event_type}): {feed item title}`.
- No fixed schema: **every key under `data` becomes a Label** named after the key.
  - scalar -> text
  - list -> comma-joined
  - object -> key-value list
  - missing/null -> `""`

#### `service`
- Feed: `service`. Title: `Exposed service: {data.ip_address}:{data.port} ({data.product})`

| Label | Path |
| --- | --- |
| IP address, port | `data.ip_address`, `data.port` joined with `", "` |
| Protocol | `data.service` |
| Product | `data.product` |
| Hostname | `data.hostname` |
| Network owner, ASN | `data.organization`, `data.asn` joined with `", "` |
| Country | `data.country_code` |
| Service URL (text) | `data.url` |
| Service response (monospace) | `data.content` |
| Possible vulnerabilities (CVE, plain text) | `data.vulnerabilities` (list) |

#### `bucket`
- Feed: `buckets`. Title: `Exposed bucket: {data.bucket.host} ({data.bucket.provider})`

| Label | Path |
| --- | --- |
| Bucket host | `data.bucket.host` |
| Provider | `data.bucket.provider` |
| Bucket URL (text) | `data.url` |

#### `bucket_object`
- Feed: `buckets`. Title: `Exposed bucket file: {data.url}`

| Label | Path |
| --- | --- |
| File URL (text) | `data.url` |
| Bucket host | `data.bucket.host` |
| Provider | `data.bucket.provider` |

#### `docker_repository`
- Feed: untyped query. Title: `Docker repository: {data.url}`

| Label | Path |
| --- | --- |
| Repository URL | `data.url` |
| Pulls | `data.pull_count` |
| Stars | `data.star_count` |
| Last updated at | `data.last_updated_at` |
| Created at | `data.registered_at` |
| Collaborators | `data.collaborator_count` |
| Last modified at | `data.last_modified_at` |

#### `docker_image`
- Feed: untyped query. Title: `Docker image: {data.tags[0].repository_name}:{data.tags[0].name}`;
  when `tags` is empty use `Docker image: {data.digest}`.

| Label | Path |
| --- | --- |
| Tags | each `data.tags[]` as `repository_name:name`, comma-joined |
| Digest | `data.digest` |
| Platform | `data.os` + `"/"` + `data.architecture` |
| Last pushed at | `data.last_pushed_at` |
| Image content: manifest or description | `data.content` |
| Last pulled at | `data.last_pulled_at` |

### 6.7 Experimental (opt-in)

#### `experimental`
- Feed: untyped query, only when the customer enables experimental events.
- Title: `Experimental: {data.source}`; if empty `Experimental: {feed item title}`.
- Attributes vary by source; never depend on a specific key.

| Label | Path |
| --- | --- |
| Content (plain text) | `data.content` |
| Source | `data.source` |
| URL (text) | `data.url` |
| Attributes | `data.attributes` rendered as a key-value list |

---

## 7. Using the Labels in a case / alert description

The labels also drive a human readable description:

- **Ungrouped (single alert):** first line is the resolved title, blank line, then one `Label: value` line per Label
  in order. Skip scaffolding keys (`details`, `flare_uid`, `flare_url`, timestamps, severity, alert-rule fields,
  etc.) and any Label whose value is empty only if the platform requires compact output (the reference
  implementation keeps present-but-empty Labels).
- **Grouped (many alerts in one case):** header (monitored identifier, identifier name and id, severity), alert
  count, event type. Add the **Alert Rules** block (alert id, name, channel id/name/type, search types, risks)
  **only when the events were fetched via alert rules**, and prefix it with the line `Fetch Via Alerts: enabled at ingest`.

---

## 8. Implementation checklist

1. Implement type resolution and normalization (section 3).
2. Implement title priority (section 2) and the type templates (section 6).
3. Implement one mapper per event type that returns an ordered `Label -> value` map using the presence rules (section 4).
4. Implement the shared helpers: path lookup with fallbacks, value formatting, join, combine, true-flag labels,
   key-value list rendering, highlight fallback.
5. Add the Expand calls for `stealer_log`, `ransomleak`, and `driller_source_code`, and the parent lookup for
   `source_code_secret`.
6. Append the common fields (section 5) after the Labels.
7. Unit tests: for each type check title schema (priority 1), feed-title fallback, Label order, absent vs null path,
   list/bool formatting, and the unknown-type fallback.

### Acceptance examples

| Input | Expected |
| --- | --- |
| `leaked_credential`, `title` null, `data.title` null | title `Leaked credential: analyst@example.com (URL Login Pass)` |
| `listing`, `data.title = "Fresh logs"` | title `Market listing: Fresh logs` (schema first) |
| `listing`, top-level `title = "Explicit"` and `data.title = "Fresh logs"` | title `Market listing: Fresh logs` (schema wins) |
| `forum_topic`, no `data.title` | title `Forum topic: ` (empty placeholder kept) |
| `stealer_log`, no expand data | credential and cookie Labels omitted, other Labels present |
| `domain` feed item | type normalized to `lookalike` |
| `service`, `data.vulnerabilities = []` | `Possible vulnerabilities (CVE, plain text)` present with `""` |
| `data.type = "code"` on a source code event | ignored for type resolution |
| `chat_message` with `was_forwarded = false` | `Forwarded: No`, no `Forwarded from` |

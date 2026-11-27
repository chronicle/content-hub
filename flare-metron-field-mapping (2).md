# Flare Event Types for Metron: Field Mapping

Source: "Flare Event Types for Metron: Display and API Calls" (Nov 18, 2026).

For each field below: **Field** is the JSON path returned by the Flare API, **Label** is what Metron shows in the UI (use this instead of the key), and **Value** is an example of what the JSON returns.

## General rules

- Every event shows: list view (title, severity, status, matched date), then the type-specific details in the order given, then optional fields, then the common fields.
- Common fields after each type's detail rows: matched identifiers, matched text, created date, tags, notes, Flare event ID, View in Flare.
- Feed items carry fields Get Event does not: `tenant_metadata` (severity override, tags, notes, status dates), `identifiers`, `highlights`, `title`. Keep them with the event.
- URLs on illicit communities (forums, markets, chat, blogs), lookalike domains, services, buckets and IPs: show as plain text, never links. Paste URLs: never links. Public-web URLs MAY be links. Never fetch or preview any of them.
- Long text is plain text with matched terms highlighted.
- Timestamps are shown like `2026-11-16 08:00 EST`.

## API calls

Base URL: `https://api.flare.io`

| # | Call | Endpoint | Used for |
|---|------|----------|----------|
| 1 | Authenticate | `POST /tokens/generate` | 1-hour token; header `Authorization: <API key>`, body `{"tenant_id": <number>}` |
| 2 | Feed, query 1 (typed) | `POST /firework/v4/events/tenant/_search` | Every type that has a filter value |
| 2 | Feed, query 2 (untyped) | `POST /firework/v4/events/tenant/_search` | `leaked_credential`, `docker_repository`, `docker_image`, `experimental` (pending Flare confirmation) |
| 3 | Get Event | `GET /firework/v4/events/?uid=<uid>` | Full event data, typed by `event_type` |
| 4 | Expand Event Field | `GET /firework/v4/events/_expand?uid=<uid>&field=<field>&size=1000` | Stealer log credentials and cookies, ransomware associated events and files, source code secrets |
| 5 | Get parent event | `GET /firework/v4/events/?uid=<data.parent_uid>` | The code that holds a source code secret |

- Calls 2 to 5 send `Authorization: Bearer <token>`.
- Paging: send each response's `next` as `from` until `next` is null. Feed size max 10; Expand size max 1,000.
- Query 1 body: `size: 10`, `sort: matched_at`, `order: asc`, `filters.type` = [valid_credential, invalid_credential, mitigated_credential, infected_devices, ransomleak, financial_data, forum_content, profile, listing, chat_message, blog_content, paste, source_code, google, social_media, domain, service, buckets], `filters.matched_at.gte` = `2026-10-18T00:00:00Z`, `filters.status` = `["open"]`, `from` = last saved `next` (omit on first call).
- Query 2 body: same without `type`. Keep only the four types listed above and discard the rest.

---

# Credentials

## Leaked credential
- `event_type`: `leaked_credential` · Feed: query 2 (untyped) · Calls: Get Event
- Title: `Leaked credential: {data.identity_name} ({data.source.name})`
- Note: `data.password` holds the hash when Flare has no cleartext; show it as given.

| Field | Label | Value |
|---|---|---|
| data.identity_name | Identity | analyst@example.com |
| data.password | Password or hash | Example-Passw0rd! |
| data.source.name | Source | URL Login Pass |
| data.imported_at | Imported into Flare | 2026-11-16 08:00 EST |
| data.source.id (optional) | Source ID | — |

## Valid credential
- `event_type`: `valid_credential` · Feed: query 1, `valid_credential` · Calls: Get Event
- Credential checked against the customer's IdP integration and it worked. No password field.
- Title: `Valid credential: {data.identity_name}`

| Field | Label | Value |
|---|---|---|
| data.identity_name | Identity | analyst@example.com |
| data.credential_hash | Credential hash | 9f2c4e1ab37d5c80 |
| data.tenant_integration_id (optional) | IdP integration ID | — |

## Invalid credential
- `event_type`: `invalid_credential` · Feed: query 1, `invalid_credential` · Calls: Get Event
- Credential checked against the IdP integration and it did not work.
- Title: `Invalid credential: {data.identity_name}`

| Field | Label | Value |
|---|---|---|
| data.identity_name | Identity | analyst@example.com |
| data.credential_hash | Credential hash | 9f2c4e1ab37d5c80 |
| data.tenant_integration_id (optional) | IdP integration ID | — |

## Mitigated credential
- `event_type`: `mitigated_credential` · Feed: query 1, `mitigated_credential` · Calls: Get Event
- IdP integration already acted on it; a record, not an action for the analyst.
- Title: `Mitigated credential: {data.identity_name} (action taken: {data.mitigation_action})`

| Field | Label | Value |
|---|---|---|
| data.identity_name | Identity | analyst@example.com |
| data.mitigation_action | Action taken by IdP (raw value) | disable_account |
| data.credential_hash | Credential hash | 9f2c4e1ab37d5c80 |
| data.tenant_integration_id (optional) | IdP integration ID | — |

---

# Infected devices

## Stealer log
- `event_type`: `stealer_log` · Feed: query 1, `infected_devices` · Calls: Get Event; Expand `credentials`; Expand `cookies` (Full or Limited per the customer's setting)
- Title: `Stealer log: {data.malware_information.malware_family} infection, user {data.victim_information.username}`
- Detail order: 1. Infection, 2. Stolen credentials, 3. Stolen cookies, 4. Device.

**1. Infection (Get Event)**

| Field | Label | Value |
|---|---|---|
| data.malware_information.malware_family | Malware family | Lumastealer |
| data.malware_information.infected_at | Infected at | 2026-11-14 03:21 EST |
| data.victim_information.username | Device user | desktop-user |

**2. Stolen credentials (Expand `field=credentials`, one row each; rows matching an identifier first and highlighted)**

| Field | Label | Value |
|---|---|---|
| items[].url | Site URL (text, not a link) | https://login.example.com/ |
| items[].username | Username | analyst@example.com |
| items[].password | Password | Example-Passw0rd! |
| items[].application | App | Chrome |

**3. Stolen cookies (Expand `field=cookies`, one row each; rows matching an identifier first and highlighted)**

| Field | Label | Value |
|---|---|---|
| items[].host_key | Domain | .example.com |
| items[].name | Name | session_id |
| items[].value | Value | 3f9a0c-example-value |
| items[].expires_utc | Expires | 2026-12-31 |

**4. Device (Get Event)**

| Field | Label | Value |
|---|---|---|
| Entry in data.victim_information.hardware starting with `HOSTNAME:` (hide if none) | Hostname | DESKTOP-EXAMPLE |
| data.victim_information.ip_address | IP address | 203.0.113.24 |
| data.victim_information.country_code | Country | US |
| data.victim_information.os | Operating system | Windows 10 22H2 Pro (Build 19045) (64 Bit) |
| data.victim_information.anti_viruses | Antivirus | Windows Defender |
| data.victim_information.process_elevation | Ran with admin rights | Yes |
| data.malware_information.file_location | Malware file path | C:\Users\Public\example.exe |

Optional: full hardware list, `malware_information.build_id`, `hwid`, `ip_network`, `location`, `zip_code`, `timezone`, `current_language`, `available_keyboards`, screen size, `uac`, cookie `items[].path`.

## Bot
- `event_type`: `bot` · Feed: query 1, `infected_devices` · Calls: Get Event
- An infected device offered for sale on a bot marketplace.
- Title: `Bot for sale: {data.victim_information.country_code}, {data.victim_information.os}, {data.price} {data.currency}`

| Field | Label | Value |
|---|---|---|
| data.name | Listing name | EXAMPLE-BOT-01 |
| data.price + data.currency | Price | 10 USD |
| data.url | Listing URL (text, not a link) | http://botmarket.example.onion/item/123 |
| data.victim_information.installed_at | Malware installed at | 2026-11-10 12:00 EST |
| data.victim_information.country_code | Country | US |
| data.victim_information.os | Operating system | Windows 11 |
| data.victim_information.isp | Internet provider | Example ISP |
| data.victim_information.location (optional) | Location | — |
| data.actor.id (optional) | Seller ID | — |

---

# Ransomware and financial data

## Ransomware leak
- `event_type`: `ransomleak` · Feed: query 1, `ransomleak` · Calls: Get Event; if "Ransomware associated events" setting is on: Expand `associated_events`, Get Event on each; files option only: Expand `leaked_files` (call order pending Flare confirmation)
- A post on a ransomware leak site naming a victim organization. No ransomware group name field.
- Title: `Ransomware leak: {data.victim_information.name}`
- Detail order: 1. Victim, 2. Leak post, 3. Associated events and files (only when the setting is on).

**1. Victim**

| Field | Label | Value |
|---|---|---|
| data.victim_information.name | Victim organization | Example Corp |
| data.victim_information.domain | Victim domain | example.com |
| data.victim_information.alternative_domains | Other victim domains | example.net |
| data.victim_information.industry | Industry | Non-Profit |
| data.victim_information.employee_count | Employees | 250 |
| data.victim_information.country | Country | USA |

**2. Leak post**

| Field | Label | Value |
|---|---|---|
| data.title | Post title | Example Corp - data published |
| data.url | Leak post URL (text, not a link) | http://ransomgroup.example.onion/leaks/examplecorp |
| data.content | Post content (plain text) | Example Corp, 120 GB of internal files... |

**3. Associated events and files**

Call Expand `leaked_files` on the ransomware leak's own uid first; if it returns no items, call it on each associated event's uid (pending Flare confirmation). Show the number of associated events and the total files across them, then:

| Field | From | Label | Value |
|---|---|---|---|
| items[].title | Expand associated_events | Associated event | Example Corp - part 1 of 3 |
| items[].metadata.estimated_created_at | Expand associated_events | Created | 2026-11-12 |
| total_count | Expand leaked_files | Files | 91,004 |
| items[].metadata.flare_url | Expand associated_events | View in Flare (link) | (link to the event in Flare) |
| items[].filepath | Expand leaked_files | File path | /finance/2026/examplebudget.xlsx |
| items[].size | Expand leaked_files | Size (KB, MB or GB) | 48 KB |
| items[].created_at | Expand leaked_files | File date | 2026-03-01 |

Optional: `data.body`, `data.response_url`, victim `display_name`, `state`, `city`, `latitude`/`longitude`; file `filename`, `archive_file`, `archive_type`, `first_crawled_at`; associated event `metadata.uid`, `metadata.type`.

## Credit card
- `event_type`: `cc` · Feed: query 1, `financial_data` · Calls: Get Event
- A payment card offered on an illicit market. No full card number field.
- Title: `Credit card: {data.brand} {data.bin}, {data.bank}`

**1. Card**

| Field | Label | Value |
|---|---|---|
| data.owner | Cardholder | Cardholder Example |
| data.bin | BIN | 400000 |
| data.brand | Card brand | VISA |
| data.bank | Issuing bank | Example Bank |
| data.expiration | Expires (MM/YYYY) | 09/2028 |
| data.country | Issuing country | US |
| data.state_code (optional) | State code | — |
| data.zip (optional) | Postal code | — |

**2. Data included in the leak**: a label for every `true` flag, in this order:

| Field | Label |
|---|---|
| has_cvv | CVV |
| has_date_of_birth | Date of birth |
| has_mother_maiden_name | Mother's maiden name |
| has_phone | Phone |
| has_pin | PIN |
| has_ssn | SSN |
| has_track_1 | Track 1 |
| has_vbv | VBV |

---

# Illicit communities

URLs are text, never links. No forum, market or blog name field; analysts use View in Flare.

## Forum post
- `event_type`: `forum_post` · Feed: query 1, `forum_content` · Calls: Get Event
- Title: `Forum post: {data.context.topic_title}`

| Field | Label | Value |
|---|---|---|
| data.content | Post content | Selling access to example.com admin panel... |
| data.actor.name | Author | example_actor |
| data.context.topic_title | Topic | Fresh corporate access |
| data.context.category_path_name | Forum section | Marketplace > Access |
| data.posted_at | Posted at | 2026-11-12 18:05 EST |
| data.url | Post URL (text) | http://forum.example.onion/post/1010 |
| data.context.category_name (optional) | Category | — |
| data.actor.id (optional) | Author ID | — |
| data.context.topic_id (optional) | Topic ID | — |

## Forum topic
- `event_type`: `forum_topic` · Feed: query 1, `forum_content` · Calls: Get Event
- Title: `Forum topic: {data.title}`

| Field | Label | Value |
|---|---|---|
| data.first_post_preview | First post | Selling access to example.com admin panel... |
| data.actor.name | Author | example_actor |
| data.category_name | Category | Access |
| data.tags | Tags | access, rdp |
| data.posted_at | Created at | 2026-11-12 18:00 EST |
| data.last_reply_at | Last reply at | 2026-11-13 09:30 EST |
| data.url | Topic URL (text) | http://forum.example.onion/topic/7731 |
| data.actor.id (optional) | Author ID | — |

## Forum profile
- `event_type`: `forum_profile` · Feed: query 1, `profile` · Calls: Get Event
- Title: `Forum profile: {data.username}`

| Field | Label | Value |
|---|---|---|
| data.username | Username | example_actor |
| data.title | Rank | Senior member |
| data.posts_count | Posts | 412 |
| data.registered_at | Registered at | 2023-04-02 |
| data.last_active_at | Last active at | 2026-11-13 09:30 EST |
| data.url | Profile URL (text) | http://forum.example.onion/user/48213 |
| data.actor.name (optional) | Actor name | — |
| data.actor.id (optional) | Actor ID | — |

## Market seller
- `event_type`: `seller` · Feed: query 1, `profile` · Calls: Get Event
- Title: `Market seller: {data.username}`

| Field | Label | Value |
|---|---|---|
| data.about | Seller description | Verified vendor of corporate logs since 2022 |
| data.username | Seller | example_vendor |
| data.rating + data.ratings_count | Rating | 4.8 (312 ratings) |
| data.transactions_count | Transactions | 1,204 |
| data.created_at | Seller since | 2022-06-15 |
| data.last_active_at | Last active at | 2026-11-14 11:00 EST |
| data.url | Seller URL (text) | http://market.example.onion/vendor/example_vendor |
| data.actor.name (optional) | Actor name | — |
| data.actor.id (optional) | Actor ID | — |

## Market listing
- `event_type`: `listing` · Feed: query 1, `listing` · Calls: Get Event
- Title: `Market listing: {data.title}`

| Field | Label | Value |
|---|---|---|
| data.content | Description | 12,000 records, emails and phone numbers |
| data.classification.classes.* (true flags) | Classified as | Identity fraud, Hacking |
| data.classification.types.* (true flags) | Listing type | Data |
| data.price + data.currency | Price | 38.00 EUR |
| data.actor.name | Seller | example_vendor |
| data.context.category_name | Market category | Databases |
| data.stock_count | In stock | 5 |
| data.escrow | Escrow required | Yes |
| data.url | Listing URL (text) | http://market.example.onion/product/123456 |
| data.ship_from (optional) | Ships from | — |
| data.ship_to (optional) | Ships to | — |
| data.actor.id (optional) | Seller ID | — |

Class labels: `is_carding` Carding, `is_bypass` Bypass, `is_ident_fraud` Identity fraud, `is_doc_fraud` Document fraud, `is_phishing` Phishing, `is_money_xfer` Money transfer, `is_cashout` Cash-out, `is_virt_currency` Virtual currency, `is_hacking` Hacking, `is_misc_financial` Other financial.

Type labels: `is_guide` Guide, `is_service` Service, `is_software` Software, `is_hardware` Hardware, `is_data` Data.

## Chat message
- `event_type`: `chat_message` · Feed: query 1, `chat_message` · Calls: Get Event
- Title: `Chat message in {data.context.conversation_name}`

| Field | Label | Value |
|---|---|---|
| data.content | Message | Anyone have fresh logs for example.com? |
| data.actor.name | Author | example_actor |
| data.context.conversation_name | Channel or group | example-leaks-chat |
| data.posted_at | Posted at | 2026-11-15 21:44 EST |
| data.was_forwarded | Forwarded | Yes |
| data.forward_info.forwarded_from_username (only when forwarded) | Forwarded from | example_source |
| data.forward_info.forwarded_message_time (optional) | Forwarded message time | — |
| data.parent_context.parent_uid (optional) | Parent UID | — |
| data.actor.id (optional) | Author ID | — |
| data.context.conversation_id (optional) | Conversation ID | — |
| other data.forward_info.* (optional) | — | — |

Grouping messages from one channel within 24 hours into one case is optional.

## Blog post
- `event_type`: `blog_post` · Feed: query 1, `blog_content` · Calls: Get Event
- Title: `Blog post: {data.description}`
- Optional: none.

| Field | Label | Value |
|---|---|---|
| data.posted_at | Posted at | 2026-11-11 08:00 EST |
| data.url | Post URL (text) | http://blog.example.onion/posts/42 |
| data.content | Post content | We have obtained internal data from example.com... |

---

# Open web and source code

Public-web URLs MAY be links, except paste URLs. Never fetch or preview any of them.

## Paste
- `event_type`: `paste` · Feed: query 1, `paste` · Calls: Get Event
- Title: `Paste: {data.title}`

| Field | Label | Value |
|---|---|---|
| data.content | Paste content (in full) | db_host=db.example.com user=svc_example ... |
| data.actor.name | Author | example_actor |
| data.expires_at | Expires at | 2026-12-01 00:00 UTC |
| data.url | Paste URL (text, not a link) | https://paste.example.com/AbC123 |
| data.syntax (optional) | Syntax | — |
| data.actor.id (optional) | Author ID | — |

## Source code
- `event_type`: `driller_source_code` · Feed: query 1, `source_code` · Calls: Get Event; Expand `secrets` (pending Flare confirmation)
- Title: `Source code: {data.repository}, {data.title}`
- Detail order: 1. Resource, 2. Secrets found, 3. Commit and code.

**1. Resource (Get Event)**

| Field | Label | Value |
|---|---|---|
| data.repository | Repository | example-org/example-app |
| data.title | File or resource | config/settings.py |
| data.url | Source URL | https://github.com/example-org/example-app/blob/main/config/settings.py |
| data.contains_secrets | Secrets detected | Yes |

**2. Secrets found (Expand `field=secrets`, pending Flare confirmation)**

| Field | Label | Value |
|---|---|---|
| items[].secret_type | Secret type | aws_access_key |
| items[].secret_severity | Severity (1 to 5) | 4 |
| items[].obfuscated_content | Secret (as shown in Flare) | AKIA************MPLE |
| items[].secret_hash (optional) | Secret hash | — |

**3. Commit and code (Get Event)**

| Field | Label | Value |
|---|---|---|
| data.actor.name | Author | example-dev |
| data.sha + data.type | Commit, kind | 4e1d0c9, code |
| data.created_at | Created at | 2026-11-09 10:15 EST |
| data.content | Code (monospace) | API_HOST = "api.example.com" ... |
| data.actor.id (optional) | Author ID | — |

## Secret in source code
- `event_type`: `source_code_secret` · Feed: query 1, `source_code` · Calls: Get Event, then Get Event on `data.parent_uid`
- Title: `Secret in source code: {data.type} in {parent data.repository}`

| Field | From | Label | Value |
|---|---|---|---|
| data.type | Secret event | Secret type | aws_access_key |
| data.repository | Parent event | Repository | example-org/example-app |
| data.title | Parent event | File or resource | config/settings.py |
| data.position.start_line to end_line | Secret event | Lines | 14 to 14 |
| data.url | Parent event | Source URL | https://github.com/example-org/example-app/blob/main/config/settings.py |
| data.content (secret's lines highlighted) | Parent event | Code (monospace) | AWS_KEY = "AKIAIOSFODNN7EXAMPLE" |
| data.actor.name | Parent event | Author | example-dev |
| data.sha | Parent event | Commit | 4e1d0c9 |
| data.created_at | Parent event | Created at | 2026-11-09 10:15 EST |

Optional: `data.position.start_column`, `end_column`, `data.parent_uid`.

## Stack Exchange post
- `event_type`: `driller_forum_post` · Feed: query 1, `source_code` · Calls: Get Event
- Title: `Stack Exchange post: {data.topic_title}`

| Field | Label | Value |
|---|---|---|
| data.content | Post content | Our app at api.example.com returns 500 when... |
| data.site | Site | stackoverflow.com |
| data.topic_title | Question | Why does myAPI call fail? |
| data.actor.name | Author | example-dev |
| data.created_at | Posted at | 2026-11-08 14:02 EST |
| data.url | Post URL | https://stackoverflow.com/a/00000000 |
| data.topic_id (optional) | Topic ID | — |
| data.actor.id (optional) | Author ID | — |

## Stack Exchange question
- `event_type`: `driller_forum_topic` · Feed: query 1, `source_code` · Calls: Get Event
- No content field; the common Matched text shows why it matched.
- Title: `Stack Exchange question: {data.title}`

| Field | Label | Value |
|---|---|---|
| data.site | Site | stackoverflow.com |
| data.tags | Tags | python, requests |
| data.actor.name | Author | example-dev |
| data.created_at | Posted at | 2026-11-08 13:40 EST |
| data.url | Question URL | https://stackoverflow.com/q/00000000 |
| data.actor.id (optional) | Author ID | — |

## Google result
- `event_type`: `driller_google` · Feed: query 1, `google` · Calls: Get Event
- Title: `Google result: {data.title}`

| Field | Label | Value |
|---|---|---|
| data.url | Resource URL | https://files.example.net/pricing2026.pdf |
| data.host | Host | files.example.net |
| data.filename + data.filetypes | File name, type | pricing-2026.pdf, pdf |
| data.search_query | Search query | site:example.net filetype:pdf |
| data.content | Extracted content | Confidential - internal use only... |
| data.browser_url (optional) | Browser URL | — |
| data.search_url (optional) | Search URL | — |

## Social media account
- `event_type`: `social_media_account` · Feed: query 1, `social_media` · Calls: Get Event
- Title: `Social media account: {data.username} on {data.site}`
- Optional: none.

| Field | Label | Value |
|---|---|---|
| data.username | Username | examplecorp_support |
| data.site | Platform | X |
| data.url | Profile URL | https://social.example/examplecorp_support |

---

# Exposed infrastructure and domains

Show lookalike domains, service and bucket URLs, and IP addresses as text, never links. Public registry URLs MAY be links.

## Lookalike domain
- `event_type`: `lookalike` · Feed: query 1, `domain` · Calls: Get Event
- Title: `Lookalike domain: {data.domain} (imitates {data.identifier_domains})`

| Field | Label | Value |
|---|---|---|
| data.domain | Lookalike domain (text, not a link) | examp1e-login.com |
| data.identifier_domains | Imitates | example.com |
| data.registered_at | Registered at | 2026-11-15 06:30 EST |
| data.issuer | Certificate issuer | /C=US/O=Let's Encrypt/CN=R3 |
| data.subject | Certificate subject | /CN=examp1e-login.com |
| data.feed (optional) | Feed | — |
| data.cert_data (optional, key-value list) | Certificate data | — |

## Lookalike updates
- `event_type`: `domain_title`, `domain_certificate`, `domain_favicon`, `domain_dns_records`, `domain_ip_address`, `domain_screenshot`, `domain_whois_rdap` · Feed: query 1, `domain` · Calls: Get Event
- Ingest each as its own event. Get Event has no typed schema for them: show the common fields and **every `data` key as a key-value list**.
- `data.domain` names the discovered lookalike, so Metron MAY link the update to it.
- DNS, WHOIS/RDAP and certificate updates need Extended Lookalike Domain Monitoring.
- Title: `Lookalike update ({event_type}): {feed item title}`

| Field | Label | Value |
|---|---|---|
| every key under `data` | key name shown as label | value as returned |

## Exposed service
- `event_type`: `service` · Feed: query 1, `service` · Calls: Get Event
- Title: `Exposed service: {data.ip_address}:{data.port} ({data.product})`
- Optional: none.

| Field | Label | Value |
|---|---|---|
| data.ip_address + data.port | IP address, port | 198.51.100.7, 8443 |
| data.service | Protocol | https |
| data.product | Product | Apache httpd |
| data.hostname | Hostname | vpn.example.com |
| data.organization + data.asn | Network owner, ASN | Example Hosting, AS64500 |
| data.country_code | Country | US |
| data.url | Service URL (text) | https://198.51.100.7:8443 |
| data.content | Service response (monospace) | HTTP/1.1 200 OK Server: Apache ... |
| data.vulnerabilities | Possible vulnerabilities (CVE, plain text) | CVE-2024-0001, CVE-2024-0002 |

## Exposed bucket
- `event_type`: `bucket` · Feed: query 1, `buckets` · Calls: Get Event
- Title: `Exposed bucket: {data.bucket.host} ({data.bucket.provider})`
- Optional: none.

| Field | Label | Value |
|---|---|---|
| data.bucket.host | Bucket host | example-backups.s3.amazonaws.com |
| data.bucket.provider | Provider | AWS |
| data.url | Bucket URL (text) | https://example-backups.s3.amazonaws.com/ |

## Exposed bucket file
- `event_type`: `bucket_object` · Feed: query 1, `buckets` · Calls: Get Event
- Title: `Exposed bucket file: {data.url}`
- Optional: none.

| Field | Label | Value |
|---|---|---|
| data.url | File URL (text) | https://example-backups.s3.amazonaws.com/db/export.sql |
| data.bucket.host | Bucket host | example-backups.s3.amazonaws.com |
| data.bucket.provider | Provider | AWS |

## Docker repository
- `event_type`: `docker_repository` · Feed: query 2 (untyped) · Calls: Get Event
- Title: `Docker repository: {data.url}`

| Field | Label | Value |
|---|---|---|
| data.url | Repository URL | https://hub.docker.com/r/example/example-app |
| data.pull_count | Pulls | 15,200 |
| data.star_count | Stars | 12 |
| data.last_updated_at | Last updated at | 2026-11-01 |
| data.registered_at | Created at | 2024-02-20 |
| data.collaborator_count (optional) | Collaborators | — |
| data.last_modified_at (optional) | Last modified at | — |

## Docker image
- `event_type`: `docker_image` · Feed: query 2 (untyped) · Calls: Get Event
- Title: `Docker image: {data.tags[0].repository_name}:{data.tags[0].name}`; if `tags` is empty, `{data.digest}`

| Field | Label | Value |
|---|---|---|
| data.tags[] as repository_name:name | Tags | example/example-app:latest, example/example-app:1.4.2 |
| data.digest | Digest | sha256:0f1e2d...9a |
| data.os + data.architecture | Platform | linux/amd64 |
| data.last_pushed_at | Last pushed at | 2026-10-30 |
| data.content (pending Flare confirmation) | Image content: manifest or description | ENV DB_HOST=db.example.com ... |
| data.last_pulled_at (optional) | Last pulled at | — |

---

# Experimental (opt-in)

## Experimental event
- `event_type`: `experimental` · Feed: query 2 (untyped), only when the customer turns on Experimental events · Calls: Get Event
- A source Flare is still trialling. Attributes vary by source; never depend on a specific key.
- Title: `Experimental: {data.source}`; if empty, the feed item's title
- Optional: none.

| Field | Label | Value |
|---|---|---|
| data.content | Content (plain text) | Text captured from the source... |
| data.source | Source | example_source |
| data.url | URL (text) | https://source.example/item/1 |
| data.attributes | Attributes (every key, as a key-value list) | language: en |

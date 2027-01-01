# Group-IB TI for Google SecOps SOAR

Actions: `Ping`, `Get WHOIS`, `Search TI`, `Enrich IoC`, `Get Risk Score`, `Search Compromised Email`,
`Search CVE`, `Get Report`, `Attach Report PDF`, `Get IMC Incident`, `List IMC Incident Matches`, `Resolve IMC Matches`.
Connectors: `TI Collection Connector`, `TI IoC Connector`, `TI IMC Incidents Connector`. **Version 5.0 removes the four
actions the content hub shipped in 4.0** - see "Migration from 4.0" below. It adds the IMC part, **delivers data unmasked by default** - see "Data handling" below, makes `Search TI` ask its collections directly instead of through `/search` - see "Search TI: direct collection search", and adds `osi/vulnerability` and per-collection filters to the TI
Collection Connector - see "osi/vulnerability and the collection filters". Layout follows
`chronicle/content-hub` (`actions/`, `connectors/`, `core/`, YAML definitions); tests in `tests/`
(see `tests/README.md`).

## Data handling: unmasked by default, masking on request

Compromised records are the customer's own data and have already been compromised; analysts need them to react.
Every record reaches cases and action results **as Group-IB delivers it** unless masking is switched on:
- **compromised data (the customer's):** card numbers with CVV, PIN and track data, passwords, session cookies and tokens,
  raw stealer lines, forum and chat posts, git secrets;
- **the customer's own IMC configuration and data derived from it:** IMC rule queries, rule-owner and assignee e-mail
  addresses, AI summaries;
- **Group-IB intelligence:** exploit proof-of-concept bodies (Search CVE, Search TI and Get TI Record by ID on
  `osi/vulnerability`) and report records (Get Report). The TI Collection Connector never carries a proof-of-concept body,
  switch or not: it becomes `[removed: proof-of-concept code, N chars]`.

A public leak's dump is never masked, switch or not: `osi/public_leak` `data` and `matches` are already public, and
masking them would only hide from the analyst where the customer appears. The switch therefore does not cover public-leak
content - keep that in mind if you turn it on for compliance. Since 2026-11 Group-IB delivers the first 64 KiB of a leak's
text in `data` (`dataTruncated` true, `size` the whole text's size in bytes, approximate); the event then carries `data_note`, e.g.
*data holds the first 64 KiB of a 12.4 MB text, cut by Group-IB; the full text is available by record id*.

Values masked at the source (`compromised/masked_card`) arrive as delivered.

`Mask sensitive data` (boolean, default **off**) restores the masking (`core/masking.py`) on the surfaces that have
it: `TI Collection Connector`, `TI IMC Incidents Connector`, `Search TI`, `Search Compromised Email`, `Search CVE`,
`Get Report`, `Get IMC Incident`, `Resolve IMC Matches`, `Get TI Record by ID` (9 surfaces). Turn it on if your compliance team requires masking - **PCI DSS**
for card data, **GDPR** for personal data: the data lands in the case or the action result and its run history, visible
to everyone with access to the case, and full card numbers become the CreditCard entities' identifiers. With the switch
on, `compromised/spd` Bank Card records also have their card number masked (`value.value`, `value.bankCard.number`),
and so does a card-like `value.value` under **any other type** - live, some "Bank Account Number" values are card
numbers. Card-like means 13-19 digits, Luhn-valid **and** a card-network first digit (2-6, or 9). Expect many:
"Bank Account Number" values are often 16-digit Luhn-valid numbers starting 4 or 5 - card numbers
handed over as the mule's "account" - and are masked; account-format numbers (mostly 13 digits starting 0 or 1, which
carry a Luhn check digit by format) stay readable. Case titles use the same rule, whatever the switch. `Enrich IoC`, `Get Risk Score`, `Get WHOIS` (an allow-list projection of
WHOIS fields), `List IMC Incident Matches` and the `TI IoC Connector` apply no masking and have no switch.

Whatever the switch says:
- **Titles** - case/alert names and the rule generator are built from the masked record: a card number shows as BIN +
  last 4 there, the event and the entity carry it as delivered. On `compromised/spd` any `value.value` that is a
  13-19-digit Luhn-valid number starting with 2-6 or 9 is treated as a card in the title whatever its `type` (live, some
  "Bank Account Number" records carry card numbers; account numbers starting 0, 1, 7 or 8 stay in clear).
- **Which item a case is about** - the alert's description names the collection and the record id (an IMC alert:
  the incident number and id) followed by the link that opens the item in the Group-IB portal; the alert's source
  URL holds the same link. The link is built from the collection and the record id (for the two chat
  collections also the chat's id), never taken from the record; nothing else of the record reaches either field.
- **Logs** - no log line or output message carries a record value (ids, counts, positions and key names only), and no
  value from a maskable path reaches an insight or entity property (an insight may name a report title, malware or rule
  by design); a generated test plants a value on every maskable path of every collection and sweeps those surfaces.
- **Size caps, not masking** - a string longer than 65,536 characters in a TI Collection Connector event or in the result of
  Search TI, Search Compromised Email, Search CVE, Get IMC Incident or Resolve IMC Matches is cut there with ` [omitted N chars]` (`osi/public_leak` `data`, server-capped at that length, passes whole); a connector
  event is capped at 256 KB (its largest strings cut further); the `Search TI` / `Search Compromised Email` result guard
  drops the largest records first instead of every record. **Report bodies are never string-capped** - in Get Report and
  wherever a report collection (`apt/threat`, `hi/threat`, `apt/threat_actor`, `hi/threat_actor`, `hi/analytic`,
  `malware/malware`) appears in Search TI or Resolve IMC Matches: they run past 65,536 characters live
  and arrive whole; the result-size guards are their only bound. The IoC and IMC
  connector events are not capped (their fields are short).
- **Toggling** the switch changes only what is ingested afterwards; it is not part of the feed fingerprint, so it never
  restarts a feed, re-delivers records or rewrites existing cases.

## TI Collection Connector

One connector instance per collection; each record becomes one alert whose single event is the
record flattened (`a_b`, list items `a_1_b`; masked first only with `Mask sensitive data` on). A value Group-IB did not
send is an empty field (no entity is made from it); `false` and `0` are kept as sent. Alerts carry
`source_grouping_identifier` = record id, so the platform folds re-deliveries of the same record
into one case when alert grouping is enabled in the connector's case settings. `rule_generator`
is `Group-IB TI <collection>: <summary>` - trigger playbooks on the prefix (`startswith`), not on
an exact match.

| Parameter | Default | Notes |
|---|---|---|
| `Collection` | `compromised/account_group` | One of the twelve collections below (`osi/vulnerability` added). Anything else is refused before the first request. |
| `Apply hunting rules` | on | Sends `apply_hunting_rules=1`. Off omits the parameter; `0` is never sent (it opens the unscoped research view on `osi/public_leak` and `compromised/discord`). Ignored on `osi/vulnerability`, which always sends `1`. |
| `Start date` | one day back | First run only - and the first run after a `Collection` / `Apply hunting rules` change or a filter change that does not only narrow (then at most 30 days back; an older date is replaced by one day back, and the date used is logged). Resolved to a cursor with `sequence_list?collection=<c>&date=<d>`. When the server has no dated cursor (`0`, `1` or nothing - the start of the feed), the client library computes the cursor of midnight UTC of that day minus three hours and confirm it with one record read back, on the collections whose cursor unit the library knows; on `compromised/account_group`, `compromised/messenger` and `osi/vulnerability`, and when the read-back does not confirm it, the run is refused as before (*refusing to start a full backfill*) - see "Client library ciaops 3.4.0". Later runs continue from the stored cursor. |
| `Default case severity` | `Medium` | Used when the record carries no `evaluation.severity` - the chat feeds and `darkweb/forums`. |
| `Max records per run` | 200 | The drain stops on a portion boundary once reached and saves that portion's cursor; the next run continues. A run also stops requesting portions after 60 % of `PythonProcessTimeout`. Must be at least 1 (a value below is refused before any request). On `osi/public_leak` the code caps it at **10** whatever the parameter says (pages there are very large; the cap is logged). Every portion is masked as it arrives - no raw record is buffered for the run. |

Six optional parameters, each named after the one collection it applies to - see "osi/vulnerability and the
collection filters" below: `Account Credential Source`, `Account Probable Corporate Access Only`, `Breached DB Only With Password`, `SPD Type`,
`Vulnerability Only With Exploit` (default **on**), `Vulnerability Minimum CVSS`.

Priority: `evaluation.severity` red → Critical, orange → High, yellow → Medium, green → Low,
gray → Informative; otherwise the default above. Portion size is
`min(Max records per run, 100)` (25 on `osi/vulnerability`), further clamped per feed by `core/feed.py::FEED_LIMITS`.

### Feed selection, tie-safe paging and the stored position

Both TI connectors keep one `seqUpdate` per instance and, remember **which feed** it belongs to (a
`ti_feed_fingerprint` connector context property: collection + `Apply hunting rules`, or `IoC type`):

| Stored | Selection | The run |
|---|---|---|
| no cursor | any | first run from `Start date` |
| a cursor, no fingerprint (a position stored by an earlier build) | any | **adopts** the cursor - no re-ingest on upgrade |
| a cursor | unchanged | resumes |
| a cursor | `Collection` / `Apply hunting rules` changed | **first run** from `Start date` (at most 30 days back) - never another feed's position; re-delivered records fold into their cases by record id |
| a cursor | `IoC type` changed | resumes the stored position, **no backfill** (create a new instance to read earlier records of another type) |
| a cursor | a collection filter only **narrowed** (a filter added, `Vulnerability Minimum CVSS` raised, `Vulnerability Only With Exploit` switched on - every earlier constraint still there) | resumes the stored position (logged *Connector filters narrowed ...*) |
| a cursor | any other filter change (removed, lowered, another `SPD Type` or `Account Credential Source`) | **first run** from `Start date` (at most 30 days back) - so widening a filter brings back at most 30 days of what it had kept out |

Write order: the cursor, then the ids at it, then the fingerprint. A failed cursor save stops the run (the next run
re-reads); a failed write of the ids or the fingerprint is logged and the run still delivers its alerts. The next run
then re-reads at worst (duplicates fold into their cases), with one narrow exception: if the ids write fails when no ids
were stored before and the run stopped (Max records, the time budget) inside a group of records sharing the saved
position, the rest of that group can be skipped. A failed fingerprint write after a `Collection` / `Apply hunting
rules` change repeats the `Start date` backfill on every run until a write succeeds (duplicates, not loss). A store
read failure stops the run before any request. Changing a score filter (`Minimum risk score`, `Include unscored IoCs`)
does not backfill either.

**Records that share a `seqUpdate`.** The feed cursor is exclusive and several records can share one `seqUpdate`
(as on `osi/public_leak`): requesting each next page
from the previous page's `seqUpdate` - what ciaops 3.2.1 did - skipped the rest of a group a page boundary split.
The connectors page with `core/feed.FeedWalk`: each next page is requested from one
position earlier, records already delivered there are dropped by id, and the ids at the last position are stored
(`ti_boundary_ids`, at most 50) so the next run completes a group the run boundary split. Cost where there are no ties:
one re-read record per page. A group larger than a page is read with a doubled page once; if that is not enough the
walk steps past it with a WARNING naming how many records may be missed; so does a group of more records than the 50
ids it remembers. A record is dropped as re-delivered only while it is still at the position its id was seen at - a
record updated between runs (a new `seqUpdate`) is delivered again. Per feed: `darkweb/forums` answers the page
*minimum* as its `seqUpdate`, so the walk advances on the highest record `seqUpdate` there (`core/feed.CURSOR_RULES`);
`compromised/breacheddb` records carry no `seqUpdate`, so no back-up is possible there and each next page is requested
exclusively. A non-empty page whose `seqUpdate` does not advance past the one sent is a wrong answer: the run keeps
what it consumed before it, ends with an error and does not move the stored position.

**`osi/public_leak` size cap.** Every response of that route - in the connector and in the actions, `Resolve IMC
Matches` included - is read through a **32 MiB** cap on its decompressed size (`core/transport.py`; the live answer is
gzip + chunked without `Content-Length`, so the cap counts bytes as they are read). Peak memory while a response is
parsed is ~3-9 × the body (≤ ~300 MB at the cap). The collection
connector retries an oversized page with fewer records (10 → 3 → 1); a single record over the cap becomes one
placeholder alert (`<collection>:oversize:<seqUpdate>`, the position and a note, never a value) and the feed moves past
it; when the position cannot be read from the response the run fails with that reason in its log and the next run retries. The actions
note the collection (*answered more than the 32 MiB safety cap*) or the IMC pointer instead of failing.

**Time budget.** Every request of a connector run is held to what is left of its budget (60 % of
`PythonProcessTimeout`; this is the client library's request time budget, so an attempt already started is cut
too - before, only further retries and capped reads stopped): a slow page ends the run with what it read and the cursor
saved, instead of retries (up to ~7-8 minutes on a page the server keeps closing) outliving the platform's timeout.
`Search TI` and `Search Compromised Email` hold each entity's requests to its slice the same way; the other actions set
no budget and keep the library's retries.

### Per-feed matrix

| Collection | Case title (`summary`) | Event time | `evaluation` | Hunting rules | Cap | Masked before the case (with `Mask sensitive data` on) | Irregularities |
|---|---|---|---|---|---|---|---|
| `compromised/account_group` | `service.domain / login` | `dateLastSeen` | yes, two classes (A2 red / F6 green) | param honoured | 500 | `password`; `events[].additionalData.raw` | 19-digit float-rounded cursors; `eventCount` ≠ `len(events)` |
| `compromised/bank_card_group` | `cardInfo.number` (6+4) `/ issuer` | `dateLastCompromised` | yes, red throughout | param honoured | 500 | PAN → `411122******4444`; `events[].cardInfo.{cvv,pin,dump}`, `track`, `owner.{passport,taxNumber,birthday}` | `events[].owner` is `null`, not `{}`; `track` is a list |
| `compromised/masked_card` | `cardInfo.number / issuer` | `dateDetected` | yes, red throughout | param honoured | 500 | `cvv/pin/dump/track` (null today), `owner.{passport,taxNumber,birthday}`; PAN already `BIN+X` at source | `owner.name` is plaintext by design and kept |
| `compromised/access` | `target.host / malware.name` | `dateDetected` | yes, red throughout | no-op server-side | 500 | `rawData`, `rawDataHighlighted` (archive manifest) | `cnc.*` is the shop, not C2; 19-digit float-rounded cursors |
| `compromised/breacheddb` | `leakName / email[0]` | `uploadTime` | yes (`C3`, green, no `ttl`) | param honoured | 2500 | `password[]`; every `addInfo` value except `emailDomain`; `downloadLinkList` → count | `id` is a one-element **list**; `password` is `null` when absent; items carry no `seqUpdate` |
| `compromised/spd` | `type / value.value` | `lastSeenAt` | yes, two classes (red amber / orange green) | param honoured | 10000 | switch off: nothing; switch on: a `Bank Card` record's number (`value.value`, `value.bankCard.number`) → BIN + last 4, and a card-like `value.value` (13-19 digits, Luhn-valid, first digit 2-6 or 9) under any other type too - inside a QR string, wallet or IBAN only the card digits are masked, in place; other values as delivered - the payment identifiers are the mule instruments to screen on | 13-digit cursors; `serviceType` is non-ASCII; `ownerName` in three places |
| `compromised/messenger` | `chatStat.title / name` | `messageTs` | **absent** | server-side on | 10000 | `message`, `translatedMessage`, `edits[].message*`, `highlight`, nested `repliedMessage` | `deleted` is a string; `media` never null |
| `compromised/discord` | `channel.server / channel.name` | `ts` | **absent** | server-side on | 100 | `text`, `translation`, `edits[].content*`, `highlight`, `repliedMessage.*` | `id` is a 19-digit string; key order `items, count, settings, seqUpdate` |
| `darkweb/forums` | `forum / topic` | `datetime` | key present, **null** | server-side on | 10000 | `message`, `clear_message`, `ocr_analyser`, `topic_info` | snake_case throughout; `categories` mixes in the tenant label; `seqUpdate` not unique per record |
| `osi/public_leak` | `linkList[0].source / title` | `updated` | yes (`C3`, green/orange/red) | server-side on | **10** (was 30) | none (`data` and `matches` are a public dump, never masked) | single records weigh MBs; pages ≥ 300 drop the connection |
| `osi/vulnerability` | `id / CVSS 7.5 / title` (`no CVSS` when the advisory has none) | `dateLastSeen` | on the scored advisories only (absent with `cvss` / `extCvss` on the unscored minority → default severity) | **always `1`** (the switch is ignored) | **25** (connector) | nothing by the switch; **whatever the switch**, `exploitList[].sourceData` → `[removed: proof-of-concept code, N chars]` (the `href` stays) | the id is not always a CVE (scanner plugin ids); records are large; `cpeTable` and other lists cut at 20 per portion (`<key>_count`) |
| `osi/git_repository` | `name` (repo URL) | `dateDetected` | two levels: item `C3`, file `A6` | ignored server-side | 1000 | `files[].revisions[].data`, `files[].revisions[].bind[].data`, `files[].foundValues`, `foundValues` | thousands of `files[]` per record (event lists cut at 20, full length in `files_count`); same cursor returns different pages minutes apart |

Entities (`ontology_mapping.yaml`, `event_name` = the collection; one raw field per entity field per event - the
secondary and third terms are fallbacks, not extra values; list fields map their first item): `compromised/account_group`
`service_domain` → DestinationDomain, `login` → SourceUserName, `events_1_cnc_url` → DestinationURL (rarely
populated), `events_1_client_ipv4_ip` → SourceAddress, `events_1_additionalData_indexed_pcname` →
SourceHostName; `compromised/access` `target_host` → SourceHostName, `target_domain` → DestinationDomain, `cnc_url` → DestinationURL, `cnc_ipv4_ip` → DestinationAddress; the card
collections `cardInfo_number` → CreditCard (the number as delivered; BIN + last 4 with the switch on), `cnc_url` / `events_1_cnc_url` → DestinationURL,
`compromised/masked_card` `cnc_ipv4_ip` → DestinationAddress and `cnc_domain` → DestinationDomain, `compromised/bank_card_group`
`events_1_cnc_domain` → DestinationDomain and `events_1_cnc_ipv4_ip` → DestinationAddress (empty on most records); `compromised/breacheddb` `email_1` → SourceUserName;
`darkweb/forums` `post_url` → DestinationURL, `forum_host` → DestinationDomain, `nickname` → SourceUserName (the feed
splits a post's address: `domain` is the base address it was collected from, scheme included, and `url` is the rest, so the
event adds `post_url`, the two joined - empty when no whole address can be formed, never with a guessed scheme - and
`forum_host`, the host of `domain`; both original fields stay as sent, and an onion address opens only in Tor; where `url` repeats the path of `domain`
the post is read from the host, a reading of an ambiguous shape);
`compromised/messenger` `author_userName` and `compromised/discord` `author_name` → SourceUserName; `osi/public_leak`
`linkList_1_link` and `osi/git_repository` `name` → DestinationURL. On `compromised/access` and the card collections
`cnc.*` is the **shop's storefront, not attacker C2**: an entity to look at, never an indicator to block.
`compromised/spd` `value_bankCard_number` → CreditCard (Bank Card records only; some Bank Card records carry `bankCard` null - their number is only in `value.value`, which is not mapped).
`osi/vulnerability` `cve_ids` → CVE (delimiter `,`): the record id when it is a CVE id (`CVE-<4 digits>-<4+ digits>`,
ASCII), then the matching `cveList` entries, de-duplicated, at most 5 - so Search CVE (PB4) can run on these cases; scanner
plugin ids (Nessus, `MS:`, RHSA) never become CVE entities. URL, domain, hash, card and CVE fields are marked as
artifacts, address, host and user fields are not - as the platform's ontology screen sets them.
Not mapped: card owner name / e-mail / phone, the `osi/public_leak` matches, git file contents. Every mapped field is in every event of its
collection, empty when the record has no value, and an empty field makes no entity (a card without shop data, an account whose service has no domain). Tests build every
collection's event and check it (`tests/test_core/test_ontology.py`, `tests/test_connectors/test_event_values.py`).

Kept on purpose, in every collection: the victim login / e-mail, cardholder name, affected host,
device fingerprint (`additionalData.indexed`), committer identities - the case **is** the
restricted store the reset / notification workflow runs from. Residual risk: attacker-authored
titles (`topic`, `media.name`, `linkList[].title`) are kept verbatim and can quote a dump.

The same switch governs the result JSON of `Search TI`, `Search Compromised Email` and `Search CVE` (see "Data
handling"): off by default, and `Search TI` no longer masks `compromised/*` records regardless of it.

### osi/vulnerability and the collection filters

**`osi/vulnerability`.** One case per advisory **that matches your hunting rules**. The connector always sends
`apply_hunting_rules=1` there - the switch is ignored with one INFO line (*osi/vulnerability always uses the hunting-rule
view*); omitted or `0` is the global view, which is never requested. Records are large;
the connector reads 25 a page under a 32 MiB safety cap of its own (the actions' caps are unchanged); above it the page steps down to 10, 3,
1 and a single record over the cap becomes the oversize placeholder alert. Lists (`cpeTable`, `exploitList`, `cveList` ...)
are cut at 20 per portion as the records arrive, the full length in `<key>_count`. Re-scored advisories re-arrive as new
alerts in their case (the display id carries `seqUpdate`; alerts group by advisory id); whether a closed case reopens is a
tenant check. How often an advisory re-arrives is not known yet; no state-based
de-duplication. Until it is known, keep `Vulnerability Only With Exploit` on: with it off the case volume is
much higher.

**Proof-of-concept bodies** (`exploitList[].sourceData`) never reach a connector case, **whatever `Mask sensitive data`
says**: each becomes `[removed: proof-of-concept code, N chars]`, the exploit `href` stays. They are not the customer's
data and have no analyst value in a case. Search CVE, Search TI and Get TI Record by ID still return the bodies with the
switch off (`[masked sourceData, N chars]` with it on), as before.

**The filters.** Each is sent server-side, on every request (the retries after an oversized answer included), and each
applies to one collection - its name says which:

| Parameter | Collection | Sends | Default |
|---|---|---|---|
| `Account Credential Source` (`All` / `Unique only` / `Combo-list only`) | `compromised/account_group` | `unique=1` / `combolist=1` (never `0`) | `All` (nothing sent) |
| `Account Probable Corporate Access Only` | `compromised/account_group` | `probable_corporate_access=1` | off (nothing sent) |
| `Breached DB Only With Password` | `compromised/breacheddb` | `has_password=1` | off (nothing sent) |
| `SPD Type` (`QR Payment String`, `Bank Account Number`, `Mobile Number`, `Cryptocurrency Wallet`, `Bank Card`, `IBAN`, `Email`, `Unknown`; case and spaces do not matter) | `compromised/spd` | `type=<the server's spelling>` | empty (nothing sent) |
| `Vulnerability Only With Exploit` | `osi/vulnerability` | `apply_has_exploit=1` | **on** |
| `Vulnerability Minimum CVSS` (a number from 0.1 to 10, dot decimal) | `osi/vulnerability` | `q=cvss_score:>=<n>` | empty (nothing sent) |

- **`Vulnerability Only With Exploit` off omits the flag.** `apply_has_exploit=0` is never sent: the server answers it with only the
  advisories **without** an exploit, not with all of them.
- **`Vulnerability Minimum CVSS` drops every advisory without a CVSS score.** Group-IB scores them 0 (`mergedCvss: 0`), so any minimum
  excludes them. The value is re-formatted by the
  connector (`7.50` → `7.5`) - your text never reaches the request; `7,5` fails with *use a dot: 7.5*, anything outside
  0.1-10 fails the run before any request.
- **`SPD Type`** is sent as typed by the server (`Banking Account Number`, the spelling ciaops 3.2.1 carried and the server refuses, is
  read as `Bank Account Number`); an unknown type fails the run before any request, listing the accepted ones.
- **`Account Credential Source`**: `Combo-list only` could not be exercised live;
  covered by unit tests only.
- **`Breached DB Only With Password`** brings the records that carry a password - in clear in the case unless `Mask sensitive data` is
  on. Turn masking on if your compliance team requires it.
- **A filter set on an instance of another collection** is not sent and is logged once per run at WARNING (*Only with
  password applies to compromised/breacheddb only; this connector polls compromised/spd: not applied*); its value is not
  checked. Left at their defaults, the six parameters send nothing and log nothing - an upgraded instance keeps its stored
  position.
- **Every event names its filters** in `filters_applied` (e.g. `apply_has_exploit=1; q=cvss_score:>=7`; empty when none) -
  parameter names and the connector's own formatted values only. A 400 while filters are applied names those filters,
  never the server's text; a 403 names a missing grant as well as the key.
- **Changing a filter.** The applied filters are part of the stored feed selection. A change that only **narrows** (a filter
  added, `Vulnerability Minimum CVSS` raised, `Vulnerability Only With Exploit` switched on) resumes the stored position. Any other change - a filter
  removed, `Vulnerability Minimum CVSS` lowered, another `SPD Type` or `Account Credential Source` - restarts from `Start date`, at most 30 days
  back: **widening a filter brings back at most 30 days** of what it kept out; create a new instance with an earlier
  `Start date` within that window, or accept the gap.
- **A narrow filter on a quiet feed stays in first-run mode.** The connector never saves the position of an empty answer
  (on `compromised/breacheddb` an empty answer carries `seqUpdate: 0`, which would rewind to the whole backlog). A run that
  finds nothing saves nothing, so the next run starts from `Start date` again until a record arrives.

## TI IoC Connector

For tenants **without** Group-IB SIEM feed ingestion (the preferred path for indicators). An IoC is
input to a playbook that pushes it to a blocklist or a SecOps data table, not a case to
investigate, so the shape is: one alert per fetched portion (≤ 100 records, one event per
indicator), `source_grouping_identifier` = `ioc/primary:<type>:<UTC day>` so a day's indicators of
one type fold into one case, priority from the highest risk score in the alert. The alert id (`display_id` =
`ticket_id`) is `ioc/primary:<type>:<portion seqUpdate>`; when a run resumes inside a group of records sharing the
stored position and its portion ends there again, `:<8 hex>` (a hash of the portion's first record id) is appended so
it never repeats the previous run's id, and a second portion ending at one position in a run gets `:<n>`.

| Parameter | Default | Notes |
|---|---|---|
| `IoC type` | `network` | `network` → `q=type:network` (IP, domain, URL elements, one event each); `file` → `q=type:file` (one event per record with `md5`, `sha1`, `sha256`); `all` → no type filter, each portion split by the record's own `type` into up to two alerts built and grouped exactly as the two single-type instances would (`ioc/primary:network:<day>`, `ioc/primary:file:<day>`). With `all`, `Max records per run`, the time budget and `Minimum risk score` are one shared budget and threshold for both kinds; for high volume or a different threshold per kind run two instances. A record of another `type` is counted and logged (at most five values); a run whose records are **all** of an unknown type fails with the position kept. Changing it resumes the stored position (no backfill). |
| `Minimum risk score` | *empty* | Empty = every indicator. `N` is sent server-side as `risk_score=N` (record kept when its **highest** element scores ≥ N) and then applied per scored element; an element without a score is not compared with it - `Include unscored IoCs` decides. `q=riskScore:…` forms return an empty 200 and are never used. |
| `Include unscored IoCs` | on | Elements without a score (most domains) are kept with `risk_level = Unknown`, with or without a minimum: a record the API returns for one high-scored element can hold unscored ones. To receive only indicators scored at or above the minimum, turn this off. |
| `Start date`, `Max records per run` (500), `Verify SSL` | as the collection connector | No `Apply hunting rules`: it is a no-op on `ioc/primary`. |

The threshold does not separate file records: they carry the top score.
Risk bands: ≥ 90 Critical, 80–89 High, 50–79 Medium, < 50 Low, no score Unknown
(Informative when an alert has no scored element). `count` on this feed is not stable between
identical reads; the connector never uses it and dedups indicators within a portion.

Entities (`ontology_mapping.yaml`, `event_name` = `ioc/primary`): each event carries the generic
`ioc` value plus all six typed fields, filled only for its kind and empty otherwise (the ontology screen lists
the fields of one sample event, so every event offers all six) — `DestinationAddress` ← `ip`,
`DestinationDomain` ← `domain`, `DestinationURL` ← `url`, `FileHash` ← `sha256` / `sha1` / `md5`
(artifacts).

### Migration from the legacy IoC connectors

`TI IoC IP Connector` and `TI IoC Hash Connector` are replaced by `TI IoC Connector`. They polled
the legacy slug `ioc/common` without a limit or a filter, and the hash one produced empty alerts
on today's record shape (`hash` is an object). Delete the two instances, create one `TI IoC
Connector` per type you need (and `TI Collection Connector` instances for the case-shaped
collections), and change playbook triggers that matched the exact `rule_generator` `IoC` to
`startswith("Group-IB TI ioc/primary")`.

## Enrichment actions

Seven actions over one helper (`core/enrichment.py`, `core/scoring.py`, `core/whois.py`, `core/ioc_summary.py`), each
doing one thing and owning one property prefix on the entity (or none), so a playbook can run any of them in any
order and none erases another's verdict. Every action takes the case entities it is for (others are
skipped, never failed). The four **scored** actions write the verdict onto the entity (`<prefix>*`
additional properties, `is_enriched`, `is_suspicious`); `Get WHOIS` writes WHOIS fields without a score; `Search TI`
is a pivot and writes **nothing** to the entity; `Summarize IoC` reads what the others wrote and adds one insight per
IoC. One `update_entities` call per run.

**Insights: every entity an action looked up gets one, whatever the outcome.** With `Create insight` on (the
default on the four scored actions and on `Get WHOIS`), an entity that was looked up gets exactly one insight per
run - suspicious, below the threshold, found without a score, a score of 0, not found, or a per-entity "could not
score" - and the text states that outcome (*"… has risk score 40/100 (Suspicious, source: api) - below the threshold
of 60."*). A value that is **not sent to Group-IB** (a private or internal one, an IPv6 on `Get Risk Score`) gets one insight
saying why (*… was not looked up - private, loopback or link-local address, not sent to Group-IB: there is no
intelligence on it.*) - once per entity: the first of `Enrich IoC`, `Get Risk Score`, `Get WHOIS` and `Search TI` to reach it
writes it, the others and a re-run stay quiet. Two exceptions: `Search TI` writes nothing onto the entity, so when it
runs first (or runs again) the next action says it once more; and an action run with `Create insight` off still leaves
its note on the entity, so a later action stays quiet (`Summarize IoC` then says why). The output message counts only what was looked up and names the rest with its reason (*1 entity not looked
up: …*). A CIDR range is skipped and gets none. On `Search Compromised Email` a found address names up to 5 record ids per collection (*Seen in
compromised/account_group (1 record: <id>)* - the ids `Get TI Record by ID` takes; `compromised/breacheddb` shows its count only), and an address whose lookup was started and stayed pending gets one
saying so, with the reason (*… was not completed in this run, so it has no verdict: … Run the action again.*; when an
earlier verdict is on the entity: *the earlier verdict on the entity is kept*), and still no property; a whole-route refusal (scoring not granted, a 404 for the route) gets none either - the output
message says it once. The threshold decides only the entity's `is_suspicious` and `<prefix>is_suspicious`: **a
playbook that read "an insight exists" as "suspicious" must branch on `GIB_TI_*_is_suspicious`** (or turn `Create
insight` off). Every scored action also writes `<prefix>threshold` (the threshold the verdict used) and
`<prefix>looked_up` (`True`/`False` - *not looked up* is not *not found*). Each run adds new insights: the platform
cannot edit one, so a re-run on the same entity adds another card.

| Action | Entity types | Does | Score (`score_source`) | Properties |
|---|---|---|---|---|
| `Enrich IoC` | Address; Hostname, Domain, Source/Destination domain; URL; File/Parent/Child hash - the kind is detected per entity | `ioc/primary` `q="<value>"` (quoted; original case for URLs, lowercased domains/hashes): context (malware, threats, actors, tags, first/last seen, TLP, portal link) and masked bounded `records`. Private, loopback and link-local addresses and internal names (`.local`, `.lan`, `.corp`, `.home.arpa`, single labels…) are not looked up at all. Credentials in a URL (`user:secret@`) are stripped before the lookup. **Never calls the scoring API.** | the feed's own `riskScore` (`feed`; per `ip[]`/`url[]`/`domain[]` element, record-level for files) else `none` with the note *alert-only* | `GIB_TI_ioc_*`: found, score, score_source, score_note, classification, is_suspicious, threshold, looked_up, collections, portal_link, malware, threats, threat_actors, first_seen, last_seen, tlp, notes, enriched_at |
| `Get Risk Score` | Address; Hostname, Domain, Source/Destination domain; URL (scored by its host) | `scoring/ip` for IPv4, `scoring/domain` for names - one POST per 50 values, **no lookups, no records**. IPv6, private addresses, internal names and URLs with an IP host are reported as unsupported, never sent. | `api` (0 = no data: Unknown, never flagged); `unavailable` when the route refused (403/404) or answered an entry without an integer `riskScore` (API drift, noted by type and key names, WARNING in the log); `none` for unsupported values and for a single value the API did not echo beside echoed ones (treated as no data; the API echoes every value, so a batch echoing **none** is a wrong shape and the run fails; the message carries counts, never the echoed keys). **Known limit:** internationalised (IDN) names - Domain entities and URL hosts alike - are sent in their punycode (`xn--`) form, lower-cased, trailing dot dropped; a name the IDNA codec cannot round-trip (`ß`, a zero-width joiner, a final sigma) is skipped, never scored as another name. How the API echoes an `xn--` key is unverified; if it echoes the Unicode form, an IDN alone in its batch ends the run FAILED as un-echoed and one in a mixed batch reads as no data | `GIB_TI_score_*`: score, score_source, score_note, classification, is_suspicious, threshold, looked_up, notes, scored_at |
| `Search Compromised Email` | User (whose identifier is an e-mail) | `/search` - **`q=email:<address>` first, then the bare address** (the `email:` form names `compromised/breached` and `compromised/account_group` in seconds, the bare form alone names `compromised/messenger`, `osi/git_repository` and `compromised/discord`; named collections merge by the larger count) - then every case-shaped hit (the `email:` form's collections are pulled first, then the plain form is asked and only the bare-only collections it newly names are pulled - every case-shaped one it newly names when the `email:` form itself did not finish; the plain form is not sent when `Collections` is set) (`compromised/*`, `darkweb/forums`, `osi/public_leak`, `osi/git_repository`) - or only those in the **`Collections`** parameter - searched **cheap feeds first** (`osi/public_leak`, then `compromised/breacheddb` last; a collection listed in `Collections` is pulled **even when `/search` does not name it** - the only way to reach `darkweb/forums` and `compromised/access`, which no form names) with the feed's own field form where it has one (`email:<address>` on breacheddb, `login:<address>` on account_group, bare `q=` elsewhere; legacy slugs translated). **Hunting rules apply server-side by default on these feeds and cannot be switched off** (an out-of-scope address returns 0 on every variant), so the search can only find what the tenant already monitors - no allow-list is needed. **Only records that contain the address as a whole address are kept** (`smith@corp.example` is not `john.smith@corp.example`). A filtered pull pages at the feed's cap (≤ 500; `osi/public_leak` 30; `compromised/breacheddb` min(`Max records`, 50)), dedupes by `id`, and each entity gets its own slice of the time budget; a cut **after** a match → written with a `partial:` note, **before** any match → `summary.pending`. **`/search` stops at about 50 s** and then answers `null` or a partial list: an answer at or after 45 s is *incomplete* - nothing found → the entity stays **pending** (*Group-IB /search did not finish … re-run*), records found → written with a `partial:` note; a late bare form after a complete `email:` form leaves only messenger, git repository and discord unknown. A **cold query** on breacheddb takes 48-60 s live (a warm repeat < 1 s) and often answers an empty-body HTTP 400 or drops at 60 s: a first-page 400 is tried up to three times on breacheddb (once more elsewhere), each breacheddb attempt only with at least 65 s left in the entity's slice (else *not started*), then noted (*answered HTTP 400 three times … re-run once; if it repeats, the value is the cause*); a counted collection left unread says *Group-IB /search reports N record(s) for this value; none could be read* (breacheddb and account_group only - their counts are exact); an incomplete run never overwrites an earlier found verdict; a run where only the plain `/search` was incomplete overwrites it unless the earlier verdict came from messenger, git repository or discord (*earlier verdict kept: this run was incomplete*) and the collection counts as not searched - other collections and entities go on; a 5xx or a dropped connection on one collection after `/search` answered is that collection's note too (the entity pending when nothing matched), while a timeout, a TLS failure or a 429 ends the run FAILED with the verdicts so far written. | highest `evaluation.severity` → red 80, orange 60, yellow 40, green 20 (`derived`) | `GIB_TI_email_*`: found, score…, threshold, looked_up, collections, portal_link, last_seen, notes, enriched_at |
| `Search CVE` | CVE | `osi/vulnerability` `q="CVE-…"`; the verdict comes from the record whose `id` is the CVE - if that record is not within `Max records` of the page (a widely-cited CVE) or the page is empty, one exact `q=id:"CVE-…"` lookup fetches it and it goes first in `records`; else from the records listing it in `cveList` / `epss.cve` (noted); records that name it nowhere (a text match) give `found: true` but **no score** | `mergedCvss` > `extCvss.base` > `cvss.score`, × 10 (`derived`); EPSS and `hasExploit` in `context`; exploit PoC bodies (`exploitList[].sourceData`) are delivered as is unless `Mask sensitive data` is on (then masked; the `href` is always kept) | `GIB_TI_cve_*`: found, score…, threshold, looked_up, title, epss, has_exploit, last_seen, portal_link, notes, enriched_at |
| `Search TI` | Address; Hostname, Domain, Source/Destination domain; URL; File/Parent/Child hash | **Where does Group-IB mention this value?** The action asks a **fixed list of collections directly**, per entity type and in this order (`SEARCH_TARGETS`) - **IP:** `ioc/primary`, `malware/cnc`, `hi/threat`, `apt/threat`, `suspicious_ip/scanner`, `suspicious_ip/tor_node`, `suspicious_ip/open_proxy`, `suspicious_ip/socks_proxy`, `suspicious_ip/vpn`, `hi/open_threats`, `attacks/deface`, `attacks/ddos`; **domain:** `ioc/primary`, `malware/cnc`, `hi/threat`, `apt/threat`, `attacks/phishing_group`, `attacks/deface`, `hi/open_threats`, `attacks/ddos`; **URL:** `ioc/primary`, `malware/cnc`, `hi/threat`, `apt/threat`, `attacks/phishing_group`, `attacks/deface`, `hi/open_threats`; **file hash:** `ioc/primary`, `hi/threat`, `apt/threat`, `malware/config`, `hi/open_threats`, `attacks/phishing_kit`. `/search` is **not asked** unless `Also ask global search` is on (see "Search TI: direct collection search"). `Collections` **replaces** the list. The value is the query - bare for an IPv4, a domain or a hash; **quoted** (`q="<value>"`) on `ioc/primary` and for any value holding a colon (a URL, an IPv6 - bare, the colon reads as `<field>:<term>` and the feeds answer 400); `attacks/phishing_group` is asked for a URL's **host** (its `phishing[].url` is not searchable by `q=`); or `Search tag` (`q=<tag>:<value>`, only with a single collection in `Collections`) - and **only the records that carry the value as a whole token are kept** (the host, for `attacks/phishing_group`) (`198.51.100.2` is not `198.51.100.20`), deduplicated by `id`, masked when `Mask sensitive data` is on, bounded by `Max records`. `attacks/ddos` is always asked within the account's hunting rules, is the last on its lists and is named in the insight only when it kept a record; when it could not be searched its row in the result reads `not searched` and the entity is not left pending - except when it is the only collection on the list, or when every other collection on the list answered 403/404 (*"nothing on the list could be searched"*; see "Search TI: direct collection search"). With `Mask sensitive data` off, records reach the result as the API returns them - when `Collections` names them, that includes `compromised/*` records, `osi/vulnerability` exploit proof-of-concept bodies and any secret-shaped key (`password`, `pin`, `cvv`, `token` …); a public leak's dump and matches are never masked, switch or not. Private addresses and internal names are not searched; credentials in a URL (`user:secret@`) are never sent. | none - a pivot, not a verdict | **no entity property and no `update_entities`**; one insight per looked-up entity (`Create insight`, default on) and the result JSON (per entity and as a whole) |
| `Get WHOIS` | Address; Hostname, Domain, Source/Destination domain | `utils/graph/ip` / `utils/graph/domain`, trimmed to the WHOIS fields (`core/whois.py`): registrar, created/updated/expires, name servers, status and `dns` for a domain; ASN, country, netname, descr, isp, provider and range for an IP. **The registry history (`whois_history` / `whoisHistory`) is never read, validated beyond its presence, or returned**: it was most of every answer, the IP form carries it twice, and it buried the analyst. The API returns WHOIS data as `parsed[] = [{field, value[]}]` with whatever labels the WHOIS server printed (`CreationDate`, `creation_date`, `org-name`); every label is normalised to one snake_case key before the allow-list is applied. **Dropped:** `whois_summary.phone`, registrant/admin/tech/billing entries of `parsed[]` (an allow-list of keys is carried, never a deny-list), the whole registry history with its RIR `person` / `role` / `organisation` objects, the raw WHOIS text (`response`, `values`, `values_raw`). `found` is read from values (an unknown IP answers HTTP 200 with every field empty); the graph record's own `created_at` / `updated_at` are not WHOIS dates and are not shown - a domain's dates come from its `parsed[]` labels, an IP's `created` / `updated` are always null. `dns` is projected to the `{type, value}` string pairs of the A, AAAA, NS, MX and CNAME records (`DNS_TYPES`): SOA and TXT records are dropped because in DNS presentation format the SOA's responsible-party mailbox and a DMARC `rua=mailto:` sit inside the value; `dns_list` is not read. The domain labels are mapped whatever the registry prints - gTLD `CreationDate` / `creation_date` and the ccTLD forms (DENIC `Nserver` / `Changed`, Nominet `Registered on` / `Expiry date` / `Last updated`, TCI `nserver` / `paid-till` / `state`; `CREATED_KEYS` … `STATUS_KEYS` in `core/whois.py`) - and a domain is `found` when any allow-listed `parsed[]` value is present: a 200 on `utils/graph/domain` always means a record exists (an unknown domain is a 404), and a ccTLD record may expose only a status and name servers. A CIDR range on an Address entity (`10.0.0.0/8`) is not an address - it is skipped like any non-IoC entity and never sent (the same `detect` serves `Search TI` and `Enrich IoC`); multicast and site-local IPv6 count as internal. **Accepted residual:** the summary's free-text fields `descr` and `isp` are kept as network context, and on an end-user assignment to a natural person they can carry that person's name or street address - they are named here so an operator who must not carry them can drop them from the allow-list (`SUMMARY_FIELDS`); a test pins that no contact label (`person`, `address`, `phone`, `e-mail`, `nic-hdl` ...) ever joins those lists. Non-string WHOIS values (`parsed[]` entries, the IP summary fields, `provider`, `start`/`end`) are written as text; nested objects are dropped. An object with none of the WHOIS keys, with every WHOIS key null, without the `whois` key for a domain, with a WHOIS key of another type (`whois` not a list, `whois_summary` not an object), without a summary key or a summary field for an IP, whose `whois[]` objects carry `parsed[]` entries of another form than `{field, value[]}`, or whose every summary value / every `parsed[]` value is an object instead of text (a mixed answer is let through), is a wrong shape: FAILED, the earlier `GIB_TI_whois_*` values kept (a WHOIS server that parsed nothing, `parsed: []`, is legitimate). An unknown domain (HTTP 404) is `found: false` - trusted only on an API URL some request in the run has proven; when the very first answer is a 404, one probe of `user/granted_collections` decides: its own 404 ends the run FAILED naming the API URL, and a list without the `utils/graph` entry ends it FAILED naming the grant (the route is not granted or not exposed). **An IP never answers 404** - an unknown or invalid IP is a 200 with every value empty - so a 404 on `utils/graph/ip` is the route missing at this API URL or `utils/graph` not granted to the account: FAILED with a message naming both causes (Ping's result lists the granted entries), nothing written for that entity, the earlier `GIB_TI_whois_*` values kept. **A 400 is per entity:** one value the route cannot parse gets the fixed note *utils/graph answered HTTP 400: the WHOIS route could not parse the value* and stays in `summary.pending` (nothing written for it, the server's text - which live echoes the value - never repeated); the other entities go on, and a 400 on every entity ends the run FAILED with the same wording. `found` reads the **current record** only (summary, registrar, dates, name servers, the allow-listed `parsed[]` fields): an answer whose only content is history is `found: false` (a reserved-range IP answers that way). **Too large:** `utils/graph` answers are capped at 8 MiB (normal answers are far smaller; a large registry allocation answers far more, mostly its history sent twice, after about 30 s). An answer over the cap is that entity's condition, never the run's: the part that arrived before the history is written - an IP's `range` and `provider` (its ASN, country and network name come after the history and are not read), a domain's **whole current record** (it precedes the history) - with `too_large` true and the note *WHOIS record too large (more than 8 MiB, mostly registry history): only the part before the history was read*; the entity's earlier `GIB_TI_whois_*` values that did not arrive are kept, and `found` is left unknown (`""`) when nothing proved a record. Another IP inside a range already answered too large is not asked again in the run. An IP lookup after the first starts only while at least `min(60 s, half the lookup budget)` is left (the large answer waits about 30 s for its first byte); otherwise the entity is pending with a note. The log names the entity by its position in the run, never its value. The output message counts the too-large entities. An IPv6 Address is looked up in its canonical form (`2001:0DB8::0001` → `2001:db8::1`, scope id dropped) and an IPv4-mapped IPv6 address (`::ffff:198.51.100.7`, how dual-stack servers log an IPv4 client) is handled as the IPv4 address - the same `detect` serves `Search TI`, `Enrich IoC` and `Get Risk Score`, whose whole-token matcher, element scoring and scoring keys compare text; the entity identifier is left as entered. Private addresses and internal names are not looked up. **WHOIS is per registered domain; a host name is reduced to it.** The graph does not fold a host name onto its registered domain (a host it knows answers 200 with `is_sld: false`, empty `whois[]` / `whois_history[]` and an undocumented `sld` naming the registrable domain; an unknown deeper host answers 404), so a Hostname entity would have read as "no record" over an earlier verdict. The value is normalised first (lower-case, trailing dot stripped, IDNA-encoded to the `xn--` form - the graph ignores case but answers 404 to a trailing dot and to a Unicode IDN; a name the IDNA codec cannot round-trip - `ß`, a zero-width joiner, a final sigma, which IDNA 2003 maps and IDNA 2008 does not - is skipped rather than looked up as another domain), queried as entered, then: a usable `sld` hint is followed once - usable means it passes the same normalisation, is a proper suffix of the queried host and is not an internal name; a hint that answers 404 hands back to the walk; `is_sld` true (or absent) is the record; otherwise the leftmost label is stripped and the lookup repeated - **at most 3 strips, never below two labels, and never at or below the `zone` of an answer already seen** (`mail.<name>.co.uk` reaches `<name>.co.uk` after one strip; `co.uk` itself is not asked once an answer named it as the zone). The walk does not consult a Public Suffix List, so a walk made only of 404s can still ask a two-label public suffix. Every further request is checked against the entity's time slice first (a slice spent mid-walk leaves the entity pending). The result carries `whois_domain` (the domain whose record was used; equal to `value` for an apex, null for an IP or no record), the entity gets `GIB_TI_whois_domain`, and a note *WHOIS is per registered domain: looked up <domain>* is added when it differs from the entity. A walk that ends on 404s is *no WHOIS record (HTTP 404)*; one that ends on a 200 that is still not a registered domain and carries no hint is *no registrable domain found above <value>* (`found: false`). The first 404 of the run is still checked with the one `user/granted_collections` probe; later 404s of the walk are trusted. A bundled Public Suffix List is the alternative if the walk proves too chatty live. | none | `GIB_TI_whois_*`: registrar, created, updated, expires, name_servers, asn, country, netname, provider, range, domain, found, too_large, checked_at, notes. With `Create insight` (default on) one insight per IP or domain looked up: *"Group-IB TI WHOIS: IP 198.51.100.7 - AS64496, ZZ, EXAMPLE-NET (Example ISP), range 198.51.100.0 - 198.51.100.255."*; for a domain the registrar and dates; a host entity names the domain looked up; too large and not found say so. `is_suspicious` untouched |
| `Summarize IoC` | Address; Hostname, Domain, Source/Destination domain; URL; File/Parent/Child hash | **No request to Group-IB, no parameter, no property written.** Reads the `GIB_TI_ioc_*`, `GIB_TI_score_*` and `GIB_TI_whois_*` properties already on each IoC entity and adds **one insight per entity**: the verdict (*suspicious* when any scored action flagged it, *not suspicious* when one ran and none flagged it, *no verdict* when none ran) with each action's score, band and threshold; the threat context; the WHOIS essentials (or that the record was too large or not found); the actions that apply to the entity kind but have not run (*Not run: …*; WHOIS does not apply to a URL or a hash, scoring not to a hash); and when each action checked (its stored timestamp, as is). A value no action sends to Group-IB (a private, loopback or link-local address, an internal host name, a URL on one) gets the reason once on the verdict line and *Not looked up for that reason: …* naming the actions that skipped it - no *no WHOIS record* line and no check time for a lookup that was not made; an IPv6 address reads *Get Risk Score: not looked up (IPv6 addresses are not scored)*. An entity left pending by an action has no properties from it and shows as *Not run*. An IoC entity with none of these properties gets no insight and is counted in the output message; other entity types are skipped. Built for the IoC chain only. | the verdict of the actions that ran | **none**: one insight per IoC entity; the result JSON lists each entity's `verdict`, `parts`, `not_run` and `not_applicable` |

Why two actions for IoCs instead of one: a lookup and a score have different costs (two feed GETs
per entity vs. one POST per 50), different grants (`ioc/primary` and `scoring/*` are licensed
separately) and different failure models; combined, one failing half kept masking the other. And why
`Search TI` beside `Enrich IoC`: the lookup answers "what does Group-IB *know* about this IoC" from the
one feed built for it; the search answers "where else is this value *mentioned*" - reports, C2 lists,
Tor nodes, DDoS targets - and must not pretend to be a verdict.

**Known limits: WHOIS and insights.**
- `Get WHOIS` caps `utils/graph` answers at 8 MiB. A record over it gives only the part before the registry history:
  for an IP its range and provider, not its ASN, country or network name.
- A large registry allocation answers far more than the cap and waits about 30 s before the
  first byte. The cap does not shorten that wait, so each such IP still costs about 30-50 s; within one run, a second
  IP inside an already-seen too-large range is not asked again, but every new run asks once.
- Insights are added, never replaced: re-runs add cards. Use `Summarize IoC` with the per-action insights off for one
  card per IoC.

**Known limits: /search and timing.**
- `/search` stops at about 50 s: an answer at or after 45 s is treated as incomplete (pending when nothing was found), so a
  slow but complete answer is also re-run - the safe side. The 45 s timer includes urllib3's own retries.
- Before, one request could still hang up to the 120 s read timeout inside a slice. A request is cut when
  the entity's slice ends (the client library's request time budget); the 120 s read timeout itself is unchanged
  (lowering it would cut legitimate 48-60 s breacheddb answers).
- `Search TI` (only with `Also ask global search` on): the same 45 s rule, but an incomplete `/search` is a note - the
  entity is not left pending; its insight then says *Group-IB /search did not finish (~50 s limit): other collections may
  also mention it*. A URL's host query is not sent once the entity's slice is spent.
- A run whose every entity is pending (for example a single cold e-mail address) ends FAILED with the pending reason, as
  before - never COMPLETED with "not found".
- The per-entity JSON title is `<identifier>_<entity type>` (was `<identifier>_None`).
- A held entity (*earlier verdict kept: this run was incomplete* - found, but the run was incomplete over an earlier found
  verdict) is pending: nothing is written to it. When every entity of the run is held or pending the run ends FAILED with
  `is_success` false, while the result JSON still carries the held entity's found records - re-run it.
- With `Collections` set, a complete run that finds nothing in the listed collections writes *not found* over an earlier
  found verdict that came from a collection not listed (for example messenger). List every collection the earlier verdict
  came from, or leave `Collections` empty, when the verdict matters.

The quoted `q="<value>"` form is deliberate: unquoted, a domain returns unrelated records and
a URL none. Each `ioc/primary` lookup costs two
feed requests (the page and the terminal empty page; one when nothing is found); a CVE whose own
record is not on the page costs a third; scoring is one POST per batch of 50, all at 1 request/s.

**Grants and odd values on the lookup side.** A case-shaped collection that `/search` names but
whose `/updated` route is not granted to the account answers 403 after `/search` already proved the
key: `Search Compromised Email` notes it (*`<collection>` answered HTTP 403 (not granted to this account, or a
transient refusal; re-run to confirm)* - the code cannot tell the two apart), says so in the output
message, and goes on with the other collections and entities instead of failing the run with the
credentials message. An entity with **no match and at least one collection it could not search or
not fully search** (refused before its first page, or part-way through before any matching record) is
not written (its answer is unknown, and "not found" would erase an earlier verdict) and goes to
`summary.pending`; a tenant without the compromised grants therefore sees FAILED/pending, not a
green "nothing found". A 403 - or a 400 - on a later page keeps the records
already read (a later-page 400 is not retried: a retry restarts from page 1 and could lose them) (with a `partial:` note when the feed was not yet exhausted; a refusal after a complete
short page changes nothing) and never stops the entity's other collections - only the time budget
does that. Only a first-page 400 twice blames the value. A 403 on `ioc/primary`
or `osi/vulnerability` (both licensed separately) ends the run FAILED with a message naming both
causes - the key, or the missing grant (Ping lists the granted collections). **Known limit:** one
entity whose value the server cannot parse (an e-mail address with `/`, `*`, `?` or quotes in the
local part; `compromised/messenger` answers 400 and `darkweb/forums` 500 to a query it cannot parse):
on `Search Compromised Email` a **first-page 400** on one collection is retried once - on breacheddb up to three attempts in
all (a cold breacheddb query answers 400 before the gateway caches it) - and then becomes that collection's note - *answered HTTP 400
twice (three times on breacheddb) … not searched - re-run once; if it repeats, the value is the cause* - with the entity pending
when nothing else matched. In both search actions (`Search Compromised Email`, `Search TI`) a **5xx**
or a **dropped connection** on one collection (after `/search` answered, or for `Search TI` after the grant list
was read) is that collection's note too -
*did not answer (HTTP 503 after the SDK's retries): not searched - re-run* - and never retried here
(ciaops has already retried the transport, within the entity's time slice - a request the slice stopped reads *did not
answer within the time budget*, never a failed run); a collection answering **404** after `/search`
answered (`Search TI`: after the grant read) is *not available at this API* (the URL is already proven), a note rather than the
API-URL failure; `/search` itself answering **400** leaves that entity pending in `Search Compromised Email` with a fixed message
(*Group-IB /search rejected the query (HTTP 400): the value cannot be parsed, or the API key is stale* -
never the server's text) - in `Search TI` (option on) the same text is a note and the entity is not pending - and a `/search` hit list without one usable hit (no string `apiPath`) is a
wrong shape that fails the run. A timeout, a TLS failure, a 401 or a 429 on any request still ends the
run FAILED for that reason - the verdicts obtained so far are written, the rest goes to
`summary.pending`. On `Enrich IoC` and `Search CVE` a 400/500 on the lookup still ends the run.

**Scoring grants (`Get Risk Score`).** `scoring/ip` and `scoring/domain` are separate entitlements.
Nothing in a `Get Risk Score` run proves the key before scoring (there is no lookup first), so the
action distinguishes two cases. **Every** scoring request refused (403 or 404) → the run ends **FAILED**
and writes nothing: such a 403 is usually a stale key or the IP allow-list,
and the message names all three possible causes (key/allow-list, grants, API URL). A 403/404 on **one**
route after another answered 200 (the key is proven; e.g. `scoring/ip` 200, `scoring/domain` 403) does
**not** fail the run: that route is not granted or not there - usually permanent for the account; a
transient 403 burst that heals on its own also occurs - so the entity is written with
`score_source: unavailable` (never `none`: the analyst and the playbook can tell "the route refused"
from "Group-IB has no data"), `score_note` names the route and the status, the action logs a WARNING,
and the output message says *"scoring/ip answered HTTP 403: N entities got no API score - check the
account's grants (403) or the API URL (404)"*. A 403/404 on a **later batch of a route that already
answered** in the same run is a transient refusal, not a grant or URL problem: the note and the
run-history line say *"after an earlier batch had answered … likely transient; re-run"* (those
entities are still written as `unavailable`; making them pending instead is a deferred item).
A 400 is a per-batch condition (one value the server
cannot parse fails the batch of 50), so the batch's entities are **not** written (that would replace
an earlier verdict with Unknown) and go to `summary.pending`; scoring runs batch by batch, so the
other batches keep their scores, and the output message names the 400. A 401 still fails the run
with the credentials message.

**Result size.** The platform fails a run whose JSON output exceeds `max_json_result_size` (15 MB by
default) and returns no JSON at all. The actions stay under it: records appear once (in `JsonResult`;
the per-entity JSON carries the verdict without `records`), lists inside a record longer than 100
items are cut with a `[N more items omitted]` marker (`osi/vulnerability` `cpeTable[]` can hold
thousands), and if the result would still exceed 80 % of the cap - measured as the SDK measures it,
with every JSON stored as a string and escaped twice - the `records` are dropped from every entity
with the note *records omitted* (in `notes`, `<prefix>notes` and the per-entity JSON); the verdicts,
counts and context stay.

**Time budget and partial results (the lookup and search actions, and `Get WHOIS`).** After 60 % of
the action's platform deadline no further entity is started; the verdicts obtained so far are written
to the entities and the result, the rest are listed in `summary.pending` and the output message says to
run the action again. (`Get Risk Score` is one request per 50 values and has no budget: it either scores
or fails.) Inside `Search Compromised Email` and `Search TI` each entity gets its own slice of what is
left, **checked before every further collection pull**: a spent slice stops the entity - *partial: the
time budget was spent before N collection(s) were searched: …* when records were seen, pending
otherwise. `Search TI` differs: with nothing found the entity is **finished** with what was searched - *not
searched (time budget): …  - list them in Collections to search them* - and stays pending only when no collection
answered at all (it writes nothing an incomplete answer could overwrite, and a pending entity gets no insight). The same holds when a lookup fails mid-run: completed verdicts are written first, then the
action ends FAILED with the error and *"Verdicts for N of M … entities were written before the
failure"* (*"Results for N of M entities were kept"* for `Search TI`). In `Search TI` the results of the entities finished before the failure are kept; the entity being searched when the run failed keeps nothing of what it had found (records, `reports[]`, insight) and is listed in `summary.pending` - run the action again for it. The exception is a failure of the optional `/search`: that entity keeps what its list found. Known limit. A run in which **no**
entity reached a verdict ends FAILED, not as "nothing found", and the message names why (time budget,
scoring 400…). The failure messages in an action's run history never mention a saved cursor or a
connector log (that wording is the connectors'); a lookup route answering 404 (wrong API URL, a proxy
stripping the path) ends FAILED with a message naming the API URL, and a boolean parameter a playbook
left unresolved ends FAILED naming the parameter. A re-run of an action replaces **its own**
`<prefix>*` properties wholesale (no stale malware name next to today's "not found") and leaves the
other actions' prefixes alone; `<prefix>score_note` and `<prefix>notes` carry the reasons onto the
entity itself. The platform's own `is_suspicious` flag is **only ever raised, never cleared** - another
integration or an analyst may have set it; each action's current verdict is its `<prefix>is_suspicious`,
so a playbook that must react to *today's* score branches on that property (or on `is_suspicious` in
the result JSON).

**Bands**: 0 or no score **Unknown** (no data - not benign, never flagged),
1–39 Low, 40–59 Suspicious, 60–79 High, 80–100 Malicious. Public resolvers and CDNs routinely score
20–35, so the default `Suspicious threshold` is **60**.

Parameters: `Suspicious threshold` (1–100, default 60) and `Create insight` (default on) on the four
scored actions; `Max records` (1–500, default 10: records per entity and collection in the result) on
the three lookup actions and `Search TI`; `Mask sensitive data` (default off - see "Data handling") on `Search
Compromised Email`, `Search TI` and `Search CVE`; the first two also take
`Collections` (a comma-separated list of slugs, legacy `/search` slugs accepted; for the e-mail search, empty = every
case-shaped collection `/search` names; for `Search TI`, empty = the entity type's default list, and a value **replaces**
that list - name every collection you want searched; an unknown slug fails
the action before any request, naming the allowed list: the case-shaped collections, or the per-feed cap
table for `Search TI`). `Search TI` alone takes `Also ask global search` (default off - see "Search TI: direct collection search") and `Search tag` (a field name: `q=<tag>:<value>`), which
needs exactly one collection in `Collections` - field names are per feed, and a run-wide tag answers 500
on `darkweb/forums` and a silent 0 on others. `Get WHOIS` has no parameters. A run with `Collections` replaces the action's **whole** `GIB_TI_email_*`
verdict, like any run: use it to leave the slow feed out of fast triage, and to cover `compromised/breacheddb` too run the action a
second time **sequentially** on the same entities (cheap: `/search` plus warm-cached queries) - never in parallel branches, where the
last one to finish would overwrite the other's verdict. Listing `compromised/breacheddb` in `Collections` pulls it directly
and adds about 50-180 s per entity.

**Timing of `Search Compromised Email`.** Set the action timeout to **at least 900 s**. 60% of it goes to lookups (540 s at
900 s), shared out per entity; each entity's slice also bounds the transport (no retry starts past it). Worst case per cold e-mail
entity: two `/search` calls (the `email:` form, usually under 5 s, and the plain form, up to its ~50 s cut - so up to about 100 s) +
60 s for the first breacheddb attempt + 2 × 60 s for the two retries of an empty-body 400 - about 235 s with a fast `email:` form
(up to about 280 s when both forms reach the cut), so about 2 cold e-mail entities per 900 s run; the plain form is not sent when `Collections` is set
(the listed collections are pulled directly); the rest are listed in `summary.pending`. Expect a cold breach-DB lookup to fail often:
such an entity ends **pending** - re-run it; a warm repeat answers in under a
second.

**Result schemas** (`JsonResult`, the contract the widget and downstream actions build on). The
lookup actions:

```json
{"entities": [{
  "entity": "198.51.100.7", "value": "198.51.100.7", "entity_type": "ip", "found": true,
  "score": 95, "score_source": "feed", "classification": "Malicious", "score_note": "riskScore carried by the ioc/primary record",
  "is_suspicious": true, "threshold": 60,
  "collections": [{"collection": "ioc/primary", "records": 1}],
  "context": {"malware": ["…"], "threats": [], "threat_actors": [], "tags": [], "first_seen": "…", "last_seen": "…", "tlp": "TLP:AMBER"},
  "portal_link": null, "notes": [], "records": {"ioc/primary": [ "…records…" ]}
 }],
 "summary": {"entity_type": "ioc", "total": 2, "enriched": 1, "found": 1, "not_looked_up": 0, "suspicious": 1, "skipped": ["jdoe"], "pending": []}}
```

`Get Risk Score`:

```json
{"entities": [{
  "entity": "https://bad.example/login", "value": "https://bad.example/login", "entity_type": "url", "host": "bad.example",
  "score": 100, "score_source": "api", "classification": "Malicious", "score_note": "scoring/domain for the URL's host bad.example",
  "is_suspicious": true, "threshold": 60, "notes": []
 }],
 "summary": {"entity_type": "score", "total": 2, "scored": 1, "unavailable": 0, "not_looked_up": 0, "suspicious": 1, "skipped": ["3f78…"], "pending": []}}
```

`Search TI` (no score, no write-back). `collections[]` lists **every collection asked** - one that answered
without a record included (`records: 0`) - then what `/search` named beyond them (option on). `via` is `target` (the
type's default list), `collections` (named in `Collections`) or `search` (named by `/search`); `status` is `searched`,
`searched within your hunting rules` (`attacks/ddos` without a record), `not granted` (HTTP 403 and the granted list does
not name it), `not available at this API (HTTP 404)`, `not searched: <reason>`, `partial: <reason>` or the reason a
`/search`-named collection was not pulled; `search_count` is the `/search` token count (`null` unless `/search` named the
collection; never a match count). `reports[]` holds one entry per `hi/threat` / `apt/threat` record kept
(`malware/malware` too when named in `Collections`): `collection` and `id` are Get Report's `Report collection` and
`Report ID`; `actor.collection` is `apt/threat_actor` when the report marks the actor as APT, else `hi/threat_actor`:

```json
{"entities": [{
  "entity": "198.51.100.2", "value": "198.51.100.2", "entity_type": "ip", "found": true,
  "collections": [
    {"collection": "ioc/primary", "pulled": true, "records": 1, "search_count": null, "via": "target", "status": "searched"},
    {"collection": "hi/threat", "pulled": true, "records": 1, "search_count": null, "via": "target", "status": "searched"},
    {"collection": "apt/threat", "pulled": true, "records": 0, "search_count": null, "via": "target", "status": "not granted"},
    {"collection": "attacks/ddos", "pulled": true, "records": 0, "search_count": null, "via": "target", "status": "searched within your hunting rules"}
  ],
  "reports": [{"collection": "hi/threat", "id": "0ffb4bb3…", "title": "Synthetic cybercrime campaign report",
               "actor": {"id": "28a98beb…", "name": "Synthetic Actor", "collection": "hi/threat_actor"}}],
  "records": {"ioc/primary": [ "…records…" ], "hi/threat": [ "…records…" ]},
  "notes": ["apt/threat answered HTTP 403 (not granted to this account, or a transient refusal; re-run to confirm): not searched"]
 }],
 "summary": {"entity_type": "search", "total": 2, "searched": 1, "found": 1, "skipped": ["jdoe"], "pending": []}}
```

(the example shows 4 of the 12 rows an IP has.)

`Get WHOIS` (the per-entity JSON leaves `dns` and `parsed` out; no `history`):

```json
{"entities": [{
  "entity": "example.com", "value": "example.com", "entity_type": "domain", "found": true,
  "whois": {"registrar": "Example Registrar", "created": "2020-01-01T00:00:00Z", "updated": "2025-06-01T00:00:00Z", "expires": "2027-01-01T00:00:00Z",
            "name_servers": ["NS1.EXAMPLE"], "status": ["clientTransferProhibited"], "parsed": {"registrar": "Example Registrar", "creation_date": "2020-01-01T00:00:00Z", "…": "…"},
            "dns": [{"type": "A", "value": "198.51.100.9"}]},
  "notes": []
 }],
 "summary": {"entity_type": "whois", "total": 2, "looked_up": 1, "found": 1, "skipped": ["jdoe"], "pending": []}}
```

The result value of `Get Risk Score` is true when at least one entity was scored, whether or not it is suspicious
(which entities are suspicious is in the result and in each entity's `GIB_TI_score_is_suspicious` property); it is
false when nothing was scored. In the `Get Risk Score` summary, `scored` counts the entities Group-IB was asked about and answered for (a 0 or "no score
for this value" is an answer), `unavailable` those whose route refused after another answered or whose answered entry had no
integer `riskScore` (API drift), `not_looked_up` those that were never sent (a private or IPv6 address, an internal name, a
URL with an IP host), `pending` those left without a verdict (a 400 batch): `scored + unavailable + not_looked_up +
len(pending) + len(skipped) == total`. `Enrich IoC` counts the same way with `enriched` and `not_looked_up`. The output
message's *"Scored N of M"* / *"Enriched N of M"* gives the same N and names the rest (*1 entity not looked up: …*).

`entity` is the identifier as entered (the platform uppercases `identifier` and keeps the original in
`OriginalIdentifier`); `value` is what was looked up or scored; `entity_type` is the detected kind
(`ip`, `domain`, `url`, `hash`, `email`, `cve`). `score_source` is one of `api`, `feed`, `derived`,
`none` (nothing to score from - no data), `unavailable` (the scoring route refused with a tolerated 403/404 after another answered, or answered an entry without an integer `riskScore` - API drift, named in the output message and a WARNING; the former:
403/404: an **error**, not "no data" - `score_note` and the output message name the route, the status
and what to check; `classification` is Unknown either way). `summary.pending` lists the entities
without a verdict this run: not started within the time budget, lost to a mid-run failure, a scoring
batch the server rejected (400), or an e-mail lookup cut before any matching record; the output
message says which. Every record under `records` has its long lists bounded and its strings capped at 65,536
characters (report collections: no string cap); an `osi/public_leak` record cut by Group-IB (`dataTruncated` true)
carries the same `data_note` as the connector event (*data holds the first 64 KiB of a 12.4 MB text, cut by Group-IB;
the full text is available by record id*) in `Search TI`, `Search Compromised Email` and `Resolve IMC Matches`
results; it is masked (`core/masking.py`) only with `Mask sensitive data` on (default off - plaintext passwords and raw
posts arrive as delivered; a public leak's dump and matches are never masked).
Each action's YAML holds a result example of its own.

## Report actions (`core/report.py`)

Two actions that take **no entity**: a playbook hands them a report id (from a `TI Collection Connector`
alert, a `Search TI` record or the portal) and a collection.

| Action | Parameters | Does | Result |
|---|---|---|---|
| `Get Report` | `Report collection` (one of `apt/threat`, `hi/threat`, `apt/threat_actor`, `hi/threat_actor`, `malware/malware`, `hi/analytic`; checked in code, no dropdown), `Report ID` | One `GET <collection>/<id>` (the bare record, the same keys as the `/updated` item). The record arrives as Group-IB delivers it - **masked** (`core/masking.py`, the feed's own rules) only when `Mask sensitive data` is on - and its long lists bounded; a record that would push the result past the platform's JSON size limit is omitted with a note (`report body omitted…`) and the summary kept. A **case insight** carries the title, the dates and the link - never the description. **404 is "no such report"** (`found: false`, COMPLETED - a wrong id is an answer) only once one `user/granted_collections` probe proved the API URL and the collection's grant: the probe's own 404 ends the run FAILED naming the API URL; a list without the collection ends it FAILED naming the grant. 401/403 → the credentials message, a 403 also naming the collection's grant (the report feeds are licensed separately); 429/5xx/timeout/TLS → FAILED; a body that is not an object with a string `id` → FAILED named by type and key names (`validate_response`, before ciaops's record parser sees it). `Report ID` must be one identifier (no quotes, slashes or spaces, ≤ 128 chars; not a dot segment and not the reserved path word `updated`, which is the feed's page route - a page would otherwise read as a found report); both parameters are checked before any request. | `{collection, id, found, title, dates{published, first_seen, last_seen, created, updated - whichever the record carries}, portal_link, report, notes}`; `title` is `title` on reports and `name` on actors and malware families; `portal_link` is the record's own `portalLink` when it has one - live the report feeds carry none (`malware/malware` an empty one), so it is usually **null** rather than an invented URL. Script result `is_success` = found. |
| `Attach Report PDF` | `Report collection` (`apt/threat`, `hi/threat`, `hi/analytic`), `Report ID`, `Max PDF Size MB` (default 5; 1–50 accepted, a value above 5 is read as 5 with a note - the platform takes 5 MB at most as a case attachment, and a step saved with the earlier default of 20 keeps working) | **The record by id first, for every collection** (`GET <collection>/<id>`): it proves the id exists in the *named* collection (an id of another feed is *no such report* - never a PDF attributed to the wrong collection), names the attachment, and makes a 404 on the PDF route its own outcome - **a report without a PDF** (`found: true`, `attached: false`, note *no PDF for this report (HTTP 404)*, COMPLETED, result false; `Get Report` still returns the record). Then apt/hi threat: `GET common/threat/<id>/pdf` (`application/pdf`); hi/analytic: its `file.name` (`/<id>/file/<hash>`) from `GET hi/analytic/<id>/file/<hash>` (`application/octet-stream`, no `Content-Length`) - a `file.name` that is not a path of plain segments (empty, `.`/`..`) is a wrong shape, and a missing or non-string `file.hash` attaches with the note *file.hash absent or not a string: integrity not verified*. Checks, in order: the body starts with `%PDF-` (the Content-Type lies, so the magic decides; anything else - an error page included - is *not a PDF*: FAILED, nothing attached, the body never repeated); the size is within the cap (else FAILED naming size and cap); for an analyst report the sha256 equals the record's `file.hash` (the integrity check; a mismatch is FAILED). Then **the file is added to the case with the platform's case-attachment call, so it appears on the case as a file an analyst can open (not inside the action's result JSON); the platform takes 5 MB at most there**. The action sends that request itself and checks the answer: a refusal ends the run FAILED naming the HTTP status (or the size limit), *Nothing attached* - the platform's own text is not repeated. A TLS or connection drop during the download gets one more attempt; when the second failure's error text shows the connection closed (an EOF, a broken connection) it is named as the connection closing, otherwise the classified transport message stands. A 403 on the PDF route after the record was readable names the PDF entitlement, not the credentials or the collection grant. The PDF **never reaches a log line, a message or the result JSON** - only its size and sha256 do. 404 handling as `Get Report`; an analyst record whose file pointer answers 404 is FAILED (a dangling pointer); an analytic record without a string `file.name` is a wrong shape. | `{collection, id, found, attached, size_bytes, sha256, filename, notes}`; script result `is_success` = attached. |
| `Get TI Record by ID` | `Collection` (free text: a collection Search TI pulls - report feeds are pointed to `Get Report`, `compromised/breacheddb` to `Search Compromised Email`), `Record IDs` (up to 10, commas or line breaks), `Mask sensitive data` (default off), `Create insight` (default on) | **For the Search TI flow - not part of the IoC chain** (`Summarize IoC` does not read it): the ids Search TI's insight lists, fetched one by one. Thirteen collections by `GET <collection>/<id>` (the opt-in and global feeds); thirteen from the scoped feed view - `compromised/account_group`, `compromised/bank_card_group`, `compromised/masked_card`, `compromised/access`, `compromised/spd`, `darkweb/forums`, `osi/git_repository` (by id ignored the hunting scope; on `*_group` give the **group** id - an event id answers not found), `osi/public_leak`, `compromised/discord`, `compromised/messenger`, `malware/signature`, `malware/yara` and `attacks/ddos` from one page of the account's hunting-rule-scoped feed view (`/updated?q=id:<id>`, the exact id kept; on `attacks/ddos` with `apply_hunting_rules=1`, because a plain `q=` is not scoped there) - a public leak as the feed delivers it (~64 KiB with `data_note`, never the full download), and no record outside the account's scope. **By-id answers are not scope-checked**: only the opt-in and global feeds go by id, and their default view is global by design. An id without its collection's form is refused by position before any request. Not found = a trusted 404 (one grant probe), an empty answer, a `suspicious_ip/*` 400 saying not found, or no matching record in the feed view; `attacks/phishing_group`'s 500 for an unknown id stays a failure note - and arrives only after the client's retries, about a minute per id. 401/403/429/timeout/TLS end the run keeping what was found; a 5xx, dropped connection, over-cap or wrong-shape answer is that id's note. By-id answers are read whole: only `osi/public_leak` (32 MiB) and `utils/graph` (8 MiB) have a byte cap. `suspicious_ip/*` takes IPv4 only (an IPv4-mapped form is its IPv4); hex ids are sent in lower case. One case insight lists one line per id saying what the record is: on the case-shaped collections the masked title line and first date; on the others a fixed set of fields per collection (`RECORD_LINES` in `core/ti_record.py` - for `malware/cnc` the C2 address, malware, threat actor, resolved IPs with ASN, provider and country, platform, first and last seen), network indicators defanged (`hxxp`, `[.]`), the record's own TLP and severity, and the record's own portal link when the API returns one (`attacks/deface`) - never a rule body, a proof of concept or any other free text of the record. | `{collection, requested, found, records: [{position, id, found, record, note}], notes}`; `is_success` = at least one record found |

## IMC - Incident Management Center (`core/imc.py`)

IMC is the incident layer over the TI collections: the tenant's own incident rules match records across collections and
roll them up into incidents. The public API is **read-only** - status, assignee and rules change in the portal, never
from SOAR. Everything goes through `GroupIBIMCPoller` (ciaops 3.4.0 `IMCPoller` with the shape guard on every body, the
integration's User-Agent and `Verify SSL`): ciaops reads a renamed `incidents` or `matches` key as an empty page, which
would otherwise look like "caught up" or "evidence unavailable" for ever.

| Entry point | Parameters | Does | Result |
|---|---|---|---|
| `TI IMC Incidents Connector` | credentials as the other connectors, `Verify SSL`; `Max incidents per run` (≥ 100 - the server's page is 100 and a run stops on a page boundary); `First Run Window Days` (default 1); `Statuses`, `Minimum scoring`, `Collections` (optional filters, sent through ciaops `IMCIncidentFilter` only - a wrong name is a bad parameter before any request); `Full re-sync every N runs` (default 0 = off); `Default case severity` | **One case per incident, updated on re-delivery:** the alert's `ticket_id` and `source_grouping_identifier` are the incident id, the display id changes per `updatedAt` - the platform's grouping setting must group on the source grouping identifier, or a re-delivered incident opens a second case. The cursor is the opaque `syncToken`, stored verbatim in a connector context property after the drain - never `""` (a first pull that matches nothing answers `""`: nothing is stored and the next run is a first run again) and never a match `pageToken`. A connector that never ran sends `filter.updatedAtFrom` = now minus the window; a first run caused by changed filters, a re-sync after a rejected token and a periodic re-sync start from the earlier of the last consumed `updatedAt` minus 5 minutes and now minus the window; resumed runs send the token only. With `Mask sensitive data` on, every page is **masked as it arrives** (`imc/incidents` rules: author and assignee e-mails, every `collectionRules.*.query`, the AI summary title and description), an incident seen twice in one run keeps the **newest** copy, and the event is an allow-list (no e-mail, no AI description). Case priority from the rule's priority by a named table (1-2 Critical, 3-4 High, 5-6 Medium, 7-8 Low, 9-10 Informative; absent, 0, 11, a bool or a non-integer → `Default case severity` with a `priority_note`); a missing `windowStart`/`windowEnd` falls back to `createdAt`/`updatedAt` with a `window_note`. **The cursor is not bound to the filters:** changing `Statuses`, `Collections` or `Minimum scoring` is detected (a fingerprint in a context property) and the run starts as a first run - that is also the operator's checkpoint reset. With a `Statuses` filter an incident that leaves the filtered set is not delivered again, so its case keeps the old status. **A rejected token** (HTTP 400, `InvalidCursorException`) on the first page drops the checkpoint and re-synchronises once in the same run from `min(last consumed updatedAt − 5 min, now − window)` - never forward of where the connector was; a second rejection fails the run with the checkpoint dropped. A periodic re-sync (when switched on) runs only after a run that ended caught up, from the same position. | One alert per incident; context properties `imc_sync_token`, `imc_last_updated_at`, `imc_filter_fingerprint`, `imc_runs_since_resync`, `imc_caught_up`. |
| `Get IMC Incident` | `Incident ID` (a UUID; checked before any request) | One `GET imc/incidents/<id>`; the incident (masked only with `Mask sensitive data` on) list-bounded, the AI summary as `{available, level, title, description}` - an incident without one is `available: false` with a note, not an error. A case insight with number, rule, status, priority, window, counts and the portal link (never the summary text). A body that would exceed the platform's JSON limit is omitted with a note, the summary kept. | `{id, found, incident, ai_summary, notes}`; script result = found. |
| `List IMC Incident Matches` | `Incident ID`, `Collections` (empty = every collection with a non-zero count), `Max matches per collection` (1-1000, default 100) | The incident (its counts are the baseline), then one **DESC** walk per collection (`ASC` is broken server-side), bounded and within the time budget, reconciled against the count: a walk that answers nothing against a non-zero count is *evidence unavailable* (the API no longer serves those matches) with a WARNING, never a failure; a walk that returns fewer than the count is named. A 5xx or a dropped connection on one collection is that collection's note; when it hits a later page, the pages read are kept and counted and the row is `partial`. An incident whose `matchCounts` / `byCollection` is missing or retyped (or carries a total with no per-collection count) is a wrong shape: FAILED, never *0 of 0* (the same in `Resolve IMC Matches`). | `{id, found, collections[{collection, route, reported, listed, complete, evidence, note, matches[{collection_item_id, status, matched_at}]}], summary, notes}` - no `idInIncident`, no `nextPageToken` (keysets a playbook would be tempted to persist). |
| `Resolve IMC Matches` | `Incident ID`, `Collections`, `Max records` (1-50, default 10; the cap is always reported) | The pointers, newest first, collections by count, until the cap; then **one paced lookup per pointer** on the collection's by-id route - one 1.5 s limiter before every request of the action (the server answers 429 below that on `compromised/account_group`; the limiter is handed to the client library, which waits on it before the incident read, every match page and every lookup). Each record is masked with its TI route's own rules only with `Mask sensitive data` on (default off) and must carry the pointer as its `id` (`id[0]` on `compromised/breached`), else it is not attributed. A 404 is *gone* - after one `user/granted_collections` probe per route: a route the account is not granted is *skipped* with the grant named; a probe that does not answer (5xx, a dropped or closed connection, or no budget left) leaves the pointer *gone* with the note that the grant was not verified, while a 401/403 or 429 on the probe ends the run FAILED with the records so far kept. `compromised/breached` is never probed: it left the grant list while its by-id route still serves records, so its 404 is *gone*. A 403 on one record is checked against the grant list (one read per route): a collection the list does not name is *not granted* and its other pointers are skipped; on a granted collection the 403 is that record's - *gone* when another record of the collection was read in the run, *failed* when none was (after three such answers with no record read the collection is not asked again); a 404 reads no record and settles nothing. The other collections go on. `compromised/breached` is slow and unreliable live: it is read through a second poller **without retries** (one try, at most 120 s - the library's 6 retries would outlive the action; a body that breaks off is not requested again either), only with ≥ 130 s of budget left and **at most once per run** unless `Collections` names `breachedDb` alone; its failure is a note, never a failed action - an incident whose only unresolved evidence is breached ends COMPLETED with result false (*the compromised/breached lookups failed or were not attempted … re-run later*). A malformed pointer is skipped before any request. The result is size-guarded (records dropped newest-last, with a note). | `{id, found, resolved[{collection, route, collection_item_id, status: resolved/gone/failed/skipped, record, note}], summary{requested, resolved, gone, failed, skipped, cap, cap_reached}, notes}`; script result = something resolved. |

**404 and accounts without IMC.** A 404 on `imc/incidents/updated` is FAILED naming IMC and the API URL. An action's
404 on an incident is *no such incident* (`found: false`, COMPLETED) only after one nothing-matching
`imc/incidents/updated` request answered 200 - its own 404 or 403 names IMC. A 403 on an IMC route names both causes
(the key, or IMC not enabled for the account - Ping lists `imc/incidents` among the granted entries);
a first run that finds nothing on an account whose grant list lacks
`imc/incidents` logs a WARNING instead of running green and silent.

**What never reaches a log line or run history:** the sync and page tokens (ciaops's own log lines on the IMC loggers
are redacted: it prints the request URL, which carries the token, and quotes the server's detail when it rejects a
cursor), rule names (customer free text - ids only), e-mail addresses, rule queries, AI summaries, record bodies,
server bodies. A server that closes the connection is named as the connection closing, not as a network or DNS problem.

**Running IMC and the `TI Collection Connector` on the same collections double-ingests:** an IMC incident and the
case-shaped record behind one of its matches are two cases. Pick one per collection. Playbooks triggered by the
incidents connector can match its rule generator (`Group-IB TI imc/incidents: <rule>`) with a startswith on
`Group-IB TI imc/incidents`.

## Migration from 4.0 (BREAKING)

The content hub ships this integration as 4.0 with four actions that 5.0 removes. No alias is shipped
for the old names (no customer playbook is known to reference them - confirm with the content-hub
owners before publishing; deprecated wrappers for one release can be built on request).

| 4.0 action | 5.0 replacement | What changes in a playbook |
|---|---|---|
| `Get-Graph-Info` | `Get WHOIS` | Same entities, still no parameters. Result JSON: `entities[].whois` (trimmed WHOIS fields) replaces the raw `ip_results` / `domain_results` bodies; registrant PII, the RIR contact objects and the raw WHOIS text are gone. Writes `GIB_TI_whois_*` onto the entity. An unknown domain is `found: false`, no longer a failed run. **Script result** `is_success` (was `GIB_Graph`) and it now means *at least one entity found* - re-point any playbook condition on `GIB_Graph`. |
| `Get-TI-Search-Info` | `Search TI` (parameters empty) | **Script result** `is_success` (was `GIB_Search`) and it now means *at least one record found* - 4.0 ended `True` on any completed run, so a playbook branching on `GIB_Search` must be re-pointed and re-read. Result JSON: `entities[].collections[]` (`collection`, `pulled`, `records`, `search_count`, `via`, `status`, and `entities[].reports[]`) and `entities[].records{collection: [...]}` replace the `<collection_slug>: [records]` map. **`/search` is not asked by default**: the action asks a fixed list of collections per entity type (see "Search TI: direct collection search"); turn `Also ask global search` on, or name collections in `Collections`, to reach the others. Only records carrying the value as a whole token are kept; `compromised/*` and the tokenising feeds outside the default list need to be named in `Collections`. `Enable mapping parser` is gone - the raw record is the contract (masked only with `Mask sensitive data` on). `Max records` (default 10) bounds each collection; 4.0 pulled up to 3,000 per collection. **Inputs:** 4.0 typed the value itself and accepted e-mail addresses and card numbers; 5.0 takes IP, domain, URL and file-hash entities only - e-mail values go to `Search Compromised Email`, card numbers have no action (poll `compromised/bank_card_group` with the `TI Collection Connector`). A URL is searched as entered, and by its host on `attacks/phishing_group`, whose records match the host only (4.0 searched the host alone). |
| `Get-TI-Search-Info-By-Collection` | `Search TI` with `Collections` = the collection (and `Search tag` if used) | `Collection` (dropdown) → `Collections` (free text, validated against the cap table; the collection is asked directly, whatever `/search` would name). The result shape, script result and input changes are the ones above. |
| `Get-Collection-Info-Async` | `TI Collection Connector` | Create one connector instance per collection: it keeps a cursor (the action never saved one), bounds each run, masks every portion and creates cases. Nothing to migrate in a playbook - the action was a data pull, not a step. |

Also in 5.0, not breaking: `Search Compromised Email` gained per-feed query forms, the `Collections`
parameter, cheap-first order and the first-page-400 retry (see "Grants and odd values"), and its failure
handling changed with `Search TI`'s: a collection answering 404, a 5xx or dropping the connection after
`/search` answered is a note on the entity (pending when nothing matched) instead of a failed run, the
entity's time slice is checked before every collection pull, a filtered pull stops after 20 pages of token matches without a whole-token hit (the collection is noted *not fully searched*, the entity pending when nothing matched - the bound that holds when the platform sets no deadline), a `/search` hit list without one usable hit
ends FAILED (it used to be `found: false`), and a `/search` HTTP 400 leaves the entity pending with a
fixed message instead of ending the run (see "Failure behaviour"; `Search TI`: a note, the entity not pending); both connectors
mask each portion as it arrives (only with `Mask sensitive data` on) and require `Max records per run >= 1`; `TI Collection Connector` caps
`osi/public_leak` runs at 30 records (10). `Search CVE` is unchanged. `Ping`'s `supported_collections` and
`mapped_but_not_granted` are now computed against the routes 5.0 actually calls (the per-feed cap table incl.
`ioc/primary`, `utils/graph`, `scoring/ip`, `scoring/domain`) instead of the retired mapping parser's table, which
lacked `ioc/primary` and still named the legacy `ioc/common`; the message counts "routes". `Enrich IoC` and `Get Risk Score`
share the entity-value normalisation added to `detect`, so they behave differently from 4.0 on
edge inputs: a CIDR range on an Address entity is skipped (never sent); an IPv6 address is sent in its canonical
form and an IPv4-mapped one (`::ffff:a.b.c.d`) as the IPv4 address; a domain is lower-cased, loses a trailing
dot and is sent as `xn--`; a name the IDNA codec cannot round-trip lands in `summary.skipped` instead of being
looked up or scored as another domain.
The version is carried by `pyproject.toml` and `release_notes.yaml` (`definition.yaml` has no version
key - the content-hub packager reads it from the release notes; confirm with the content-hub owners).

## Upgrading from a pre-release build

This applies only to a platform that had a pre-release build of 5.0 installed. An upgrade from 4.0 is not affected:
4.0 had no mapping for `darkweb/forums`.

Importing the package does not replace the mapping rules a platform already holds. The pre-release mapped
`darkweb/forums` from the feed's `url` and `domain` fields, so after the import new forum cases still get a partial
address as the URL entity and the base address as the domain entity.

- Do a fresh install where that is possible.
- Otherwise, after upgrading, change the two `darkweb/forums` mapping rules: the URL entity (DestinationURL) reads
  `post_url`, and the domain entity (DestinationDomain) reads `forum_host`.

Eight parameters were renamed after the pre-release, because the content hub takes only letters, digits, hyphens and
spaces in a parameter name. A value set under the old name is not carried over: set it again under the new name.

| Where | Pre-release name | Name now |
|---|---|---|
| Attach Report PDF | `Max PDF size (MB)` | `Max PDF Size MB` |
| TI IMC Incidents Connector | `First run window (days)` | `First Run Window Days` |
| TI Collection Connector | `Credential source (compromised/account_group only)` | `Account Credential Source` |
| TI Collection Connector | `Probable corporate access only (compromised/account_group only)` | `Account Probable Corporate Access Only` |
| TI Collection Connector | `Only with password (compromised/breacheddb only)` | `Breached DB Only With Password` |
| TI Collection Connector | `SPD type (compromised/spd only)` | `SPD Type` |
| TI Collection Connector | `Only with exploit (osi/vulnerability only)` | `Vulnerability Only With Exploit` |
| TI Collection Connector | `Minimum CVSS (osi/vulnerability only)` | `Vulnerability Minimum CVSS` |

## Failure behaviour (`core/errors.py`)

**How a connector run that fails ends.** It writes one ERROR row to the connector's log, `<failure class>: <what to
fix>` - for example *CredentialsError: Group-IB API rejected the credentials (HTTP 403). Check API login, API key and
the account's IP allow-list.* - and returns no alert; the stored position does not move, so the next run reads the
same records (one exception: an IMC sync token the API rejected is dropped, and the next run starts from the first-run
window). The row carries texts the integration or its client library worded and the operator's own parameter values: a
failure it does not classify is named by its class and the place it was raised, never by its own text. A **Test** run shows the same failure in the Test dialog and never
stores a position, so the records it shows are read again by the next scheduled run. "Run fails" in the Connectors
column below means this.

| What the API does | Actions | Connectors |
|---|---|---|
| **401 / 403** | FAILED: *"Group-IB API rejected the credentials (HTTP 401). Check API login, API key and the account's IP allow-list."* The result carries the message, not a traceback. `Search TI`: the run first reads `user/granted_collections` - a 401 or 403 there is FAILED with this message plus *"Or a temporary account-wide block after many requests - wait a few minutes and run the action again."*; after it, a 403 on one collection is a note and the other collections go on - *not granted* (does not prevent "not found") when the granted list does not name the collection, otherwise unanswered (the entity pending when nothing was found); a 401 on any request, or a 403 on `/search` (option on), is the credentials. `Get WHOIS` adds *"Or utils/graph (the WHOIS route) is not granted to this account - Ping's result lists the granted entries"* (`utils/graph` is an entry of `user/granted_collections`). On a 403 the three lookup actions add *"Or the collection this action reads is not granted to this account - Ping lists the granted collections"*: `ioc/primary` and `osi/vulnerability` are licensed separately and a per-route 403 looks the same as a bad key. `Get Risk Score`: a 403 on **every** scoring request is FAILED naming key, grant and API URL as the possible causes (nothing written); a 403 on one route after another answered 200 is tolerated (`score_source: unavailable`, see "Scoring grants"). `Search Compromised Email`: a 403 on one compromised collection after `/search` succeeded is a note (see "Grants and odd values"). | Run **fails** with the same message — on the first call and mid-run alike, because it would repeat every cycle. Nothing saved. |
| **429 / 5xx** (after ciaops's 6 retries, backoff 1→32 s), connection or TLS failure | FAILED: *"Group-IB API unavailable (HTTP 503)…"*, *"TLS handshake … failed (certificate problem)"* (every other TLS failure: a certificate that does not verify, a TLS version mismatch, a proxy answering plain HTTP on 443), *"The Group-IB API, or a proxy on the way, closed the TLS connection (EOF) …"* (a TLS EOF: no certificate advice; if every run fails so, a TLS-inspecting proxy is the usual cause), *"The connection to the Group-IB API was closed during the request …"* (a server close), *"Could not connect …"* (the verdicts obtained so far are written first). **Exceptions in the two search actions**, on one collection after `/search` answered: a 5xx or a dropped connection is that collection's note (*did not answer … not searched - re-run*) and the entity is pending when nothing matched; a **first-page 400** is retried once, then a per-collection note; a later-page 400 keeps the pages read and is not retried. A 429, a timeout and a TLS failure stay run-level everywhere. | If portions were already received they become alerts, the cursor of the last complete portion is saved and the class is logged; if **nothing** was received the run fails. The next run resumes behind the saved cursor. **Time budget:** the two TI connectors start no retry once 60 % of `PythonProcessTimeout` is spent (a `Retry-After` wait counted), so a slow page ends the run with what it read and the cursor saved; an attempt already started is cut at that point too (before, it could run up to 120 s more). `Search TI` and `Search Compromised Email` hold each entity's requests to its slice; the other actions set no budget and keep the library's retries (up to 7 × 120 s plus backoff for one hung request). |
| **404** | A lookup route answering 404 (`ioc/primary`, `osi/vulnerability`, `/search`) ends FAILED naming the API URL. `Get WHOIS`: an unknown **domain** is `found: false` once some request in the run answered - if the first answer is a 404, one probe of `user/granted_collections` decides (its 404 → FAILED, API URL; a list without `utils/graph` → FAILED naming the grant). An **IP** never answers 404 (unknown = 200 with empty values), so an IP 404 is FAILED naming the API URL and the `utils/graph` grant (no probe is made), the earlier entities written. `Search TI` / `Search Compromised Email`: a collection answering 404 after `/search` answered (`Search TI`: after the grant read, whose own 404 is FAILED naming the API URL) is a note (*not available at this API*) and, in `Search TI`, does not prevent "not found". `Get Risk Score`: 404 on every scoring request is FAILED (API URL); on one route after another answered, `unavailable`. `Get Report` / `Attach Report PDF`: an unknown id (the record read answers 404) is `found: false` on a COMPLETED run once one `user/granted_collections` probe proved the API URL and the collection's grant (its 404 → FAILED, API URL; a list without the collection → FAILED naming the grant); `Attach Report PDF` reads the record first, so a 404 on `common/threat/<id>/pdf` after a found record is *no PDF for this report* (`found: true`, `attached: false`, COMPLETED), and an analyst report whose record exists but whose file pointer answers 404 is FAILED (a dangling pointer). | n/a |
| **400** | Per entity where the value is the likely cause, with a fixed text and never the server's body (live, the 400 envelopes echo part of the query): `/search` → that entity pending in `Search Compromised Email` (*Group-IB /search rejected the query (HTTP 400)…*), a note on the entity in `Search TI` (option on); one collection's pull in `Search TI` / `Search Compromised Email` → that collection's note (a first-page 400 retried once); `Get WHOIS` → that entity pending (*utils/graph answered HTTP 400: the WHOIS route could not parse the value*), the others go on, a 400 on every entity ends FAILED with the same wording. `Enrich IoC` / `Search CVE`: a 400 on the lookup still ends the run. `Get Risk Score`: the batch's entities pending, other batches keep their scores. | Run fails with the classified message (a 400 on a feed is a wrong query or a stale key, not transient). |
| **IMC routes**  | `Get IMC Incident` / `List IMC Incident Matches` / `Resolve IMC Matches`: 401 → the credentials; 403 on an IMC route → the credentials **or IMC not enabled** (both named); 404 on an incident → *no such incident* after the nothing-matching probe; 429, timeout, TLS → FAILED with the records so far kept (`Resolve`); a 5xx or a dropped connection on one collection's walk or one lookup → that collection's / lookup's note; a server close → *the connection … closed during the request*. | `TI IMC Incidents Connector`: 401/403 fail the run; a 404 on the feed names IMC and the API URL; a rejected token on the first page → checkpoint dropped and one in-run re-sync; on a later page → the pages read are kept with their token, an ERROR is logged and the run ends green (a server fault: the integration's own token is never malformed; the next run's page-1 re-sync recovers); 429/5xx mid-walk → the pages read become alerts and their token is saved; a renamed key or a non-empty page with an empty token on the **first** page → FAILED, the token unchanged; on a later page the pages already read are kept with their token, the run logs an ERROR and the next run fails on what is then its first page. A non-empty page whose `nextSyncToken` is the token that was sent (the cursor did not advance) → FAILED, nothing written, so the same page is never silently re-delivered run after run. |
| **Body that is not JSON** | FAILED: *"…answered with a body that is not JSON"* | Treated as mid-run failure (above). |
| **Valid JSON of the wrong shape** (`items` renamed, a list instead of an object, scalars in `items`, a non-empty page without `seqUpdate`) | FAILED: *"ioc/primary/updated answered dict{count, seqUpdate} instead of an object with an 'items' list"* — types and key names only, never values. `Get Risk Score`: a scoring answer echoing **none** of the values it was sent is FAILED the same way (the API echoes every value); a single entry without an integer `riskScore` is `unavailable` for that entity, named in the output message, and the run completes. | Mid-run failure (above). A missing `items` key no longer looks like an empty feed. |
| **A response over the `osi/public_leak` 32 MiB cap** | `Search TI` / `Search Compromised Email`: that collection's note (*answered more than the 32 MiB safety cap … not searched*), the entity pending when nothing matched; `Resolve IMC Matches`: that pointer `failed` with the cap named, the run goes on. | Retried with fewer records (10 → 3 → 1); a single record over the cap → a placeholder alert and the feed moves on; position unreadable → the run fails, nothing skipped. A read still arriving at the time budget ends the run with what was read, the cursor saved. |
| **New or missing top-level keys** on a record | — | Run proceeds; one WARNING per run: *"Schema drift on compromised/account_group: new keys […], missing keys […]"* — the early warning that the API changed. Expected key sets are per collection (and per IoC type), so a documented record never warns. |
| `/search` answering `null` | Documented no-hit answer: nothing named, COMPLETED (`Search TI` asks `/search` only with `Also ask global search` on). A non-empty hit list without one string `apiPath` is a wrong shape (FAILED, named by type and keys); a `/search` HTTP 400 is a fixed message carrying no server text - the entity pending in `Search Compromised Email`, a note in `Search TI`. | n/a |

Every entry point is exercised against each of these in `tests/test_resilience/test_error_matrix.py`.

## Build and import

See `tests/README.md` ("Build and import").

`pyproject.toml` is the build source for the integration's dependencies (`ciaops==3.4.0`, `validators`), and `uv.lock`
pins the whole runtime set. `uv.lock` is generated with the integration placed inside a content-hub
checkout: the helper-wheel paths in `[tool.uv.sources]` are relative to
`content/response_integrations/third_party/partner/<integration>`, so `uv lock` only resolves from there.

The content hub's build tool caps every action, connector and release-note description at 2,050 characters and takes
numeric versions only (`tests/test_core/test_build_limits.py`). The descriptions in `actions/*.yaml` and the notes in
`release_notes.yaml` are therefore the short form; the full behaviour of each action is in "Action reference - full
behaviour" below.

## Search TI: direct collection search

**Why it changed.** Before, `Search TI` asked `/search` first and pulled only the collections it named. `/search` is cut
by the server at about 50 s and then answers `null` or a partial list, and
it names collections whose records cannot be found. An entity therefore often ended "pending" or with one collection.
The action now asks the collections that can hold an indicator of that type directly (typically under a second each).

**What is asked.** The lists are in the action table above. `Collections` replaces the list for the run. Only collections
in the per-feed cap table are ever requested - a name that appears only in `user/granted_collections` or in a `/search`
answer is not.

**`Also ask global search` (default off).** On: after the list, `/search` is asked too, and a collection it names outside
the list is pulled - except `compromised/*` and the tokenising feeds (`malware/signature`, `malware/config`,
`malware/yara`, `malware/malware`, `attacks/phishing_kit`), which are reported with their `search_count` and pulled only
when named in `Collections`. It is started only with at least 55 s left in the entity's share of the time budget.
A late answer, an HTTP 400, a 5xx or a dropped connection on `/search` is a note - never a pending entity.

**What the defaults no longer cover.** Before, a `/search` hit in `osi/public_leak`, `osi/vulnerability`,
`osi/git_repository`, `darkweb/forums`, `apt/threat_actor`, `hi/threat_actor` or `hi/analytic` was pulled. These are
not on the default lists: name them in `Collections`, or turn `Also ask global search` on. A value that was found only
through one of them now ends `is_success` false on defaults.

**Verdict.** *Found* = at least one collection kept a record. *Not found* = every collection on the list answered, or was
*settled*: HTTP 404, or HTTP 403 while the granted list (read once at the start of the run) does not name it. A collection
that failed otherwise (403 although granted, 400, 5xx, a dropped connection, the page cap) with nothing found anywhere
leaves the entity in `summary.pending`. The time budget is not a failure: see "Time budget". `attacks/ddos` is silent
unless it kept a record; when its request fails (403, 404, 5xx, a timeout, a dropped connection) its row in the result
reads `status: "not searched"` with one note naming the class - it is not named in the insight, never leaves an entity
pending and never fails the run. It is always the last collection asked, with `Collections` set too. The one exception
is `attacks/ddos` as the only collection on the list (`Collections` = `attacks/ddos`): a failed request then leaves the
entity in `summary.pending`, and when that is every looked-up entity the run ends **FAILED** with *Search TI:
attacks/ddos - the only collection on the list - could not be searched (<class>): run the action again.* (a 403 or 404:
the "No collection available" message below). When it answers without a record the insight reads *not found in
attacks/ddos (searched within your hunting rules)*. "Could not be searched" includes the entity's time budget ending
inside its paging (*time budget*) and its page cap (*page cap*): with other collections on the list those are a
`not searched` row and a note, like any other failure of it. When it answered without a record and every other
collection on the list answered 403 or 404, the entity is done with the same *not found in attacks/ddos* insight (the
refused collections keep their status in the result); when it could not be searched and every other collection answered
403 or 404, the run ends **FAILED** with *Search TI: nothing on the list could be searched - attacks/ddos could not be
searched (<class>) and every other collection answered HTTP 403 or 404: run the action again; if it repeats, check the
account's licence and the API URL.*

**No collection available.** An entity for which nothing was found and no collection answered - every one on its list
answered HTTP 403 or 404 - is never "not found": it stays in `summary.pending`. When that is every looked-up entity of
the run, the run ends **FAILED** with *Search TI: no collection on the list is available to this account (every one
answered HTTP 403 or 404): check the account's licence and the API URL, or name collections this account is granted in
Collections - Ping lists them. Or a temporary account-wide block
after many requests - wait a few minutes and run the action again.* A granted list that names no collection (an empty list) is treated as unreadable: a 403
is then a failure of that collection, not "not granted".

**Insight** (`Create insight`, default on; one per looked-up entity, at most 2,000 characters, never a record body):

- `hi/threat`, `apt/threat`: `"<title>" - Report ID <id> (actor: <name>, Report ID <actor id> in <actor collection>)`, up
  to 3 reports per collection, then "and K more" (all of them are in `reports[]`); the actor's own id only when there is
  room. Followed by *Open a report with Get Report (Report collection + Report ID).*
- `suspicious_ip/*`: *listed as a scanner / a Tor node / an open proxy / a SOCKS proxy / a VPN exit*, with `dateLastSeen`
  (the day); the scanner feed also shows up to 3 `categories[]`.
- `ioc/primary`: one line without ids - the number of records (for an IP the server's `count`; otherwise the records that
  carry the value whole, `N+` when pages remain), `malwareList[].name`, `source`, `threatList[].name`,
  `threatActorList[].name`, `tags[]` (up to 5 values each), first and last seen day, the highest risk score and, for an
  IP, the number of distinct URLs on it. The numbers cover every matching record read, not only the `Max records` kept.
- Every other collection: the number of records, up to 5 record ids (a safe portal link appended when the record has one
  - https on the portal or API host only), then "and K more", and these fields: `malware/cnc` - `malwareList[].name`,
  `dateLastSeen`; `attacks/ddos` - `dateBegin`, `protocol`; `attacks/deface` - `date`; `attacks/phishing_group` -
  `brand`, `date.detected` (and *by host <host>* for a URL); `malware/config` - `malware.name`; `attacks/phishing_kit` -
  `dateFirstSeen`; `hi/open_threats` - count and ids only. A field that is missing or of another type is left out.
- Order: reports, `suspicious_ip/*`, `ioc/primary`, the rest.
- Not found: *not found in N collections searched: <their names>* (N = the collections that answered, listed by name;
  `attacks/ddos` is not counted and not listed).
- Collections not searched are named with the reason - the time budget (*list them in Collections to search them*), an
  HTTP status, a dropped connection, the page cap - never as a negative. A collection that answered 403 or 404 is not
  named in the insight; it is in the result with its `status`.
- With `Also ask global search` on: the collections `/search` named that were pulled without a match, or not pulled by
  policy - the latter only when the account is granted them; when the granted list could not be read they are left out
  and the insight says so - and *Group-IB /search did not finish (~50 s limit): other collections may also mention it*
  after an incomplete `/search`. The `/search` token count is never shown as records.
- Every text from the API is shown without control, bidirectional and zero-width characters, without `< > & "` and
  backticks, and cut at 120 characters. No URL and no free-text field is shown. `Mask sensitive data` does not change
  the insight (it governs the records in the result).

Search TI still writes no entity property. The record ids feed `Get TI Record by ID`; the report ids feed `Get Report`
and `Attach Report PDF`.

**Known limits: Search TI.**
- `attacks/phishing_group` cannot be searched by IP (it returns nothing for an address present on its
  records), so it is not on the IP list.
- A domain that `ioc/primary` holds only as the host of a URL is not found by searching the domain; searching the URL
  finds it. For a domain, the server's own `count` includes subdomain records, so the insight shows the action's count.
- `hi/open_threats` is paged at 50 records (its records are large).
- Report and actor ids were checked against `Get Report`'s routes for IP, domain and URL indicators;
  file-hash and IPv6 indicators inside reports were not checked.
- Each run makes one extra request (`user/granted_collections`), and an entity costs one request per collection on its
  list (12 for an IP) plus one more per collection with a hit, at the client's pacing.
- Up to 60% of the action
  timeout is spent on lookups, shared equally between the entities; on defaults about 30 IP entities are searched in full in a
  900 s run (540 s). With more entities each share is shorter than the list: the entity is finished with the collections
  reached and the rest are named as not searched (time budget); it stays pending only when no collection answered.

## Client library ciaops 3.4.0

This release moves the client library from ciaops 3.2.1 to ciaops 3.4.0 and uses what the library now carries in place of the
integration's own code where the two do the same thing. No action, parameter or result key is added or removed.

**What the library does now.**

| Area | Before | Now |
|---|---|---|
| Retries | the integration mounted its own retry object | the library's retry policy: 6 retries on 429/500/502/503/504 and failed reads, a `Retry-After` wait honoured up to 300 s, a response body that breaks off requested again up to three times (once on `osi/public_leak`) |
| Time budget | no further retry and no capped read past the budget; an attempt already started could run up to 120 s more | every request gets what is left of the budget as its total time (a TI IoC Connector or TI Collection Connector run: 60 % of `PythonProcessTimeout`; `Search TI`, `Search Compromised Email`: the entity's slice), the attempt in progress included |
| Failure class | read from the exception text | read from the exception's own fields (kind, status), the text only as a fallback; the server's text never reaches a message, a result or a log |
| First-run cursor | `sequence_list`; an answer of `0`, `1` or nothing stopped the run | `sequence_list` asked up to three times; then, where the library knows the collection's cursor unit, the cursor of midnight UTC of `Start date` minus three hours, confirmed by one record read back |
| Action pulls (`Search TI`, `Search Compromised Email`, `Search CVE`, `Enrich IoC`) | each next page from the previous page's cursor | the library's paging for the collection, and the library's page limit |
| IMC pacing | the action waited before each request | the library waits on the action's limiter (`Resolve IMC Matches`: 1.5 s; the other IMC code: 1 s) |

**First connector run without a dated cursor.** The run starts from the computed cursor on `ioc/primary`,
`compromised/bank_card_group`, `compromised/masked_card`, `compromised/access`,
`compromised/spd`, `compromised/discord`, `darkweb/forums`, `osi/public_leak` and `osi/git_repository`, and logs
*sequence_list answered no dated cursor for <collection> at <date>; the start cursor was computed for that day by the
client library*. The read-back is one or two `limit=1` requests without the connector's filters; its record is not
turned into an alert. The run is still refused (*refusing to start a full backfill*) on `compromised/account_group`,
`compromised/messenger` and `osi/vulnerability` (the library has no cursor unit for them), on `compromised/breacheddb`
(its records carry no `seqUpdate`, so nothing confirms a computed cursor), when the read-back does not confirm the
computed cursor, and when `sequence_list` answers something that is not a number. A run never starts at `0` or `1`.
A `Start date` more than one day ahead of today (UTC) is refused before any request (*Start date <date> is in the future (today is <date>
UTC)*). When the feed refuses the read-back with HTTP 403, the message names the collection's grant, not the
credentials.

**A cursor that stops advancing.** When a page of an action pull carries records and a cursor that cannot move the next
request past it, the library ends the paging. The integration never reads that as the end of the answer:

- `Search TI`, `Search Compromised Email`: the collection's note is *stopped paging (the feed's cursor did not advance)*;
  records already read are kept as partial, and an entity with nothing found stays pending. Before, such a pull went
  on to the page cap.
- `Enrich IoC`, `Search CVE`: the run ends FAILED with *<collection>: the feed's cursor did not advance, so the paging
  stopped before the end of the answer*.
- The connectors keep their own guard (a visible failure, nothing persisted).
- A page shorter than the page size sent, whose own `count` is not above its rows, is the whole answer whatever its
  cursor says: the pull ends normally (`ioc/primary` searched by a file hash answers its record with cursor `0`).
  On the collections the library pages tie-safe - `compromised/spd`, `darkweb/forums`, `malware/cnc`, `malware/signature`, `osi/public_leak`,
  `suspicious_ip/open_proxy`, `suspicious_ip/scanner`, `suspicious_ip/socks_proxy`, `suspicious_ip/tor_node` and `suspicious_ip/vpn` -
  only the first page is judged this way: a later page there has the records already delivered removed, so its
  length says nothing, and a cursor that cannot move on it reads *stopped paging*.

**An answer without a body.** `/search` (`Search Compromised Email`, `Search TI` with `Also ask global search`) and
the record read of `Get Report` / `Attach Report PDF` answering HTTP 204, or 200 without a body, is a failed run, as
before, - the library alone would read it as "no hits" / "no such record". Only the documented `null` of `/search`
is "no hits".

**Page sizes on action pulls.** The library holds a page to its own limit for the collection:
`suspicious_ip/tor_node`, `suspicious_ip/vpn` and `attacks/deface` are read 100 records a page (500 before). On
`malware/cnc` and the `suspicious_ip/*` collections the library pages tie-safe: after a full page the next request
starts just below the last position and the records already delivered are dropped; a full page that is one group of
records sharing a position is read again larger before it is used. If that second read fails, the collection is
*not searched* (403) or the pull is retried (400) - it is never reported as not found.

**Legacy collection names.** The alias table is the library's: besides `ioc/common`, `ioc/common_v3`,
`compromised/breached`, `apt/threat_v3` and `hi/threat_v3`, the names `malware/phishing_kit`, `malware/malware_config`
and `osi/git_leak` are read as `attacks/phishing_kit`, `malware/config` and `osi/git_repository` - in `Collections`, in
the granted-collections list, and in what `/search` names when `Also ask global search` is on. No request is ever sent
to an alias.

**What stays the integration's own** (the library has no equivalent, or its version does something else):

- the response size caps (`osi/public_leak` 32 MiB, `utils/graph` 8 MiB, `osi/vulnerability` 32 MiB in the connector)
  and the placeholder for a record over the cap - the library reads every body whole;
- the connectors' paging (`core/feed.FeedWalk`): records sharing a cursor are not delivered twice across runs, and a
  record over the cap does not block the feed; stored positions and alert ids are unchanged;
- masking (`Mask sensitive data`), scoring, the lookups of `Get TI Record by ID`, the response shape checks, the rule
  that `apply_hunting_rules=0` is never sent, and the log filter that removes searched values from library log lines;
- Ping's own read of the granted-collections list (an entry that is not an object does not fail Ping).

**Known limits: retries and time budgets.**
- Actions that set no time budget (`Enrich IoC`, `Search CVE`, `Get WHOIS`, the report and IMC actions) keep the
  library's retries, and a response body that breaks off is requested again up to three times there as well (once on
  `osi/public_leak`).
- A request that an action still sends after its budget is spent (the first entity's lookup, the grant read) gets
  120 s in all, repeats included.
- The computed first-run cursor and the page sizes above were checked against the library's tables and the test
  suite, not yet on a tenant.

## Suggested IoC playbook

For cases with IP, domain, URL and file-hash entities (the TI IoC Connector's cases, or any alert with IoCs):

1. `Enrich IoC`, then `Get Risk Score`, then `Get WHOIS` - each with `Create insight` **off**, so the case gets one
   card per IoC instead of three.
2. `Summarize IoC` - one insight per IoC with the verdict, the scores and thresholds, the threat context, the WHOIS
   essentials and which action has not run.
3. Branch on the entity's `GIB_TI_ioc_is_suspicious` (or `GIB_TI_ioc_score` / `GIB_TI_score_score` against your own
   threshold): block, add to a data table, or close.

Keep every condition in the playbook: the actions report every looked-up entity and never decide for you. `Search TI`
belongs to the investigation flow, not to this chain.

## Action reference - full behaviour

The content hub's build tool caps an action description at 2,050 characters. The descriptions in `actions/*.yaml`
are the short form an analyst reads in the action picker; the complete text of each, as it stood before the cap
was applied, is kept here so that no rule is lost.

### Attach Report PDF

The PDF of a Group-IB TI threat report (apt/threat, hi/threat - GET common/threat/<id>/pdf) or analyst report (hi/analytic - its file.name downloaded from hi/analytic/<id>/file/<hash>), attached to the case as <id>.pdf and titled with the report's title. The record is read by id first, for every collection: it proves the id exists in the named collection (an id of another feed is "no such report", never a PDF attributed to the wrong collection) and makes a 404 on the PDF route its own outcome - a report without a PDF (found: true, attached: false, note "no PDF for this report (HTTP 404)", COMPLETED, result false; Get Report still returns the record). Actor profiles and malware family reports have no PDF. The body must start with %PDF- (the live Content-Type is application/pdf on one route and application/octet-stream on the other, so the magic decides - anything else, an error page included, is "not a PDF": FAILED, nothing attached, the body never repeated), must not exceed Max PDF Size MB (FAILED naming the size and the cap, nothing attached); the file is added to the case with the platform's case-attachment call, so it appears on the case as a file an analyst can open (not inside the action's result JSON); the platform takes 5 MB at most there. A platform that does not accept the file ends the run FAILED naming the HTTP status or the size limit, nothing attached. A TLS or connection drop during the download is retried once; when the second failure's error text shows the connection closed (an EOF, a broken connection) it is named as the connection closing, otherwise the classified transport message stands. A 403 on the PDF route after the record was readable names the PDF entitlement, not the credentials or the collection grant. An analyst report's PDF must hash to the record's file.hash (sha256 - the integrity check; a mismatch is FAILED, nothing attached). The result carries the collection, the id, found, attached, size_bytes, sha256 and the filename. An unknown id answers HTTP 404 and is found: false on a COMPLETED run - trusted only once one probe of user/granted_collections proved the API URL and the collection's grant (its own 404 or a list without the collection end the run FAILED naming the cause); an analyst report whose record exists but whose file pointer answers 404 (a dangling pointer) is FAILED naming it. 401/403 end the run FAILED with the credentials message (a 403 also names the collection's grant); 429, 5xx, timeouts and TLS failures end it FAILED; an analytic record without a string file.name, or whose file.name is not a path of plain segments (empty, or a "." / ".." segment), is a wrong shape, named by key names; an analytic record without a string file.hash is attached with the note "file.hash absent or not a string: integrity not verified". The PDF never reaches a log line, a message or the result JSON - only its size and sha256 do. Report ID must be one identifier (no quotes, slashes or spaces; not a dot segment); Max PDF Size MB is 1-50, read as 5 when above 5. A Report ID of "updated" (any letter case) is refused before any request: it is the feed's page route, not a report.

### Get Report

One Group-IB TI report by id - an APT or cybercrime threat report (apt/threat, hi/threat), an actor profile (apt/threat_actor, hi/threat_actor), a malware family report (malware/malware) or an analyst report (hi/analytic) - fetched with a single GET <collection>/<id>. The result carries the collection, the id, found, the title (title on reports, name on actors and malware families), the report dates (published, first/last seen, created, updated - whichever the record carries), the record's own portal link when it has one (live, these feeds carry none or an empty one, so it is usually null - no portal URL pattern is invented) and the record itself - as delivered, or masked (core/masking.py) when Mask sensitive data is on - with long lists bounded (report bodies are never string-capped: live they run past 65,536 characters); when the record would push the result past the platform's JSON size limit the record is omitted with a note and the summary kept. A case insight names the collection, the id, the title, the dates and the link - never the report body. An unknown id answers HTTP 404 and is found: false on a COMPLETED run (a wrong id is an answer, not a failure) - trusted only once one probe of user/granted_collections proved the API URL and the collection's grant: the probe's own 404 ends the run FAILED naming the API URL, a grant list without the collection ends it FAILED naming the grant (Ping's result lists the granted entries). 401/403 end the run FAILED with the credentials message (a 403 also names the collection's grant - the report feeds are licensed separately); 429, 5xx, timeouts and TLS failures end it FAILED; a body that is not an object with a string id is a wrong shape, named by type and key names, never values. Report ID must be one identifier (no quotes, slashes or spaces; up to 128 characters) and Report collection one of the six report feeds; either failing ends the run before any request. The report body never reaches a log line. A Report ID of "updated" (any letter case) is refused before any request: it is the feed's page route, not a report.

### Get TI Record by ID

One to ten Group-IB TI records by collection and id, for the Search TI flow: Search TI's insight names record ids, a playbook fetches the ones it needs here. Not part of the IoC chain (Summarize IoC does not read it). Collection is one of the feeds Search TI pulls, except the report feeds (use Get Report) and compromised/breacheddb (use Search Compromised Email); anything else fails before any request. Record IDs takes up to 10 ids separated by commas or line breaks (duplicates dropped; more than 10 fail before any request); an id that does not have its collection's form (an IP on suspicious_ip/*, 40 hex on osi/public_leak, digits on malware/signature and malware/yara, ...) is refused and named by its position, never by its value. Thirteen collections are read by id (GET <collection>/<id>: the opt-in and global feeds); thirteen come from the scoped feed view - compromised/account_group, compromised/bank_card_group, compromised/masked_card, compromised/access, compromised/spd, darkweb/forums, osi/git_repository (by id ignored the hunting scope; on *_group give the group id - an event id answers not found), osi/public_leak, compromised/discord, compromised/messenger, malware/signature, malware/yara and attacks/ddos from one page of the account's hunting-rule-scoped feed view (/updated?q=id:<id>; on attacks/ddos with apply_hunting_rules=1, because a plain q= is not scoped there), keeping only the record whose id equals the request - so a public leak comes as the feed delivers it (data cut at ~64 KiB, with data_note), never the full download, and no record outside the account's scope is returned. The by-id collections (the opt-in and global feeds, such as hi/open_threats or osi/vulnerability) are not scope-checked: their default view is global by design. An unknown id is found: false on a COMPLETED run (a 404 - trusted once one probe of user/granted_collections proved the API URL and the grant -, an empty answer, a suspicious_ip/* 400 saying the IP is not found, or no matching record in the feed view); attacks/phishing_group answers an unknown id with HTTP 500, which stays a per-id failure, never "not found". 401/403, 429, timeouts and TLS failures end the run FAILED with the records already found kept; a 5xx, a dropped connection, an answer over a byte cap or of the wrong shape is that id's note; when no ID got an answer and one of them met a server or connection error, the run ends FAILED ("not read" is never reported as "not found"). An unknown attacks/phishing_group id answers HTTP 500 only after the client's retries - about a minute per id, so ten such ids can pass a short action timeout. By-id answers are read whole: only osi/public_leak (32 MiB) and utils/graph (8 MiB) have a byte cap. Records follow Mask sensitive data (a public leak's dump and matches are never masked), long strings are cut with a marker, and the largest records are omitted with a note when the result would pass the platform's JSON size limit. With Create insight on, one case insight lists one line per id saying what the record is - on a case-shaped collection the record's title line (card numbers as BIN + last 4 whatever the switch) and its first date, on any other a fixed set of fields with network indicators defanged (see Create insight) - never its body. Record values never reach a log line.

### Get WHOIS

WHOIS for each IP (utils/graph/ip) and domain (utils/graph/domain) entity on the case, trimmed to the fields an analyst acts on: registrar, creation and update dates, expiry, name servers and status for a domain; ASN, country, network name, provider and range for an IP. The registry history is never read or returned. Registrant names, e-mails, phones and addresses and the raw WHOIS text are dropped. Kept as network context (an accepted residual): the RIR free-text fields descr and isp of the current summary, which on an end-user assignment to a natural person can carry that person's name or street address. Writes GIB_TI_whois_* properties (registrar, created, updated, expires, name_servers, asn, country, netname, provider, range, domain, found, too_large, checked_at) onto the entity, and with Create insight on one insight per IP or domain looked up; no score. An unknown domain (HTTP 404) or an IP whose WHOIS values are all empty is found: false; private addresses and internal host names are not looked up. WHOIS is per registered domain and the graph does not fold a host name onto it (a host it knows answers is_sld: false with an empty record and an sld hint; an unknown deeper host answers 404), so a Hostname entity is reduced to its registrable domain: the value is normalised (lower-case, no trailing dot, punycode - the graph answers 404 to a Unicode IDN; a name the IDNA codec cannot round-trip is skipped, never looked up as another domain), queried as entered, then the server's sld hint is followed once when it passes the same checks (normalised, a proper suffix of the host, not an internal name; a hint answering 404 hands back to the walk), or the leftmost label is stripped and the lookup repeated - at most three strips, never below two labels, never at or below the zone of an answer already seen (no Public Suffix List is consulted). whois_domain names the domain whose record was used (GIB_TI_whois_domain on the entity) and a note says so when it differs from the entity; a walk that ends on 404s is "no WHOIS record (HTTP 404)", one that ends on a host that is still not a registered domain is "no registrable domain found above <value>"; every further request is checked against the entity's time slice first. An IP never answers 404 (an unknown or invalid IP is a 200 with empty values), so a 404 on utils/graph/ip means the WHOIS route is missing at this API URL or utils/graph is not granted to the account, and ends the run FAILED naming both (Ping's result lists the granted entries). A domain's 404 is trusted only once a request in the run has answered: if the very first answer is a 404, one probe of user/granted_collections decides - its own 404 means the API URL is wrong, and a list without the utils/graph entry means the WHOIS route is not granted or not exposed; both end the run FAILED naming the cause, nothing written. For an IP, created/updated are null (an IP has no registration dates); a domain's dns is reduced to the {type, value} pairs of its A, AAAA, NS, MX and CNAME records (SOA and TXT records carry mailboxes inside their values and are dropped). A domain's labels are read whatever the registry prints - gTLD CreationDate / creation_date as well as DENIC Nserver / Changed, Nominet Registered on / Expiry date / Last updated and TCI nserver / paid-till / state - and a domain is found when any allow-listed value is present (a 200 always means a record exists; an unknown domain is a 404). A CIDR range on an Address entity is not an address: it is skipped, never sent. An answer without any WHOIS key, with every WHOIS key null, without the whois (domain) or whois_summary (IP) key, with a WHOIS key of another type, with an IP summary carrying none of the summary fields, whose parsed[] entries have another form than {field, value[]}, or whose every summary or parsed[] value is an object instead of text, is a wrong shape: the run ends FAILED and the entity's earlier GIB_TI_whois_* values stay (a WHOIS server that parsed nothing, parsed: [], is legitimate). Summary, provider and range values are written as text; nested objects are dropped. found reads the current record (summary, registrar, dates, name servers, the allow-listed parsed fields): an answer whose only content is history is found: false (a reserved-range IP answers that way). An answer over the 8 MiB utils/graph cap (a large registry allocation answers far more, mostly history, after about 30 s) is that entity's condition, never the run's: the part that arrived before the history is written (an IP's range and provider, a domain's whole current record), too_large is true, the note says so, and earlier GIB_TI_whois_* values that did not arrive are kept; another IP inside that range is not asked again in the run. An IP lookup after the first starts only with min(60 s, half the lookup budget) left. An HTTP 400 on one entity's value is that entity's note (utils/graph answered HTTP 400: the WHOIS route could not parse the value) and leaves it in summary.pending - the other entities go on, nothing is written for it, and the server's text is never repeated; a 400 on every entity ends the run FAILED with the same fixed wording. 401/403 end the run FAILED with the credentials message (a 403 also names the utils/graph grant - it is an entry of user/granted_collections); 429, 5xx, timeouts and TLS failures end it FAILED with the earlier entities written. An IPv6 Address is looked up in its canonical form (compressed, lower-case, scope id dropped) and an IPv4-mapped IPv6 address (::ffff:a.b.c.d) as the IPv4 address; the entity identifier is left as entered. Up to 60% of the action timeout is spent; the rest is listed in summary.pending.

### Resolve IMC Matches

The TI records behind the match pointers of one Group-IB IMC incident: GET imc/incidents/<id>, the match pointers of the selected collections (newest first, collections by match count, SORT_ORDER_DESC) until Max records pointers are collected, then one by-id lookup per pointer on the collection's TI route (osi/vulnerability, compromised/account_group, darkweb/forums, hi/threat, compromised/breached, ...) - every request of the action is paced 1.5 s apart, so 10 records take about 15-20 s and 50 about 75-100 s. Every resolved record arrives as delivered, or with Mask sensitive data on masked with its TI collection's own rules (passwords, raw stealer lines, forum posts, card data; a public leak's dump and matches are never masked); its long lists are bounded; nothing is written to entities. Each row is {collection, route, collection_item_id, status, record, note} with status resolved, gone (the route answered 404 after one grant probe: records age out while the incident lives on), failed (5xx or a dropped connection after the SDK's retries, a wrong shape, or a record whose id differs from the pointer - the join is only trusted when the ids match) or skipped (a pointer that cannot be requested, a collection the grant list does not name - seen on a 403 or a 404 - or the time budget). A 403 on a granted collection is gone when another record of it was read, failed when none was. The summary always carries requested, resolved, gone, failed, skipped, the cap and cap_reached, and so does the output message. compromised/breached (breachedDb matches) is slow and unreliable live, so it is read through a second client without retries, attempted only with at least 130 s of the time budget left and at most once per run unless breachedDb is named alone in Collections; its failure is one row's note and never fails the action (an incident whose only unresolved evidence is breached ends COMPLETED with result false). A collection whose walk answers no matches against a non-zero count is the evidence cutoff (noted; with nothing to resolve the action completes with result false, never "0 of 0"). 401, 429, timeouts and TLS failures end the run FAILED with the records resolved so far in the result. The result is size-guarded (records dropped newest-last with a note). Strings longer than 65,536 characters in the result are cut with an "[omitted N chars]" marker, except in report records (apt/threat, hi/threat, apt/threat_actor, hi/threat_actor, hi/analytic, malware/malware), which arrive whole; the result-size guard still applies.

### Search Compromised Email

Searches the tenant's compromised data in Group-IB TI for each e-mail address (User entity): /search (asked with email:<address> first and its collections pulled; then with the bare address, whose newly named messenger, git repository and discord collections are pulled - the plain form is not sent when Collections is set) names the collections with a hit, then each case-shaped one (compromised/*, darkweb/forums, osi/public_leak, osi/git_repository - or the Collections you list, pulled even when /search does not name them) is searched with the feed's own field form (email:/login:) and only the records that carry the address itself are kept. Hunting rules are applied server-side by default on these feeds and cannot be switched off, so the search can only find what the tenant already monitors. A search, not a pivot: records plus a score derived from the records' evaluation.severity (labelled derived). Records arrive as delivered unless Mask sensitive data is on (default off: plaintext passwords arrive in clear); osi/public_leak records always carry their raw leak body and matches, switch or not. Marks the entity suspicious at or above the threshold and adds an insight. /search stops at about 50 s and then answers null or a partial list: an answer at or after 45 s is incomplete - with nothing found the entity stays pending (re-run it), never "not found"; records found are written with a partial note; an incomplete run never overwrites an earlier found verdict; a run where only the plain /search was incomplete overwrites it unless the earlier verdict came from messenger, git repository or discord. A cold query on compromised/breacheddb takes 48-60 s per address and often fails (empty-body HTTP 400, dropped connection): up to three attempts, each started only with at least 65 s left in the entity's time budget; such an entity often ends pending - re-run it (a warm repeat answers in under a second). Set the action timeout to at least 900 s: worst case per cold address two /search calls (the email: form usually under 5 s, the plain form up to about 50 s) + 60 s + 2 x 60 s, about 235 s with a fast email: form (up to about 280 s when both forms reach the cut), so about 2 cold e-mail entities per 900 s run (60% of the timeout goes to lookups); the rest are listed in summary.pending. Failures: a collection answering 404, a 5xx or dropping the connection after /search answered is a note on the entity (the entity stays pending when nothing matched) instead of a failed run; the entity's time slice is checked before every collection pull and bounds every request's retries (a request it stops is that collection's time budget, never a failed run); a /search answer without one usable hit ends the run FAILED (an API change, not "not found"); a /search HTTP 400 leaves the entity pending with a fixed message; 401/403 on /search, 429, timeouts and TLS failures end the run FAILED with the verdicts so far written. A collection whose pages hold only token matches (no record carrying the value whole) is left after 20 pages: noted as not fully searched, the entity pending when nothing matched. Strings longer than 65,536 characters in the result are cut with an "[omitted N chars]" marker; the result-size guard still applies.

### Search TI

Where does Group-IB Threat Intelligence mention this value? For each IP, domain, URL and file-hash entity (credentials in a URL, user:secret@, are never sent) the action asks a fixed list of collections directly, one request per collection, in this order - IP: ioc/primary, malware/cnc, hi/threat, apt/threat, suspicious_ip/scanner, suspicious_ip/tor_node, suspicious_ip/open_proxy, suspicious_ip/socks_proxy, suspicious_ip/vpn, hi/open_threats, attacks/deface, attacks/ddos; domain: ioc/primary, malware/cnc, hi/threat, apt/threat, attacks/phishing_group, attacks/deface, hi/open_threats, attacks/ddos; URL: ioc/primary, malware/cnc, hi/threat, apt/threat, attacks/phishing_group (asked for the URL's host - its phishing[].url is not searchable), attacks/deface, hi/open_threats; file hash: ioc/primary, hi/threat, apt/threat, malware/config, hi/open_threats, attacks/phishing_kit. The value is the query - quoted ("<value>") on ioc/primary and for any value holding a colon (a URL, an IPv6), bare otherwise - and only the records that carry the value as a whole token (the host, for attacks/phishing_group) are kept, deduplicated, masked when Mask sensitive data is on, and bounded by Max records. Group-IB /search is not asked unless Also ask global search is on. Collections replaces the list: exactly the collections named there are asked - that is how osi/*, darkweb/forums, the compromised/* collections, malware/malware, malware/signature, malware/yara, the actor feeds and hi/analytic are searched. A pivot, not a verdict: nothing is written to the entity (use Enrich IoC, Get Risk Score, Search Compromised Email or Search CVE for that). The result lists every collection asked - a collection that answered without a record included (records 0) - with via (target, collections or search) and status, and reports[]: for every hi/threat and apt/threat record kept, the collection, the id, the title and the threat actor (id, name and its collection) - the values Get Report takes as Report collection and Report ID. Private addresses and internal host names are not searched. Known limits: attacks/phishing_group cannot be searched by IP (it is not on the IP list); a domain that ioc/primary holds only as the host of a URL is not found by searching the domain - search the URL. The run first reads user/granted_collections once: an HTTP 401 or 403 there fails the run (credentials, the IP allow-list or a temporary account-wide block), a 404 fails it (API URL); if the list cannot be read otherwise, the run goes on. A collection that answers 404, or 403 while the granted list does not name it, is recorded in the result (status) and does not prevent "not found". When nothing is found and every collection on the list answered 403 or 404, the entity is never reported as not found: it stays in summary.pending, and when that is every looked-up entity the run ends FAILED with "Search TI: no collection on the list is available to this account" - check the account licence and the API URL, or name collections the account is granted in Collections; it can also be a temporary account-wide block after many requests (wait a few minutes and run the action again). A granted list that names no collection (an empty list) is treated as unreadable: a 403 is then a failure of that collection, not "not granted". A collection that answers 403 although it is granted, a last first-page 400 (a first-page 400 is retried once; compromised/breacheddb, when listed in Collections: up to three attempts, each started only with 65 s left in the entity's time budget - a cold breach-DB query takes 48-60 s), a 5xx or a dropped connection is a note on the entity; with nothing found anywhere the entity stays in summary.pending. attacks/ddos is searched within your hunting rules and is always the last collection asked. On an entity's list it has a row in the result (records 0 when it holds none) and is named in the insight only when it holds a record. When it could not be searched (403, 404, 5xx, a timeout, a dropped connection, the time budget or the page cap) its row reads status "not searched" with one note; it is not named in the insight and does not leave the entity pending or fail the run - with two exceptions, in which nothing was searched for the entity: attacks/ddos is the only collection on the list (Collections = attacks/ddos), or it could not be searched while every other collection on the list answered 403 or 404. The entity then stays in summary.pending, and when that is every looked-up entity the run ends FAILED with "Search TI: attacks/ddos - the only collection on the list - could not be searched" or "Search TI: nothing on the list could be searched". When attacks/ddos answered without a record and is the only collection that was searched (alone on the list, or every other collection answered 403 or 404), the entity is finished and the insight reads "not found in attacks/ddos (searched within your hunting rules)". 401, 429, timeouts, TLS failures and wrong shapes end the run FAILED: the results of the entities finished before the failure are kept; the entity being searched when the run failed keeps nothing of what it had found and is listed in summary.pending (the exception is a failure of the optional /search: that entity keeps what its list found). Up to 60% of the action timeout is spent, each entity getting its share (it also bounds every request's retries). When an entity's share runs out part-way through its list, the entity is finished with what was searched and the collections not searched are named (list them in Collections to search them); it stays pending only when no collection answered. A collection whose pages hold only token matches (no record carrying the value whole) is left after 20 pages: noted as not fully searched, the entity pending when nothing matched (for attacks/ddos the rule above applies instead: a "not searched" row). Strings longer than 65,536 characters in the result are cut with an "[omitted N chars]" marker, except in report records (apt/threat, hi/threat, apt/threat_actor, hi/threat_actor, hi/analytic, malware/malware), which arrive whole; the result-size guard still applies.

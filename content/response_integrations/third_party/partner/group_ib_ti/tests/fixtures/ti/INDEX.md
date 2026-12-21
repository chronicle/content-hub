# Fixtures — synthetic Group-IB TI API responses for the test harness

**Nothing in this folder was captured from a live account.** Every file is written by
`tests/fixtures/generate.py` from documented response shapes with invented values, and
`tests/test_core/test_fixtures.py` fails if a file differs from the generator's output. To change a
fixture, change the builder and run `python3 tests/fixtures/generate.py`.

Shapes follow the Group-IB TI API as documented in the vendor's API reference. Live captures are
never copied here.

Value conventions: IPs from 198.51.100.0/24 (TEST-NET-2); hosts under `.example`, `.invalid` or
`.onion`; e-mails `user-N@example.invalid`; ids are SHA-256-derived hex of a label; cursors start
at `1700000000000000` (16-digit), `1700000000000000000` (19-digit: account_group, access,
bank_card_group) or `1700000000000` (13-digit: spd); dates in January 2026; malware/actor names
`SynthStealer`, `Synthetic Actor`, …; card numbers `4000…`/`5100…` test patterns.

| File | Endpoint it stands in for | What it shows |
|---|---|---|
| `granted_collections.json` | `GET user/granted_collections` | every mapped collection granted + extra grants (`scoring/*`, `imc/incidents`, legacy views) + the non-feed entry `utils/graph` (`__NO_LABEL__`, `__NO_ROUTE__`) that `Get WHOIS` checks after a first domain 404 |
| `sequence_list_all.json` | `GET sequence_list?date=` (unscoped) | dated cursors, but `ioc/primary` = 1 and `compromised/imei` = 0 — why the connectors use the scoped form |
| `sequence_list_<collection>.json` | `GET sequence_list?date=&collection=` | the scoped form returns a dated cursor (one per feed the connectors poll, plus `malware/cnc`) |
| `paging_sequence_list_bootstrap.json`, `paging_ioc_primary_portion_{1,2,3_final,4_empty_terminal}.json` | `GET ioc/primary/updated` | a 23-record drain: 10 + 10 + 3 records, `count` 23 → 13 → 3 → 0, cursors chained, empty terminal page echoes the cursor |
| `ioc_primary_network_page.json` | `GET ioc/primary/updated?q=type:network` | 5 network records, one element each: IPs scored 95/0/95/0, one **unscored** domain; key order `items, count, seqUpdate` |
| `ioc_primary_file_page.json` | `GET ioc/primary/updated?q=type:file` | 5 file records: `hash` object md5+sha1+sha256 (+ `other: []`), top-level `riskScore` 100 |
| `ioc_primary_q_quoted_value_lookup_hit.json` | `GET ioc/primary/updated?q="<domain>"` | two records naming the looked-up domain (`generate.LOOKUP_DOMAIN`) |
| `search_200_ip.json` | `GET search?q=<ip>` | bare array of hits incl. legacy slugs (`apt/threat_v3`, `compromised/breached`) ciaops rejects |
| `search_200_hash.json` | `GET search?q=<sha256>` | one hit, `apiPath: ioc/common` |
| `ioc_primary_lookup_ip_hit.json` | `GET ioc/primary/updated?q="<ip>"` | the quoted value lookup: one network record whose `ip[]` element is the value, scored 95 |
| `ioc_primary_lookup_url_hit.json` | `GET ioc/primary/updated?q="<url>"` | one network record whose `url[]` element is the value, scored 60 |
| `ioc_primary_lookup_hash_hit.json` | `GET ioc/primary/updated?q="<hash>"` | one file record (`hash.{md5,sha1,sha256}`, record-level `riskScore` 100) |
| `osi_vulnerability_lookup_page.json` | `GET osi/vulnerability/updated?q="CVE-…"` | one CVE record with `cvss`, `extCvss`, `mergedCvss`, `epss`, `hasExploit` and an `exploitList[].sourceData` body (masked by the integration only with `Mask sensitive data` on) |
| `osi_vulnerability_lookup_mixed_page.json` | same | a vendor bulletin (`id: EXAMPLE-SA-…`, CVSS 9.8, lists the CVE in `cveList`) **before** the CVE's own record (CVSS 8.1): the verdict must come from the latter |
| `search_200_email.json` | `GET search?q=<email>` | hits in `compromised/account_group`, the legacy slug `compromised/breached` and `apt/threat` (skipped by enrichment: not case-shaped) |
| `compromised_breacheddb_lookup_email_page.json` | `GET compromised/breacheddb/updated?q=<email>` | two records: one carries the address in `email[]`, the other only shares its domain (the feed matches by domain too; the enrichment drops it) |
| `search_200_no_hit.json` | `GET search?q=<unknown>` | the JSON literal `null` |
| `search_ti_target_pages.json` | `GET <collection>/updated?q=<value>` for the collections Search TI asks directly | not one response: `{"ip" \| "domain" \| "hash": {<collection>: page}}` - one page per target collection whose records carry `LOOKUP_IP`, `LOOKUP_DOMAIN` or the sha256 of `LOOKUP_HASHES`, with only the keys the action reads (field names from each feed's skill): three `ioc/primary` network records for one address (one per URL), four `hi/threat` reports and one `apt/threat` report with `threatActor` (`isAPT` false / true) and an empty `shortTitle`, the five `suspicious_ip/*` shapes (`categories[]` on the scanner), `attacks/ddos`, `attacks/deface`, `attacks/phishing_group` (`date.detected`, `brand`), `malware/config` (`malware.name`), `attacks/phishing_kit` |
| `graph_ip_200.json` | `GET utils/graph/ip` | the IP WHOIS answer with both snake_case and camelCase copies; `whois_summary.phone` (dropped by `Get WHOIS`); the record's own `created_at` / `updated_at` filled (never shown as WHOIS dates - an IP's `created` / `updated` are null); 2 history snapshots whose `data[]` are RIR objects (`type` inetnum / organisation / **person**) with `parsed[] = [{field, value[]}]` in RIR labels (`org-name`, `mnt-by`), `values`, `values_raw` and `md5` - the person object, the contact labels (address, phone, e-mail, nic-hdl, admin-c ...) and the raw maps are dropped by `Get WHOIS` |
| `graph_ip_200_camel_only.json` | same | camelCase copies only - `Get WHOIS` falls back to them |
| `graph_ip_200_unknown.json` | same, unknown or invalid IP | HTTP 200 with every WHOIS field present and empty - `found: false`; the record's own `created_at` / `updated_at` are filled on purpose (they must not make it found) |
| `graph_domain_200.json` | `GET utils/graph/domain` | snake_case only; two `whois[]` servers whose `parsed[] = [{field, value[]}]` use **PascalCase** labels (`CreationDate`, `NameServer`, `Registrant Email` - the registry) and **snake_case** labels (`creation_date`, `name_servers` - the registrar), registrant / admin / tech PII entries, the raw `response` text and a `values` map (all dropped by `Get WHOIS`); `whois_history[]` in the same shape with dates; the record's own `created_at` / `updated_at` differ from the registry dates on purpose; `dns` / `dns_list` with `A` (plus `ttl`), `NS` and `MX` entries and an `SOA` and a `TXT` entry whose **values** carry a responsible-party mailbox and a DMARC `rua=mailto:` address - `Get WHOIS` carries only the `{type, value}` pairs of the A/AAAA/NS/MX/CNAME records |
| `graph_domain_200_subdomain.json` | same, a host name below a registered domain (`www.example.com`) | HTTP 200 with `is_sld: false`, **empty** `whois[]` / `whois_history[]` and the undocumented `sld: "example.com"` hint (TI agent probe 2026-10-22) - `Get WHOIS` follows the hint to the registrable domain; an unknown deeper host is the 404 below instead |
| `graph_domain_404_no_data.json` | same, unknown domain | `{"code": 5, "message": "not found", "details": []}` |
| `report_apt_threat.json`, `report_hi_threat.json` | `GET apt/threat/<id>`, `GET hi/threat/<id>` | the bare report record (the 50 keys a by-id record carries, same as the `/updated` item): `title`, the five report dates, `evaluation`, `threatActor`, `malwareList`, `indicators`; no `portalLink`; `contacts`, `forumsAccounts`, `targetDomain`, `targetedCompany` and `targetedPartnersAndClients` populated with synthetic handles and `.example` victims (populated on live records; threat-intel content that reaches the result by design) |
| `report_apt_threat_actor.json`, `report_hi_threat_actor.json` | `GET {apt,hi}/threat_actor/<id>` | the 23-key actor profile: `name` (no `title`), `aliases`, `country`, `isAPT`, record stamps only |
| `report_malware_malware.json` | `GET malware/malware/<id>` | the 33-key malware family report: `name`, `portalLink` present **and empty** (as live) |
| `report_hi_analytic.json` | `GET hi/analytic/<id>` | the 13-key analyst report: `title`, `datePublished`, `type: pdf`, the `file` pointer `{name: "/<id>/file/<hash>", hash, mime, size: 0, portalLink, fileData, coverData}` whose `hash` is the sha256 of `report_pdf_bodies.json`'s `pdf` |
| `report_pdf_bodies.json` | `GET common/threat/<id>/pdf`, `GET hi/analytic/<id>/file/<hash>` | not a response: the two download bodies as text - `pdf` (starts `%PDF-1.4`, a few bytes, not a document) and `not_pdf` (an HTML sign-in page: the Content-Type lies live, the magic decides), plus the `sha256` of `pdf` and the analytic `file.name` |
| `scoring_ip_200.json`, `scoring_domain_200.json` | `POST scoring/{ip,domain}` | `{"items": {<value>: {"ip"\|"domain", "riskScore"}}}` |
| `updated_<collection>_page.json` | `GET <collection>/updated` | one page per case-shaped collection with that feed's documented irregularities: `darkweb/forums` `domain` is a base address with its scheme and `url` the rest, relative to it; `breacheddb` `id`/`email`/`password` arrays and no item `seqUpdate`; `darkweb/forums` snake_case and `evaluation: null`; `discord` 19-digit string ids and `items, count, settings, seqUpdate` order; `git_repository` `settings` first, two evaluation levels, `files[].revisions[].data`; `public_leak` `data` and `matches`; `bank_card_group` `owner: null` on some events |

## IMC — `imc/incidents` and the by-id resolution of its matches

Key names and types only. Incident and rule ids are UUIDs derived
from labels, the tokens 42-character base64url strings derived from labels. The personal data the API
found at incident level is **planted** (the rule author's e-mail, an e-mail in the `breachedDb` rule query and in
the AI summary title/description) so the masking tests prove the drop.

| File | Endpoint it stands in for | What it shows |
|---|---|---|
| `imc_incidents_page.json` | `GET imc/incidents/updated` | one non-empty page: 3 incidents with the 11 top-level keys, all 11 `matchCounts.byCollection` and `collectionRules` keys (one incident fires on two collections), `aiSummary` present / **null** (#2), `assignee` null / set (#2), rule priorities 1 / 5 / 2, `isCurrent` false on #2; a 42-character `nextSyncToken` |
| `imc_incidents_empty_delta.json` | same, `syncToken=<page token>` | caught up: `incidents: []`, the sent token echoed unchanged |
| `imc_incidents_nothing_matches.json` | same, a filter that matches nothing | `incidents: []`, `nextSyncToken: ""` — never stored as a checkpoint |
| `imc_incident_by_id.json` | `GET imc/incidents/<id>` | incident #1: the body **is** the incident, no envelope |
| `imc_matches_compromisedAccount_page1.json`, `imc_matches_breachedDb_page1.json`, `imc_matches_darkWeb_page1.json`, `imc_matches_threat_page1.json` | `GET imc/incidents/<id>/matches/<segment>` | terminal pages: pointer-only `matchInfo` objects (`idInIncident`, `collectionItemId`, `status`, `matchedAt`), **no `nextPageToken` key**; the pointers are the ids of the case-feed builders (`account_group`, `breached`, `forums`, `threat_report`) |
| `imc_matches_vulnerability_page1.json`, `imc_matches_vulnerability_last_page.json` | same | a two-page walk: 3 matches + `nextPageToken`, then 2 matches without the key |
| `imc_matches_empty.json` | same | `{"matches": []}` — a collection that did not fire, and byte for byte what an incident before the evidence cutoff answers against a non-zero count |
| `imc_error_bad_sync_token_400.json` | `GET imc/incidents/updated?syncToken=<malformed>` | HTTP 400 `{code: 3, message: "decode sync token: …"}` — ciaops raises `InvalidCursorException` on the words "sync token" |
| `imc_error_not_found_404.json` | `GET imc/incidents/<unknown id>` | HTTP 404 `{code: 5, message: "not found", details: []}` |
| `resolved_compromised_breached.json` | `GET compromised/breached/<id>` | the thin eight-key record (`id` a **list**, `email`/`password`/`addInfo` lists) with `password[]` and `addInfo[]` planted — a reconstructed shape (the research never captured a populated body) |

## Not a response at all

| File | Stands in for | What it shows |
|---|---|---|
| `not_json_penguin.txt` | any route answering HTML, a proxy page or a half-written body | The one body every entry point must survive: not JSON, full of quotes, parens and an `=`, and a face (`o_o`) the error matrix asserts never reaches an action's result message (ciaops itself logs a preview of a non-JSON body at ERROR - deferred item S10). Not produced by the generator; edit it only if you must, and keep the penguin. |

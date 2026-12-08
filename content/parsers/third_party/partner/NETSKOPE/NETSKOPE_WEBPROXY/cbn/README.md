# Netskope Web Proxy

Google SecOps parser for Netskope web proxy (transaction event) logs.

- **Log type:** `NETSKOPE_WEBPROXY`
- **Supported formats:** CSV, syslog, syslog + JSON, JSON
- **Field reference:** [Netskope transaction event fields](https://docs.netskope.com/en/netskope-help/data-security/transaction-events/transaction-event-fields/)
- **Parser version:** 3.10

## JSON format notes

Netskope can send transaction events as JSON, where numeric values (bytes, status codes, ports,
coordinates, process IDs) are JSON numbers rather than strings. The JSON branch of the parser converts
these to strings before applying regular expression checks and float conversions.

JSON logs also populate the following UDM fields, which were previously only populated for CSV logs:

| Raw field | UDM field |
| :--- | :--- |
| `x-c-hostname` | `principal.hostname`, `principal.asset.hostname` |
| `x-c-device-uid` | `principal.asset.asset_id` |
| `x-c-os-version` | `principal.platform_version` |
| `x-c-nsclient-version` | `metadata.product_version` |
| `x-cs-process` | `principal.process.file.full_path` |
| `x-cs-parent-process` | `principal.process.parent_process.file.full_path` |
| `x-cs-pid` | `principal.process.pid` |
| `x-cs-ppid` | `principal.process.parent_process.pid` |
| `cs-dns` (fallback `cs-host`) | `target.hostname`, `target.asset.hostname` |
| `x-c-latitude`, `x-c-longitude` | `principal.location.region_coordinates` |
| `x-s-latitude`, `x-s-longitude` | `target.location.region_coordinates` |

## Known limitations

- Integers larger than 2^53 in JSON logs (`x-request-id`, `x-transaction-id`, `x-cs-page-id`) lose
  precision because JSON numbers are parsed as floating point values.
- A category that appears in both `x-ssl-policy-categories` and `x-other-category` is added to
  `security_result.category_details` twice.

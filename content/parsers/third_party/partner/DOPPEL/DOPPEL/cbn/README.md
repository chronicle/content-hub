# Doppel

Google SecOps parser for [Doppel](https://www.doppel.com) alert updates.

Doppel sends one JSON `alert_updated` event to a Google SecOps webhook feed each
time an alert changes. This parser turns each event into one UDM event.

## Requirements

- A Google SecOps webhook feed with the log type `DOPPEL`.
- The Google SecOps SIEM integration enabled in Doppel, pointed at that feed.

## Event mapping

Every event is a `GENERIC_EVENT` with one security result.

| Doppel field | UDM field |
|---|---|
| `timestamp` | `metadata.event_timestamp` |
| `event_type` | `metadata.product_event_type` |
| `alert.id` | `metadata.product_log_id` |
| `alert.doppel_link` | `metadata.url_back_to_product`, `security_result.url_back_to_product` |
| `alert.entity` (URL) | `target.url`, `security_result.about.url` |
| `alert.entity` (domains product) | `target.hostname`, `target.domain.name` |
| `alert.entity` (anything else) | `target.resource.name` |
| `alert.severity` | `security_result.severity`, `security_result.severity_details` |
| `alert.product` | `security_result.category`, `security_result.category_details` |
| `alert.tags` | `security_result.category_details` |
| `alert.queue_state` | `security_result.action`, `security_result.action_details`, `security_result.detection_fields` |
| `alert.entity_state` | `security_result.threat_status`, `security_result.detection_fields` |
| `alert.notes` | `security_result.description` |
| `alert.source`, `alert.brand`, `alert.brand_type`, `alert.brand_id` | `security_result.detection_fields` |
| `alert.uploaded_by` | `about.user.email_addresses` |
| `alert.credential_data.email` | `target.user.email_addresses` |
| `alert.created_at`, `alert.last_activity_timestamp` | `additional.fields` |
| `alert.credential_data.network`, `alert.credential_data.credential_url`, `alert.has_credit_card_data` | `additional.fields` |
| `updated_values.*`, `initial_values.*` | `additional.fields` (`updated_<name>`, `initial_<name>`) |
| `updated_values.tag_add`, `updated_values.tag_remove` (several tags) | `additional.fields` (`updated_tag_add`, `updated_tag_remove`), tag names joined with a comma and a space |

`alert.credential_data.password` is not mapped.

## Notes

- `security_result.category` is `SOCIAL_ENGINEERING` for impersonation products
  (domains, social media, mobile apps, paid ads, ecommerce, email, telco, crypto
  and similar). Other products have no category.
- `security_result.action` is `BLOCK` only when `alert.queue_state` is
  `taken_down`.
- `target.hostname` is set only for domains alerts. A social media or
  marketplace URL sits on a legitimate site, so its host is not mapped.
  Google SecOps copies `target.hostname` into `target.asset.hostname`.
- When one update adds or removes one tag, Doppel sends the tag name as text.
  When it adds or removes several, Doppel sends a list of names. Both forms
  end up under the same key, for example `updated_tag_add` set to `VIP` or to
  `VIP, Needs Action`.
- The Test Connection button in Doppel sends an event with the alert id
  `test-connection`. It is parsed with `metadata.product_event_type` set to
  `test_connection`, severity `INFORMATIONAL`, and no category, action, threat
  status or target.

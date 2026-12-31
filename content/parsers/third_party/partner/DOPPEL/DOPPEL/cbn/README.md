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
| `alert.entity` (host and path without `http://` or `https://`) | `target.url`, `security_result.about.url` |
| `alert.entity` (domains product, host and path without `http://` or `https://`) | also `target.hostname`, `target.domain.name` |
| `alert.entity` (anything else, and every dark web alert) | `target.resource.name` |
| `alert.entity` (source `INTELX_EMAIL`) | not mapped |
| `alert.severity` | `security_result.severity`, `security_result.severity_details` |
| `alert.product` | `security_result.category`, `security_result.category_details`, `security_result.detection_fields` |
| `alert.tags` | `security_result.category_details` |
| `alert.queue_state` | `security_result.action`, `security_result.action_details`, `security_result.detection_fields` |
| `alert.entity_state` | `security_result.threat_status`, `security_result.detection_fields` |
| `alert.notes` | `security_result.description` |
| `alert.source`, `alert.brand`, `alert.brand_type`, `alert.brand_id` | `security_result.detection_fields` |
| `alert.uploaded_by` | `about.user.email_addresses` |
| `alert.credential_data.email` | `target.user.email_addresses` |
| `alert.credential_data.credential_url` | `target.url` |
| `alert.created_at` | `security_result.first_discovered_time`, `additional.fields` |
| `alert.last_activity_timestamp` | `security_result.last_updated_time`, `additional.fields` |
| `alert.credential_data.network`, `alert.has_credit_card_data` | `additional.fields` |
| `updated_values.*`, `initial_values.*` | `additional.fields` (`updated_<name>`, `initial_<name>`) |
| `updated_values.tag_add`, `updated_values.tag_remove` (several tags) | `additional.fields` (`updated_tag_add`, `updated_tag_remove`), tag names joined with a comma and a space |

`alert.credential_data.password` is not mapped. For alerts from the source
`INTELX_EMAIL`, `alert.entity` can contain sensitive credential data, so it is
not mapped.

## Notes

- `security_result.category` is `SOCIAL_ENGINEERING` for impersonation products
  (domains, social media, mobile apps, paid ads, ecommerce, email, telco, crypto
  and similar). Other products have no category.
- `security_result.action` is `BLOCK` only when `alert.queue_state` is
  `taken_down`.
- `security_result.threat_status` is `ACTIVE` when `alert.entity_state` is
  `active`, and `CLEARED` when it is `down`. Five older states can still
  arrive: `unclassified`, `unrelated`, `unknown`, `related` and `suspicious`.
  Doppel treats each of them as active, so they are `ACTIVE` too. A `parked`
  entity has no threat status. The state as sent is always in the
  `entity_state` label.
- The product is the first value of `security_result.category_details`, where
  the alert's tags follow it. It is also the `product` label in
  `security_result.detection_fields`, so a search or a rule can match it by
  name.
- The time the alert was created and the time it last changed are timestamps
  in `security_result.first_discovered_time` and
  `security_result.last_updated_time`. The same two values stay in
  `additional.fields` as the text Doppel sent.
- `target.hostname` is set only for domains alerts. A social media or
  marketplace URL sits on a legitimate site, so its host is not mapped.
  Google SecOps copies `target.hostname` into `target.asset.hostname`.
- Doppel can send an entity without `http://` or `https://`, for example
  `login.dummy.example/signin`. It is mapped like a URL: the whole entity goes to
  `target.url` and `security_result.about.url` as sent, and no scheme is
  added. For a domains alert, the host also goes to `target.hostname` and
  `target.domain.name`.
- The entity of a dark web alert is a key that Doppel builds, for example an
  email address followed by an identifier, or the place a post was found
  followed by an identifier. It is not an address to open, so it always goes
  to `target.resource.name`, also when it begins with a host and a path.
- For a leaked credential, `alert.credential_data.credential_url` is the site
  the account signs in to. It goes to `target.url` as sent. Doppel usually
  sends it without `http://` or `https://`, for example
  `portal.dummy-brand.example`. The leaked account's email address is in
  `target.user.email_addresses`.
- When one update adds or removes one tag, Doppel sends the tag name as text.
  When it adds or removes several, Doppel sends a list of names. Both forms
  end up under the same key, for example `updated_tag_add` set to `VIP` or to
  `VIP, Needs Action`. Each key is read on its own, so an update with a list
  under one key and a single name under the other is mapped the same way.
- The Test Connection button in Doppel sends an event with the alert id
  `test-connection`. It is parsed with `metadata.product_event_type` set to
  `test_connection`, severity `INFORMATIONAL`, and no category, action, threat
  status or target.

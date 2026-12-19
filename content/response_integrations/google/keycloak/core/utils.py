# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Formatting, normalization, and input-parsing helpers for Keycloak actions."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from soar_sdk.SiemplifyDataModel import EntityTypes

from .constants import (
    ENRICHMENT_PREFIX,
    INTEGRATION_NAME,
    MAX_RESULTS_LIMIT,
    MIN_RESULTS_LIMIT,
    TIME_FRAME_CUSTOM,
    TIME_FRAME_HOURS,
    TIME_FRAME_OPTIONS,
)
from .exceptions import KeycloakValidationError

if TYPE_CHECKING:
    from collections.abc import Sequence

    from soar_sdk.SiemplifyAction import SiemplifyAction
    from soar_sdk.SiemplifyDataModel import DomainEntityInfo

SUPPORTED_USER_ENTITY_TYPES = (EntityTypes.USER,)


def parse_positive_int(value: object, param_name: str) -> int | None:
    """Parse an optional strictly positive integer action parameter.

    Args:
        value: Raw action parameter value.
        param_name: Display name of the parameter for validation messages.

    Returns:
        Parsed positive integer, or None when empty.

    Raises:
        KeycloakValidationError: If the value is non-numeric, boolean, or less than 1.

    """
    if value is None:
        return None
    if isinstance(value, bool):
        msg = f"Parameter '{param_name}' must be a positive integer."
        raise KeycloakValidationError(msg)
    text = str(value).strip()
    if not text:
        return None
    try:
        parsed = int(text)
    except ValueError as exc:
        msg = f"Parameter '{param_name}' must be a positive integer, got {text!r}."
        raise KeycloakValidationError(msg) from exc
    if parsed < 1:
        msg = f"Parameter '{param_name}' must be greater than or equal to 1."
        raise KeycloakValidationError(msg)
    return parsed


def parse_result_limit(
    value: object,
    param_name: str,
    minimum: int = MIN_RESULTS_LIMIT,
    maximum: int = MAX_RESULTS_LIMIT,
) -> int:
    """Parse a mandatory integer output limit bounded to [minimum, maximum].

    Args:
        value: Raw action parameter value.
        param_name: Display name of the parameter for validation messages.
        minimum: Minimum allowed integer value (inclusive).
        maximum: Maximum allowed integer value (inclusive).

    Returns:
        Validated integer within ``[minimum, maximum]``.

    Raises:
        KeycloakValidationError: If empty, invalid, or outside the allowed range.

    """
    parsed = parse_positive_int(value, param_name)
    if parsed is None:
        msg = f"Parameter '{param_name}' is mandatory and must be an integer between {minimum} and {maximum}."
        raise KeycloakValidationError(msg)
    if parsed < minimum or parsed > maximum:
        msg = f"Parameter '{param_name}' must be between {minimum} and {maximum}, got {parsed}."
        raise KeycloakValidationError(msg)
    return parsed


def parse_csv(raw_value: str | None) -> list[str]:
    """Split a comma-separated string into unique, stripped non-empty values.

    Args:
        raw_value: Comma-separated input string or None.

    Returns:
        Deduplicated list of trimmed non-empty strings preserving order.

    """
    if not raw_value:
        return []
    seen: set[str] = set()
    items: list[str] = []
    for part in raw_value.split(","):
        cleaned = part.strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            items.append(cleaned)
    return items


def merge_target_users(
    entities: Sequence[DomainEntityInfo],
    raw_user_identifiers: str | None,
) -> list[tuple[str, DomainEntityInfo | None]]:
    """Merge scoped User entities with optional CSV User Identifiers without duplicates.

    Args:
        entities: Scoped Google SecOps entities.
        raw_user_identifiers: Optional comma-separated usernames or email addresses.

    Returns:
        Ordered list of ``(identifier, entity_or_none)`` pairs.

    """
    merged: list[tuple[str, DomainEntityInfo | None]] = []
    seen: set[str] = set()
    for entity in entities:
        identifier = (entity.identifier or "").strip()
        key = identifier.casefold()
        if not identifier or key in seen:
            continue
        seen.add(key)
        merged.append((identifier, entity))

    for identifier in parse_csv(raw_user_identifiers):
        key = identifier.casefold()
        if key not in seen:
            seen.add(key)
            merged.append((identifier, None))
    return merged


def get_target_users(
    siemplify: SiemplifyAction,
    raw_user_identifiers: str | None,
) -> list[tuple[str, DomainEntityInfo | None]]:
    """Collect deduplicated target users from scoped entities and CSV input.

    Args:
        siemplify: Active ``SiemplifyAction`` instance.
        raw_user_identifiers: Optional comma-separated user identifiers parameter.

    Returns:
        Ordered list of ``(identifier, entity_or_none)`` pairs.

    """
    entity_targets = [
        entity for entity in siemplify.target_entities if entity.entity_type in SUPPORTED_USER_ENTITY_TYPES
    ]
    return merge_target_users(entity_targets, raw_user_identifiers)


def _parse_iso8601_utc(raw_value: str, param_name: str) -> datetime:
    """Parse an ISO-8601 timestamp string into a UTC-aware datetime.

    Args:
        raw_value: Raw ISO-8601 timestamp string.
        param_name: Display name of the parameter for error reporting.

    Returns:
        Timezone-aware UTC ``datetime``.

    Raises:
        KeycloakValidationError: If the string is not valid ISO 8601.

    """
    cleaned = raw_value.strip()
    try:
        parsed = datetime.fromisoformat(cleaned)
    except ValueError as exc:
        msg = f"Parameter '{param_name}' must be a valid ISO 8601 timestamp, got {cleaned!r}."
        raise KeycloakValidationError(msg) from exc
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def resolve_time_range(
    time_frame: str | None,
    start_time: str | None,
    end_time: str | None,
    now: datetime | None = None,
) -> tuple[datetime, datetime]:
    """Resolve the Time Frame / Start Time / End Time schema to UTC bounds.

    Args:
        time_frame: Selected relative time frame or ``Custom``.
        start_time: ISO-8601 start time (mandatory when ``time_frame`` is ``Custom``).
        end_time: Optional ISO-8601 end time (defaults to current UTC time).
        now: Optional reference UTC timestamp for deterministic testing.

    Returns:
        Tuple of ``(start_utc, end_utc)`` datetimes.

    Raises:
        KeycloakValidationError: If parameters are missing, malformed, or inverted.

    """
    current_utc = (now or datetime.now(UTC)).astimezone(UTC)
    selected = (time_frame or "").strip()
    if selected not in TIME_FRAME_OPTIONS:
        msg = f"Parameter 'Time Frame' must be one of: {', '.join(TIME_FRAME_OPTIONS)}."
        raise KeycloakValidationError(msg)

    if selected != TIME_FRAME_CUSTOM:
        return current_utc - timedelta(hours=TIME_FRAME_HOURS[selected]), current_utc

    cleaned_start = (start_time or "").strip()
    if not cleaned_start:
        msg = "Parameter 'Start Time' is mandatory when 'Time Frame' is set to 'Custom'."
        raise KeycloakValidationError(msg)
    start_dt = _parse_iso8601_utc(cleaned_start, "Start Time")

    cleaned_end = (end_time or "").strip()
    end_dt = _parse_iso8601_utc(cleaned_end, "End Time") if cleaned_end else current_utc
    if end_dt < start_dt:
        msg = "Parameter 'End Time' must be greater than or equal to 'Start Time'."
        raise KeycloakValidationError(msg)
    return start_dt, end_dt


def format_epoch_ms(value: object) -> str:
    """Format a Unix timestamp in milliseconds as ISO-8601 UTC text.

    Args:
        value: Epoch timestamp in milliseconds.

    Returns:
        Formatted UTC timestamp string, or empty string if invalid.

    """
    if value is None or isinstance(value, bool):
        return ""
    if not isinstance(value, (int, float, str)):
        return ""
    try:
        seconds = float(value) / 1000.0
        return datetime.fromtimestamp(seconds, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError, OSError, OverflowError):
        return ""


def format_epoch_s(value: object) -> str:
    """Format a Unix timestamp in seconds as ISO-8601 UTC text.

    Args:
        value: Epoch timestamp in seconds.

    Returns:
        Formatted UTC timestamp string, or empty string if invalid.

    """
    if value is None or isinstance(value, bool):
        return ""
    if not isinstance(value, (int, float, str)):
        return ""
    try:
        seconds = float(value)
        return datetime.fromtimestamp(seconds, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError, OSError, OverflowError):
        return ""


def stringify_value(value: object) -> str:
    """Convert API scalar or collection values to a readable string for CSV/enrichment.

    Args:
        value: Arbitrary API field value.

    Returns:
        Human-readable string representation.

    """
    if value is None:
        return ""
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, (list, tuple)):
        return ", ".join(str(item) for item in value if item is not None)
    if isinstance(value, dict):
        return ", ".join(f"{k}={v}" for k, v in sorted(value.items()))
    return str(value)


def normalize_role_mappings(role_mappings: dict[str, Any]) -> dict[str, Any]:
    """Flatten Keycloak's dynamic ``clientMappings`` dictionary into a deterministic list.

    Args:
        role_mappings: Raw role-mappings response from Keycloak.

    Returns:
        Dictionary with ``realm_mappings`` and ``client_mappings`` lists.

    """
    realm_mappings = role_mappings.get("realmMappings")
    normalized_realm = list(realm_mappings) if isinstance(realm_mappings, list) else []
    normalized_clients: list[dict[str, Any]] = []
    client_mappings = role_mappings.get("clientMappings")
    if isinstance(client_mappings, dict):
        for client_key, mapping in sorted(client_mappings.items()):
            if not isinstance(mapping, dict):
                continue
            entry = dict(mapping)
            entry["client"] = mapping.get("client") or client_key
            if not isinstance(entry.get("mappings"), list):
                entry["mappings"] = []
            normalized_clients.append(entry)
    return {
        "realm_mappings": normalized_realm,
        "client_mappings": normalized_clients,
    }


def normalize_session(session: dict[str, Any]) -> dict[str, Any]:
    """Convert a session's dynamic client-UUID map into a deterministic list.

    Args:
        session: Raw Keycloak session dictionary.

    Returns:
        Session dictionary with ``clients`` normalized as a list of ``{id, name}`` entries.

    """
    normalized = dict(session)
    clients = session.get("clients")
    if isinstance(clients, dict):
        normalized["clients"] = [
            {"id": client_id, "name": client_name} for client_id, client_name in sorted(clients.items())
        ]
    return normalized


def build_user_enrichment(user: dict[str, Any], realm: str) -> dict[str, str]:
    """Build flattened ``Keycloak_*`` enrichment fields from a user representation.

    Args:
        user: Keycloak ``UserRepresentation`` dictionary.
        realm: Realm in which the user resides.

    Returns:
        Dictionary of ``Keycloak_*`` enrichment keys mapped to string values.

    """
    fields: dict[str, object] = {
        "realm": realm,
        "id": user.get("id"),
        "username": user.get("username"),
        "email": user.get("email"),
        "email_verified": user.get("emailVerified"),
        "first_name": user.get("firstName"),
        "last_name": user.get("lastName"),
        "enabled": user.get("enabled"),
        "totp": user.get("totp"),
        "created_at": format_epoch_ms(user.get("createdTimestamp")),
        "federation_link": user.get("federationLink"),
        "service_account_client_id": user.get("serviceAccountClientId"),
        "required_actions": user.get("requiredActions"),
        "not_before": format_epoch_s(user.get("notBefore")) if user.get("notBefore") else "",
    }

    enrichment: dict[str, str] = {}
    for key, value in fields.items():
        if value is None or (isinstance(value, (str, list)) and not value):
            continue
        enrichment[f"{ENRICHMENT_PREFIX}_{key}"] = stringify_value(value)

    attributes = user.get("attributes")
    if isinstance(attributes, dict):
        for attr_name, attr_value in attributes.items():
            if not attr_name or attr_value is None or (isinstance(attr_value, list) and not attr_value):
                continue
            enrichment[f"{ENRICHMENT_PREFIX}_attr_{attr_name}"] = stringify_value(attr_value)

    return enrichment


def build_user_table_row(user: dict[str, Any], realm: str) -> dict[str, str]:
    """Format a Keycloak ``UserRepresentation`` into a case-wall table row.

    Args:
        user: Keycloak user dictionary.
        realm: Realm name.

    Returns:
        Flat dictionary representing one CSV table row.

    """
    return {
        "Realm": realm,
        "ID": stringify_value(user.get("id")),
        "Username": stringify_value(user.get("username")),
        "Email": stringify_value(user.get("email")),
        "Email Verified": stringify_value(user.get("emailVerified")),
        "First Name": stringify_value(user.get("firstName")),
        "Last Name": stringify_value(user.get("lastName")),
        "Enabled": stringify_value(user.get("enabled")),
        "TOTP Enabled": stringify_value(user.get("totp")),
        "Required Actions": stringify_value(user.get("requiredActions")),
        "Created At (UTC)": format_epoch_ms(user.get("createdTimestamp")),
    }


def build_group_table_row(group: dict[str, Any]) -> dict[str, str]:
    """Format a Keycloak ``GroupRepresentation`` into a case-wall table row.

    Args:
        group: Keycloak group dictionary.

    Returns:
        Flat dictionary representing one CSV table row.

    """
    return {
        "ID": stringify_value(group.get("id")),
        "Name": stringify_value(group.get("name")),
        "Path": stringify_value(group.get("path")),
        "Parent ID": stringify_value(group.get("parentId")),
        "Subgroup Count": stringify_value(group.get("subGroupCount")),
    }


def build_realm_table_row(realm: dict[str, Any]) -> dict[str, str]:
    """Format a Keycloak ``RealmRepresentation`` into a case-wall table row.

    Args:
        realm: Keycloak realm dictionary.

    Returns:
        Flat dictionary representing one CSV table row.

    """
    return {
        "ID": stringify_value(realm.get("id")),
        "Realm": stringify_value(realm.get("realm")),
        "Display Name": stringify_value(realm.get("displayName")),
        "Enabled": stringify_value(realm.get("enabled")),
        "SSL Required": stringify_value(realm.get("sslRequired")),
        "Registration Allowed": stringify_value(realm.get("registrationAllowed")),
    }


def build_role_table_rows(
    normalized_mappings: dict[str, Any],
) -> list[dict[str, str]]:
    """Format normalized realm and client role mappings into table rows.

    Args:
        normalized_mappings: Output of ``normalize_role_mappings``.

    Returns:
        List of flat CSV table row dictionaries.

    """
    rows: list[dict[str, str]] = []
    for role in normalized_mappings.get("realm_mappings") or []:
        if not isinstance(role, dict):
            continue
        rows.append({
            "Scope": "realm",
            "Client": "",
            "Role ID": stringify_value(role.get("id")),
            "Role Name": stringify_value(role.get("name")),
            "Composite": stringify_value(role.get("composite")),
            "Description": stringify_value(role.get("description")),
        })

    for mapping in normalized_mappings.get("client_mappings") or []:
        if not isinstance(mapping, dict):
            continue
        client_name = stringify_value(mapping.get("client"))
        for role in mapping.get("mappings") or []:
            if not isinstance(role, dict):
                continue
            rows.append({
                "Scope": "client",
                "Client": client_name,
                "Role ID": stringify_value(role.get("id")),
                "Role Name": stringify_value(role.get("name")),
                "Composite": stringify_value(role.get("composite")),
                "Description": stringify_value(role.get("description")),
            })
    return rows


def build_session_table_row(session: dict[str, Any]) -> dict[str, str]:
    """Format a normalized Keycloak session dict into a table row.

    Args:
        session: Normalized or raw Keycloak session dictionary.

    Returns:
        Flat dictionary representing one CSV table row.

    """
    clients = session.get("clients")
    if isinstance(clients, list):
        client_list = ", ".join(
            str(entry.get("name") or entry.get("id", "")) for entry in clients if isinstance(entry, dict)
        )
    elif isinstance(clients, dict):
        client_list = ", ".join(str(name) for name in clients.values() if name is not None)
    else:
        client_list = stringify_value(clients)
    return {
        "Session ID": stringify_value(session.get("id")),
        "Username": stringify_value(session.get("username")),
        "IP Address": stringify_value(session.get("ipAddress")),
        "Started (UTC)": format_epoch_s(session.get("start")),
        "Last Access (UTC)": format_epoch_s(session.get("lastAccess")),
        "Clients": client_list,
    }


def build_event_table_row(event: dict[str, Any]) -> dict[str, str]:
    """Format a Keycloak user ``EventRepresentation`` into a table row.

    Args:
        event: Keycloak event dictionary.

    Returns:
        Flat dictionary representing one CSV table row.

    """
    return {
        "Time (UTC)": format_epoch_ms(event.get("time")),
        "Type": stringify_value(event.get("type")),
        "Client ID": stringify_value(event.get("clientId")),
        "IP Address": stringify_value(event.get("ipAddress")),
        "Session ID": stringify_value(event.get("sessionId")),
        "Error": stringify_value(event.get("error")),
        "Details": stringify_value(event.get("details")),
    }


def format_entity_action_message(
    activity_present: str,
    activity_past: str,
    successful: list[str],
    failed: list[str],
) -> str:
    """Format SIRA-aligned Case Wall output messages for entity actions.

    Args:
        activity_present: Present-tense verb phrase describing the activity.
        activity_past: Past-tense verb phrase describing the activity.
        successful: Identifiers processed successfully.
        failed: Identifiers that failed processing.

    Returns:
        Human-readable Case Wall output summary.

    """
    parts: list[str] = []
    if successful:
        parts.append(
            f"Successfully {activity_past} on the following entities using {INTEGRATION_NAME}: {', '.join(successful)}."
        )
    if failed:
        parts.append(
            f"Action wasn't able to {activity_present} on the following "
            f"entities using {INTEGRATION_NAME}: {', '.join(failed)}."
        )
    if not successful:
        parts.append(f"No entities were processed to {activity_present} using {INTEGRATION_NAME}.")
    return " ".join(parts)


def format_enrichment_message(
    successful: list[str],
    failed: list[str],
) -> str:
    """Format SIRA-aligned Case Wall output messages for entity enrichment.

    Args:
        successful: Identifiers enriched successfully.
        failed: Identifiers that failed enrichment.

    Returns:
        Human-readable Case Wall enrichment summary.

    """
    parts: list[str] = []
    if successful:
        parts.append(f"Successfully enriched the following entities using {INTEGRATION_NAME}: {', '.join(successful)}.")
    if failed:
        parts.append(
            f"Action wasn't able to enrich the following entities using {INTEGRATION_NAME}: {', '.join(failed)}."
        )
    if not successful:
        return "None of the provided entities were enriched."
    return " ".join(parts)


def format_action_error(action_name: str, exc: Exception) -> str:
    """Format the SIRA playbook-failing error prefix.

    Args:
        action_name: Display name of the failing action.
        exc: Exception raised during execution.

    Returns:
        Formatted error message string.

    """
    return f'Error executing action "{action_name}". Reason: {exc}'

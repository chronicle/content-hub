"""SecOps case operations that the SDK and TIPCommon 2.4.1 do not cover, or get wrong on the unified platform."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import TYPE_CHECKING
from urllib.parse import quote

import requests
from TIPCommon.data_models import CaseDetails
from TIPCommon.rest.soar_api import (
    change_case_description,
    get_case_overview_details,
    get_installed_integrations_of_environment,
    get_user_profile_cards,
    rename_case,
    validate_response,
)
from TIPCommon.rest.soar_platform_clients.api_client_factory import get_soar_client
from TIPCommon.utils import get_sdk_api_uri, platform_supports_1p_api

from .constants import ALERT_GROUPING_LIMIT_PATH, ALERT_GROUPING_REOPEN_PATH

if TYPE_CHECKING:
    from requests import Response
    from TIPCommon.types import ChronicleSOAR, SingleJson

# Seconds to connect and to wait for an answer. The SDK session sets no limit of its own, and a request that
# never answers would hold a job or a connector until the platform stops it.
_TIMEOUT = (10, 30)

_USER_PAGE_SIZE = 100
_USER_MAX_PAGES = 50
_COMMENT_PAGE_SIZE = 1000
_COMMENT_MAX_PAGES = 20
_ALERT_PAGE_SIZE = 200
_ALERT_MAX_PAGES = 25
_MERGE_KINDS = {"mergecases", "19"}
_PRIORITY_KINDS = {"prioritychanged", "11"}
_REOPEN_KIND = "casereopened"
_REOPEN_RECORD_NAME = "CaseReopenedActions"
# How SecOps names itself, and any script, playbook or API client, as the author of a wall record. A person
# is recorded by user id.
_SYSTEM_AUTHORS = {"", "system"}
_AUTOMATION_AUTHORS = {"siemplify automation", "automation"}
BY_SYSTEM, BY_AUTOMATION, BY_PERSON = "system", "automation", "person"
# SecOps sets a reopened case to its highest alert's priority right after it records the reopening.
_REOPEN_RESET_MS = 5000
_SETTINGS_PAGE_SIZE = 1000
_CASE_CLOSED_KIND = 9
_COMMENT_LABEL_RE = re.compile(r"^Comment:[ ]?", re.MULTILINE)
# When SecOps records a close it writes a space, a line break and these lines, in this order, below the
# analyst's comment. Listed from the last one up.
_CLOSE_RECORD_ENDINGS = (
    "all alerts were closed",
    "all attached playbooks and playbook blocks have been terminated",
)
_CLOSE_RECORD_SEPARATOR = " \n"
_PRODUCT_CATEGORY = "PRODUCT_NAME"
_GROUP_BY_SOURCE_ID = "SOURCE_GROUPING_IDENTIFIER"
_DATA_FIELDS = ("activityData", "newValue")
_INSTANCE_PATH_RE = re.compile(r"projects/[^/]+/locations/[^/]+/instances/[^/]+")
_PLACEHOLDER_TOKENS = ("/projects/project/", "/locations/location/", "/instances/instance/")


def is_unified_platform() -> bool:
    """True when this script runs on the unified SecOps platform, whose API is the Chronicle API."""
    return platform_supports_1p_api()


def _request(
    soar: ChronicleSOAR,
    method: str,
    path: str,
    *,
    params: SingleJson | None = None,
    json: SingleJson | None = None,
) -> Response:
    """One request to the SecOps API of this instance, for what TIPCommon has no function for."""
    return soar.session.request(method, f"{get_sdk_api_uri(soar)}{path}", params=params, json=json, timeout=_TIMEOUT)


def _json(response: Response) -> object:
    """The answer as JSON. An answer without a body is an empty object: inside the platform SecOps sends
    nothing at all for a list that has no items, where the same request from outside gets ``{}``."""
    validate_response(response, validate_json=False)
    try:
        return response.json()
    except ValueError:
        if str(getattr(response, "text", "") or "").strip():
            raise
        return {}


def _patch_case(soar: ChronicleSOAR, case_id: int, field: str, value: str) -> None:
    if is_unified_platform():
        # Without the mask the Chronicle API reads the request as the whole
        # case and resets every field that was left out. TIPCommon 2.4.1
        # sends no mask.
        response = _request(soar, "PATCH", f"/cases/{case_id}", params={"updateMask": field}, json={field: value})
        validate_response(response, validate_json=False)
    elif field == "description":
        change_case_description(soar, case_id, value)
    else:
        rename_case(soar, case_id, value)


def read_case(
    soar: ChronicleSOAR, case_id: int | str, *, case_expand: list[str], alert_expand: list[str]
) -> CaseDetails:
    """A case with every one of its alerts.

    On the unified platform the case and its alert list are read from the
    Chronicle API here, for two reasons seen on a real instance. TIPCommon
    2.4.1 asks for the alert list once and gets the first 50 alerts. And a
    case that was merged into another one no longer exists: the API answers
    404, which TIPCommon turns into an error that says nothing. Here it is
    raised as a LookupError.

    On a SOAR-only platform, and when this read fails for another reason,
    the case comes back as TIPCommon reads it. On the unified platform a
    case that then lacks some of its alerts is a failed read, never a case:
    what is synced and merged is decided on the whole alert list.
    """
    detail = _read_case(soar, case_id, case_expand, alert_expand)
    listed, counted = len(detail.alerts or []), int(detail.alert_count or 0)
    # TIPCommon does not check the status of an answer: an error with a JSON body parses as a case without an
    # id, and a failed alert list as a case without alerts.
    if str(detail.id_) != str(case_id) or (not listed and counted > 0):
        raise ValueError(f"SecOps did not return case {case_id} with its alerts")
    if listed < counted and is_unified_platform():
        raise ValueError(f"SecOps returned {listed} of the {counted} alerts of case {case_id}")
    return detail


def _read_case(soar: ChronicleSOAR, case_id: int | str, case_expand: list[str], alert_expand: list[str]) -> CaseDetails:
    if not is_unified_platform():
        return get_case_overview_details(soar, case_id, case_expand=case_expand, alert_expand=alert_expand)
    try:
        response = _request(soar, "GET", f"/cases/{case_id}", params=_expand(case_expand))
        if response.status_code == 404:
            raise LookupError(f"404 Not Found: SecOps has no case {case_id}")
        validate_response(response, validate_json=True)
        case = response.json()
        case["alertCards"] = _every_case_alert(soar, case_id, alert_expand)
    except (LookupError, requests.Timeout):
        raise
    except Exception:
        return get_case_overview_details(soar, case_id, case_expand=case_expand, alert_expand=alert_expand)
    return CaseDetails.from_json(case)


def merged_sources(soar: ChronicleSOAR, case_id: int | str) -> set[str] | None:
    """The ids of the cases SecOps itself recorded as merged into this case.

    SecOps deletes a case that is merged away and writes a record of kind
    ``MERGE_CASES`` on the surviving case's wall that names it; when that
    case is merged onward, the record moves along. That record is the only
    statement of a case merge the platform makes, and the only evidence a
    merge in Vega is based on. Only records SecOps marks as that kind are
    read, and only their own data: text a person wrote on the wall is never
    parsed. Empty on a SOAR-only platform, None when the wall cannot be read.
    """
    if not is_unified_platform():
        return set()
    try:
        records = _wall_records(soar, case_id)
    except Exception:
        return None
    sources: set[str] = set()
    for record in records:
        sources.update(_merged_case_ids(record))
    return sources


def read_closing_comment(soar: ChronicleSOAR, case_id: int | str) -> str:
    """What the analyst wrote when the case was last closed, or "" when nothing was written.

    TIPCommon's own reader keeps the first line only, which cuts a reasoning
    of several paragraphs short.
    """
    response = get_soar_client(soar).get_case_close_comment(case_id)
    validate_response(response, validate_json=True)
    answer = response.json()
    if "objectsList" in answer:
        rows = [row for row in answer["objectsList"] or [] if isinstance(row, dict)]
        closed = (row for row in rows if row.get("activityKind") == _CASE_CLOSED_KIND)
        _, *after_label = _COMMENT_LABEL_RE.split(str(next(closed, {}).get("description") or ""), maxsplit=1)
        text = "".join(after_label)
    else:
        record = next(iter(answer.get("caseWallRecords") or []), {})
        # A text that is no JSON raises: the job asks again, where "" would drop what the analyst wrote.
        data = json.loads(record.get("activityDataJson") or "{}") or {}
        if not isinstance(data, dict):
            raise ValueError(f"unexpected answer to the closing comment of case {case_id}")
        text = str(data.get("comment") or "")
    return _analysts_words(text)


def _analysts_words(recorded: str) -> str:
    """The closing comment without the lines SecOps wrote below it. Each of those is taken off once and only from
    the end, so a line of the analyst's own that reads like one stays."""
    if recorded.startswith(_CLOSE_RECORD_SEPARATOR):
        return ""
    lines = recorded.rstrip().splitlines()
    for ending in _CLOSE_RECORD_ENDINGS:
        if lines and lines[-1].strip().casefold().startswith(ending):
            lines.pop()
    return "\n".join(lines).strip()


def _expand(fields: list[str]) -> SingleJson | None:
    return {"expand": ",".join(fields)} if fields else None


def _wall_records(soar: ChronicleSOAR, case_id: int | str) -> list[SingleJson]:
    records: list[SingleJson] = []
    token = ""
    for _ in range(_COMMENT_MAX_PAGES):
        params = {"pageSize": _COMMENT_PAGE_SIZE, **({"pageToken": token} if token else {})}
        response = _request(soar, "GET", f"/cases/{int(case_id)}/caseWallRecords", params=params)
        page = _json(response)
        if not isinstance(page, dict):
            raise ValueError(f"unexpected answer to the wall of case {case_id}")
        rows = page.get("caseWallRecords", [])
        if not isinstance(rows, list):
            raise ValueError(f"unexpected answer to the wall of case {case_id}")
        records.extend(row for row in rows if isinstance(row, dict))
        token = str(page.get("nextPageToken") or "")
        if not token:
            return records
    raise ValueError(f"case {case_id} has more wall pages than this job reads")


def priority_changes(soar: ChronicleSOAR, case_id: int | str) -> list[SingleJson] | None:
    """Every change of the case's priority, or of one of its alerts' priorities, that SecOps recorded, oldest
    first: when (``t``, epoch ms), by whom (``by``) and whether it followed a reopening (``reopened``).

    SecOps writes a record of kind ``PRIORITY_CHANGED`` on the case wall for
    each change and names its author: itself, when it sets a case to its
    highest alert's priority; "Siemplify automation" for a job, a playbook
    or an API client; a user id for a person. A reopened case gets its
    highest alert's priority in the name of whoever reopened it, right
    after the reopening is recorded. Only those records are read, never
    text a person wrote. None on a SOAR-only platform, which does not say
    who changed a priority. A wall that cannot be read raises: the answer
    is then unknown, which is not the same as nobody.
    """
    if not is_unified_platform():
        return None
    records = _wall_records(soar, case_id)
    reopenings: list[int] = []
    changes: list[SingleJson] = []
    for record in records:
        kinds = _kinds(record, _system_data(record))
        if _REOPEN_KIND in kinds or _REOPEN_RECORD_NAME in str(record.get("name") or ""):
            reopenings.append(_record_time(record))
        elif kinds & _PRIORITY_KINDS:
            changes.append({"t": _record_time(record), "by": _author(record)})
    for change in changes:
        change["reopened"] = any(0 <= change["t"] - moment <= _REOPEN_RESET_MS for moment in reopenings)
    return sorted(changes, key=lambda change: change["t"])


def _enum_word(value: object) -> str:
    """An enum value as SecOps sends it, reduced to its letters and digits: ``MERGE_CASES``, ``MergeCases`` and
    ``Merge Cases`` are one value. The public API names a value in capitals, a script inside the platform has
    been answered with numbers and with other spellings for the same thing."""
    return re.sub(r"[^0-9a-z]", "", str(value if value is not None else "").casefold())


def _kinds(record: SingleJson, tree: object) -> set[str]:
    return {_enum_word(record.get("activityKind"))} | {_enum_word(node.get("kind")) for node in _dicts(tree)}


def _record_time(record: SingleJson) -> int:
    """When a wall record was written, in epoch ms. The API sends that as a number, as text or as an ISO time."""
    raw = record.get("createTime")
    if str(raw or "").strip().lstrip("-").isdigit():
        return int(raw)
    try:
        moment = datetime.fromisoformat(str(raw).strip().replace("Z", "+00:00"))
    except ValueError:
        # Without its time a record cannot be told from one the job has already looked at.
        raise ValueError(f"wall record without a readable time: {raw!r}") from None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return int(moment.timestamp() * 1000)


def _author(record: SingleJson) -> str:
    author = str(record.get("creatorUserId") or "").strip().casefold()
    if author in _SYSTEM_AUTHORS:
        return BY_SYSTEM
    return BY_AUTOMATION if author in _AUTOMATION_AUTHORS else BY_PERSON


def _merged_case_ids(record: object) -> set[str]:
    """The source cases a wall record names, when it is SecOps's own record of a case merge.

    The public API names the kind and nests the data as JSON text; the API
    a job calls inside the platform numbers the kind. Both carry the kind
    (``MERGE_CASES``, 19) and a ``sourcesCasesIds`` list next to a
    ``destinationCaseId``.
    """
    if not isinstance(record, dict):
        return set()
    tree = _system_data(record)
    kinds = _kinds(record, tree)
    if not kinds & _MERGE_KINDS:
        return set()
    found: set[str] = set()
    for node in _dicts(tree):
        ids = node.get("sourcesCasesIds")
        if isinstance(ids, list) and "destinationCaseId" in node:
            found.update(str(item) for item in ids if str(item).isdigit())
    return found


def _system_data(value: object, key: str = "", depth: int = 0) -> object:
    """A wall record with the JSON text of its data fields decoded. Free text is left as text."""
    if depth > 6:
        return value
    if isinstance(value, dict):
        return {name: _system_data(item, str(name), depth + 1) for name, item in value.items()}
    if isinstance(value, list):
        return [_system_data(item, key, depth + 1) for item in value]
    if isinstance(value, str) and (key.lower().endswith("json") or key in _DATA_FIELDS) and value[:1] in "{[":
        try:
            return _system_data(json.loads(value), key, depth + 1)
        except ValueError:
            return value
    return value


def _dicts(value: object) -> list[SingleJson]:
    if isinstance(value, dict):
        return [value, *(node for item in value.values() for node in _dicts(item))]
    if isinstance(value, list):
        return [node for item in value for node in _dicts(item)]
    return []


def _every_case_alert(soar: ChronicleSOAR, case_id: int | str, alert_expand: list[str]) -> list[SingleJson]:
    alerts: list[SingleJson] = []
    token = ""
    for _ in range(_ALERT_MAX_PAGES):
        params = {
            **(_expand(alert_expand) or {}),
            "pageSize": _ALERT_PAGE_SIZE,
            **({"pageToken": token} if token else {}),
        }
        response = _request(soar, "GET", f"/cases/{case_id}/caseAlerts", params=params)
        validate_response(response, validate_json=True)
        page = response.json()
        rows = page.get("caseAlerts") if isinstance(page, dict) else None
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            raise ValueError(f"unexpected answer to the alerts of case {case_id}")
        alerts.extend(rows)
        token = str(page.get("nextPageToken") or "")
        if not token:
            return alerts
    raise ValueError(f"case {case_id} has more alert pages than this job reads")


def set_case_description(soar: ChronicleSOAR, case_id: int, description: str) -> None:
    _patch_case(soar, case_id, "description", description)


def set_case_title(soar: ChronicleSOAR, case_id: int, title: str) -> None:
    _patch_case(soar, case_id, "displayName", title)


def list_secops_users(soar: ChronicleSOAR) -> list[SingleJson]:
    """Every SecOps user, read with a bounded loop.

    TIPCommon's own pagination helper never returns on the unified platform
    when the user count equals its page size, because that platform answers
    every page request with the complete list.
    """
    users: dict[str, SingleJson] = {}
    for page in range(_USER_MAX_PAGES):
        response = get_user_profile_cards(chronicle_soar=soar, requested_page=page, page_size=_USER_PAGE_SIZE)
        rows = response.get("legacySoarUsers", response.get("objectsList")) or []
        added = 0
        for row in rows:
            if not isinstance(row, dict):
                continue
            key = str(row.get("userName") or row.get("email") or row.get("displayName") or "").strip()
            if key and key not in users:
                users[key] = row
                added += 1
        if is_unified_platform() or not added or len(rows) < _USER_PAGE_SIZE:
            return list(users.values())
    # A case owner missing from a list cut short would look like nobody, and be taken off the Vega incident.
    raise ValueError("SecOps has more users than this job reads")


def read_case_comments(soar: ChronicleSOAR, case_id: int) -> list[SingleJson]:
    """Every comment of a case, with the field names the SDK's ``fetch_case_comments`` returns.

    The SDK call uses the legacy SOAR API, which Google retires on
    2027-03-31. On the unified platform the comments are read from the
    Chronicle API instead. The SDK call remains the route for a SOAR-only
    platform, and the fallback when the Chronicle API refuses the request
    or answers in a shape this code does not know.
    """
    if not is_unified_platform():
        return list(soar.fetch_case_comments(case_id=case_id) or [])
    try:
        return _chronicle_case_comments(soar, case_id)
    except Exception as error:
        try:
            return list(soar.fetch_case_comments(case_id=case_id) or [])
        except Exception:
            raise error from None


def _chronicle_case_comments(soar: ChronicleSOAR, case_id: int) -> list[SingleJson]:
    comments: list[SingleJson] = []
    token = ""
    for _ in range(_COMMENT_MAX_PAGES):
        params = {"pageSize": _COMMENT_PAGE_SIZE, **({"pageToken": token} if token else {})}
        response = _request(soar, "GET", f"/cases/{case_id}/caseComments", params=params)
        page = _json(response)
        if not isinstance(page, dict):
            raise ValueError(f"unexpected answer to the comments of case {case_id}")
        rows = page.get("caseComments", [])
        if not isinstance(rows, list) or any(not isinstance(row, dict) or "comment" not in row for row in rows):
            raise ValueError(f"unexpected answer to the comments of case {case_id}")
        for row in rows:
            created = row.get("createTime")
            comments.append({
                "comment": row.get("comment"),
                "is_deleted": bool(row.get("isDeleted")),
                "creator_full_name": row.get("userOwnerFullName") or row.get("user"),
                # Epoch milliseconds, which the API sends as a string, or an ISO time.
                "creation_time_unix_time_in_ms": int(created) if str(created or "").isdigit() else created,
                "alert_identifier": row.get("alertIdentifier"),
            })
        token = str(page.get("nextPageToken") or "")
        if not token:
            return comments
    raise ValueError(f"case {case_id} has more comment pages than this job reads")


def cases_merge_url(soar: ChronicleSOAR) -> str | None:
    """The Chronicle API ``cases:merge`` URL of this instance, or None when the SDK does not know it."""
    try:
        base = soar.sdk_config.one_platform_api_root_uri_format.format("v1beta")
    except Exception:
        return None
    if not _INSTANCE_PATH_RE.search(base) or any(token in base for token in _PLACEHOLDER_TOKENS):
        return None
    return base.rstrip("/") + "/cases:merge"


def merge_cases(soar: ChronicleSOAR, merge_url: str, destination_case_id: int, absorbed_case_id: int) -> int:
    """Merge one case into another and return the id of the case that holds the alerts afterwards.

    The API answers with ``newCaseId``. Whether that is the destination's id
    or the id of a new case is not documented, so the caller must not assume
    either.
    """
    response = soar.session.post(
        merge_url,
        json={
            "casesIds": [int(absorbed_case_id), int(destination_case_id)],
            "caseToMergeWith": int(destination_case_id),
        },
        timeout=_TIMEOUT,
    )
    validate_response(response, validate_json=False)
    try:
        result = response.json() or {}
    except ValueError:
        result = {}
    errors = result.get("errors") or []
    if errors or not result.get("isRequestValid", True):
        raise RuntimeError(f"SecOps refused to merge the cases: {errors or result}")
    try:
        return int(result.get("newCaseId") or destination_case_id)
    except (TypeError, ValueError):
        return int(destination_case_id)


def reopen_case(soar: ChronicleSOAR, case_id: int, comment: str) -> None:
    """Reopen a closed case. Neither the SDK nor TIPCommon 2.4.1 has a function for it."""
    payload = {"casesIds": [int(case_id)], "reopenComment": comment}

    def legacy_route() -> None:
        response = soar.session.post(
            f"{soar.API_ROOT}/external/v1/cases/ExecuteBulkReopenCase",
            json=payload,
            timeout=_TIMEOUT,
        )
        response.raise_for_status()

    if not is_unified_platform():
        legacy_route()
        return
    try:
        response = _request(soar, "POST", "/cases:executeBulkReopen", json=payload)
        validate_response(response, validate_json=False)
    except requests.Timeout:
        # SecOps may still be reopening the case: asking again another way could reopen it twice.
        raise
    except Exception as error:
        # The route earlier versions used; Google retires it on 2027-03-31.
        try:
            legacy_route()
        except Exception:
            raise error from None


def alert_grouping_limit(soar: ChronicleSOAR) -> int | None:
    """How many alerts this SecOps instance groups into one case (Settings, Alert Grouping), or None when the
    platform does not say. SecOps starts another case for an incident whose alerts exceed it."""
    if not is_unified_platform():
        return None
    try:
        response = _request(soar, "GET", ALERT_GROUPING_LIMIT_PATH)
        validate_response(response, validate_json=True)
        limit = int(response.json().get("value"))
    except Exception:
        return None
    return limit if limit > 0 else None


def reopens_closed_cases(soar: ChronicleSOAR) -> bool | None:
    """Whether SecOps reopens a closed case when a new alert with its source grouping identifier arrives
    (Settings, Alert Grouping). Off, SecOps opens a new case instead. None when the platform does not say."""
    if not is_unified_platform():
        return None
    try:
        response = _request(soar, "GET", ALERT_GROUPING_REOPEN_PATH)
        validate_response(response, validate_json=True)
        value = str(response.json().get("value")).strip().lower()
    except Exception:
        return None
    return {"true": True, "false": False}.get(value)


def _list(soar: ChronicleSOAR, path: str, key: str) -> list[SingleJson]:
    rows: list[SingleJson] = []
    token = ""
    for _ in range(_COMMENT_MAX_PAGES):
        params = {"pageSize": _SETTINGS_PAGE_SIZE, **({"pageToken": token} if token else {})}
        response = _request(soar, "GET", path, params=params)
        page = _json(response)
        if not isinstance(page, dict):
            raise ValueError(f"unexpected answer to {path}")
        found = page.get(key, [])
        if not isinstance(found, list):
            raise ValueError(f"unexpected answer to {path}")
        rows.extend(row for row in found if isinstance(row, dict))
        token = str(page.get("nextPageToken") or "")
        if not token:
            return rows
    raise ValueError(f"{path} has more pages than are read")


def integration_instance_identifier(soar: ChronicleSOAR, integration: str, environment: str) -> str:
    """The identifier of the integration's instance in this environment, or "" when it has none."""
    if not is_unified_platform():
        # This route answers with the instances of every integration in the environment.
        instances = get_installed_integrations_of_environment(soar, environment, integration_identifier=integration)
        return next(
            (
                str(item.identifier).strip()
                for item in instances
                if _same(item.integration_identifier, integration) and str(item.identifier or "").strip()
            ),
            "",
        )
    rows = _list(soar, f"/integrations/{quote(integration, safe='')}/integrationInstances", "integrationInstances")
    for row in rows:
        if _same(row.get("environment"), environment) and str(row.get("identifier") or "").strip():
            return str(row["identifier"]).strip()
    return ""


def integration_instance_settings(soar: ChronicleSOAR, integration: str, environment: str) -> SingleJson:
    """The parameters of the integration's instance in this environment, as the platform hands them to a script.

    Jobs and actions read them with the SDK. A connector's SDK object has no
    such method, so it asks the same platform address the SDK asks.
    """
    instance = integration_instance_identifier(soar, integration, environment)
    if not instance:
        raise LookupError(f"the {integration} integration has no instance in the environment {environment!r}")
    reader = getattr(soar, "get_configuration_from_server", None)
    if callable(reader):
        return dict(reader(instance, integration) or {})
    response = soar.session.get(
        soar.address_provider.provide_get_integration_configuration_address(instance),
        timeout=_TIMEOUT,
    )
    soar.validate_siemplify_error(response)
    settings = response.json()
    return dict(settings) if isinstance(settings, dict) else {}


def _create(soar: ChronicleSOAR, path: str, body: SingleJson) -> SingleJson:
    response = _request(soar, "POST", path, json=body)
    validate_response(response, validate_json=True)
    created = response.json()
    return created if isinstance(created, dict) else {}


def _same(left: object, right: str) -> bool:
    return str(left or "").strip().casefold() == right.casefold()


def _grouping_kind(value: object) -> str:
    """``source`` for grouping by source grouping identifier, ``other`` for entities or none, "" when unknown.

    From outside, SecOps names the grouping (SOURCE_GROUPING_IDENTIFIER) or numbers it (0 entities, 1 source
    grouping identifier, 2 none). A script inside the platform got a third spelling for the same rule, a word
    that is neither, so only the words count, not how they are written.
    """
    text = _enum_word(value).removeprefix("groupingtype")
    if text in ("sourcegroupingidentifier", "1"):
        return "source"
    return "other" if text in ("entities", "0", "none", "2") else ""


def ensure_grouping_rule(soar: ChronicleSOAR, product: str, *, create: bool) -> str:
    """Make sure SecOps groups this product's alerts by their source grouping identifier.

    Returns ``exists``, ``created``, ``missing`` when there is none and
    ``create`` is off, ``other`` when the product has a rule that groups
    another way (it is left as the administrator set it), or
    ``unsupported`` on a SOAR-only platform. Raises when SecOps refuses.
    """
    if not is_unified_platform():
        return "unsupported"
    for rule in _list(soar, "/alertGroupingRules", "alertGroupingRules"):
        details = rule.get("categoryDetails") or []
        named = [
            item
            for item in details
            if isinstance(item, dict)
            and (_same(item.get("identifier"), product) or _same(item.get("displayName"), product))
        ]
        if not named:
            continue
        grouping = _grouping_kind(rule.get("groupingType"))
        if grouping == "source":
            return "exists"
        log = getattr(getattr(soar, "LOGGER", None), "info", None)
        if callable(log):
            log(f"SecOps reports the alert grouping of product {product} as {rule.get('groupingType')!r}.")
        return "other" if grouping == "other" else "unverified"
    if not create:
        return "missing"
    _create(
        soar,
        "/alertGroupingRules",
        {
            "category": _PRODUCT_CATEGORY,
            "groupingType": _GROUP_BY_SOURCE_ID,
            "categoryDetails": [{"identifier": product, "displayName": product}],
            "entityType": [],
        },
    )
    return "created"


def grouping_rule_problem(soar: ChronicleSOAR, product: str) -> str:
    """Why SecOps would not keep one incident in one case: ``missing``, ``other``, ``unverified``, or "".

    ``missing``: no alert grouping rule names this product, so SecOps
    groups its alerts by the entities they share, with the alerts of any
    product. ``other``: the product has a rule that groups another way.
    Either way the signals of one incident would be spread over cases.
    ``unverified``: the platform did not answer, has no such API, or names
    the rule's grouping in a way this code does not know. "" only when
    SecOps says the rule groups by source grouping identifier.
    """
    try:
        outcome = ensure_grouping_rule(soar, product, create=False)
    except Exception:
        return "unverified"
    return {"exists": "", "missing": "missing", "other": "other"}.get(outcome, "unverified")


def ensure_product_tag_rule(soar: ChronicleSOAR, product: str, tag: str, *, create: bool) -> str:
    """Make sure SecOps gives every case of this product the tag, at ingestion. Returns ``exists``, ``created``,
    ``missing`` or ``unsupported``."""
    if not is_unified_platform():
        return "unsupported"
    for rule in _list(soar, "/caseTagDefinitions", "caseTagDefinitions"):
        # A tag of this name that the customer defined another way is theirs: it is not defined a second time.
        if _same(rule.get("displayName"), tag):
            return "exists"
    if not create:
        return "missing"
    _create(
        soar,
        "/caseTagDefinitions",
        {
            "displayName": tag,
            "matchCriteria": "BY_PRODUCT",
            "value": product,
            "comparisonType": "EXACT",
            "priority": 1,
            "canBeCaseTitle": False,
        },
    )
    return "created"


def custom_field_ids(soar: ChronicleSOAR, names: list[str]) -> dict[str, int]:
    """The ids of the case custom fields with these names that exist on the instance."""
    if not is_unified_platform():
        raise NotImplementedError("case custom fields can be read through the API on the unified platform only")
    found: dict[str, int] = {}
    for row in _list(soar, "/customFields", "customFields"):
        # Only a scope written as a word can be told apart. A numbered one counts, so that a field of this name
        # is never created a second time.
        scopes = _enum_word(row.get("scopes"))
        if scopes and not scopes.isdigit() and "case" not in scopes and "all" not in scopes:
            continue
        for name in names:
            if _same(row.get("displayName"), name) and str(row.get("id") or "").isdigit():
                found[name] = int(row["id"])
    return found


def create_custom_field(soar: ChronicleSOAR, name: str, kind: str, options: tuple[str, ...], description: str) -> int:
    """Create a case custom field and return its id. Only the unified platform's API can."""
    if not is_unified_platform():
        raise NotImplementedError("custom fields can be created through the API on the unified platform only")
    body: SingleJson = {"displayName": name, "type": kind, "scopes": "Case", "description": description}
    if options:
        body["multipleOptions"] = {"values": list(options)}
    # Inside the platform SecOps refused FREE_TEXT with a 400 and took LIST: it reads a type in its own
    # spelling there. The documented name goes first, the same words without underscores second.
    spellings = list(dict.fromkeys([kind, "".join(word.capitalize() for word in kind.split("_"))]))
    for number, spelling in enumerate(spellings, start=1):
        response = _request(soar, "POST", "/customFields", json={**body, "type": spelling})
        if response.status_code == 400 and number < len(spellings):
            continue
        if response.status_code >= 400:
            detail = str(getattr(response, "text", "") or "").strip()[:300]
            raise ValueError(f"SecOps answered {response.status_code} to the custom field {name!r}: {detail}")
        created = _json(response)
        return int((created if isinstance(created, dict) else {})["id"])
    raise ValueError(f"no type spelling for the custom field {name!r}")


def set_case_custom_fields(soar: ChronicleSOAR, case_id: int, values: dict[int, str]) -> None:
    """Write several custom field values of one case in one request."""
    if not values:
        return
    response = _request(
        soar,
        "POST",
        f"/cases/{int(case_id)}/customFieldValues:batchUpdate",
        json={
            "requests": [
                {"customFieldId": int(field_id), "values": [value], "identifier": int(case_id)}
                for field_id, value in values.items()
            ]
        },
    )
    validate_response(response, validate_json=False)

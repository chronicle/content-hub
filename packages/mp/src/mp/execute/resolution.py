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

"""Resolve remote integration, action, and instance names for `mp execute`.

Everything is matched against what is deployed on the platform, so `mp
execute` needs no local files. Names match case-insensitively on the display
name or identifier first, then on an alphanumeric casefold, so `virus_total`,
`VirusTotal`, `Scan IP`, `ScanIP`, and `scan_ip` all resolve. Ambiguous
matches fail and list the candidates.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, TypeVar

from mp.dev_env.errors import (
    ActionNotFoundError,
    AmbiguousInstanceError,
    InstanceNotConfiguredError,
    IntegrationNotFoundError,
)
from mp.dev_env.local_resolution import (
    INTEGRATION_FOLDER_SUFFIX,
    alnum_casefold,
    find_repo_integration_identifier,
    match_names,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from mp.dev_env.models import DeployedActionSummary, InstalledIntegrationInfo, IntegrationInstanceInfo

__all__: list[str] = [
    "alnum_casefold",
    "match_names",
    "match_remote_action",
    "match_remote_integration",
    "select_configured_instance",
]

logger: logging.Logger = logging.getLogger(__name__)

ALL_ENVIRONMENTS: str = "*"
MAX_LISTED_CANDIDATES: int = 15
STAGING_INSTANCE_SUFFIX: str = " - Default Staging Instance"
STAGING_IDENTIFIER_SEPARATOR: str = "__"

_T = TypeVar("_T")


def match_remote_integration(
    integration: str,
    integrations: Sequence[InstalledIntegrationInfo],
    *,
    production: bool = False,
    alias_lookup: Callable[[str], str | None] | None = find_repo_integration_identifier,
) -> str:
    """Match an installed integration and return its Production identifier.

    Production integrations are matched first, then Staging-only copies (a
    custom integration that was only ever pushed to Staging, `<Id>__<Guid>`),
    on their identifier, display name, and alphanumeric casefold. The query
    is also tried without an `_integration` suffix, so `http_integration`
    matches `HTTP`. When nothing matches directly, `alias_lookup` may map the
    query to another identifier (by default the `definition.yaml` identifier
    of a local repository folder such as `socradar_xti` -> `SOCRadar`); it
    must never fail, and no local checkout is required.

    Args:
        integration: The user-supplied integration name.
        integrations: The installed integrations, from `get_installed_integrations()`.
        production: Whether the run targets Production.
        alias_lookup: Optional non-failing alias lookup, or None to skip it.

    Returns:
        The Production identifier.

    Raises:
        IntegrationNotFoundError: If no integration (or more than one) matches,
            or the match is only installed in Staging while `production` is set.

    """
    production_items: list[InstalledIntegrationInfo] = [i for i in integrations if not i.is_staging]
    production_ids: set[str] = {i.identifier.casefold() for i in production_items}
    staging_only: list[InstalledIntegrationInfo] = [
        i for i in integrations if i.is_staging and _staging_production_id(i).casefold() not in production_ids
    ]

    match: tuple[str, bool] | None = _match_staging_identifier(integration, integrations, production_ids)
    if match is None:
        match = _match_installed(integration, production_items, staging_only)
    if match is None and alias_lookup is not None:
        alias: str | None = alias_lookup(integration)
        if alias and alias.casefold() != integration.strip().casefold():
            logger.debug("Trying local alias '%s' for '%s'.", alias, integration, extra={"markup": False})
            match = _match_installed(alias, production_items, staging_only)
    if match is None:
        raise IntegrationNotFoundError(_not_installed_message(integration, production_items, staging_only))

    prod_id, is_staging_only = match
    if production and is_staging_only:
        msg: str = (
            f"Integration '{prod_id}' exists only in Staging and is not installed in Production. "
            f"Run without --production, or push it to Production first with 'mp push integration {prod_id}'."
        )
        raise IntegrationNotFoundError(msg)
    return prod_id


def _match_staging_identifier(
    query: str, integrations: Sequence[InstalledIntegrationInfo], production_ids: set[str]
) -> tuple[str, bool] | None:
    """Match a full Staging identifier (`<Id>__<Guid>`, as shown in `target_integration_id`).

    Args:
        query: The user-supplied name.
        integrations: The installed integrations.
        production_ids: The casefolded Production identifiers.

    Returns:
        The Production identifier and whether it is Staging-only, or None when no Staging identifier matches.

    """
    folded: str = query.strip().casefold()
    for item in integrations:
        if item.is_staging and item.identifier.casefold() == folded:
            prod_id: str = _staging_production_id(item)
            return prod_id, prod_id.casefold() not in production_ids
    return None


def _match_installed(
    query: str,
    production_items: Sequence[InstalledIntegrationInfo],
    staging_only: Sequence[InstalledIntegrationInfo],
) -> tuple[str, bool] | None:
    """Match one query against Production integrations, then Staging-only copies.

    Args:
        query: The user-supplied name or alias.
        production_items: The Production integrations.
        staging_only: Staging copies with no Production counterpart.

    Returns:
        The Production identifier and whether it is Staging-only, or None when
        nothing matches. More than one match raises `IntegrationNotFoundError`.

    """
    for variant in _query_variants(query):
        found: list[InstalledIntegrationInfo] = match_names(variant, production_items, _production_keys)
        if found:
            return _single(query, found, _production_keys).identifier, False
        staged: list[InstalledIntegrationInfo] = match_names(variant, staging_only, _staging_keys)
        if staged:
            return _staging_production_id(_single(query, staged, _staging_keys)), True
    return None


def _query_variants(query: str) -> tuple[str, ...]:
    stripped: str = query.strip()
    has_suffix: bool = stripped.casefold().endswith(INTEGRATION_FOLDER_SUFFIX)
    stem: str = stripped[: -len(INTEGRATION_FOLDER_SUFFIX)] if has_suffix else stripped
    return tuple(dict.fromkeys(v for v in (stripped, stem) if v))


def _single(
    query: str, matches: Sequence[InstalledIntegrationInfo], keys: Callable[[InstalledIntegrationInfo], Sequence[str]]
) -> InstalledIntegrationInfo:
    if len(matches) == 1:
        return matches[0]
    names: str = ", ".join(sorted(repr(keys(m)[0]) for m in matches))
    msg: str = f"'{query}' matches more than one integration: {names}. Use the exact identifier."
    raise IntegrationNotFoundError(msg)


def _not_installed_message(
    integration: str,
    production_items: Sequence[InstalledIntegrationInfo],
    staging_only: Sequence[InstalledIntegrationInfo],
) -> str:
    available: list[str] = sorted(
        {i.identifier for i in production_items} | {_staging_production_id(i) for i in staging_only}
    )
    shown: str = ", ".join(repr(name) for name in available[:MAX_LISTED_CANDIDATES])
    more: str = (
        f" (and {len(available) - MAX_LISTED_CANDIDATES} more)" if len(available) > MAX_LISTED_CANDIDATES else ""
    )
    return (
        f"Integration '{integration}' is not installed on the platform. Push it first with "
        f"'mp push integration {integration} --staging'. Installed: {shown or '(none)'}{more}."
    )


def _production_keys(item: InstalledIntegrationInfo) -> tuple[str, ...]:
    return item.identifier, item.display_name


def _staging_keys(item: InstalledIntegrationInfo) -> tuple[str, ...]:
    return _staging_production_id(item), item.display_name


def _staging_production_id(item: InstalledIntegrationInfo) -> str:
    return item.production_identifier or item.identifier.split(STAGING_IDENTIFIER_SEPARATOR, 1)[0]


def match_remote_action(action_name: str, actions: Sequence[DeployedActionSummary]) -> DeployedActionSummary:
    """Match a deployed action by display name or alphanumeric casefold.

    Args:
        action_name: The user-supplied action name.
        actions: The deployed actions.

    Returns:
        The matching action summary.

    """
    return _single_match(action_name, actions, lambda a: (a.display_name,), lambda a: a.display_name, "action")


def select_configured_instance(
    instances: Sequence[IntegrationInstanceInfo],
    *,
    requested_instance: str | None,
    case_environment: str | None,
    integration_name: str,
    is_staging: bool,
) -> IntegrationInstanceInfo:
    """Pick the integration instance to run against.

    Args:
        instances: The instances of the target (Staging or Production) integration.
        requested_instance: `--instance`, a display name or GUID.
        case_environment: The case environment, or None to skip environment filtering (ping).
        integration_name: The Production identifier, for messages.
        is_staging: Whether the instances belong to the Staging copy, for messages.

    Returns:
        The selected configured instance.

    Raises:
        InstanceNotConfiguredError: If the requested instance is missing or
            unconfigured, or no configured instance matches.
        AmbiguousInstanceError: If more than one configured instance matches.

    """
    hint: str = _setup_hint(integration_name, is_staging=is_staging)
    if requested_instance is not None:
        wanted: str = requested_instance.strip().casefold()
        found: list[IntegrationInstanceInfo] = [
            i for i in instances if wanted in {i.identifier.casefold(), i.display_name.casefold()}
        ]
        if not found:
            msg: str = f"Instance '{requested_instance}' was not found. {_list_instances(instances)}"
            raise InstanceNotConfiguredError(msg)
        if len(found) > 1:
            msg = f"Instance name '{requested_instance}' is ambiguous; pass a GUID. {_list_instances(found)}"
            raise AmbiguousInstanceError(msg)
        if not found[0].configured:
            msg = f"Instance '{found[0].display_name}' is not configured. {hint}"
            raise InstanceNotConfiguredError(msg)
        return found[0]

    eligible: list[IntegrationInstanceInfo] = [
        i
        for i in instances
        if i.configured and (case_environment is None or i.environment in {case_environment, ALL_ENVIRONMENTS})
    ]
    if len(eligible) == 1:
        return eligible[0]
    if not eligible:
        scope: str = "" if case_environment is None else f" for environment '{case_environment}' (or '*')"
        mode: str = "Staging" if is_staging else "Production"
        msg = f"No configured {mode} instance of {integration_name}{scope}. {hint}"
        raise InstanceNotConfiguredError(msg)
    msg = f"{len(eligible)} configured instances match; pass --instance. {_list_instances(eligible)}"
    raise AmbiguousInstanceError(msg)


def _single_match(
    query: str,
    candidates: Sequence[_T],
    keys: Callable[[_T], Sequence[str]],
    label: Callable[[_T], str],
    kind: str,
) -> _T:
    matches: list[_T] = match_names(query, candidates, keys)
    if len(matches) == 1:
        return matches[0]

    if matches:
        names: str = ", ".join(sorted(repr(label(m)) for m in matches))
        msg: str = f"'{query}' matches more than one {kind}: {names}. Use the exact name."
        raise ActionNotFoundError(msg)

    available: list[str] = sorted(label(c) for c in candidates)
    shown: str = ", ".join(repr(name) for name in available[:MAX_LISTED_CANDIDATES])
    more: str = (
        f" (and {len(available) - MAX_LISTED_CANDIDATES} more)" if len(available) > MAX_LISTED_CANDIDATES else ""
    )
    msg = f"No {kind} matches '{query}'. Available: {shown or '(none)'}{more}."
    raise ActionNotFoundError(msg)


def _list_instances(instances: Sequence[IntegrationInstanceInfo]) -> str:
    listed: str = "; ".join(
        f"{i.display_name} ({i.identifier}, environment={i.environment or '?'}, "
        f"{'configured' if i.configured else 'not configured'})"
        for i in instances
    )
    return f"Instances: {listed or '(none)'}."


def _setup_hint(integration_name: str, *, is_staging: bool) -> str:
    if is_staging:
        return (
            f"Configure '{integration_name}{STAGING_INSTANCE_SUFFIX}' once in the SecOps UI "
            "(Staging integration instances), then re-run."
        )
    return "Configure an instance in the SecOps UI, or pass --instance <name or GUID>."

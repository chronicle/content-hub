"""The SecOps settings the integration relies on: looked at once an hour, created once."""

from __future__ import annotations

from typing import TYPE_CHECKING

from . import constants
from .secops_cases import (
    alert_grouping_limit,
    create_custom_field,
    custom_field_ids,
    ensure_grouping_rule,
    ensure_product_tag_rule,
    reopens_closed_cases,
)

if TYPE_CHECKING:
    from .job_run import SyncRun

_GROUPING_RULE = "the alert grouping rule"
_SETTINGS_RETRY_MS = 5 * 60_000
# How often the job looks at the SecOps settings and custom fields it relies on.
_SETTINGS_CHECK_MS = 3_600_000


def prepare_secops(run: SyncRun) -> None:
    """Once an hour: look at the SecOps settings and custom fields the integration relies on.

    One incident is one case only while SecOps groups the alerts of
    product Vega by their source grouping identifier, and the job finds
    a new case at once only when a tag rule gives it the tag ``Vega``.
    With Create Vega Settings on, the job creates what is missing, once:
    those two rules and the case custom fields; the scope field only once
    an incident outside the Global scope appears. Something an
    administrator removes or changes afterwards stays as they left it,
    and the log says what that means. Whatever cannot be read or
    created is reported in the log and nothing else waits for it.
    """
    setup = run.index.setdefault("setup", {})
    run.field_ids = {
        str(name): int(field_id) for name, field_id in (setup.get("fields") or {}).items() if str(field_id).isdigit()
    }
    now = int(run.now_ms)
    if now - int(setup.get("t") or 0) < _SETTINGS_CHECK_MS:
        return
    setup["t"] = now
    create = bool(getattr(run.params, constants.CREATE_VEGA_SETTINGS_PARAM_ATTR, True))
    made = setup.setdefault("made", [])
    rules = (
        (_GROUPING_RULE, lambda allowed: ensure_grouping_rule(run.soar, constants.DEVICE_PRODUCT, create=allowed)),
        (
            "the tag rule",
            lambda allowed: ensure_product_tag_rule(
                run.soar, constants.DEVICE_PRODUCT, constants.SYNC_ALERTS_TAG, create=allowed
            ),
        ),
    )
    for what, ensure in rules:
        try:
            outcome = ensure(create and what not in made)
        except Exception as exc:
            run.log.warn(f"Unable to check {what} for product Vega in SecOps; see the guide for the setting: {exc}")
            # Looked at again in a few minutes, not in an hour: the connector may be waiting for it.
            setup["t"] = now - _SETTINGS_CHECK_MS + _SETTINGS_RETRY_MS
            continue
        if outcome in ("created", "exists") and what not in made:
            # Seen once, it is the administrator's from then on: removed later, it stays removed.
            made.append(what)
        if outcome == "created":
            run.log.info(f"Created {what} for product Vega in SecOps.")
        elif outcome == "missing" and what == _GROUPING_RULE:
            run.log.warn(
                "SecOps has no alert grouping rule for product Vega"
                + (". It was there before, so the job does not create it again" if what in made else "")
                + ". The connector sends nothing until a rule groups product Vega by Source Grouping "
                "Identifier (Settings, Alert Grouping). See the guide."
            )
        elif outcome == "missing":
            # Without the rule a new case has no tag to be found by: the job looks into untagged cases again.
            run.index.pop("tag_rule_works", None)
            run.index.pop("older_to", None)
            run.log.warn(
                f"SecOps has no {what[4:]} for product Vega. New Vega cases come without the tag "
                f"'{constants.SYNC_ALERTS_TAG}', so the job has to look for them among all changed cases, which "
                "takes longer, and a playbook that starts on that tag does not run. Add the rule as the guide "
                "describes."
            )
        elif outcome in ("unverified", "unsupported") and what == _GROUPING_RULE:
            run.log.warn(
                "The job could not check how SecOps groups the alerts of product Vega. One incident is one "
                "case only while a rule groups product Vega by Source Grouping Identifier. Confirm that under "
                "Settings, Alert Grouping, and turn on the connector parameter Alert Grouping Verified: "
                "without it the connector sends nothing. If that is done, nothing more is needed."
            )
        elif outcome == "other":
            run.log.warn(
                "The alert grouping rule for product Vega does not group by Source Grouping Identifier, so one "
                "Vega incident would become several cases. The job leaves the rule as it is, and the "
                "connector sends nothing until the rule groups by Source Grouping Identifier."
            )
    try:
        limit = alert_grouping_limit(run.soar)
    except Exception:
        limit = None
    if limit:
        setup["limit"] = int(limit)
    reopens = reopens_closed_cases(run.soar)
    if reopens is not None and reopens != setup.get("reopens"):
        setup["reopens"] = reopens
        run.log.info(
            "SecOps reopens a closed case when a new signal of its incident arrives (Alert Grouping, Allow "
            "reopening closed cases)."
            if reopens
            else "SecOps opens a new case when a signal arrives for an incident whose case is closed. To have "
            "the closed case reopened instead, turn on 'Allow reopening closed cases when grouping by source "
            "grouping identifier' under Settings, Alert Grouping."
        )
    fields = [*constants.CUSTOM_FIELDS, constants.SCOPE_CUSTOM_FIELD]
    names = [name for name, _kind, _options, _description in fields]
    try:
        found = custom_field_ids(run.soar, names)
    except Exception as exc:
        if "fields" not in setup:
            run.log.info(f"This SecOps instance offers no case custom fields; the job works without them: {exc}")
        # Fields the job knows stay known: one failed read must not leave them unwritten for an hour.
        setup.setdefault("fields", {})
        return
    for name, kind, options, description in fields:
        if name in found:
            if name not in made:
                made.append(name)
            continue
        if not create or name in made or (name == constants.CUSTOM_FIELD_SCOPE and not setup.get("scoped")):
            continue
        try:
            found[name] = create_custom_field(run.soar, name, kind, options, description)
        except Exception as exc:
            run.log.info(f"The case custom field '{name}' does not exist and could not be created: {exc}")
            continue
        made.append(name)
        run.log.info(f"Created the case custom field '{name}' in SecOps.")
    if set(found.values()) - set(run.field_ids.values()):
        # A case is written to when it or its incident changes. Cases synced before a field existed get its
        # value now, not at their next change.
        for case_id, entry in run.index["cases"].items():
            if not entry.get("c"):
                run.queue(case_id)
    setup["fields"] = found
    run.field_ids = found

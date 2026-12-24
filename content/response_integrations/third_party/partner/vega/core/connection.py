"""Where a connector or a job finds the Vega API Root and access key: its own fields, or the integration instance."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .constants import (
    DEFAULT_API_ROOT,
    INTEGRATION_NAME,
    PARAM_ACCESS_KEY,
    PARAM_ACCESS_KEY_ID,
    PARAM_API_ROOT,
    PARAM_VERIFY_SSL,
)
from .exceptions import VegaValidationException
from .secops_cases import integration_instance_settings
from .utils import is_given, truthy

if TYPE_CHECKING:
    from TIPCommon.types import ChronicleSOAR, SingleJson


@dataclass(frozen=True, slots=True)
class VegaConnection:
    api_root: str
    access_key_id: str = field(repr=False)
    access_key: str = field(repr=False)
    verify_ssl: bool
    # "own" when the script's own fields hold the key, "instance" when it comes from the integration instance.
    source: str


def _why(error: Exception) -> str:
    """What to tell an administrator about a failed read of the instance: an HTTP error names internal addresses."""
    if isinstance(error, LookupError):
        return str(error)
    status = getattr(getattr(error, "response", None), "status_code", None)
    return f"SecOps answered {status}" if isinstance(status, int) else type(error).__name__


def resolve_connection(soar: ChronicleSOAR, own: SingleJson, environment: str, script: str) -> VegaConnection:
    """The script's own key when both of its key fields are filled, else the key of the Vega integration
    instance of its environment, with that instance's API Root and Verify SSL.

    The four values travel together: a key of one Vega organization is never
    sent to the API Root of another. SecOps shows a password field as filled
    before anything is typed and saves those asterisks; they count as empty.
    """
    key_id, key = str(own.get(PARAM_ACCESS_KEY_ID) or "").strip(), str(own.get(PARAM_ACCESS_KEY) or "").strip()
    if is_given(key_id) and is_given(key):
        return VegaConnection(
            str(own.get(PARAM_API_ROOT) or "").strip() or DEFAULT_API_ROOT,
            key_id,
            key,
            truthy(own.get(PARAM_VERIFY_SSL, True)) if own.get(PARAM_VERIFY_SSL) not in (None, "") else True,
            "own",
        )
    try:
        settings = integration_instance_settings(soar, INTEGRATION_NAME, environment)
    except Exception as exc:
        raise VegaValidationException(
            f"The {script} has no Access Key of its own and could not read the Vega integration instance of the "
            f"environment {environment!r} ({_why(exc)}). Configure that instance, or enter the API Root, Access Key "
            f"and Access Key ID in the {script}."
        ) from None
    if not (is_given(settings.get(PARAM_ACCESS_KEY_ID)) and is_given(settings.get(PARAM_ACCESS_KEY))):
        raise VegaValidationException(
            f"The Vega integration instance of the environment {environment!r} has no Access Key. Enter it there, "
            f"or enter the API Root, Access Key and Access Key ID in the {script}."
        )
    verify = settings.get(PARAM_VERIFY_SSL)
    return VegaConnection(
        str(settings.get(PARAM_API_ROOT) or "").strip() or DEFAULT_API_ROOT,
        str(settings[PARAM_ACCESS_KEY_ID]).strip(),
        str(settings[PARAM_ACCESS_KEY]).strip(),
        truthy(verify) if verify not in (None, "") else True,
        "instance",
    )

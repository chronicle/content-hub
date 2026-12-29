"""What the actions share."""

from __future__ import annotations

from typing import TYPE_CHECKING

from soar_sdk.SiemplifyUtils import convert_dict_to_json_result_dict
from TIPCommon.base.action import Action, ExecutionState
from TIPCommon.extraction import extract_configuration_param

from .client import InternetDataClient
from .constants import API_ROOT, INTEGRATION_NAME
from .lookups import Lookups, look_up

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

    from TIPCommon.types import SingleJson


class BaseAction(Action):
    """An action that calls InternetData with the integration instance's parameters."""

    def __init__(self, name: str) -> None:
        super().__init__(f"{INTEGRATION_NAME} - {name}")

    def _init_api_clients(self) -> InternetDataClient:
        def setting(name: str, **options: object) -> object:
            return extract_configuration_param(
                self.soar_action, provider_name=INTEGRATION_NAME, param_name=name, **options
            )

        return InternetDataClient(
            api_root=setting("API Root", default_value=API_ROOT, input_type=str),
            api_key=setting("API Key", is_mandatory=True, input_type=str),
            verify_ssl=setting("Verify SSL", default_value=True, input_type=bool),
        )

    def _finalize(self) -> None:
        if self.api_client is not None:
            self.api_client.close()


class LookupAction(BaseAction):
    """An action that looks up the case's entities and the values in a parameter, each once.

    It loops over them itself, since `Action`'s own loop takes entities alone.
    """

    # Completes "...: <values>." in the output message, for values of the wrong shape.
    skipped_label: str = "Not looked up"
    # Whether a run that only skipped has done its work.
    is_skipping_fine: bool = False

    def _look_up(
        self, asked: Iterable[str], read: Callable[[str], str | None], ask: Callable[[str], SingleJson]
    ) -> Lookups:
        """Looks the values up and sets the action's results.

        A run cut short has failed, or a playbook would go on as if all of it had been checked. What was answered before
        is kept all the same.
        """
        done = look_up(asked, read, ask)
        if done.answers:
            self.json_results = convert_dict_to_json_result_dict(done.answers)
        self.output_message = done.report(self.skipped_label)
        self.result_value = bool(done.answers)
        nothing = not done.answers and (done.failed or (done.skipped and not self.is_skipping_fine))
        if done.stopped or nothing:
            self.execution_state = ExecutionState.FAILED
        return done

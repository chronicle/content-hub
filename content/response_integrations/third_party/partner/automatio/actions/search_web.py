"""Search Web: returns web search results for a query."""

from __future__ import annotations

from TIPCommon.base.action import DataTable
from TIPCommon.extraction import extract_action_param
from TIPCommon.transformation import construct_csv
from TIPCommon.validation import ParameterValidator

from ..core.base_action import AutomatioAction
from ..core.constants import DEFAULT_MAX_RESULTS, SEARCH_WEB_SCRIPT_NAME
from ..core.utils import search_result

RESULT_COLUMNS = {"title": "Title", "url": "URL", "description": "Description", "date": "Date"}


class SearchWeb(AutomatioAction):
    def _extract_action_parameters(self) -> None:
        self.params.query = extract_action_param(
            self.soar_action, param_name="Query", is_mandatory=True, print_value=True
        )
        self.params.country = extract_action_param(self.soar_action, param_name="Country", print_value=True)
        self.params.language = extract_action_param(self.soar_action, param_name="Language", print_value=True)
        self.params.max_results = extract_action_param(
            self.soar_action,
            param_name="Max Results To Return",
            default_value=str(DEFAULT_MAX_RESULTS),
            print_value=True,
        )

    def _validate_params(self) -> None:
        self.params.max_results = ParameterValidator(self.soar_action).validate_positive(
            param_name="Max Results To Return", value=self.params.max_results
        )

    def _perform_action(self, _: object = None) -> None:
        data = self.api_client.search_web(
            self.params.query,
            country=self.params.country or None,
            language=self.params.language or None,
        )
        result = search_result(self.params.query, data, self.params.max_results)
        rows = result["results"]
        self.json_results = result
        if not rows:
            self.output_message = f'No web results were found for "{self.params.query}".'
            return
        self.data_tables.append(
            DataTable(
                title="Web results",
                data_table=construct_csv([
                    {title: row[key] or "" for key, title in RESULT_COLUMNS.items()} for row in rows
                ]),
            )
        )
        self.output_message = f'Successfully returned {len(rows)} web results for "{self.params.query}".'


def main() -> None:
    SearchWeb(SEARCH_WEB_SCRIPT_NAME).run()


if __name__ == "__main__":
    main()

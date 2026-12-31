"""Read Web Page: returns the text of a web page, loaded on Automatio's servers."""

from __future__ import annotations

from TIPCommon.extraction import extract_action_param

from ..core.base_action import AutomatioAction
from ..core.constants import READ_WEB_PAGE_SCRIPT_NAME
from ..core.utils import web_url


class ReadWebPage(AutomatioAction):
    def _extract_action_parameters(self) -> None:
        self.params.url = extract_action_param(self.soar_action, param_name="URL", is_mandatory=True, print_value=True)

    def _validate_params(self) -> None:
        self.params.url = web_url(self.params.url)

    def _perform_action(self, _: object = None) -> None:
        data = self.api_client.read_page(self.params.url)
        content = data.get("content") or ""
        # The text comes from a page nobody vetted, so it is returned as data and never as HTML or Markdown.
        self.json_results = {
            "requested_url": self.params.url,
            "url": data.get("url") or self.params.url,
            "title": data.get("title"),
            "content": content,
        }
        self.output_message = (
            f"Successfully read {len(content)} characters of text from {self.params.url}."
            if content
            else f"The page {self.params.url} has no text."
        )


def main() -> None:
    ReadWebPage(READ_WEB_PAGE_SCRIPT_NAME).run()


if __name__ == "__main__":
    main()

"""Capture Web Page: attaches a picture of a web page, loaded on Automatio's servers, to the case wall."""

from __future__ import annotations

import base64
import re
from urllib.parse import urlparse

from TIPCommon.base.action import Attachment
from TIPCommon.extraction import extract_action_param
from TIPCommon.validation import ParameterValidator

from ..core.base_action import AutomatioAction
from ..core.constants import CAPTURE_WEB_PAGE_SCRIPT_NAME, DEVICES
from ..core.exceptions import AutomatioError
from ..core.utils import web_url


class CaptureWebPage(AutomatioAction):
    def _extract_action_parameters(self) -> None:
        self.params.url = extract_action_param(self.soar_action, param_name="URL", is_mandatory=True, print_value=True)
        self.params.device = extract_action_param(
            self.soar_action,
            param_name="Device",
            default_value=DEVICES[0],
            print_value=True,
        )
        self.params.full_page = extract_action_param(
            self.soar_action,
            param_name="Full Page",
            default_value=False,
            input_type=bool,
            print_value=True,
        )

    def _validate_params(self) -> None:
        self.params.url = web_url(self.params.url)
        self.params.device = ParameterValidator(self.soar_action).validate_ddl(
            param_name="Device", value=self.params.device, ddl_values=list(DEVICES)
        )

    def _perform_action(self, _: object = None) -> None:
        data = self.api_client.capture_page(self.params.url, self.params.device, full_page=self.params.full_page)
        image_url = data.get("screenshotUrl")
        if not image_url:
            msg = "Automatio returned no screenshot for this page."
            raise AutomatioError(msg)
        image = self.api_client.download_image(image_url)
        page_url = data.get("url") or self.params.url
        file_name = f"{re.sub(r'[^a-zA-Z0-9.-]', '_', urlparse(self.params.url).hostname or 'page')}.png"
        self.attachments.append(
            Attachment(
                title=f"Screenshot of {self.params.url}",
                filename=file_name,
                file_contents=base64.b64encode(image).decode(),
            )
        )
        self.json_results = {
            "requested_url": self.params.url,
            "url": page_url,
            "title": data.get("title"),
            "screenshot_url": image_url,
            "expires_at": data.get("expiresAt"),
        }
        self.output_message = f"Successfully captured {self.params.url}. The picture is attached as {file_name}."


def main() -> None:
    CaptureWebPage(CAPTURE_WEB_PAGE_SCRIPT_NAME).run()


if __name__ == "__main__":
    main()

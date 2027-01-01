"""Attach Report PDF: the PDF of a Group-IB TI threat or analytic report as a case attachment."""

from __future__ import annotations

from soar_sdk.SiemplifyUtils import output_handler

from ..core.report import run_attach_report_pdf


@output_handler
def main() -> None:
    run_attach_report_pdf()


if __name__ == "__main__":
    main()

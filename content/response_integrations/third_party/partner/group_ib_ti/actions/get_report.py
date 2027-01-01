"""Get Report: one Group-IB TI report by id - title, dates, portal link and the masked record - plus a case insight."""

from __future__ import annotations

from soar_sdk.SiemplifyUtils import output_handler

from ..core.report import run_get_report


@output_handler
def main() -> None:
    run_get_report()


if __name__ == "__main__":
    main()

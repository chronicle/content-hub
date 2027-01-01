"""Get TI Record by ID: one to ten TI records by collection and id, for the Search TI flow."""

from __future__ import annotations

from soar_sdk.SiemplifyUtils import output_handler

from ..core.ti_record import run_get_ti_record


@output_handler
def main() -> None:
    run_get_ti_record()


if __name__ == "__main__":
    main()

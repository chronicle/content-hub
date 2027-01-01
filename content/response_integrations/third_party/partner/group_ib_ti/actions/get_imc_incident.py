"""Get IMC Incident: one Group-IB IMC incident by id - masked, with its AI summary (or `available: false`) and a case
insight."""

from __future__ import annotations

from soar_sdk.SiemplifyUtils import output_handler

from ..core.imc import run_get_imc_incident


@output_handler
def main() -> None:
    run_get_imc_incident()


if __name__ == "__main__":
    main()

"""Resolve IMC Matches: the TI records behind up to N match pointers of one IMC incident, masked with the TI
collection's own rules."""

from __future__ import annotations

from soar_sdk.SiemplifyUtils import output_handler

from ..core.imc import run_resolve_imc_matches


@output_handler
def main() -> None:
    run_resolve_imc_matches()


if __name__ == "__main__":
    main()

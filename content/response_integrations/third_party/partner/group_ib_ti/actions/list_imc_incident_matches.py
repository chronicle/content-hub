"""List IMC Incident Matches: the match pointers of one IMC incident per collection, DESC only, reconciled against
matchCounts."""

from __future__ import annotations

from soar_sdk.SiemplifyUtils import output_handler

from ..core.imc import run_list_imc_incident_matches


@output_handler
def main() -> None:
    run_list_imc_incident_matches()


if __name__ == "__main__":
    main()

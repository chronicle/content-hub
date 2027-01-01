"""Get Risk Score: Group-IB's own risk score for every IP, domain and URL entity on the case."""

from __future__ import annotations

from soar_sdk.SiemplifyUtils import output_handler

from ..core.config import Config
from ..core.enrichment import run_scoring_action


@output_handler
def main() -> None:
    run_scoring_action(Config.GC_GET_RISK_SCORE_SCRIPT_NAME)


if __name__ == "__main__":
    main()

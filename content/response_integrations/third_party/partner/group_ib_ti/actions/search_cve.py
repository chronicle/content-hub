"""Search CVE: Group-IB TI osi/vulnerability for every CVE identifier entity on the case."""

from __future__ import annotations

from soar_sdk.SiemplifyUtils import output_handler

from ..core.config import Config
from ..core.enrichment import ACTION_CVE, run_enrichment_action


@output_handler
def main() -> None:
    run_enrichment_action(ACTION_CVE, Config.GC_SEARCH_CVE_SCRIPT_NAME)


if __name__ == "__main__":
    main()

"""Enrich IoC: Group-IB TI context for every IP, domain, URL and file-hash entity on the case."""

from __future__ import annotations

from soar_sdk.SiemplifyUtils import output_handler

from ..core.config import Config
from ..core.enrichment import ACTION_IOC, run_enrichment_action


@output_handler
def main() -> None:
    run_enrichment_action(ACTION_IOC, Config.GC_ENRICH_IOC_SCRIPT_NAME)


if __name__ == "__main__":
    main()

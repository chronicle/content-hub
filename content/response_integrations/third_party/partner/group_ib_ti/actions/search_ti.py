"""Search TI: where does Group-IB mention each IP, domain, URL or hash on the case - one bounded pull per collection of
the type's target list; /search only on request."""

from __future__ import annotations

from soar_sdk.SiemplifyUtils import output_handler

from ..core.config import Config
from ..core.enrichment import ACTION_SEARCH, run_enrichment_action


@output_handler
def main() -> None:
    run_enrichment_action(ACTION_SEARCH, Config.GC_SEARCH_TI_SCRIPT_NAME)


if __name__ == "__main__":
    main()

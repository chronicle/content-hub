"""Search Compromised Email: the tenant's compromised data for every e-mail address (User entity) on the case."""

from __future__ import annotations

from soar_sdk.SiemplifyUtils import output_handler

from ..core.config import Config
from ..core.enrichment import ACTION_EMAIL, run_enrichment_action


@output_handler
def main() -> None:
    run_enrichment_action(ACTION_EMAIL, Config.GC_SEARCH_COMPROMISED_EMAIL_SCRIPT_NAME)


if __name__ == "__main__":
    main()

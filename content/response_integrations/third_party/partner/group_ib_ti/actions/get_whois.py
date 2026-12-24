"""Get WHOIS: registrar, dates, ASN and network name for each IP and domain on the case, from utils/graph/*."""

from __future__ import annotations

from soar_sdk.SiemplifyUtils import output_handler

from ..core.config import Config
from ..core.enrichment import ACTION_WHOIS, run_enrichment_action


@output_handler
def main() -> None:
    run_enrichment_action(ACTION_WHOIS, Config.GC_GET_WHOIS_SCRIPT_NAME)


if __name__ == "__main__":
    main()

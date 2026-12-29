"""Constants shared by the Elliot by Vision actions."""

from __future__ import annotations

# Google SecOps shows the identifier as the author of every insight, so it is written to read as a name.
INTEGRATION_IDENTIFIER = "Elliot-By-Vision"
INTEGRATION_DISPLAY_NAME = "Elliot by Vision"
INTEGRATION_VERSION = "1.0"
USER_AGENT = f"Vision-Google-SecOps/{INTEGRATION_VERSION}"

PING_SCRIPT_NAME = f"{INTEGRATION_DISPLAY_NAME} - Ping"
ENRICH_IP_SCRIPT_NAME = f"{INTEGRATION_DISPLAY_NAME} - Enrich IP"
ENRICH_DOMAIN_SCRIPT_NAME = f"{INTEGRATION_DISPLAY_NAME} - Enrich Domain"
ELLIOT_TRIAGE_SCRIPT_NAME = f"{INTEGRATION_DISPLAY_NAME} - Elliot Triage"

DEFAULT_API_ROOT = "https://api.visionheight.com"
ELLIOT_DETECTION_URL = "https://elliot.visionheight.com/?detection_id="
ELLIOT_IP_URL = "https://elliot.visionheight.com/?ip="
ELLIOT_DOMAIN_URL = "https://elliot.visionheight.com/?domain="
TRIAGE_PLATFORM = "google_secops"
TRIAGE_SOURCE = "google-secops"

CONNECT_TIMEOUT_SECONDS = 10
READ_TIMEOUT_SECONDS = 60
TRIAGE_READ_TIMEOUT_SECONDS = 150
MAX_RESPONSE_BYTES = 5 * 1024 * 1024

# Entity enrichment properties are written as "ElliotbyVision_<key>" (no hyphen, so playbook placeholders work).
ENRICHMENT_PREFIX = "ElliotbyVision"

# Case context keys used by Elliot Triage (material-change gate and history).
CONTEXT_KEY_FINGERPRINT = "ElliotbyVision_fingerprint"
CONTEXT_KEY_HISTORY = "ElliotbyVision_history"
CONTEXT_KEY_TAGS = "ElliotbyVision_tags"
MAX_HISTORY = 5

TAG_PREFIX = "Vision: "
TAG_MAX_LENGTH = 50
TAG_NAME_MAX = 28
VERDICTS = ("True Positive", "False Positive", "Needs Review")
CONFIDENCES = ("low", "moderate", "high")

# Request budget for the triage snapshot, in characters of serialized JSON.
TRIAGE_BUDGET_CHARS = 60_000
MAX_EVENTS_PER_ALERT = 20
MAX_ALERTS = 50
MAX_ENTITIES = 200
MAX_STRING_CHARS = 2_000

# The Vision TAXII 2.1 server; Ping lists its collections to check the API key.
TAXII_ACCEPT = "application/taxii+json;version=2.1"

C2_FAMILIES: tuple[tuple[str, str], ...] = (
    ("sliver", "Sliver"),
    ("cobalt-strike", "Cobalt Strike"),
    ("mythic", "Mythic"),
    ("havoc", "Havoc"),
    ("brute-ratel", "Brute Ratel"),
    ("viper", "Viper"),
    ("quasar", "Quasar"),
    ("supershell", "SuperShell"),
    ("asyncrat", "AsyncRAT"),
    ("venomrat", "VenomRAT"),
    ("metasploit", "Metasploit"),
    ("covenant", "Covenant"),
    ("empire", "Empire"),
    ("posh-c2", "PoshC2"),
    ("merlin", "Merlin"),
    ("nighthawk", "Nighthawk"),
    ("deimos", "Deimos"),
    ("vshell", "VShell"),
    ("gh0st", "Gh0st"),
    ("remcos", "Remcos"),
    ("njrat", "njRAT"),
    ("darkcomet", "DarkComet"),
    ("starkiller", "Starkiller"),
    ("adaptix", "Adaptix"),
    ("botnet_cc", "botnet"),
)
C2_TAGS = ("c2", "sliver", "cobalt-strike", "malware-c2", "botnet_cc")

# Insights render on both the light and the dark SecOps theme, so colours sit on solid backgrounds with white text.
ELLIOT_BUTTON_STYLE = (
    "display:inline-block;padding:4px 12px;border-radius:4px;background:#2b2ec5;"
    "color:#ffffff;text-decoration:none;font-weight:bold"
)
PILL_STYLE = "display:inline-block;padding:1px 8px;border-radius:10px;color:#ffffff;font-weight:bold;background:{}"
VERDICT_COLOURS = {"True Positive": "#c4314b", "False Positive": "#107c10"}
NEUTRAL_VERDICT_COLOUR = "#b35c00"
HIGH_RISK_COLOUR = "#c4314b"

from __future__ import annotations

INTEGRATION_IDENTIFIER: str = "SalesforceMarketingCloud"
REQUEST_TIMEOUT: int = 60
PAGE_SIZE: int = 1000
MAX_ATTEMPTS: int = 4
RETRY_STATUS_CODES: tuple[int, ...] = (429, 500, 502, 503, 504)
MAX_RETRY_DELAY: int = 60
MAX_ERROR_LENGTH: int = 500

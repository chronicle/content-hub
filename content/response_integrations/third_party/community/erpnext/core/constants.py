from __future__ import annotations

INTEGRATION_IDENTIFIER: str = "ERPNext"
REQUEST_TIMEOUT: int = 60
PAGE_SIZE: int = 500
MAX_ATTEMPTS: int = 4
RETRY_STATUS_CODES: tuple[int, ...] = (429, 500, 502, 503, 504)
MAX_RETRY_DELAY: int = 60
MAX_ERROR_LENGTH: int = 500
ACTIVITY_FIELDS: tuple[str, ...] = (
    "name",
    "owner",
    "creation",
    "subject",
    "operation",
    "status",
    "user",
    "full_name",
    "ip_address",
)
VERSION_FIELDS: tuple[str, ...] = ("name", "owner", "creation", "ref_doctype", "docname", "data")
ACCESS_FIELDS: tuple[str, ...] = (
    "name",
    "owner",
    "creation",
    "user",
    "export_from",
    "reference_document",
    "report_name",
    "file_type",
    "method",
    "filters",
)

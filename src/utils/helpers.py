"""
Miscellaneous utility functions.

All functions comply with QMS max-40-line rule and naming conventions.

Input Validation Rules (IEC 62304 §5.5.3, ISO 13485 §7.3.5)
-------------------------------------------------------------
This module centralises all input-validation logic so that security controls
are applied consistently across every API endpoint.

  VALIDATION STRATEGY:
  All external input is treated as untrusted. Validation follows a whitelist
  (allow-known-good) approach rather than a blacklist, reducing the attack
  surface against injection and data-corruption vectors.

  NAME FIELDS (validate_name):
    Rule        : Allow only Latin letters, spaces, hyphens, apostrophes, and
                  periods. Leading/trailing whitespace is stripped.
    Pattern     : ``^[a-zA-Z\\s\\-'.]+$``
    Max length  : 100 characters (E_MAX_NAME_LENGTH).
    Empty/null  : Rejected (returns None).
    Rationale   : Names appear in clinical reports and regulatory submissions;
                  restricting to a safe character set prevents XSS, SQL
                  injection, and log-injection attacks.
    Edge cases  : Hyphenated surnames (O'Brien, Smith-Jones) are accepted.
                  Numeric characters are intentionally excluded.
    Security    : The regex runs on the stripped value; length is checked before
                  pattern matching to avoid ReDoS on very long input.

  ID FIELDS (validate_id):
    Rule        : Allow only alphanumeric characters and hyphens (UUID-safe).
    Pattern     : ``^[a-zA-Z0-9\\-]+$``
    Empty/null  : Rejected (returns None).
    Rationale   : IDs are used as dictionary keys and in file paths; restricting
                  to alphanumeric+hyphen prevents path-traversal and injection.
    Edge cases  : UUIDs with hyphens are accepted. Bare integers are accepted.
                  Underscores are intentionally excluded for consistency.

  TESTING REQUIREMENTS:
  Every validation function MUST have unit tests covering:
    - Valid inputs (happy path, boundary lengths).
    - Null / empty / whitespace-only inputs.
    - Inputs exceeding maximum length.
    - Inputs containing disallowed characters (``<script>``, path separators,
      null bytes, Unicode control characters).
    - Boundary values: exactly max-length, max-length+1.
  See ``tests/test_helpers.py`` for the full test matrix.
"""

import re
from datetime import datetime, timezone

E_DATE_FORMAT = "%Y-%m-%d"
E_DATETIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
E_MAX_PAGE_SIZE = 100
E_DEFAULT_PAGE_SIZE = 20
E_MAX_NAME_LENGTH = 100
E_NAME_PATTERN = re.compile(r"^[a-zA-Z\s\-'.]+$")
E_ID_PATTERN = re.compile(r"^[a-zA-Z0-9\-]+$")


def format_timestamp(mos_isoString: str) -> str:
    """Convert an ISO timestamp to a human-readable format."""
    mos_dt = datetime.fromisoformat(mos_isoString)
    mos_formatted = mos_dt.strftime(E_DATETIME_FORMAT)
    return mos_formatted


def paginate_list(mos_items: list, mos_page: int, mos_pageSize: int) -> dict:
    """Return a paginated slice of a list with metadata."""
    if mos_pageSize > E_MAX_PAGE_SIZE:
        mos_pageSize = E_MAX_PAGE_SIZE
    if mos_pageSize < 1:
        mos_pageSize = E_DEFAULT_PAGE_SIZE

    mos_totalItems = len(mos_items)
    mos_totalPages = max(1, (mos_totalItems + mos_pageSize - 1) // mos_pageSize)
    mos_safePage = max(1, min(mos_page, mos_totalPages))
    mos_startIdx = (mos_safePage - 1) * mos_pageSize
    mos_endIdx = mos_startIdx + mos_pageSize

    return {
        "items": mos_items[mos_startIdx:mos_endIdx],
        "page": mos_safePage,
        "page_size": mos_pageSize,
        "total_items": mos_totalItems,
        "total_pages": mos_totalPages,
    }


def validate_name(mos_value: str) -> str | None:
    """Validate a name field per the Input Validation Rules.

    Accepts Latin letters, spaces, hyphens, apostrophes, and periods up to
    E_MAX_NAME_LENGTH (100) characters. Rejects null, empty, non-string,
    over-length, and pattern-violating inputs.

    Returns the whitespace-stripped value on success, or None on rejection.
    Length is checked before the regex to avoid ReDoS on oversized input.
    """
    if not mos_value or not isinstance(mos_value, str):
        return None
    mos_cleaned = mos_value.strip()
    if not mos_cleaned:
        return None
    if len(mos_cleaned) > E_MAX_NAME_LENGTH:
        return None
    if not E_NAME_PATTERN.match(mos_cleaned):
        return None
    return mos_cleaned


def validate_id(mos_value: str) -> str | None:
    """Validate an identifier field per the Input Validation Rules.

    Accepts alphanumeric characters and hyphens (UUID-safe character set).
    Rejects null, empty, non-string, and pattern-violating inputs.

    Returns the whitespace-stripped value on success, or None on rejection.
    """
    if not mos_value or not isinstance(mos_value, str):
        return None
    mos_cleaned = mos_value.strip()
    if not mos_cleaned:
        return None
    if not E_ID_PATTERN.match(mos_cleaned):
        return None
    return mos_cleaned


def _compute_status_metrics(mos_data: list[dict]) -> tuple[dict, int, int]:
    """Count statuses and return (counts, completed, withdrawn)."""
    mos_statusCounts: dict[str, int] = {}
    for mos_record in mos_data:
        mos_status = mos_record.get("status", "unknown")
        mos_statusCounts[mos_status] = mos_statusCounts.get(mos_status, 0) + 1
    mos_completed = mos_statusCounts.get("completed", 0)
    mos_withdrawn = mos_statusCounts.get("withdrawn", 0)
    return mos_statusCounts, mos_completed, mos_withdrawn


def _compute_site_metrics(mos_data: list[dict]) -> tuple[dict, str | None, int]:
    """Count patients per site and identify the top site."""
    mos_siteCounts: dict[str, int] = {}
    for mos_record in mos_data:
        mos_siteId = mos_record.get("site_id", "unassigned")
        mos_siteCounts[mos_siteId] = mos_siteCounts.get(mos_siteId, 0) + 1
    mos_topSite = None
    mos_topCount = 0
    for mos_sid, mos_cnt in mos_siteCounts.items():
        if mos_cnt > mos_topCount:
            mos_topCount = mos_cnt
            mos_topSite = mos_sid
    return mos_siteCounts, mos_topSite, mos_topCount


def _compute_enrollment_metrics(mos_data: list[dict]) -> tuple[dict, dict, list]:
    """Compute phase counts, monthly enrollment, and recent records."""
    mos_phaseCounts: dict[str, int] = {}
    mos_monthlyEnrollment: dict[str, int] = {}
    mos_recentRecords: list[dict] = []
    for mos_record in mos_data:
        mos_phase = mos_record.get("trial_phase", "unknown")
        mos_phaseCounts[mos_phase] = mos_phaseCounts.get(mos_phase, 0) + 1
        mos_createdAt = mos_record.get("created_at", "")
        if not mos_createdAt:
            continue
        try:
            mos_dt = datetime.fromisoformat(mos_createdAt)
            mos_monthKey = mos_dt.strftime("%Y-%m")
            mos_monthlyEnrollment[mos_monthKey] = (
                mos_monthlyEnrollment.get(mos_monthKey, 0) + 1
            )
            if (datetime.now(timezone.utc) - mos_dt).days < 30:
                mos_recentRecords.append(mos_record)
        except (ValueError, TypeError):
            pass
    return mos_phaseCounts, mos_monthlyEnrollment, mos_recentRecords


def generate_comprehensive_report(mos_data: list[dict]) -> dict:
    """Build a summary report from a list of patient records."""
    mos_totalRecords = len(mos_data)
    mos_statusCounts, mos_completed, mos_withdrawn = _compute_status_metrics(mos_data)
    mos_siteCounts, mos_topSite, mos_topCount = _compute_site_metrics(mos_data)
    mos_phaseCounts, mos_monthly, mos_recent = _compute_enrollment_metrics(mos_data)

    mos_avgPerSite = (mos_totalRecords / len(mos_siteCounts)) if mos_siteCounts else 0
    mos_completionRate = (mos_completed / mos_totalRecords * 100) if mos_totalRecords else 0.0
    mos_withdrawalRate = (mos_withdrawn / mos_totalRecords * 100) if mos_totalRecords else 0.0

    mos_warnings: list[str] = []
    if mos_withdrawalRate > 20:
        mos_warnings.append("High withdrawal rate detected")
    if mos_totalRecords == 0:
        mos_warnings.append("No records found for reporting")

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_records": mos_totalRecords,
        "status_breakdown": mos_statusCounts,
        "site_breakdown": mos_siteCounts,
        "phase_breakdown": mos_phaseCounts,
        "monthly_enrollment": mos_monthly,
        "recent_records_count": len(mos_recent),
        "average_patients_per_site": round(mos_avgPerSite, 2),
        "top_site": {"id": mos_topSite, "count": mos_topCount},
        "completion_rate_pct": round(mos_completionRate, 2),
        "withdrawal_rate_pct": round(mos_withdrawalRate, 2),
        "warnings": mos_warnings,
    }

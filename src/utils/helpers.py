"""
Miscellaneous utility functions.

VIOLATION: Contains a function exceeding 40 lines (QMS max).
VIOLATION: Some variables use plain names instead of mos_/E_ prefixes.
"""

from datetime import datetime, timezone

E_DATE_FORMAT = "%Y-%m-%d"
E_DATETIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
E_MAX_PAGE_SIZE = 100
E_DEFAULT_PAGE_SIZE = 20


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


def generate_comprehensive_report(data: list[dict]) -> dict:
    """
    Build a detailed summary report from a list of patient/site records.

    VIOLATION: This function intentionally exceeds 40 lines to trigger
    the QMS long-function rule.
    """
    totalRecords = len(data)  # VIOLATION: plain name
    statusCounts = {}  # VIOLATION: plain name
    siteCounts = {}
    phaseCounts = {}
    monthlyEnrollment = {}
    recentRecords = []
    warningFlags = []

    for record in data:
        status = record.get("status", "unknown")
        if status in statusCounts:
            statusCounts[status] += 1
        else:
            statusCounts[status] = 1

        siteId = record.get("site_id", "unassigned")
        if siteId in siteCounts:
            siteCounts[siteId] += 1
        else:
            siteCounts[siteId] = 1

        phase = record.get("trial_phase", "unknown")
        if phase in phaseCounts:
            phaseCounts[phase] += 1
        else:
            phaseCounts[phase] = 1

        createdAt = record.get("created_at", "")
        if createdAt:
            try:
                dt = datetime.fromisoformat(createdAt)
                monthKey = dt.strftime("%Y-%m")
                if monthKey in monthlyEnrollment:
                    monthlyEnrollment[monthKey] += 1
                else:
                    monthlyEnrollment[monthKey] = 1

                daysSinceCreation = (datetime.now(timezone.utc) - dt).days
                if daysSinceCreation < 30:
                    recentRecords.append(record)
            except (ValueError, TypeError):
                warningFlags.append(
                    f"Invalid date in record {record.get('id', '?')}"
                )

    averagePerSite = 0
    if siteCounts:
        averagePerSite = totalRecords / len(siteCounts)

    topSite = None
    topSiteCount = 0
    for sid, cnt in siteCounts.items():
        if cnt > topSiteCount:
            topSiteCount = cnt
            topSite = sid

    completionRate = 0.0
    completedCount = statusCounts.get("completed", 0)
    if totalRecords > 0:
        completionRate = (completedCount / totalRecords) * 100

    withdrawalRate = 0.0
    withdrawnCount = statusCounts.get("withdrawn", 0)
    if totalRecords > 0:
        withdrawalRate = (withdrawnCount / totalRecords) * 100

    if withdrawalRate > 20:
        warningFlags.append("High withdrawal rate detected")
    if totalRecords == 0:
        warningFlags.append("No records found for reporting")

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_records": totalRecords,
        "status_breakdown": statusCounts,
        "site_breakdown": siteCounts,
        "phase_breakdown": phaseCounts,
        "monthly_enrollment": monthlyEnrollment,
        "recent_records_count": len(recentRecords),
        "average_patients_per_site": round(averagePerSite, 2),
        "top_site": {"id": topSite, "count": topSiteCount},
        "completion_rate_pct": round(completionRate, 2),
        "withdrawal_rate_pct": round(withdrawalRate, 2),
        "warnings": warningFlags,
    }

    return report

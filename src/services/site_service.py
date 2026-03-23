"""
Site CRUD service -- manages clinical trial sites.

All operations are audit-logged with user identity, client IP,
timestamps, and hash-chained immutability.
"""

import logging
from datetime import datetime, timezone

from flask import g, request

from src.models import (
    E_ACTIVE_STATUS,
    E_MAX_PATIENTS_PER_SITE,
    mos_siteStore,
    append_audit_entry,
    create_site_record,
)
from src.utils.auth import E_VALID_ROLES

E_SITE_NOT_FOUND = "Site not found"

mos_logger = logging.getLogger(__name__)


def _validated_role() -> str:
    """Extract and validate user_role from Flask g, defaulting to 'unknown'."""
    mos_role = getattr(g, "user_role", "unknown")
    if mos_role not in E_VALID_ROLES and mos_role != "system":
        mos_logger.warning("SECURITY: unexpected user_role '%s' in audit context", mos_role)
        return "unknown"
    return mos_role


def _log_audit(mos_action: str, mos_resourceId: str, mos_details: str = "") -> None:
    """Append an immutable audit entry for a site operation."""
    mos_userId = getattr(g, "user_id", "system")
    mos_userRole = _validated_role()
    mos_clientIp = request.remote_addr if request else "unknown"
    append_audit_entry({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "user_id": mos_userId,
        "user_role": mos_userRole,
        "client_ip": mos_clientIp,
        "action": mos_action,
        "resource_type": "site",
        "resource_id": mos_resourceId,
        "details": mos_details,
    })
    mos_logger.info(
        "AUDIT: %s %s by user=%s role=%s ip=%s",
        mos_action, mos_resourceId, mos_userId, mos_userRole, mos_clientIp,
    )


def get_all_sites() -> list[dict]:
    """Return all sites as a list (audit-logged for traceability)."""
    _log_audit("SITE_ACCESS_LIST", "all", "list all sites")
    return list(mos_siteStore.values())


def get_site_by_id(mos_siteId: str) -> dict | None:
    """Look up a single site by its ID (audit-logged for traceability)."""
    _log_audit("SITE_ACCESS_READ", mos_siteId, "read site record")
    return mos_siteStore.get(mos_siteId)


def create_site(
    mos_siteName: str,
    mos_principalInvestigator: str,
    mos_location: str,
) -> dict:
    """Create a new site and store it in memory."""
    mos_newSite = create_site_record(
        mos_siteName, mos_principalInvestigator, mos_location,
    )
    mos_siteStore[mos_newSite["id"]] = mos_newSite
    _log_audit("CREATE_SITE", mos_newSite["id"], f"name={mos_siteName}")
    return mos_newSite


def update_site(mos_siteId: str, mos_updates: dict) -> dict | None:
    """Update mutable fields on an existing site."""
    mos_existing = mos_siteStore.get(mos_siteId)
    if mos_existing is None:
        return None
    mos_audit_timestamp = datetime.now(timezone.utc).isoformat()
    mos_changed: list[str] = []
    for mos_key, mos_value in mos_updates.items():
        if mos_key in ("name", "principal_investigator", "location", "status"):
            mos_existing[mos_key] = mos_value
            mos_changed.append(mos_key)
    mos_existing["updated_at"] = mos_audit_timestamp
    _log_audit("UPDATE_SITE", mos_siteId, f"fields={','.join(mos_changed)}")
    return mos_existing


def delete_site(mos_siteId: str) -> bool:
    """Remove a site from the store with audit trail."""
    if mos_siteId in mos_siteStore:
        del mos_siteStore[mos_siteId]
        _log_audit("DELETE_SITE", mos_siteId)
        return True
    return False


def can_enroll_patient(mos_siteId: str) -> bool:
    """Check whether a site has capacity for another patient."""
    mos_site = mos_siteStore.get(mos_siteId)
    if mos_site is None:
        return False
    mos_currentCount = mos_site.get("patient_count", 0)
    return mos_currentCount < E_MAX_PATIENTS_PER_SITE

"""
Site CRUD service — manages clinical trial sites.
COMPLIANT — uses correct naming conventions, no PHI, no secrets.
"""

import uuid
from datetime import datetime, timezone

from src.models import (
    E_ACTIVE_STATUS,
    E_MAX_PATIENTS_PER_SITE,
    mos_siteStore,
    create_site_record,
)

E_SITE_NOT_FOUND = "Site not found"


def get_all_sites() -> list[dict]:
    """Return all sites as a list."""
    mos_siteList = list(mos_siteStore.values())
    return mos_siteList


def get_site_by_id(mos_siteId: str) -> dict | None:
    """Look up a single site by its ID."""
    mos_result = mos_siteStore.get(mos_siteId)
    return mos_result


def create_site(
    mos_siteName: str,
    mos_principalInvestigator: str,
    mos_location: str,
) -> dict:
    """Create a new site and store it in memory."""
    mos_newSite = create_site_record(
        mos_siteName, mos_principalInvestigator, mos_location
    )
    mos_siteStore[mos_newSite["id"]] = mos_newSite
    return mos_newSite


def update_site(mos_siteId: str, mos_updates: dict) -> dict | None:
    """Update mutable fields on an existing site."""
    mos_existing = mos_siteStore.get(mos_siteId)
    if mos_existing is None:
        return None
    mos_audit_timestamp = datetime.now(timezone.utc).isoformat()
    for mos_key, mos_value in mos_updates.items():
        if mos_key in ("name", "principal_investigator", "location", "status"):
            mos_existing[mos_key] = mos_value
    mos_existing["updated_at"] = mos_audit_timestamp
    return mos_existing


def delete_site(mos_siteId: str) -> bool:
    """Remove a site from the store. Returns True if deleted."""
    if mos_siteId in mos_siteStore:
        del mos_siteStore[mos_siteId]
        return True
    return False


def can_enroll_patient(mos_siteId: str) -> bool:
    """Check whether a site has capacity for another patient."""
    mos_site = mos_siteStore.get(mos_siteId)
    if mos_site is None:
        return False
    mos_currentCount = mos_site.get("patient_count", 0)
    return mos_currentCount < E_MAX_PATIENTS_PER_SITE

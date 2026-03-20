"""
In-memory data models for clinical trial patients and sites.

Uses correct naming conventions throughout:
  - E_ prefix for constants
  - mos_ prefix for mutable variables
  - mos_phi_ prefix for PHI-containing fields
"""

import json
import logging
import os
import uuid
from datetime import datetime, timezone

E_MAX_PATIENTS_PER_SITE = 500
E_DEFAULT_STATUS = "screening"
E_ACTIVE_STATUS = "active"
E_COMPLETED_STATUS = "completed"
E_WITHDRAWN_STATUS = "withdrawn"
E_DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data")

mos_patientStore: dict[str, dict] = {}
mos_siteStore: dict[str, dict] = {}
mos_auditLog: list[dict] = []
mos_audit_lastModified: str = ""

mos_logger = logging.getLogger(__name__)


def _ensure_data_dir() -> None:
    """Create the data directory if it does not exist."""
    if not os.path.isdir(E_DATA_DIR):
        os.makedirs(E_DATA_DIR, exist_ok=True)


def persist_stores() -> None:
    """Flush in-memory stores to JSON files for durability."""
    _ensure_data_dir()
    mos_patientPath = os.path.join(E_DATA_DIR, "patients.json")
    mos_sitePath = os.path.join(E_DATA_DIR, "sites.json")
    mos_auditPath = os.path.join(E_DATA_DIR, "audit.json")
    try:
        with open(mos_patientPath, "w", encoding="utf-8") as mos_fh:
            json.dump(mos_patientStore, mos_fh, indent=2)
        with open(mos_sitePath, "w", encoding="utf-8") as mos_fh:
            json.dump(mos_siteStore, mos_fh, indent=2)
        with open(mos_auditPath, "w", encoding="utf-8") as mos_fh:
            json.dump(mos_auditLog, mos_fh, indent=2)
    except OSError as mos_exc:
        mos_logger.error("Failed to persist data: %s", mos_exc)


def load_stores() -> None:
    """Load previously persisted stores from disk (if available)."""
    _ensure_data_dir()
    mos_patientPath = os.path.join(E_DATA_DIR, "patients.json")
    mos_sitePath = os.path.join(E_DATA_DIR, "sites.json")
    try:
        if os.path.isfile(mos_patientPath):
            with open(mos_patientPath, "r", encoding="utf-8") as mos_fh:
                mos_patientStore.update(json.load(mos_fh))
        if os.path.isfile(mos_sitePath):
            with open(mos_sitePath, "r", encoding="utf-8") as mos_fh:
                mos_siteStore.update(json.load(mos_fh))
    except (OSError, json.JSONDecodeError) as mos_exc:
        mos_logger.warning("Could not load persisted data: %s", mos_exc)


def create_patient_record(
    mos_phi_patientId: str,
    mos_phi_firstName: str,
    mos_phi_lastName: str,
    mos_siteId: str,
    mos_trialPhase: str = "Phase I",
) -> dict:
    """Build a new patient record dict with compliant field names."""
    mos_audit_timestamp = datetime.now(timezone.utc).isoformat()
    mos_record = {
        "id": mos_phi_patientId,
        "first_name": mos_phi_firstName,
        "last_name": mos_phi_lastName,
        "site_id": mos_siteId,
        "trial_phase": mos_trialPhase,
        "status": E_DEFAULT_STATUS,
        "created_at": mos_audit_timestamp,
        "updated_at": mos_audit_timestamp,
    }
    return mos_record


def create_site_record(
    mos_siteName: str,
    mos_principalInvestigator: str,
    mos_location: str,
) -> dict:
    """Build a new site record dict with compliant field names."""
    mos_siteId = str(uuid.uuid4())
    mos_audit_timestamp = datetime.now(timezone.utc).isoformat()
    mos_record = {
        "id": mos_siteId,
        "name": mos_siteName,
        "principal_investigator": mos_principalInvestigator,
        "location": mos_location,
        "patient_count": 0,
        "status": E_ACTIVE_STATUS,
        "created_at": mos_audit_timestamp,
        "updated_at": mos_audit_timestamp,
    }
    return mos_record

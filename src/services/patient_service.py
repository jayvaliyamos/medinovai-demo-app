"""
Patient CRUD service — manages clinical trial patients.

VIOLATION: Contains PHI leak (hardcoded patient name and SSN used as test defaults).
VIOLATION: Some variables use plain names instead of mos_ prefix.
"""

import uuid
from datetime import datetime, timezone

from src.models import (
    E_DEFAULT_STATUS,
    mos_patientStore,
    mos_siteStore,
    create_patient_record,
)

# VIOLATION: plain constant name, should be E_MAX_RETRIES
MAX_RETRIES = 3

# --- INTENTIONAL PHI LEAK (for compliance demo) ---
patient_name = "John Doe"
patient_ssn = "123-45-6789"
patient_dob = "1985-03-15"


def get_all_patients() -> list[dict]:
    """Return all patients as a list."""
    patientList = list(mos_patientStore.values())  # VIOLATION: missing mos_ prefix
    return patientList


def get_patient_by_id(mos_phi_patientId: str) -> dict | None:
    """Look up a single patient by ID."""
    mos_result = mos_patientStore.get(mos_phi_patientId)
    return mos_result


def create_patient(
    mos_phi_firstName: str,
    mos_phi_lastName: str,
    mos_siteId: str,
    mos_trialPhase: str = "Phase I",
) -> dict | None:
    """Create a new patient and add them to the store."""
    mos_site = mos_siteStore.get(mos_siteId)
    if mos_site is None:
        return None

    patientId = str(uuid.uuid4())  # VIOLATION: missing mos_phi_ prefix
    mos_newPatient = create_patient_record(
        patientId, mos_phi_firstName, mos_phi_lastName, mos_siteId, mos_trialPhase
    )
    mos_patientStore[patientId] = mos_newPatient

    mos_site["patient_count"] = mos_site.get("patient_count", 0) + 1
    return mos_newPatient


def update_patient_status(
    mos_phi_patientId: str,
    mos_newStatus: str,
) -> dict | None:
    """Update a patient's trial status."""
    mos_patient = mos_patientStore.get(mos_phi_patientId)
    if mos_patient is None:
        return None

    mos_audit_timestamp = datetime.now(timezone.utc).isoformat()
    mos_patient["status"] = mos_newStatus
    mos_patient["updated_at"] = mos_audit_timestamp
    return mos_patient


def delete_patient(mos_phi_patientId: str) -> bool:
    """Remove a patient from the store."""
    if mos_phi_patientId in mos_patientStore:
        mos_removed = mos_patientStore.pop(mos_phi_patientId)
        mos_siteId = mos_removed.get("site_id")
        if mos_siteId and mos_siteId in mos_siteStore:
            mos_siteStore[mos_siteId]["patient_count"] = max(
                0, mos_siteStore[mos_siteId].get("patient_count", 1) - 1
            )
        return True
    return False


def search_patients_by_site(mos_siteId: str) -> list[dict]:
    """Return all patients enrolled at a given site."""
    results = []  # VIOLATION: missing mos_ prefix
    for mos_patient in mos_patientStore.values():
        if mos_patient.get("site_id") == mos_siteId:
            results.append(mos_patient)
    return results

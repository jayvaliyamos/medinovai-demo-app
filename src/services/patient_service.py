"""
Patient CRUD service -- manages clinical trial patients.

All operations including PHI reads are audit-logged with user context,
client IP, timestamps, and hash-chained immutability.
Status updates are validated against allowed values.
"""

import logging
import uuid
from datetime import datetime, timezone

from flask import g, request

from src.models import (
    mos_patientStore,
    mos_siteStore,
    append_audit_entry,
    create_patient_record,
    encrypt_value,
    decrypt_value,
    E_PHI_FIELDS,
)
from src.utils.auth import E_VALID_ROLES
from src.utils.helpers import validate_name, validate_id

E_MAX_RETRIES = 3
E_VALID_STATUSES = {"screening", "active", "completed", "withdrawn", "suspended"}

mos_logger = logging.getLogger(__name__)


def _validated_role() -> str:
    """Extract and validate user_role from Flask g, defaulting to 'unknown'."""
    mos_role = getattr(g, "user_role", "unknown")
    if mos_role not in E_VALID_ROLES and mos_role != "system":
        mos_logger.warning("SECURITY: unexpected user_role '%s' in audit context", mos_role)
        return "unknown"
    return mos_role


def _log_audit(mos_action: str, mos_resourceId: str, mos_details: str = "") -> None:
    """Append an immutable audit entry for a patient operation."""
    mos_userId = getattr(g, "user_id", "system")
    mos_userRole = _validated_role()
    mos_clientIp = request.remote_addr if request else "unknown"
    append_audit_entry({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "user_id": mos_userId,
        "user_role": mos_userRole,
        "client_ip": mos_clientIp,
        "action": mos_action,
        "resource_type": "patient",
        "resource_id": mos_resourceId,
        "details": mos_details,
    })
    mos_logger.info(
        "AUDIT: %s %s by user=%s role=%s ip=%s",
        mos_action, mos_resourceId, mos_userId, mos_userRole, mos_clientIp,
    )


def get_all_patients() -> list[dict]:
    """Return all patients (logged as PHI access)."""
    _log_audit("PHI_ACCESS_LIST", "all", "list all patients")
    return list(mos_patientStore.values())


def get_patient_by_id(mos_phi_patientId: str) -> dict | None:
    """Look up a single patient by ID (logged as PHI access)."""
    _log_audit("PHI_ACCESS_READ", mos_phi_patientId, "read patient record")
    return mos_patientStore.get(mos_phi_patientId)


def create_patient(
    mos_phi_firstName: str,
    mos_phi_lastName: str,
    mos_siteId: str,
    mos_trialPhase: str = "Phase I",
) -> dict | None:
    """Create a new patient with validated inputs and PHI encryption."""
    if not validate_name(mos_phi_firstName) or not validate_name(mos_phi_lastName):
        _log_audit("VALIDATION_FAIL", "new", "invalid name fields")
        return None
    if not validate_id(mos_siteId):
        _log_audit("VALIDATION_FAIL", "new", f"invalid site_id={mos_siteId}")
        return None
    mos_site = mos_siteStore.get(mos_siteId)
    if mos_site is None:
        _log_audit("VALIDATION_FAIL", "new", f"site not found: {mos_siteId}")
        return None
    mos_phi_patientId = str(uuid.uuid4())
    mos_newPatient = create_patient_record(
        mos_phi_patientId, mos_phi_firstName, mos_phi_lastName,
        mos_siteId, mos_trialPhase,
    )
    mos_patientStore[mos_phi_patientId] = mos_newPatient
    mos_site["patient_count"] = mos_site.get("patient_count", 0) + 1
    _log_audit("CREATE_PATIENT", mos_phi_patientId, f"site={mos_siteId}")
    return mos_newPatient


def update_patient_status(
    mos_phi_patientId: str,
    mos_newStatus: str,
) -> dict | None:
    """Update a patient's status after validating against allowed values."""
    if mos_newStatus not in E_VALID_STATUSES:
        mos_logger.warning(
            "Invalid status '%s' for patient %s", mos_newStatus, mos_phi_patientId,
        )
        _log_audit(
            "VALIDATION_FAIL", mos_phi_patientId,
            f"invalid_status={mos_newStatus}",
        )
        return None

    mos_patient = mos_patientStore.get(mos_phi_patientId)
    if mos_patient is None:
        return None

    mos_oldStatus = mos_patient.get("status", "")
    mos_audit_timestamp = datetime.now(timezone.utc).isoformat()
    mos_patient["status"] = mos_newStatus
    mos_patient["updated_at"] = mos_audit_timestamp
    _log_audit(
        "UPDATE_STATUS", mos_phi_patientId,
        f"old={mos_oldStatus} new={mos_newStatus}",
    )
    return mos_patient


def delete_patient(mos_phi_patientId: str) -> bool:
    """Remove a patient from the store with audit trail."""
    if mos_phi_patientId in mos_patientStore:
        mos_removed = mos_patientStore.pop(mos_phi_patientId)
        mos_siteId = mos_removed.get("site_id")
        if mos_siteId and mos_siteId in mos_siteStore:
            mos_siteStore[mos_siteId]["patient_count"] = max(
                0, mos_siteStore[mos_siteId].get("patient_count", 1) - 1,
            )
        _log_audit("DELETE_PATIENT", mos_phi_patientId, f"site={mos_siteId}")
        return True
    return False


def search_patients_by_site(mos_siteId: str) -> list[dict]:
    """Return patients at a site (logged as PHI access)."""
    _log_audit("PHI_ACCESS_SEARCH", mos_siteId, "search patients by site")
    mos_results = []
    for mos_patient in mos_patientStore.values():
        if mos_patient.get("site_id") == mos_siteId:
            mos_results.append(mos_patient)
    return mos_results

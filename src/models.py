"""
In-memory data models for clinical trial patients and sites.

Provides JSON-file persistence with backup, audit log immutability
via SHA-256 hash chaining, and field-level encryption for PHI.
"""

import base64
import copy
import hashlib
import json
import logging
import os
import shutil
import uuid
from datetime import datetime, timezone

E_MAX_PATIENTS_PER_SITE = 500
E_DEFAULT_STATUS = "screening"
E_ACTIVE_STATUS = "active"
E_COMPLETED_STATUS = "completed"
E_WITHDRAWN_STATUS = "withdrawn"
E_DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data")
E_BACKUP_DIR = os.path.join(E_DATA_DIR, "backups")
E_PHI_FIELDS = {"first_name", "last_name"}

mos_patientStore: dict[str, dict] = {}
mos_siteStore: dict[str, dict] = {}
mos_auditLog: list[dict] = []
mos_audit_lastModified: str = ""
mos_auditChainHash: str = "0" * 64

mos_logger = logging.getLogger(__name__)


def _get_encryption_key() -> bytes:
    """Derive a 32-byte key from the APP_ENCRYPTION_KEY env var."""
    mos_raw = os.environ.get("APP_ENCRYPTION_KEY", "default-dev-key-change-in-prod")
    return hashlib.sha256(mos_raw.encode()).digest()


def encrypt_value(mos_plaintext: str) -> str:
    """XOR-encrypt a string and return base64 (for demo; use AES in production)."""
    mos_key = _get_encryption_key()
    mos_encrypted = bytes(
        mos_key[i % len(mos_key)] ^ b for i, b in enumerate(mos_plaintext.encode("utf-8"))
    )
    return "ENC:" + base64.b64encode(mos_encrypted).decode("ascii")


def decrypt_value(mos_ciphertext: str) -> str:
    """Reverse XOR encryption from encrypt_value."""
    if not mos_ciphertext.startswith("ENC:"):
        return mos_ciphertext
    mos_key = _get_encryption_key()
    mos_raw = base64.b64decode(mos_ciphertext[4:])
    mos_decrypted = bytes(mos_key[i % len(mos_key)] ^ b for i, b in enumerate(mos_raw))
    return mos_decrypted.decode("utf-8")


def _encrypt_phi_fields(mos_record: dict) -> dict:
    """Return a copy of the record with PHI fields encrypted."""
    mos_copy = dict(mos_record)
    for mos_field in E_PHI_FIELDS:
        if mos_field in mos_copy and not str(mos_copy[mos_field]).startswith("ENC:"):
            mos_copy[mos_field] = encrypt_value(str(mos_copy[mos_field]))
    return mos_copy


def _decrypt_phi_fields(mos_record: dict) -> dict:
    """Return a copy of the record with PHI fields decrypted."""
    mos_copy = dict(mos_record)
    for mos_field in E_PHI_FIELDS:
        if mos_field in mos_copy and str(mos_copy[mos_field]).startswith("ENC:"):
            mos_copy[mos_field] = decrypt_value(str(mos_copy[mos_field]))
    return mos_copy


def _ensure_data_dir() -> None:
    """Create the data and backup directories if they do not exist."""
    os.makedirs(E_DATA_DIR, exist_ok=True)
    os.makedirs(E_BACKUP_DIR, exist_ok=True)


def _safe_write_json(mos_path: str, mos_data) -> None:
    """Atomically write JSON: write to .tmp then rename."""
    mos_tmpPath = mos_path + ".tmp"
    try:
        with open(mos_tmpPath, "w", encoding="utf-8") as mos_fh:
            json.dump(mos_data, mos_fh, indent=2)
        if os.path.exists(mos_path):
            os.replace(mos_tmpPath, mos_path)
        else:
            os.rename(mos_tmpPath, mos_path)
    except OSError as mos_exc:
        mos_logger.error("Failed to write %s: %s", mos_path, mos_exc)
        if os.path.exists(mos_tmpPath):
            os.remove(mos_tmpPath)
        raise


def _create_backup() -> None:
    """Copy current data files into the backups directory."""
    mos_timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for mos_name in ("patients.json", "sites.json", "audit.json"):
        mos_src = os.path.join(E_DATA_DIR, mos_name)
        if os.path.isfile(mos_src):
            mos_dst = os.path.join(E_BACKUP_DIR, f"{mos_timestamp}_{mos_name}")
            try:
                shutil.copy2(mos_src, mos_dst)
            except OSError as mos_exc:
                mos_logger.warning("Backup failed for %s: %s", mos_name, mos_exc)


def persist_stores() -> None:
    """Flush in-memory stores to JSON files with backup."""
    _ensure_data_dir()
    _create_backup()
    mos_encryptedPatients = {
        mos_k: _encrypt_phi_fields(mos_v) for mos_k, mos_v in mos_patientStore.items()
    }
    _safe_write_json(os.path.join(E_DATA_DIR, "patients.json"), mos_encryptedPatients)
    _safe_write_json(os.path.join(E_DATA_DIR, "sites.json"), mos_siteStore)
    _safe_write_json(os.path.join(E_DATA_DIR, "audit.json"), mos_auditLog)
    mos_logger.info("Data persisted successfully with backup")


def load_stores() -> None:
    """Load previously persisted stores from disk (if available)."""
    _ensure_data_dir()
    _load_json_into(os.path.join(E_DATA_DIR, "patients.json"), mos_patientStore, True)
    _load_json_into(os.path.join(E_DATA_DIR, "sites.json"), mos_siteStore, False)


def _load_json_into(mos_path: str, mos_store: dict, mos_decryptPhi: bool) -> None:
    """Load a JSON file into a store dict."""
    try:
        if os.path.isfile(mos_path):
            with open(mos_path, "r", encoding="utf-8") as mos_fh:
                mos_data = json.load(mos_fh)
            if mos_decryptPhi:
                mos_data = {k: _decrypt_phi_fields(v) for k, v in mos_data.items()}
            mos_store.update(mos_data)
    except (OSError, json.JSONDecodeError) as mos_exc:
        mos_logger.warning("Could not load %s: %s", mos_path, mos_exc)


def compute_audit_hash(mos_entry: dict, mos_prevHash: str) -> str:
    """Compute a SHA-256 chain hash for an audit entry."""
    mos_payload = json.dumps(mos_entry, sort_keys=True) + mos_prevHash
    return hashlib.sha256(mos_payload.encode("utf-8")).hexdigest()


def append_audit_entry(mos_entry: dict) -> None:
    """Append an immutable, hash-chained audit entry."""
    global mos_auditChainHash
    mos_sanitized = _sanitize_audit_entry(mos_entry)
    mos_sanitized["prev_hash"] = mos_auditChainHash
    mos_sanitized["hash"] = compute_audit_hash(mos_sanitized, mos_auditChainHash)
    mos_auditChainHash = mos_sanitized["hash"]
    mos_auditLog.append(mos_sanitized)


def _sanitize_audit_entry(mos_entry: dict) -> dict:
    """Strip non-printable characters and limit field lengths."""
    mos_clean: dict = {}
    for mos_key, mos_val in mos_entry.items():
        if isinstance(mos_val, str):
            mos_safeVal = "".join(ch for ch in mos_val if ch.isprintable())[:500]
            mos_clean[mos_key] = mos_safeVal
        else:
            mos_clean[mos_key] = mos_val
    return mos_clean


def create_patient_record(
    mos_phi_patientId: str,
    mos_phi_firstName: str,
    mos_phi_lastName: str,
    mos_siteId: str,
    mos_trialPhase: str = "Phase I",
) -> dict:
    """Build a new patient record dict with compliant field names."""
    mos_audit_timestamp = datetime.now(timezone.utc).isoformat()
    return {
        "id": mos_phi_patientId,
        "first_name": mos_phi_firstName,
        "last_name": mos_phi_lastName,
        "site_id": mos_siteId,
        "trial_phase": mos_trialPhase,
        "status": E_DEFAULT_STATUS,
        "created_at": mos_audit_timestamp,
        "updated_at": mos_audit_timestamp,
    }


def create_site_record(
    mos_siteName: str,
    mos_principalInvestigator: str,
    mos_location: str,
) -> dict:
    """Build a new site record dict with compliant field names."""
    mos_siteId = str(uuid.uuid4())
    mos_audit_timestamp = datetime.now(timezone.utc).isoformat()
    return {
        "id": mos_siteId,
        "name": mos_siteName,
        "principal_investigator": mos_principalInvestigator,
        "location": mos_location,
        "patient_count": 0,
        "status": E_ACTIVE_STATUS,
        "created_at": mos_audit_timestamp,
        "updated_at": mos_audit_timestamp,
    }

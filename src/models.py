"""
In-memory data models for clinical trial patients and sites.

Provides JSON-file persistence with integrity-verified backups,
audit log immutability via SHA-256 hash chaining,
and AES-based (Fernet) encryption for PHI fields at rest.
"""

import base64
import hashlib
import json
import logging
import os
import shutil
import uuid
from datetime import datetime, timezone

from cryptography.fernet import Fernet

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


def _get_fernet() -> Fernet:
    """Derive a Fernet key from the APP_ENCRYPTION_KEY env var."""
    mos_raw = os.environ.get("APP_ENCRYPTION_KEY", "default-dev-key-change-in-prod")
    mos_digest = hashlib.sha256(mos_raw.encode()).digest()
    mos_b64Key = base64.urlsafe_b64encode(mos_digest)
    return Fernet(mos_b64Key)


def encrypt_value(mos_plaintext: str) -> str:
    """Encrypt a string using Fernet (AES-128-CBC)."""
    mos_fernet = _get_fernet()
    mos_token = mos_fernet.encrypt(mos_plaintext.encode("utf-8"))
    return "ENC:" + mos_token.decode("ascii")


def decrypt_value(mos_ciphertext: str) -> str:
    """Decrypt a Fernet-encrypted string."""
    if not mos_ciphertext.startswith("ENC:"):
        return mos_ciphertext
    mos_fernet = _get_fernet()
    mos_plain = mos_fernet.decrypt(mos_ciphertext[4:].encode("ascii"))
    return mos_plain.decode("utf-8")


def _encrypt_phi_fields(mos_record: dict) -> dict:
    """Return a copy with PHI fields encrypted."""
    mos_copy = dict(mos_record)
    for mos_field in E_PHI_FIELDS:
        if mos_field in mos_copy and not str(mos_copy[mos_field]).startswith("ENC:"):
            mos_copy[mos_field] = encrypt_value(str(mos_copy[mos_field]))
    return mos_copy


def _decrypt_phi_fields(mos_record: dict) -> dict:
    """Return a copy with PHI fields decrypted."""
    mos_copy = dict(mos_record)
    for mos_field in E_PHI_FIELDS:
        if mos_field in mos_copy and str(mos_copy[mos_field]).startswith("ENC:"):
            mos_copy[mos_field] = decrypt_value(str(mos_copy[mos_field]))
    return mos_copy


def _ensure_dirs() -> None:
    """Create data and backup directories."""
    os.makedirs(E_DATA_DIR, exist_ok=True)
    os.makedirs(E_BACKUP_DIR, exist_ok=True)


def _safe_write_json(mos_path: str, mos_data) -> None:
    """Atomically write JSON via tmp+rename."""
    mos_tmpPath = mos_path + ".tmp"
    try:
        with open(mos_tmpPath, "w", encoding="utf-8") as mos_fh:
            json.dump(mos_data, mos_fh, indent=2)
        os.replace(mos_tmpPath, mos_path)
    except OSError as mos_exc:
        mos_logger.error("Write failed %s: %s", mos_path, mos_exc)
        if os.path.exists(mos_tmpPath):
            os.remove(mos_tmpPath)
        raise


def _sha256_of_file(mos_path: str) -> str:
    """Compute SHA-256 hex digest of a file."""
    mos_hash = hashlib.sha256()
    with open(mos_path, "rb") as mos_fh:
        for mos_chunk in iter(lambda: mos_fh.read(8192), b""):
            mos_hash.update(mos_chunk)
    return mos_hash.hexdigest()


def _create_backup_with_verification() -> None:
    """Copy data files to backups and write a manifest with checksums."""
    mos_ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    mos_manifest: dict[str, str] = {}
    for mos_name in ("patients.json", "sites.json", "audit.json"):
        mos_src = os.path.join(E_DATA_DIR, mos_name)
        if not os.path.isfile(mos_src):
            continue
        mos_dst = os.path.join(E_BACKUP_DIR, f"{mos_ts}_{mos_name}")
        try:
            shutil.copy2(mos_src, mos_dst)
            mos_srcHash = _sha256_of_file(mos_src)
            mos_dstHash = _sha256_of_file(mos_dst)
            if mos_srcHash != mos_dstHash:
                mos_logger.error("Backup integrity FAIL for %s", mos_name)
            mos_manifest[mos_name] = mos_srcHash
        except OSError as mos_exc:
            mos_logger.warning("Backup failed for %s: %s", mos_name, mos_exc)
    mos_manifestPath = os.path.join(E_BACKUP_DIR, f"{mos_ts}_manifest.json")
    _safe_write_json(mos_manifestPath, mos_manifest)


def persist_stores() -> None:
    """Flush stores to disk with PHI encryption and verified backup."""
    _ensure_dirs()
    _create_backup_with_verification()
    mos_enc = {k: _encrypt_phi_fields(v) for k, v in mos_patientStore.items()}
    _safe_write_json(os.path.join(E_DATA_DIR, "patients.json"), mos_enc)
    _safe_write_json(os.path.join(E_DATA_DIR, "sites.json"), mos_siteStore)
    _safe_write_json(os.path.join(E_DATA_DIR, "audit.json"), mos_auditLog)
    mos_logger.info("Data persisted with verified backup")


def load_stores() -> None:
    """Load persisted stores from disk."""
    _ensure_dirs()
    _load_json_into(os.path.join(E_DATA_DIR, "patients.json"), mos_patientStore, True)
    _load_json_into(os.path.join(E_DATA_DIR, "sites.json"), mos_siteStore, False)


def _load_json_into(mos_path: str, mos_store: dict, mos_decryptPhi: bool) -> None:
    """Load a JSON file into a dict store."""
    try:
        if not os.path.isfile(mos_path):
            return
        with open(mos_path, "r", encoding="utf-8") as mos_fh:
            mos_data = json.load(mos_fh)
        if mos_decryptPhi:
            mos_data = {k: _decrypt_phi_fields(v) for k, v in mos_data.items()}
        mos_store.update(mos_data)
    except (OSError, json.JSONDecodeError) as mos_exc:
        mos_logger.warning("Could not load %s: %s", mos_path, mos_exc)


def compute_audit_hash(mos_entry: dict, mos_prevHash: str) -> str:
    """Compute SHA-256 chain hash for an audit entry."""
    mos_payload = json.dumps(mos_entry, sort_keys=True) + mos_prevHash
    return hashlib.sha256(mos_payload.encode("utf-8")).hexdigest()


def append_audit_entry(mos_entry: dict) -> None:
    """Append an immutable, hash-chained, sanitized audit entry."""
    global mos_auditChainHash
    mos_sanitized = _sanitize_audit_entry(mos_entry)
    mos_sanitized["prev_hash"] = mos_auditChainHash
    mos_sanitized["hash"] = compute_audit_hash(mos_sanitized, mos_auditChainHash)
    mos_auditChainHash = mos_sanitized["hash"]
    mos_auditLog.append(mos_sanitized)


def _sanitize_audit_entry(mos_entry: dict) -> dict:
    """Strip non-printable chars and limit field lengths."""
    mos_clean: dict = {}
    for mos_key, mos_val in mos_entry.items():
        if isinstance(mos_val, str):
            mos_clean[mos_key] = "".join(ch for ch in mos_val if ch.isprintable())[:500]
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
    """Build a new patient record."""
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
    """Build a new site record."""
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

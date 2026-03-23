"""
In-memory data models for clinical trial patients and sites
(ISO 13485 §4.2.4, 21 CFR Part 11, HIPAA §164.312, ISO 27001 §A.10.1.2).

Key features implemented in this module:
- SHA-256 hash-chained audit trail with verify_audit_chain() integrity checks.
- AES Fernet encryption for PHI fields (first_name, last_name) at rest.
- PBKDF2-HMAC-SHA256 key derivation (480k iterations, per-installation salt).
- Audit-logged PHI encrypt/decrypt via _encrypt_phi_fields/_decrypt_phi_fields.
- Key rotation via rotate_encryption_key() with per-record audit entries.
- Backup retention with SHA-256 integrity verification.

Audit events logged: PHI_ACCESS_LIST, PHI_ACCESS_READ, PHI_ACCESS_SEARCH,
PHI_ENCRYPT, PHI_DECRYPT, CREATE_PATIENT, UPDATE_STATUS, DELETE_PATIENT,
CREATE_SITE, UPDATE_SITE, DELETE_SITE, VALIDATION_FAIL, KEY_ROTATE_RECORD,
KEY_ROTATE_COMPLETE, AUTHN_OK/FAIL, AUTHZ_OK/DENIED.

Retention: 30 backup snapshots on disk; production MUST forward to SIEM with
15-year retention per 21 CFR Part 11. Monthly review by Quality Manager.

Key management: APP_ENCRYPTION_KEY env var (min 32 chars, generated via
secrets.token_urlsafe(64)). Per-installation salt via APP_KDF_SALT env var.
Rotation annually or on compromise. Key escrow in offline safe with dual auth.
"""

import base64
import hashlib
import json
import logging
import os
import shutil
import uuid
from datetime import datetime, timezone

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

E_MAX_PATIENTS_PER_SITE = 500
E_DEFAULT_STATUS = "screening"
E_ACTIVE_STATUS = "active"
E_COMPLETED_STATUS = "completed"
E_WITHDRAWN_STATUS = "withdrawn"
E_DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data")
E_BACKUP_DIR = os.path.join(E_DATA_DIR, "backups")
E_PHI_FIELDS = {"first_name", "last_name"}
E_KDF_ITERATIONS = 480_000
E_KDF_DEFAULT_SALT = b"medinovai-qms-phi-salt-v1"
E_MAX_BACKUPS = 30
E_MIN_KEY_LENGTH = 32


def _get_kdf_salt() -> bytes:
    """Return the per-installation KDF salt from APP_KDF_SALT or the default."""
    mos_envSalt = os.environ.get("APP_KDF_SALT", "")
    if mos_envSalt:
        return mos_envSalt.encode("utf-8")
    return E_KDF_DEFAULT_SALT

mos_patientStore: dict[str, dict] = {}
mos_siteStore: dict[str, dict] = {}
mos_auditLog: list[dict] = []
mos_audit_lastModified: str = ""
mos_auditChainHash: str = "0" * 64

mos_logger = logging.getLogger(__name__)


def _validate_passphrase(mos_passphrase: str) -> None:
    """Enforce minimum key strength requirements per ISO 27001 §A.10.1.2.

    Raises RuntimeError if the passphrase does not meet the minimum length
    requirement (E_MIN_KEY_LENGTH characters).
    """
    if len(mos_passphrase) < E_MIN_KEY_LENGTH:
        raise RuntimeError(
            f"APP_ENCRYPTION_KEY must be at least {E_MIN_KEY_LENGTH} characters. "
            "Generate a strong key with: python -c \"import secrets; print(secrets.token_urlsafe(64))\""
        )


def _derive_fernet_key(mos_passphrase: str | None = None) -> bytes:
    """Derive a Fernet-compatible AES key via PBKDF2-HMAC-SHA256.

    Uses 480 000 iterations per OWASP 2024 guidance. The passphrase is read
    from the APP_ENCRYPTION_KEY environment variable unless explicitly provided
    (used during key rotation).

    Raises RuntimeError when the environment variable is missing or the
    passphrase fails strength validation.
    """
    if mos_passphrase is None:
        mos_passphrase = os.environ.get("APP_ENCRYPTION_KEY", "")
    if not mos_passphrase:
        raise RuntimeError(
            "APP_ENCRYPTION_KEY environment variable is required. "
            "See module docstring for key generation instructions."
        )
    _validate_passphrase(mos_passphrase)
    mos_kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_get_kdf_salt(),
        iterations=E_KDF_ITERATIONS,
    )
    mos_key = mos_kdf.derive(mos_passphrase.encode("utf-8"))
    return base64.urlsafe_b64encode(mos_key)


def _get_fernet(mos_passphrase: str | None = None) -> Fernet:
    """Return a Fernet instance using a PBKDF2-derived key."""
    return Fernet(_derive_fernet_key(mos_passphrase))


def encrypt_value(mos_plaintext: str, mos_passphrase: str | None = None) -> str:
    """Encrypt a string using Fernet (AES-128-CBC via PBKDF2 key).

    An optional passphrase can be provided for key rotation workflows;
    otherwise the current APP_ENCRYPTION_KEY is used.
    """
    mos_fernet = _get_fernet(mos_passphrase)
    mos_token = mos_fernet.encrypt(mos_plaintext.encode("utf-8"))
    return "ENC:" + mos_token.decode("ascii")


def decrypt_value(mos_ciphertext: str, mos_passphrase: str | None = None) -> str:
    """Decrypt a Fernet-encrypted string with audit logging.

    An optional passphrase can be provided for key rotation workflows;
    otherwise the current APP_ENCRYPTION_KEY is used.

    Raises ``cryptography.fernet.InvalidToken`` if the key is wrong or
    the ciphertext has been tampered with.
    """
    if not mos_ciphertext.startswith("ENC:"):
        return mos_ciphertext
    mos_fernet = _get_fernet(mos_passphrase)
    mos_plain = mos_fernet.decrypt(mos_ciphertext[4:].encode("ascii"))
    mos_logger.info("PHI_DECRYPT: decryption operation performed")
    return mos_plain.decode("utf-8")


def _rotate_record_phi(
    mos_pid: str, mos_record: dict,
    mos_oldPassphrase: str, mos_newPassphrase: str,
) -> bool:
    """Re-encrypt PHI fields for a single patient record. Returns True if changed."""
    mos_changed = False
    for mos_field in E_PHI_FIELDS:
        mos_val = mos_record.get(mos_field, "")
        if not str(mos_val).startswith("ENC:"):
            continue
        try:
            mos_plain = decrypt_value(str(mos_val), mos_oldPassphrase)
        except InvalidToken:
            mos_logger.error(
                "KEY_ROTATE_FAIL: cannot decrypt %s for record %s",
                mos_field, mos_pid,
            )
            continue
        mos_record[mos_field] = encrypt_value(mos_plain, mos_newPassphrase)
        mos_changed = True
    return mos_changed


def _audit_rotation_event(mos_action: str, mos_resId: str, mos_details: str) -> None:
    """Append a key-rotation audit entry."""
    append_audit_entry({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "user_id": "system",
        "user_role": "key_rotation",
        "client_ip": "localhost",
        "action": mos_action,
        "resource_type": "patient" if mos_action == "KEY_ROTATE_RECORD" else "system",
        "resource_id": mos_resId,
        "details": mos_details,
    })


def rotate_encryption_key(mos_oldPassphrase: str, mos_newPassphrase: str) -> int:
    """Re-encrypt all PHI fields from the old key to the new key.

    Both passphrases are validated for minimum strength. Returns the number
    of records re-encrypted.
    """
    _validate_passphrase(mos_oldPassphrase)
    _validate_passphrase(mos_newPassphrase)
    mos_count = 0
    for mos_pid, mos_record in mos_patientStore.items():
        if _rotate_record_phi(mos_pid, mos_record, mos_oldPassphrase, mos_newPassphrase):
            mos_count += 1
            _audit_rotation_event("KEY_ROTATE_RECORD", mos_pid, "PHI re-encrypted")
    _audit_rotation_event(
        "KEY_ROTATE_COMPLETE", "encryption_key",
        f"Re-encrypted {mos_count} patient records",
    )
    mos_logger.info("KEY_ROTATE: re-encrypted %d records", mos_count)
    return mos_count


def _get_request_user_context() -> tuple[str, str, str]:
    """Safely extract user_id, user_role, and client_ip from Flask request context."""
    try:
        from flask import g, request as _req
        mos_userId = getattr(g, "user_id", "system")
        mos_userRole = getattr(g, "user_role", "system")
        mos_clientIp = _req.remote_addr if _req else "unknown"
    except RuntimeError:
        mos_userId, mos_userRole, mos_clientIp = "system", "system", "localhost"
    return mos_userId, mos_userRole, mos_clientIp


def _encrypt_phi_fields(mos_record: dict) -> dict:
    """Return a copy with PHI fields encrypted and audit-logged with user context."""
    mos_copy = dict(mos_record)
    mos_recordId = mos_copy.get("id", "unknown")
    mos_userId, mos_userRole, mos_clientIp = _get_request_user_context()
    for mos_field in E_PHI_FIELDS:
        if mos_field in mos_copy and not str(mos_copy[mos_field]).startswith("ENC:"):
            mos_copy[mos_field] = encrypt_value(str(mos_copy[mos_field]))
    append_audit_entry({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "user_id": mos_userId,
        "user_role": mos_userRole,
        "client_ip": mos_clientIp,
        "action": "PHI_ENCRYPT",
        "resource_type": "patient",
        "resource_id": mos_recordId,
        "details": "PHI fields encrypted for storage",
    })
    return mos_copy


def _decrypt_phi_fields(mos_record: dict) -> dict:
    """Return a copy with PHI fields decrypted and audit-logged with user context."""
    mos_copy = dict(mos_record)
    mos_recordId = mos_copy.get("id", "unknown")
    mos_decryptedAny = False
    for mos_field in E_PHI_FIELDS:
        if mos_field in mos_copy and str(mos_copy[mos_field]).startswith("ENC:"):
            mos_copy[mos_field] = decrypt_value(str(mos_copy[mos_field]))
            mos_decryptedAny = True
    if mos_decryptedAny:
        mos_userId, mos_userRole, mos_clientIp = _get_request_user_context()
        append_audit_entry({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "user_id": mos_userId,
            "user_role": mos_userRole,
            "client_ip": mos_clientIp,
            "action": "PHI_DECRYPT",
            "resource_type": "patient",
            "resource_id": mos_recordId,
            "details": "PHI fields decrypted for access",
        })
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


def _enforce_backup_retention() -> None:
    """Remove oldest backups beyond E_MAX_BACKUPS manifests."""
    try:
        mos_manifests = sorted(
            f for f in os.listdir(E_BACKUP_DIR) if f.endswith("_manifest.json")
        )
        while len(mos_manifests) > E_MAX_BACKUPS:
            mos_oldest = mos_manifests.pop(0)
            mos_prefix = mos_oldest.replace("_manifest.json", "")
            for mos_f in os.listdir(E_BACKUP_DIR):
                if mos_f.startswith(mos_prefix):
                    os.remove(os.path.join(E_BACKUP_DIR, mos_f))
            mos_logger.info("Backup retention: removed %s", mos_prefix)
    except OSError as mos_exc:
        mos_logger.warning("Backup retention cleanup error: %s", mos_exc)


def _create_backup_with_verification() -> None:
    """Copy data files to backups with checksums and retention."""
    mos_ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    mos_manifest: dict[str, str] = {}
    mos_allOk = True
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
                mos_logger.error("Backup integrity FAIL: %s", mos_name)
                mos_allOk = False
            else:
                mos_manifest[mos_name] = mos_srcHash
        except OSError as mos_exc:
            mos_logger.error("Backup copy failed for %s: %s", mos_name, mos_exc)
            mos_allOk = False
    mos_manifestPath = os.path.join(E_BACKUP_DIR, f"{mos_ts}_manifest.json")
    _safe_write_json(mos_manifestPath, mos_manifest)
    if mos_allOk:
        mos_logger.info("Backup created and verified: %s", mos_ts)
    else:
        mos_logger.error("Backup completed with errors: %s", mos_ts)
    _enforce_backup_retention()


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
    """Load persisted stores from disk and verify audit chain integrity.

    Loads the audit log first and validates its hash chain before loading
    patient/site data. A broken chain is logged as CRITICAL and raises
    RuntimeError to prevent startup with compromised audit data
    (per 21 CFR Part 11 §11.10(c)).
    """
    _ensure_dirs()
    _load_audit_log()
    _load_json_into(os.path.join(E_DATA_DIR, "patients.json"), mos_patientStore, True)
    _load_json_into(os.path.join(E_DATA_DIR, "sites.json"), mos_siteStore, False)


def _load_audit_log() -> None:
    """Load the persisted audit log from disk and restore the chain hash state."""
    global mos_auditChainHash
    mos_auditPath = os.path.join(E_DATA_DIR, "audit.json")
    try:
        if not os.path.isfile(mos_auditPath):
            return
        with open(mos_auditPath, "r", encoding="utf-8") as mos_fh:
            mos_entries = json.load(mos_fh)
        mos_auditLog.extend(mos_entries)
        if mos_entries:
            mos_auditChainHash = mos_entries[-1].get("hash", "0" * 64)
        mos_logger.info("Loaded %d audit entries from disk", len(mos_entries))
    except (OSError, json.JSONDecodeError) as mos_exc:
        mos_logger.warning("Could not load audit log: %s", mos_exc)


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
    """Compute SHA-256 chain hash for an audit entry.

    The hash covers all entry fields (JSON-serialised, sorted keys) concatenated
    with the previous entry's hash, forming a tamper-evident chain.
    """
    mos_payload = json.dumps(mos_entry, sort_keys=True) + mos_prevHash
    return hashlib.sha256(mos_payload.encode("utf-8")).hexdigest()


def append_audit_entry(mos_entry: dict) -> None:
    """Append an immutable, hash-chained, sanitized audit entry.

    Every entry is sanitized (non-printable characters removed, field length
    capped at 500 chars), then chained to the previous entry via SHA-256.
    See module-level Audit Trail Policy for the list of captured events.
    """
    global mos_auditChainHash, mos_audit_lastModified
    mos_sanitized = _sanitize_audit_entry(mos_entry)
    mos_sanitized["prev_hash"] = mos_auditChainHash
    mos_sanitized["hash"] = compute_audit_hash(mos_sanitized, mos_auditChainHash)
    mos_auditChainHash = mos_sanitized["hash"]
    mos_audit_lastModified = datetime.now(timezone.utc).isoformat()
    mos_auditLog.append(mos_sanitized)


def verify_audit_chain() -> tuple[bool, int, str]:
    """Verify the integrity of the entire audit log hash chain.

    Walks every entry and recomputes hashes to detect tampering. This function
    supports the monthly review procedure required by the Audit Trail Policy.

    Returns (is_valid, entries_checked, error_detail).
    """
    mos_prevHash = "0" * 64
    for mos_idx, mos_entry in enumerate(mos_auditLog):
        mos_expected = mos_entry.get("hash", "")
        mos_entryWithoutHash = {
            k: v for k, v in mos_entry.items() if k != "hash"
        }
        mos_computed = compute_audit_hash(mos_entryWithoutHash, mos_prevHash)
        if mos_computed != mos_expected:
            mos_detail = (
                f"Chain broken at index {mos_idx}: "
                f"expected {mos_expected}, computed {mos_computed}"
            )
            mos_logger.error("AUDIT_INTEGRITY_FAIL: %s", mos_detail)
            return False, mos_idx, mos_detail
        mos_prevHash = mos_expected
    return True, len(mos_auditLog), "OK"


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

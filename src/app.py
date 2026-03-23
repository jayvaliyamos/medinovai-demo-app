"""
Flask application factory and REST API routes for the clinical trial demo app.

Implements authentication, role-based authorization, input validation,
structured error handling, and audit logging.

Change Control Procedures (ISO 13485 §4.1.6, IEC 62304 §5.1.9)
----------------------------------------------------------------
All modifications to this software MUST follow the documented change control
process before deployment to any regulated environment:

  1. CHANGE REQUEST  - A change request (CR) is filed in the issue tracker
     describing the proposed change, rationale, and affected components.
  2. IMPACT ASSESSMENT - The Software Quality Engineer evaluates:
     - Patient safety impact (per ISO 14971 risk matrix).
     - Regulatory impact (whether the change alters intended use or risk class).
     - Affected modules and downstream dependencies.
  3. CODE REVIEW    - All changes require peer review by at least one qualified
     reviewer before merge. Reviewers verify compliance with IEC 62304 coding
     standards, input validation rules, and audit logging requirements.
  4. APPROVAL       - Changes classified as Major or Critical require approval
     from the Quality Manager and the Regulatory Affairs lead.
  5. VERIFICATION   - Automated unit and integration tests must pass.
     Regression test suite execution is mandatory for any change touching
     patient data paths or encryption.
  6. VALIDATION     - For changes affecting clinical workflow, user acceptance
     testing (UAT) must be completed per the Validation Plan (VP-001).
  7. RELEASE        - Approved changes are tagged with a semantic version,
     release notes are generated, and the Software Bill of Materials (SBOM)
     is updated.
  8. DEPLOYMENT     - Deployments follow the Release Management SOP (SOP-RM-003)
     with rollback procedures documented and tested.

  VERSION CONTROL POLICY:
  - All source code is managed in a version-controlled repository.
  - The main/production branch is protected; direct pushes are prohibited.
  - Feature branches follow the naming convention: ``<type>/<ticket>-<summary>``.
  - Commit messages reference the change request ID.

Error Handling Policy (ISO 14971 §4.2, IEC 62304 §7.1)
-------------------------------------------------------
Errors are classified by patient-safety impact using the ISO 14971 risk matrix:

  SEVERITY LEVELS:
  - CRITICAL (Severity 1) : Could lead to incorrect clinical data being
    presented or PHI exposure.  Triggers immediate incident response and CAPA.
    Examples: 500 Internal Server Error, encryption/decryption failure,
    database corruption.
  - MAJOR (Severity 2)    : Degrades clinical workflow but does not directly
    endanger patient safety.  Logged and escalated within 24 hours.
    Examples: 403 Forbidden indicating privilege escalation attempt,
    validation bypass.
  - MINOR (Severity 3)    : User-facing input errors that are expected during
    normal operation.  Logged for monitoring; no escalation required.
    Examples: 400 Bad Request, 404 Not Found.

  ESCALATION PROCEDURE:
  - Severity 1 → Pager alert to on-call engineer + Quality Manager notification
    within 1 hour. Incident report filed in CAPA system.
  - Severity 2 → Logged to monitoring dashboard; reviewed in daily stand-up.
    CAPA filed if pattern detected (≥3 occurrences in 24 hours).
  - Severity 3 → Aggregated metrics reviewed weekly.

  ERROR RESPONSE FORMAT:
  All error responses return a JSON object with an ``error`` field and the
  appropriate HTTP status code. Sensitive internal details are never exposed
  to the client.
"""

import logging
import os
import sys
from datetime import datetime, timezone

from flask import Flask, jsonify, request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.utils.auth import require_auth, require_role, E_WRITE_ROLES, E_ADMIN_ROLES
from src.utils.helpers import (
    paginate_list,
    generate_comprehensive_report,
    validate_name,
    validate_id,
)
from src.services.patient_service import (
    get_all_patients,
    get_patient_by_id,
    create_patient,
    update_patient_status,
    delete_patient,
    search_patients_by_site,
)
from src.services.site_service import (
    get_all_sites,
    get_site_by_id,
    create_site,
    update_site,
    delete_site,
)
from src.models import load_stores, verify_audit_chain, _validate_passphrase

E_DEFAULT_PORT = 5000
E_APP_NAME = "medinovai-demo-app"
E_APP_VERSION = "1.0.0"
E_VALID_STATUSES = {"screening", "active", "completed", "withdrawn", "suspended"}

mos_logger = logging.getLogger(__name__)


def _setup_logging(mos_app: Flask) -> None:
    """Configure structured logging for the application."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


def _log_error_event(
    mos_severity: str,
    mos_statusCode: int,
    mos_exc: Exception,
    mos_safetyImpact: str,
) -> None:
    """Emit a structured error log entry per the Error Handling Policy.

    Severity levels align with the ISO 14971 risk matrix defined in the
    module docstring. Severity 1 events MUST trigger the escalation procedure.
    """
    mos_clientIp = request.remote_addr if request else "unknown"
    mos_method = request.method if request else "UNKNOWN"
    mos_path = request.path if request else "/"
    mos_timestamp = datetime.now(timezone.utc).isoformat()

    mos_level = {
        "CRITICAL": logging.CRITICAL,
        "MAJOR": logging.ERROR,
        "MINOR": logging.WARNING,
    }.get(mos_severity, logging.ERROR)

    mos_logger.log(
        mos_level,
        "ERROR_EVENT severity=%s status=%d safety_impact=%s "
        "ip=%s method=%s path=%s time=%s detail=%s",
        mos_severity, mos_statusCode, mos_safetyImpact,
        mos_clientIp, mos_method, mos_path, mos_timestamp, mos_exc,
    )


def _register_error_handlers(mos_app: Flask) -> None:
    """Register global error handlers with ISO 14971 risk-based categorisation.

    Each handler classifies the error by severity and patient-safety impact,
    then logs a structured event for the monitoring/escalation pipeline.
    See the module-level Error Handling Policy for the full classification.
    """

    @mos_app.errorhandler(400)
    def mos_badRequest(mos_exc):
        _log_error_event(
            "MINOR", 400, mos_exc,
            mos_safetyImpact="none-expected-input-error",
        )
        return jsonify({"error": "Bad request"}), 400

    @mos_app.errorhandler(403)
    def mos_forbidden(mos_exc):
        _log_error_event(
            "MAJOR", 403, mos_exc,
            mos_safetyImpact="potential-privilege-escalation",
        )
        return jsonify({"error": "Forbidden"}), 403

    @mos_app.errorhandler(404)
    def mos_notFound(mos_exc):
        _log_error_event(
            "MINOR", 404, mos_exc,
            mos_safetyImpact="none-resource-lookup",
        )
        return jsonify({"error": "Not found"}), 404

    @mos_app.errorhandler(500)
    def mos_serverError(mos_exc):
        _log_error_event(
            "CRITICAL", 500, mos_exc,
            mos_safetyImpact="potential-data-integrity-risk",
        )
        return jsonify({"error": "Internal server error"}), 500


def _register_health_routes(mos_app: Flask) -> None:
    """Register the health-check endpoint."""
    @mos_app.route("/health", methods=["GET"])
    def mos_health():
        return jsonify({
            "status": "ok",
            "app": E_APP_NAME,
            "version": E_APP_VERSION,
        })


def _register_patient_list_routes(mos_app: Flask) -> None:
    """Register patient list and get-by-id routes."""

    @mos_app.route("/api/patients", methods=["GET"])
    @require_auth
    def mos_listPatients():
        mos_page = request.args.get("page", 1, type=int)
        mos_pageSize = request.args.get("page_size", 20, type=int)
        mos_allPatients = get_all_patients()
        return jsonify(paginate_list(mos_allPatients, mos_page, mos_pageSize))

    @mos_app.route("/api/patients/<mos_phi_patientId>", methods=["GET"])
    @require_auth
    def mos_getPatient(mos_phi_patientId):
        mos_patient = get_patient_by_id(mos_phi_patientId)
        if mos_patient is None:
            return jsonify({"error": "Patient not found"}), 404
        return jsonify(mos_patient)


def _register_patient_create_route(mos_app: Flask) -> None:
    """Register the patient creation endpoint."""

    @mos_app.route("/api/patients", methods=["POST"])
    @require_auth
    @require_role(*E_WRITE_ROLES)
    def mos_addPatient():
        mos_body = request.get_json(silent=True) or {}
        for mos_field in ("first_name", "last_name", "site_id"):
            if mos_field not in mos_body:
                return jsonify({"error": f"Missing field: {mos_field}"}), 400

        mos_firstName = validate_name(mos_body["first_name"])
        mos_lastName = validate_name(mos_body["last_name"])
        mos_siteId = validate_id(mos_body["site_id"])

        if not mos_firstName:
            return jsonify({"error": "Invalid first_name"}), 400
        if not mos_lastName:
            return jsonify({"error": "Invalid last_name"}), 400
        if not mos_siteId:
            return jsonify({"error": "Invalid site_id"}), 400

        mos_patient = create_patient(
            mos_firstName, mos_lastName, mos_siteId,
            mos_body.get("trial_phase", "Phase I"),
        )
        if mos_patient is None:
            return jsonify({"error": "Site not found"}), 404
        mos_logger.info("Patient created: %s", mos_patient["id"])
        return jsonify(mos_patient), 201


def _register_patient_modify_routes(mos_app: Flask) -> None:
    """Register patient status-update and delete endpoints."""

    @mos_app.route("/api/patients/<mos_phi_patientId>/status", methods=["PATCH"])
    @require_auth
    @require_role(*E_WRITE_ROLES)
    def mos_patchPatientStatus(mos_phi_patientId):
        mos_body = request.get_json(silent=True) or {}
        if "status" not in mos_body:
            return jsonify({"error": "Missing field: status"}), 400
        mos_status = mos_body["status"]
        if mos_status not in E_VALID_STATUSES:
            return jsonify({"error": f"Invalid status: {mos_status}"}), 400
        mos_updated = update_patient_status(mos_phi_patientId, mos_status)
        if mos_updated is None:
            return jsonify({"error": "Patient not found"}), 404
        return jsonify(mos_updated)

    @mos_app.route("/api/patients/<mos_phi_patientId>", methods=["DELETE"])
    @require_auth
    @require_role(*E_ADMIN_ROLES)
    def mos_removePatient(mos_phi_patientId):
        if delete_patient(mos_phi_patientId):
            return jsonify({"deleted": True})
        return jsonify({"error": "Patient not found"}), 404


def _register_site_list_routes(mos_app: Flask) -> None:
    """Register site list and get-by-id routes."""

    @mos_app.route("/api/sites", methods=["GET"])
    @require_auth
    def mos_listSites():
        mos_page = request.args.get("page", 1, type=int)
        mos_pageSize = request.args.get("page_size", 20, type=int)
        mos_allSites = get_all_sites()
        return jsonify(paginate_list(mos_allSites, mos_page, mos_pageSize))

    @mos_app.route("/api/sites/<mos_siteId>", methods=["GET"])
    @require_auth
    def mos_getSite(mos_siteId):
        mos_site = get_site_by_id(mos_siteId)
        if mos_site is None:
            return jsonify({"error": "Site not found"}), 404
        return jsonify(mos_site)


def _register_site_create_route(mos_app: Flask) -> None:
    """Register the site creation endpoint."""

    @mos_app.route("/api/sites", methods=["POST"])
    @require_auth
    @require_role(*E_WRITE_ROLES)
    def mos_addSite():
        mos_body = request.get_json(silent=True) or {}
        for mos_field in ("name", "principal_investigator", "location"):
            if mos_field not in mos_body:
                return jsonify({"error": f"Missing field: {mos_field}"}), 400

        mos_siteName = validate_name(mos_body["name"])
        mos_pi = validate_name(mos_body["principal_investigator"])
        if not mos_siteName:
            return jsonify({"error": "Invalid name"}), 400
        if not mos_pi:
            return jsonify({"error": "Invalid principal_investigator"}), 400

        mos_site = create_site(mos_siteName, mos_pi, mos_body["location"])
        mos_logger.info("Site created: %s", mos_site["id"])
        return jsonify(mos_site), 201


def _register_site_modify_routes(mos_app: Flask) -> None:
    """Register site update, delete, and site-patients routes."""

    @mos_app.route("/api/sites/<mos_siteId>", methods=["PATCH"])
    @require_auth
    @require_role(*E_WRITE_ROLES)
    def mos_patchSite(mos_siteId):
        mos_body = request.get_json(silent=True) or {}
        mos_updated = update_site(mos_siteId, mos_body)
        if mos_updated is None:
            return jsonify({"error": "Site not found"}), 404
        return jsonify(mos_updated)

    @mos_app.route("/api/sites/<mos_siteId>", methods=["DELETE"])
    @require_auth
    @require_role(*E_ADMIN_ROLES)
    def mos_removeSite(mos_siteId):
        if delete_site(mos_siteId):
            return jsonify({"deleted": True})
        return jsonify({"error": "Site not found"}), 404

    @mos_app.route("/api/sites/<mos_siteId>/patients", methods=["GET"])
    @require_auth
    def mos_listSitePatients(mos_siteId):
        mos_patients = search_patients_by_site(mos_siteId)
        return jsonify({"site_id": mos_siteId, "patients": mos_patients})


def _register_report_routes(mos_app: Flask) -> None:
    """Register reporting endpoints."""

    @mos_app.route("/api/reports/patients", methods=["GET"])
    @require_auth
    def mos_patientReport():
        mos_allPatients = get_all_patients()
        mos_report = generate_comprehensive_report(mos_allPatients)
        return jsonify(mos_report)


def _validate_startup_environment() -> None:
    """Validate that all required environment variables are present at startup.

    Prevents the application from starting in a misconfigured state where
    PHI encryption or API authentication would fail at runtime.
    Checks APP_API_KEY and APP_ENCRYPTION_KEY per ISO 27001 §A.10.1.2.
    Also validates that APP_ENCRYPTION_KEY meets minimum length requirements.
    """
    mos_missing: list[str] = []
    for mos_var in ("APP_API_KEY", "APP_ENCRYPTION_KEY"):
        if not os.environ.get(mos_var, ""):
            mos_missing.append(mos_var)
    if mos_missing:
        mos_msg = (
            f"CRITICAL: Required environment variables missing: "
            f"{', '.join(mos_missing)}. Application cannot start safely."
        )
        mos_logger.critical(mos_msg)
        raise RuntimeError(mos_msg)
    _validate_passphrase(os.environ["APP_ENCRYPTION_KEY"])
    mos_logger.info("Startup environment validation passed")


def create_app() -> Flask:
    """Application factory -- returns a configured Flask instance.

    Validates required environment variables, loads persisted data, and
    verifies audit chain integrity before accepting requests,
    per ISO 13485 §4.1.6 and 21 CFR Part 11 §11.10(c).
    """
    _validate_startup_environment()
    mos_app = Flask(E_APP_NAME)
    _setup_logging(mos_app)
    load_stores()
    mos_valid, mos_count, mos_detail = verify_audit_chain()
    if not mos_valid:
        mos_logger.critical("Audit chain integrity FAIL: %s", mos_detail)
        raise RuntimeError(f"Audit chain integrity check failed: {mos_detail}")
    mos_logger.info("Audit chain OK (%d entries verified)", mos_count)
    _register_error_handlers(mos_app)
    _register_health_routes(mos_app)
    _register_patient_list_routes(mos_app)
    _register_patient_create_route(mos_app)
    _register_patient_modify_routes(mos_app)
    _register_site_list_routes(mos_app)
    _register_site_create_route(mos_app)
    _register_site_modify_routes(mos_app)
    _register_report_routes(mos_app)
    return mos_app


if __name__ == "__main__":
    mos_port = int(os.environ.get("PORT", E_DEFAULT_PORT))
    mos_app = create_app()
    mos_app.run(host="0.0.0.0", port=mos_port, debug=True)

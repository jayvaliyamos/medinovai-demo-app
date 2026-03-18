"""
Flask application factory and REST API routes for the clinical trial demo app.
"""

import os
import sys

from flask import Flask, jsonify, request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.utils.auth import require_auth
from src.utils.helpers import paginate_list, generate_comprehensive_report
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

E_DEFAULT_PORT = 5000
E_APP_NAME = "medinovai-demo-app"


def create_app() -> Flask:
    """Application factory — returns a configured Flask instance."""
    mos_app = Flask(E_APP_NAME)

    @mos_app.route("/health", methods=["GET"])
    def health():
        return jsonify({"status": "ok", "app": E_APP_NAME})

    # ── Patient routes ──────────────────────────────────────

    @mos_app.route("/api/patients", methods=["GET"])
    @require_auth
    def list_patients():
        mos_page = request.args.get("page", 1, type=int)
        mos_pageSize = request.args.get("page_size", 20, type=int)
        mos_allPatients = get_all_patients()
        mos_result = paginate_list(mos_allPatients, mos_page, mos_pageSize)
        return jsonify(mos_result)

    @mos_app.route("/api/patients/<mos_phi_patientId>", methods=["GET"])
    @require_auth
    def get_patient(mos_phi_patientId):
        mos_patient = get_patient_by_id(mos_phi_patientId)
        if mos_patient is None:
            return jsonify({"error": "Patient not found"}), 404
        return jsonify(mos_patient)

    @mos_app.route("/api/patients", methods=["POST"])
    @require_auth
    def add_patient():
        mos_body = request.get_json(silent=True) or {}
        mos_required = ["first_name", "last_name", "site_id"]
        for mos_field in mos_required:
            if mos_field not in mos_body:
                return jsonify({"error": f"Missing field: {mos_field}"}), 400

        mos_patient = create_patient(
            mos_body["first_name"],
            mos_body["last_name"],
            mos_body["site_id"],
            mos_body.get("trial_phase", "Phase I"),
        )
        if mos_patient is None:
            return jsonify({"error": "Site not found"}), 404
        return jsonify(mos_patient), 201

    @mos_app.route("/api/patients/<mos_phi_patientId>/status", methods=["PATCH"])
    @require_auth
    def patch_patient_status(mos_phi_patientId):
        mos_body = request.get_json(silent=True) or {}
        if "status" not in mos_body:
            return jsonify({"error": "Missing field: status"}), 400
        mos_updated = update_patient_status(mos_phi_patientId, mos_body["status"])
        if mos_updated is None:
            return jsonify({"error": "Patient not found"}), 404
        return jsonify(mos_updated)

    @mos_app.route("/api/patients/<mos_phi_patientId>", methods=["DELETE"])
    @require_auth
    def remove_patient(mos_phi_patientId):
        if delete_patient(mos_phi_patientId):
            return jsonify({"deleted": True})
        return jsonify({"error": "Patient not found"}), 404

    # ── Site routes ─────────────────────────────────────────

    @mos_app.route("/api/sites", methods=["GET"])
    @require_auth
    def list_sites():
        mos_page = request.args.get("page", 1, type=int)
        mos_pageSize = request.args.get("page_size", 20, type=int)
        mos_allSites = get_all_sites()
        mos_result = paginate_list(mos_allSites, mos_page, mos_pageSize)
        return jsonify(mos_result)

    @mos_app.route("/api/sites/<mos_siteId>", methods=["GET"])
    @require_auth
    def get_single_site(mos_siteId):
        mos_site = get_site_by_id(mos_siteId)
        if mos_site is None:
            return jsonify({"error": "Site not found"}), 404
        return jsonify(mos_site)

    @mos_app.route("/api/sites", methods=["POST"])
    @require_auth
    def add_site():
        mos_body = request.get_json(silent=True) or {}
        mos_required = ["name", "principal_investigator", "location"]
        for mos_field in mos_required:
            if mos_field not in mos_body:
                return jsonify({"error": f"Missing field: {mos_field}"}), 400

        mos_site = create_site(
            mos_body["name"],
            mos_body["principal_investigator"],
            mos_body["location"],
        )
        return jsonify(mos_site), 201

    @mos_app.route("/api/sites/<mos_siteId>", methods=["PATCH"])
    @require_auth
    def patch_site(mos_siteId):
        mos_body = request.get_json(silent=True) or {}
        mos_updated = update_site(mos_siteId, mos_body)
        if mos_updated is None:
            return jsonify({"error": "Site not found"}), 404
        return jsonify(mos_updated)

    @mos_app.route("/api/sites/<mos_siteId>", methods=["DELETE"])
    @require_auth
    def remove_site(mos_siteId):
        if delete_site(mos_siteId):
            return jsonify({"deleted": True})
        return jsonify({"error": "Site not found"}), 404

    @mos_app.route("/api/sites/<mos_siteId>/patients", methods=["GET"])
    @require_auth
    def list_site_patients(mos_siteId):
        mos_patients = search_patients_by_site(mos_siteId)
        return jsonify({"site_id": mos_siteId, "patients": mos_patients})

    # ── Reports ─────────────────────────────────────────────

    @mos_app.route("/api/reports/patients", methods=["GET"])
    @require_auth
    def patient_report():
        mos_allPatients = get_all_patients()
        mos_report = generate_comprehensive_report(mos_allPatients)
        return jsonify(mos_report)

    return mos_app


if __name__ == "__main__":
    mos_port = int(os.environ.get("PORT", E_DEFAULT_PORT))
    mos_app = create_app()
    mos_app.run(host="0.0.0.0", port=mos_port, debug=True)

"""Basic pytest tests for the Flask demo app."""

import sys
import os
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

E_TEST_API_KEY = "test-key-for-ci"

os.environ.setdefault("APP_API_KEY", E_TEST_API_KEY)
os.environ.setdefault("APP_ENCRYPTION_KEY", "test-encryption-key-for-ci-runs-01234")

from src.app import create_app
from src.models import mos_patientStore, mos_siteStore, mos_auditLog


@pytest.fixture(autouse=True)
def mos_clearStores():
    """Reset in-memory stores between tests."""
    mos_patientStore.clear()
    mos_siteStore.clear()
    mos_auditLog.clear()
    yield
    mos_patientStore.clear()
    mos_siteStore.clear()
    mos_auditLog.clear()


@pytest.fixture
def mos_client():
    mos_app = create_app()
    mos_app.config["TESTING"] = True
    with mos_app.test_client() as mos_c:
        yield mos_c


@pytest.fixture
def mos_authHeaders():
    return {
        "X-API-Key": E_TEST_API_KEY,
        "X-User-Role": "admin",
        "Content-Type": "application/json",
    }


@pytest.fixture
def mos_readonlyHeaders():
    return {
        "X-API-Key": E_TEST_API_KEY,
        "X-User-Role": "readonly",
        "Content-Type": "application/json",
    }


def test_health_endpoint(mos_client):
    mos_resp = mos_client.get("/health")
    assert mos_resp.status_code == 200
    mos_data = mos_resp.get_json()
    assert mos_data["status"] == "ok"


def test_unauthorized_without_key(mos_client):
    mos_resp = mos_client.get("/api/patients")
    assert mos_resp.status_code == 401


def test_create_site_and_patient(mos_client, mos_authHeaders):
    mos_siteResp = mos_client.post("/api/sites", json={
        "name": "Mayo Clinic Trial Unit",
        "principal_investigator": "Dr Smith",
        "location": "Rochester, MN",
    }, headers=mos_authHeaders)
    assert mos_siteResp.status_code == 201
    mos_siteData = mos_siteResp.get_json()
    mos_siteId = mos_siteData["id"]

    mos_patientResp = mos_client.post("/api/patients", json={
        "first_name": "Jane",
        "last_name": "Doe",
        "site_id": mos_siteId,
    }, headers=mos_authHeaders)
    assert mos_patientResp.status_code == 201
    mos_patientData = mos_patientResp.get_json()
    assert mos_patientData["site_id"] == mos_siteId


def test_list_patients_empty(mos_client, mos_authHeaders):
    mos_resp = mos_client.get("/api/patients", headers=mos_authHeaders)
    assert mos_resp.status_code == 200
    mos_data = mos_resp.get_json()
    assert mos_data["total_items"] == 0


def test_delete_nonexistent_patient(mos_client, mos_authHeaders):
    mos_resp = mos_client.delete("/api/patients/no-such-id", headers=mos_authHeaders)
    assert mos_resp.status_code == 404


def test_readonly_cannot_create_patient(mos_client, mos_readonlyHeaders, mos_authHeaders):
    mos_siteResp = mos_client.post("/api/sites", json={
        "name": "Test Site",
        "principal_investigator": "Dr Jones",
        "location": "Boston MA",
    }, headers=mos_authHeaders)
    assert mos_siteResp.status_code == 201
    mos_siteId = mos_siteResp.get_json()["id"]

    mos_resp = mos_client.post("/api/patients", json={
        "first_name": "Alice",
        "last_name": "Test",
        "site_id": mos_siteId,
    }, headers=mos_readonlyHeaders)
    assert mos_resp.status_code == 403


def test_input_validation_rejects_bad_names(mos_client, mos_authHeaders):
    mos_siteResp = mos_client.post("/api/sites", json={
        "name": "Valid Site Name",
        "principal_investigator": "Dr Valid",
        "location": "NYC",
    }, headers=mos_authHeaders)
    assert mos_siteResp.status_code == 201
    mos_siteId = mos_siteResp.get_json()["id"]

    mos_resp = mos_client.post("/api/patients", json={
        "first_name": "<script>alert(1)</script>",
        "last_name": "Doe",
        "site_id": mos_siteId,
    }, headers=mos_authHeaders)
    assert mos_resp.status_code == 400


def test_invalid_status_rejected(mos_client, mos_authHeaders):
    mos_siteResp = mos_client.post("/api/sites", json={
        "name": "Status Test Site",
        "principal_investigator": "Dr Test",
        "location": "LA",
    }, headers=mos_authHeaders)
    mos_siteId = mos_siteResp.get_json()["id"]

    mos_patientResp = mos_client.post("/api/patients", json={
        "first_name": "Bob",
        "last_name": "Smith",
        "site_id": mos_siteId,
    }, headers=mos_authHeaders)
    mos_patientId = mos_patientResp.get_json()["id"]

    mos_resp = mos_client.patch(
        f"/api/patients/{mos_patientId}/status",
        json={"status": "invalid_status"},
        headers=mos_authHeaders,
    )
    assert mos_resp.status_code == 400


def test_audit_log_created_on_patient_operations(mos_client, mos_authHeaders):
    mos_siteResp = mos_client.post("/api/sites", json={
        "name": "Audit Test Site",
        "principal_investigator": "Dr Audit",
        "location": "Chicago",
    }, headers=mos_authHeaders)
    mos_siteId = mos_siteResp.get_json()["id"]

    mos_client.post("/api/patients", json={
        "first_name": "Audit",
        "last_name": "Patient",
        "site_id": mos_siteId,
    }, headers=mos_authHeaders)
    assert len(mos_auditLog) >= 2
    mos_actions = [mos_e["action"] for mos_e in mos_auditLog]
    assert "CREATE_SITE" in mos_actions
    assert "CREATE_PATIENT" in mos_actions

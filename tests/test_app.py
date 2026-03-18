"""Basic pytest tests for the Flask demo app."""

import sys
import os
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.app import create_app
from src.models import mos_patientStore, mos_siteStore

E_TEST_API_KEY = "sk-live-abc123secretkey"


@pytest.fixture(autouse=True)
def clear_stores():
    """Reset in-memory stores between tests."""
    mos_patientStore.clear()
    mos_siteStore.clear()
    yield
    mos_patientStore.clear()
    mos_siteStore.clear()


@pytest.fixture
def client():
    mos_app = create_app()
    mos_app.config["TESTING"] = True
    with mos_app.test_client() as mos_client:
        yield mos_client


@pytest.fixture
def auth_headers():
    return {"X-API-Key": E_TEST_API_KEY, "Content-Type": "application/json"}


def test_health_endpoint(client):
    mos_resp = client.get("/health")
    assert mos_resp.status_code == 200
    mos_data = mos_resp.get_json()
    assert mos_data["status"] == "ok"


def test_unauthorized_without_key(client):
    mos_resp = client.get("/api/patients")
    assert mos_resp.status_code == 401


def test_create_site_and_patient(client, auth_headers):
    mos_siteResp = client.post("/api/sites", json={
        "name": "Mayo Clinic — Trial Unit",
        "principal_investigator": "Dr. Smith",
        "location": "Rochester, MN",
    }, headers=auth_headers)
    assert mos_siteResp.status_code == 201
    mos_siteData = mos_siteResp.get_json()
    mos_siteId = mos_siteData["id"]

    mos_patientResp = client.post("/api/patients", json={
        "first_name": "Jane",
        "last_name": "Doe",
        "site_id": mos_siteId,
    }, headers=auth_headers)
    assert mos_patientResp.status_code == 201
    mos_patientData = mos_patientResp.get_json()
    assert mos_patientData["site_id"] == mos_siteId


def test_list_patients_empty(client, auth_headers):
    mos_resp = client.get("/api/patients", headers=auth_headers)
    assert mos_resp.status_code == 200
    mos_data = mos_resp.get_json()
    assert mos_data["total_items"] == 0


def test_delete_nonexistent_patient(client, auth_headers):
    mos_resp = client.delete("/api/patients/no-such-id", headers=auth_headers)
    assert mos_resp.status_code == 404

# MedinovAI Demo App

A small Flask REST API for managing clinical trial patients and sites, built as a **test/demo project** for validating the MedinovAI QMS (Quality Management System) Compliance API.

> **Note:** Some files in this project **intentionally** violate compliance rules so the QMS scanner can demonstrate catching real violations.

## Tech Stack

- Python 3.11+
- Flask (REST API)
- In-memory data storage (no database required)

## Setup

```bash
# Clone the repo
git clone <repo-url>
cd medinovai-demo-app

# Create a virtual environment
python -m venv .venv
source .venv/bin/activate   # Linux/macOS
.venv\Scripts\activate      # Windows

# Install dependencies
pip install -r requirements.txt

# Configure environment
cp .env.example .env
# Edit .env with your COMPLIANCE_API_URL and COMPLIANCE_API_KEY
```

## Running the App

```bash
python src/app.py
```

The server starts on `http://localhost:5000`. All API routes (except `/health`) require an `X-API-Key` header.

### Key Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` | Health check (no auth) |
| GET | `/api/patients` | List patients (paginated) |
| POST | `/api/patients` | Create a patient |
| GET | `/api/patients/<id>` | Get a patient |
| PATCH | `/api/patients/<id>/status` | Update patient status |
| DELETE | `/api/patients/<id>` | Delete a patient |
| GET | `/api/sites` | List sites (paginated) |
| POST | `/api/sites` | Create a site |
| GET | `/api/sites/<id>` | Get a site |
| PATCH | `/api/sites/<id>` | Update a site |
| DELETE | `/api/sites/<id>` | Delete a site |
| GET | `/api/sites/<id>/patients` | List patients at a site |
| GET | `/api/reports/patients` | Generate patient report |

## Running Tests

```bash
pytest tests/ -v
```

## Compliance Check (Local)

The `scripts/compliance_check.py` script scans all Python files under `src/` and `tests/`, sends them to the QMS Compliance API, and prints a colour-coded report.

```bash
# Make sure .env has COMPLIANCE_API_URL and COMPLIANCE_API_KEY
python scripts/compliance_check.py
```

The script exits with code **0** if compliant and **1** if violations are found.

## CI / GitHub Actions

The `.github/workflows/compliance-gate.yml` workflow runs on every push and PR to `main`. It uses the `medinovai-health/Certifications` composite action to diff changed files and POST them to the QMS API. The job fails if the scan reports violations.

**Required repository configuration:**

- **Variable:** `COMPLIANCE_API_URL` — the base URL of the QMS Compliance API
- **Secret:** `COMPLIANCE_API_KEY` — API key for authentication

## Intentional Violations (for Demo)

| File | Violation | Type |
|------|-----------|------|
| `src/services/patient_service.py` | Hardcoded `patient_ssn`, `patient_name`, `patient_dob` | PHI leak |
| `src/services/patient_service.py` | `patientList`, `patientId`, `results` without `mos_` prefix | Naming convention |
| `src/utils/auth.py` | `API_SECRET = "sk-live-abc123secretkey"` | Hardcoded secret |
| `src/utils/auth.py` | `AUTH_HEADER`, `key`, `token` without correct prefix | Naming convention |
| `src/utils/helpers.py` | `generate_comprehensive_report` is 60+ lines | Long function |
| `src/utils/helpers.py` | `totalRecords`, `statusCounts`, etc. without `mos_` prefix | Naming convention |

## Compliant Files

- `src/models.py` — correct `E_` constants, `mos_` variables, `mos_phi_` for PHI fields
- `src/services/site_service.py` — fully compliant naming, no PHI, no secrets

## Project Structure

```
medinovai-demo-app/
├── README.md
├── requirements.txt
├── .env.example
├── .gitignore
├── src/
│   ├── app.py
│   ├── models.py
│   ├── services/
│   │   ├── patient_service.py
│   │   └── site_service.py
│   └── utils/
│       ├── auth.py
│       └── helpers.py
├── tests/
│   └── test_app.py
├── scripts/
│   └── compliance_check.py
└── .github/
    └── workflows/
        └── compliance-gate.yml
```

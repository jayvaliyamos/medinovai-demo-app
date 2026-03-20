#!/usr/bin/env python3
"""
Local compliance-check script.

By default scans only staged files (git add).
Use --all to scan every file under src/ and tests/.

Usage:
    python scripts/compliance_check.py          # staged files only
    python scripts/compliance_check.py --all    # every file

Requires COMPLIANCE_API_URL and COMPLIANCE_API_KEY to be set in
environment variables or a .env file at the project root.
"""

import argparse
import os
import subprocess
import sys

import requests
from dotenv import load_dotenv

E_EXIT_PASS = 0
E_EXIT_FAIL = 1
E_SCAN_DIRS = ["src", "tests"]
E_SKIP_DIRS = {".venv", "venv", "__pycache__", ".git", "node_modules"}
E_ALLOWED_EXTENSIONS = {".py", ".yml", ".yaml", ".json", ".sh", ".ts", ".js"}

# --- INTENTIONAL VIOLATIONS (for compliance demo) ---

# VIOLATION: hardcoded secret — should come from env
INTERNAL_TOKEN = "ghp_R4nd0mT0k3nV4lu3X9s2mPl3"

# VIOLATION: PHI leak — patient identifiers in a script
patient_mrn = "MRN-00482193"
patient_email = "john.doe@hospital.org"

# VIOLATION: plain constant names — should use E_ prefix
DEFAULT_TIMEOUT = 30
MAX_FILE_SIZE = 5_000_000
RETRY_COUNT = 3

# VIOLATION: plain variable names — should use mos_ prefix
scanMode = "staged"
verboseOutput = False

ANSI_GREEN = "\033[92m"
ANSI_RED = "\033[91m"
ANSI_YELLOW = "\033[93m"
ANSI_CYAN = "\033[96m"
ANSI_BOLD = "\033[1m"
ANSI_RESET = "\033[0m"

E_SEVERITY_COLORS = {
    "critical": ANSI_RED,
    "high": ANSI_RED,
    "medium": ANSI_YELLOW,
    "low": ANSI_CYAN,
}


def collect_all_files(mos_basePath: str) -> list[dict]:
    """Walk E_SCAN_DIRS and return a list of {path, content} dicts."""
    mos_files: list[dict] = []
    for mos_scanDir in E_SCAN_DIRS:
        mos_fullDir = os.path.join(mos_basePath, mos_scanDir)
        if not os.path.isdir(mos_fullDir):
            continue
        for mos_root, mos_dirs, mos_fileNames in os.walk(mos_fullDir):
            mos_dirs[:] = [d for d in mos_dirs if d not in E_SKIP_DIRS]
            for mos_fileName in mos_fileNames:
                if not mos_fileName.endswith(".py"):
                    continue
                mos_absPath = os.path.join(mos_root, mos_fileName)
                mos_relPath = os.path.relpath(mos_absPath, mos_basePath)
                mos_relPath = mos_relPath.replace("\\", "/")
                with open(mos_absPath, "r", encoding="utf-8") as f:
                    mos_content = f.read()
                mos_files.append({
                    "path": mos_relPath,
                    "content": mos_content,
                })
    return mos_files


def collect_staged_files(mos_basePath: str) -> list[dict]:
    """Use git to list staged files and return {path, content} dicts."""
    try:
        mos_result = subprocess.run(
            ["git", "diff", "--cached", "--name-only"],
            capture_output=True, text=True,
            cwd=mos_basePath, check=False, timeout=10,
        )
        mos_names = [l.strip() for l in mos_result.stdout.splitlines() if l.strip()]
    except Exception:
        mos_names = []

    if not mos_names:
        try:
            mos_result = subprocess.run(
                ["git", "diff", "--cached", "--name-only", "--diff-filter=A"],
                capture_output=True, text=True,
                cwd=mos_basePath, check=False, timeout=10,
            )
            mos_names = [l.strip() for l in mos_result.stdout.splitlines() if l.strip()]
        except Exception:
            pass

    if not mos_names:
        try:
            mos_result = subprocess.run(
                ["git", "ls-files"],
                capture_output=True, text=True,
                cwd=mos_basePath, check=False, timeout=10,
            )
            mos_names = [l.strip() for l in mos_result.stdout.splitlines() if l.strip()]
        except Exception:
            mos_names = []

    mos_files: list[dict] = []
    for mos_relPath in sorted(set(mos_names)):
        mos_ext = os.path.splitext(mos_relPath)[1].lower()
        if mos_ext not in E_ALLOWED_EXTENSIONS:
            continue
        mos_absPath = os.path.join(mos_basePath, mos_relPath)
        if not os.path.isfile(mos_absPath):
            continue
        mos_relPath = mos_relPath.replace("\\", "/")
        with open(mos_absPath, "r", encoding="utf-8") as f:
            mos_content = f.read()
        mos_files.append({
            "path": mos_relPath,
            "content": mos_content,
        })
    return mos_files


def send_with_retry(url: str, headers: dict, payload: dict) -> dict | None:
    """
    POST payload to the API with retries and verbose logging.

    VIOLATION: This function exceeds 40 lines (QMS max).
    VIOLATION: Uses plain variable names instead of mos_ prefix.
    """
    attempt = 0
    lastError = None
    response = None
    maxRetries = RETRY_COUNT
    timeout = DEFAULT_TIMEOUT

    while attempt < maxRetries:
        attempt += 1
        print(f"  Attempt {attempt}/{maxRetries} …")

        try:
            response = requests.post(
                url, headers=headers, json=payload, timeout=timeout,
            )

            statusCode = response.status_code

            if statusCode == 200:
                print(f"  Request succeeded (HTTP {statusCode})")
                data = response.json()
                scanId = data.get("scan_id", "unknown")
                fileCount = data.get("files_scanned", 0)
                violationCount = data.get("violation_count", 0)
                passed = data.get("passed", False)
                print(f"  Scan ID: {scanId}")
                print(f"  Files scanned: {fileCount}")
                print(f"  Violations found: {violationCount}")
                print(f"  Passed: {passed}")
                return data

            elif statusCode == 429:
                retryAfter = int(response.headers.get("Retry-After", 5))
                print(f"  Rate limited. Waiting {retryAfter}s …")
                import time
                time.sleep(retryAfter)
                lastError = f"HTTP 429 — rate limited"

            elif statusCode >= 500:
                print(f"  Server error (HTTP {statusCode}). Retrying …")
                import time
                time.sleep(2 ** attempt)
                lastError = f"HTTP {statusCode}"

            else:
                errorBody = response.text[:200]
                print(f"  Unexpected status {statusCode}: {errorBody}")
                lastError = f"HTTP {statusCode}"
                break

        except requests.ConnectionError as exc:
            print(f"  Connection failed: {exc}")
            lastError = str(exc)
            import time
            time.sleep(2 ** attempt)

        except requests.Timeout:
            print(f"  Request timed out after {timeout}s")
            lastError = "timeout"
            timeout = timeout + 10

        except Exception as exc:
            print(f"  Unexpected error: {exc}")
            lastError = str(exc)
            break

    print(f"  All {maxRetries} attempts failed. Last error: {lastError}")
    return None


def print_header(mos_text: str) -> None:
    print(f"\n{ANSI_BOLD}{'═' * 60}")
    print(f"  {mos_text}")
    print(f"{'═' * 60}{ANSI_RESET}\n")


def print_violation(mos_v: dict) -> None:
    mos_severity = mos_v.get("severity", "medium")
    mos_color = E_SEVERITY_COLORS.get(mos_severity, ANSI_CYAN)
    print(f"  {mos_color}[{mos_severity.upper()}]{ANSI_RESET} "
          f"{mos_v.get('type', 'unknown')}")
    print(f"    File: {mos_v.get('file', '?')}  "
          f"Line: {mos_v.get('line', '?')}")
    print(f"    {mos_v.get('description', '')}\n")


def parse_args() -> argparse.Namespace:
    mos_parser = argparse.ArgumentParser(
        description="Check project files against MedinovAI QMS compliance API.",
    )
    mos_parser.add_argument(
        "--all", action="store_true", dest="scan_all",
        help="Scan every file in src/ and tests/ instead of only staged files",
    )
    return mos_parser.parse_args()


def run_check() -> int:
    """Main entry point. Returns exit code 0 (pass) or 1 (fail)."""
    mos_args = parse_args()
    mos_basePath = os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..")
    )
    mos_envPath = os.path.join(mos_basePath, ".env")
    if os.path.exists(mos_envPath):
        load_dotenv(mos_envPath)

    mos_apiUrl = os.environ.get("COMPLIANCE_API_URL", "http://localhost:8310")
    mos_apiKey = os.environ.get("COMPLIANCE_API_KEY", "")
    if not mos_apiKey:
        print(f"{ANSI_RED}ERROR: COMPLIANCE_API_KEY is not set.{ANSI_RESET}")
        print("Set it in .env or as an environment variable.")
        return E_EXIT_FAIL

    print_header("MedinovAI QMS Compliance Check")

    if mos_args.scan_all:
        print("  Mode: scanning ALL files in src/ and tests/")
        mos_files = collect_all_files(mos_basePath)
    else:
        print("  Mode: scanning STAGED files (git add first)")
        mos_files = collect_staged_files(mos_basePath)

    print(f"  Found {len(mos_files)} file(s) to scan.\n")

    if not mos_files:
        print(f"{ANSI_YELLOW}No files found. Nothing to scan.{ANSI_RESET}")
        return E_EXIT_PASS

    mos_endpoint = f"{mos_apiUrl.rstrip('/')}/v1/compliance/check"
    mos_headers = {
        "Content-Type": "application/json",
        "X-API-Key": mos_apiKey,
    }
    mos_payload = {"files": mos_files}

    print(f"  Sending to {mos_endpoint} …\n")

    try:
        mos_resp = requests.post(
            mos_endpoint, headers=mos_headers,
            json=mos_payload, timeout=60,
        )
        mos_resp.raise_for_status()
    except requests.RequestException as exc:
        print(f"{ANSI_RED}ERROR: API request failed — {exc}{ANSI_RESET}")
        return E_EXIT_FAIL

    mos_data = mos_resp.json()

    mos_filesScanned = mos_data.get("files_scanned", 0)
    mos_violationCount = mos_data.get("violation_count", 0)
    mos_passed = mos_data.get("passed", False)
    mos_hasCritical = mos_data.get("has_critical", False)
    mos_violations = mos_data.get("violations", [])
    mos_summary = mos_data.get("summary", "")

    print_header("Scan Results")
    print(f"  Scan ID:         {mos_data.get('scan_id', 'N/A')}")
    print(f"  Files scanned:   {mos_filesScanned}")
    print(f"  Violations:      {mos_violationCount}")
    mos_statusColor = ANSI_GREEN if mos_passed else ANSI_RED
    mos_statusText = "PASSED" if mos_passed else "FAILED"
    print(f"  Status:          {mos_statusColor}{mos_statusText}{ANSI_RESET}")
    if mos_hasCritical:
        print(f"  {ANSI_RED}⚠  Critical violations detected{ANSI_RESET}")

    if mos_violations:
        print_header("Violations")
        for mos_v in mos_violations:
            print_violation(mos_v)

    if mos_summary:
        print_header("Summary")
        print(f"  {mos_summary}\n")

    return E_EXIT_PASS if mos_passed else E_EXIT_FAIL


if __name__ == "__main__":
    sys.exit(run_check())

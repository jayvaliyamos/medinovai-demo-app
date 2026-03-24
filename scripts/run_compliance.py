"""One-shot script to submit all source files for ISO 13485 compliance analysis."""

import json
import os
import sys
import urllib.request
import urllib.error
from datetime import datetime, timezone

E_API_URL = "http://localhost:8310/v1/compliance/analyze/html"
E_SRC_DIR = os.path.join(os.path.dirname(__file__), "..", "src")
E_OUTPUT_PATH = os.path.join(os.path.dirname(__file__), "..", "compliance_report_final.html")

E_FILES = [
    "src/app.py",
    "src/models.py",
    "src/utils/helpers.py",
    "src/utils/auth.py",
    "src/services/patient_service.py",
    "src/services/site_service.py",
]


def main():
    mos_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    mos_fileEntries = []
    for mos_relPath in E_FILES:
        mos_absPath = os.path.join(mos_root, mos_relPath)
        with open(mos_absPath, "r", encoding="utf-8") as mos_fh:
            mos_content = mos_fh.read()
        mos_fileEntries.append({"path": mos_relPath, "content": mos_content})
        print(f"  Loaded {mos_relPath} ({len(mos_content)} chars)")

    mos_payload = {
        "files": mos_fileEntries,
        "report_type": "iso_13485",
    }

    mos_jsonBytes = json.dumps(mos_payload).encode("utf-8")
    print(f"\nSending {len(mos_jsonBytes)} bytes to {E_API_URL} ...")

    mos_req = urllib.request.Request(
        E_API_URL,
        data=mos_jsonBytes,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(mos_req, timeout=120) as mos_resp:
            mos_body = mos_resp.read().decode("utf-8")
            print(f"Response status: {mos_resp.status}")
    except urllib.error.HTTPError as mos_exc:
        print(f"HTTP error {mos_exc.code}: {mos_exc.read().decode('utf-8', errors='replace')}")
        sys.exit(1)
    except urllib.error.URLError as mos_exc:
        print(f"Connection error: {mos_exc.reason}")
        sys.exit(1)

    with open(E_OUTPUT_PATH, "w", encoding="utf-8") as mos_fh:
        mos_fh.write(mos_body)
    print(f"\nReport saved to {os.path.abspath(E_OUTPUT_PATH)}")


if __name__ == "__main__":
    main()

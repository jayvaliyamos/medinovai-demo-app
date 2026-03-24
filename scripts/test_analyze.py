"""POST all src/ files to the compliance analyze/html endpoint."""

import os

import requests

E_BASE = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
E_SRC_DIR = os.path.join(E_BASE, "src")
E_API_URL = "http://localhost:8310/v1/compliance/analyze/html"


def main() -> None:
    """Collect source files and submit them for compliance analysis."""
    mos_filesPayload: list[dict] = []
    for mos_root, mos_dirs, mos_fileNames in os.walk(E_SRC_DIR):
        mos_dirs[:] = [d for d in mos_dirs if d not in {"__pycache__", ".venv", "venv"}]
        for mos_fileName in sorted(mos_fileNames):
            if not mos_fileName.endswith(".py"):
                continue
            mos_absPath = os.path.join(mos_root, mos_fileName)
            mos_relPath = os.path.relpath(mos_absPath, E_BASE).replace("\\", "/")
            with open(mos_absPath, "r", encoding="utf-8") as mos_fh:
                mos_content = mos_fh.read()
            if not mos_content.strip():
                continue
            mos_filesPayload.append({"path": mos_relPath, "content": mos_content})

    print(f"Collected {len(mos_filesPayload)} file(s):")
    for mos_entry in mos_filesPayload:
        print(f"  - {mos_entry['path']}  ({len(mos_entry['content'])} chars)")

    mos_payload = {
        "files": mos_filesPayload,
        "report_type": "iso_13485",
    }

    print(f"\nPOSTing to {E_API_URL} ...")
    mos_resp = requests.post(E_API_URL, json=mos_payload, timeout=120)
    print(f"Status: {mos_resp.status_code}")
    print(f"Content-Type: {mos_resp.headers.get('Content-Type', '?')}")

    if mos_resp.status_code == 200:
        mos_contentType = mos_resp.headers.get("Content-Type", "")
        if "html" in mos_contentType:
            mos_outPath = os.path.join(E_BASE, "compliance_report.html")
            with open(mos_outPath, "w", encoding="utf-8") as mos_fh:
                mos_fh.write(mos_resp.text)
            print(f"\nHTML report saved to: {mos_outPath}")
            print(f"Report size: {len(mos_resp.text)} chars")
        else:
            print("\nResponse body (first 3000 chars):")
            print(mos_resp.text[:3000])
    else:
        print(f"\nError response:\n{mos_resp.text[:3000]}")


if __name__ == "__main__":
    main()

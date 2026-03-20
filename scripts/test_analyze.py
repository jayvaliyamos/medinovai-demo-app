"""POST all src/ files to the compliance analyze/html endpoint."""

import os
import requests

BASE = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC_DIR = os.path.join(BASE, "src")
API_URL = "http://localhost:8310/v1/compliance/analyze/html"

files_payload = []
for root, dirs, filenames in os.walk(SRC_DIR):
    dirs[:] = [d for d in dirs if d not in {"__pycache__", ".venv", "venv"}]
    for fname in sorted(filenames):
        if not fname.endswith(".py"):
            continue
        abs_path = os.path.join(root, fname)
        rel_path = os.path.relpath(abs_path, BASE).replace("\\", "/")
        with open(abs_path, "r", encoding="utf-8") as f:
            content = f.read()
        if not content.strip():
            continue
        files_payload.append({"path": rel_path, "content": content})

print(f"Collected {len(files_payload)} file(s):")
for fp in files_payload:
    print(f"  - {fp['path']}  ({len(fp['content'])} chars)")

payload = {
    "files": files_payload,
    "report_type": "iso_13485",
}

print(f"\nPOSTing to {API_URL} ...")
resp = requests.post(API_URL, json=payload, timeout=120)
print(f"Status: {resp.status_code}")
print(f"Content-Type: {resp.headers.get('Content-Type', '?')}")

if resp.status_code == 200:
    ct = resp.headers.get("Content-Type", "")
    if "html" in ct:
        out_path = os.path.join(BASE, "compliance_report.html")
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(resp.text)
        print(f"\nHTML report saved to: {out_path}")
        print(f"Report size: {len(resp.text)} chars")
    else:
        print("\nResponse body (first 3000 chars):")
        print(resp.text[:3000])
else:
    print(f"\nError response:\n{resp.text[:3000]}")

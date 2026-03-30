"""
Issue Creator — The Guardian.

Creates GitLab Issues for SAST findings that were not auto-remediated.
Each issue includes severity, compliance context, and remediation guidance.
"""
import json
import os
import sys
import urllib.request
import urllib.error

GITLAB_TOKEN = os.getenv("GITLAB_API_TOKEN", os.getenv("CI_JOB_TOKEN", ""))
GITLAB_API = os.getenv("CI_API_V4_URL", "https://gitlab.com/api/v4")
PROJECT_ID = os.getenv("CI_PROJECT_ID", "")
PIPELINE_ID = os.getenv("CI_PIPELINE_ID", "N/A")

SEVERITY_LABELS = {
    "Critical": "severity::critical",
    "High": "severity::high",
    "Medium": "severity::medium",
    "Low": "severity::low",
}

COMPLIANCE_MAP = {
    "CWE-89": "PCI-DSS Req. 6.5.1, GDPR Art. 32",
    "CWE-79": "PCI-DSS Req. 6.5.7, GDPR Art. 32",
    "CWE-78": "PCI-DSS Req. 6.5.1, NIS2 Art. 21",
    "CWE-502": "PCI-DSS Req. 6.5.8, NIS2 Art. 21",
    "CWE-798": "PCI-DSS Req. 6.5.3, GDPR Art. 32",
    "CWE-601": "PCI-DSS Req. 6.5.10",
    "CWE-200": "GDPR Art. 32, NIS2 Art. 21",
    "CWE-22": "PCI-DSS Req. 6.5.8",
    "CWE-532": "GDPR Art. 32, PTS DIFS 2022:1",
    "CWE-915": "PCI-DSS Req. 6.5.1",
}


def http_post(url, headers, data):
    """POST JSON to a URL."""
    encoded = json.dumps(data).encode("utf-8")
    req = urllib.request.Request(url, data=encoded, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8")), resp.status
    except urllib.error.HTTPError as err:
        return None, err.code


def get_existing_issues():
    """Get open issues with security label to avoid duplicates."""
    url = f"{GITLAB_API}/projects/{PROJECT_ID}/issues?labels=security-finding&state=opened&per_page=100"
    headers = {"PRIVATE-TOKEN": GITLAB_TOKEN}
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.HTTPError, urllib.error.URLError):
        return []


def main():
    """Create issues for unremediated findings."""
    if not GITLAB_TOKEN or not PROJECT_ID:
        print("[ISSUES] Missing GITLAB_TOKEN or PROJECT_ID. Skipping.")
        sys.exit(0)

    sast_path = "gl-sast-report.json"
    remediation_path = "remediation-report.json"

    if not os.path.exists(sast_path):
        print("[ISSUES] No SAST report found.")
        sys.exit(0)

    with open(sast_path, "r", encoding="utf-8") as fh:
        sast_report = json.load(fh)

    remediated_names = set()
    if os.path.exists(remediation_path):
        with open(remediation_path, "r", encoding="utf-8") as fh:
            rem_data = json.load(fh)
            for fix in rem_data.get("fixes", []):
                remediated_names.add(fix.get("name", ""))

    existing_issues = get_existing_issues()
    existing_titles = {i["title"] for i in existing_issues}

    vulns = sast_report.get("vulnerabilities", [])
    unremediated = [v for v in vulns if v.get("name") not in remediated_names]

    if not unremediated:
        print("[ISSUES] All findings were auto-remediated. No issues to create.")
        sys.exit(0)

    created = 0
    for vuln in unremediated[:10]:
        name = vuln.get("name", "Unknown")
        severity = vuln.get("severity", "Unknown")
        location = vuln.get("location", {})
        file_path = location.get("file", "N/A")
        line = location.get("start_line", "N/A")

        title = f"[{severity}] {name} in {file_path}:{line}"
        if title in existing_titles:
            continue

        identifiers = vuln.get("identifiers", [])
        cwe = next((i["value"] for i in identifiers if i.get("type") == "cwe"), "")
        compliance = COMPLIANCE_MAP.get(cwe, "Review required")

        body = (
            f"## Security Finding\n\n"
            f"**Severity:** {severity}\n"
            f"**File:** `{file_path}`\n"
            f"**Line:** {line}\n"
            f"**CWE:** {cwe}\n"
            f"**Compliance:** {compliance}\n"
            f"**Pipeline:** {PIPELINE_ID}\n\n"
            f"### Description\n\n{vuln.get('description', 'N/A')}\n\n"
            f"### Why This Was Not Auto-Fixed\n\n"
            f"The Guardian's auto-remediation could not generate a verified fix "
            f"for this finding. Manual review and remediation is required.\n\n"
            f"### Remediation Guidance\n\n"
            f"Refer to OWASP guidelines for {cwe} and the compliance frameworks "
            f"listed above for specific requirements.\n"
        )

        labels = f"security-finding,{SEVERITY_LABELS.get(severity, 'severity::unknown')}"
        url = f"{GITLAB_API}/projects/{PROJECT_ID}/issues"
        headers = {"PRIVATE-TOKEN": GITLAB_TOKEN, "Content-Type": "application/json"}
        payload = {"title": title, "description": body, "labels": labels}

        data, status = http_post(url, headers, payload)
        if status in (200, 201):
            print(f"[ISSUES] Created: {title}")
            created += 1
        else:
            print(f"[ISSUES] Failed to create issue: {title} (status {status})")

    print(f"[ISSUES] {created} issue(s) created for unremediated findings.")


if __name__ == "__main__":
    main()

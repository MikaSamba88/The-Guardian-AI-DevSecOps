"""
Security Policy Gate — The Guardian.

Reads GitLab SAST report (gl-sast-report.json), classifies findings by
severity, and blocks the pipeline if Critical or High findings exist.
Generates a structured audit log for compliance tracking.
"""
import json
import sys
import os
import glob
from datetime import datetime, timezone

BLOCK_SEVERITIES = ("Critical", "High")
WARN_SEVERITIES = ("Medium",)
SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info", "Unknown"]


def find_sast_reports():
    """Locate all GitLab SAST report files."""
    report_files = glob.glob("gl-sast-report.json") + glob.glob("**/gl-sast-report.json")
    return list(set(report_files))


def load_report(path):
    """Load and parse a single SAST report file."""
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def classify_findings(report):
    """Classify vulnerabilities by severity level."""
    findings = {s: [] for s in SEVERITY_ORDER}

    for vuln in report.get("vulnerabilities", []):
        severity = vuln.get("severity", "Unknown")
        entry = {
            "id": vuln.get("id", "N/A"),
            "name": vuln.get("name", "N/A"),
            "severity": severity,
            "description": vuln.get("description", ""),
            "location": {
                "file": vuln.get("location", {}).get("file", "N/A"),
                "start_line": vuln.get("location", {}).get("start_line", "N/A"),
                "end_line": vuln.get("location", {}).get("end_line", "N/A"),
            },
            "identifiers": [
                {"type": i.get("type", ""), "value": i.get("value", "")}
                for i in vuln.get("identifiers", [])
            ],
        }
        target = findings.get(severity, findings["Unknown"])
        target.append(entry)

    return findings


def generate_audit_log(findings, gate_result):
    """Generate structured JSON audit log for compliance tracking."""
    audit_entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": "security_gate_evaluation",
        "pipeline_id": os.getenv("CI_PIPELINE_ID", "local"),
        "pipeline_url": os.getenv("CI_PIPELINE_URL", ""),
        "project": os.getenv("CI_PROJECT_PATH", "local"),
        "project_id": os.getenv("CI_PROJECT_ID", ""),
        "commit_sha": os.getenv("CI_COMMIT_SHA", "local"),
        "commit_short_sha": os.getenv("CI_COMMIT_SHORT_SHA", ""),
        "commit_author": os.getenv("CI_COMMIT_AUTHOR", "unknown"),
        "commit_branch": os.getenv("CI_COMMIT_REF_NAME", ""),
        "merge_request_iid": os.getenv("CI_MERGE_REQUEST_IID", "N/A"),
        "gate_result": gate_result,
        "findings_summary": {
            severity: len(items) for severity, items in findings.items()
        },
        "findings_total": sum(len(items) for items in findings.values()),
        "findings_detail": {
            severity: items for severity, items in findings.items() if items
        },
        "policy": {
            "name": "The Guardian Security Policy",
            "version": "1.0.0",
            "block_on": list(BLOCK_SEVERITIES),
            "warn_on": list(WARN_SEVERITIES),
            "ignore": ["Low", "Info", "Unknown"],
            "compliance_frameworks": ["GDPR Art. 32", "PCI-DSS Req. 6.5", "PTS DIFS 2022:1"],
        },
    }

    with open("audit-log.json", "w", encoding="utf-8") as fh:
        json.dump(audit_entry, fh, indent=2, ensure_ascii=False)

    print("[AUDIT] Log written: audit-log.json")
    return audit_entry


def print_report(findings, gate_result):
    """Print a formatted summary to stdout."""
    total = sum(len(v) for v in findings.values())

    print()
    print("=" * 64)
    print("  THE GUARDIAN — SECURITY POLICY GATE")
    print("=" * 64)
    print()

    for severity in SEVERITY_ORDER:
        count = len(findings[severity])
        if count == 0:
            continue
        marker = "BLOCK" if severity in BLOCK_SEVERITIES else ("WARN" if severity in WARN_SEVERITIES else "     ")
        print(f"  [{marker}]  {severity:<10}  {count:>3} finding(s)")

    print()
    print(f"  {'─' * 40}")
    print(f"  Total findings: {total}")
    print(f"  Gate result:    {gate_result}")
    print()

    if gate_result == "BLOCKED":
        block_count = sum(len(findings[s]) for s in BLOCK_SEVERITIES)
        print(f"  MERGE BLOCKED: {block_count} blocking finding(s) detected.")
        print("  Fix all Critical and High severity issues before merging.")
        print()
        print("  Affected findings:")
        for severity in BLOCK_SEVERITIES:
            for finding in findings[severity]:
                loc = finding["location"]
                print(f"    - [{severity}] {finding['name']}")
                print(f"      {loc['file']}:{loc['start_line']}")
    else:
        print("  Pipeline PASSED. No blocking findings detected.")

    print()
    print("=" * 64)


def main():
    """Main entry point for the security gate."""
    report_files = find_sast_reports()

    if not report_files:
        print("[GATE] WARNING: No SAST report found (gl-sast-report.json).")
        print("[GATE] This may indicate a scanner failure or misconfigured pipeline.")
        generate_audit_log({s: [] for s in SEVERITY_ORDER}, "WARN_NO_DATA")
        strict = os.getenv("GUARDIAN_STRICT_MODE", "false").lower() == "true"
        if strict:
            print("[GATE] STRICT MODE: Failing gate due to missing scan data.")
            sys.exit(1)
        sys.exit(0)

    all_findings = {s: [] for s in SEVERITY_ORDER}

    for report_path in report_files:
        print(f"[GATE] Loading report: {report_path}")
        report = load_report(report_path)
        findings = classify_findings(report)
        for severity in SEVERITY_ORDER:
            all_findings[severity].extend(findings[severity])

    has_blocking = any(len(all_findings[s]) > 0 for s in BLOCK_SEVERITIES)
    gate_result = "BLOCKED" if has_blocking else "PASSED"

    print_report(all_findings, gate_result)
    generate_audit_log(all_findings, gate_result)

    if has_blocking:
        sys.exit(1)

    sys.exit(0)


if __name__ == "__main__":
    main()

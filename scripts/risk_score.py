"""
Risk Scoring Engine — The Guardian.

Calculates a weighted risk score per MR based on SAST findings,
severity, and compliance framework impact. Posts score as MR comment.
"""
import json
import os
import sys
import urllib.request
import urllib.error

GITLAB_TOKEN = os.getenv("GITLAB_API_TOKEN", os.getenv("CI_JOB_TOKEN", ""))
GITLAB_API = os.getenv("CI_API_V4_URL", "https://gitlab.com/api/v4")
PROJECT_ID = os.getenv("CI_PROJECT_ID", "")
MR_IID = os.getenv("CI_MERGE_REQUEST_IID", "")
PIPELINE_ID = os.getenv("CI_PIPELINE_ID", "N/A")

SEVERITY_WEIGHTS = {
    "Critical": 25,
    "High": 15,
    "Medium": 5,
    "Low": 1,
    "Info": 0,
    "Unknown": 2,
}

COMPLIANCE_MULTIPLIERS = {
    "CWE-89": 2.0,   # SQL injection — GDPR + PCI-DSS
    "CWE-78": 2.0,   # Command injection — NIS2 critical infra
    "CWE-502": 1.8,  # Deserialization — RCE risk
    "CWE-798": 1.5,  # Hardcoded secrets — PCI-DSS
    "CWE-79": 1.3,   # XSS — customer-facing
    "CWE-22": 1.3,   # Path traversal
    "CWE-601": 1.0,  # Open redirect
    "CWE-200": 1.5,  # Data exposure — GDPR
    "CWE-532": 1.5,  # PII in logs — GDPR
}

RISK_THRESHOLDS = [
    (0, 10, "LOW", "#34c759", "Acceptable risk level"),
    (10, 30, "MEDIUM", "#ffcc00", "Review recommended before merge"),
    (30, 60, "HIGH", "#ff9500", "Security review required"),
    (60, 999, "CRITICAL", "#ff3b30", "Merge should be blocked until findings are resolved"),
]


def calculate_risk(vulns):
    """Calculate weighted risk score from vulnerability list."""
    total_score = 0.0
    breakdown = []

    for vuln in vulns:
        severity = vuln.get("severity", "Unknown")
        base_weight = SEVERITY_WEIGHTS.get(severity, 2)

        identifiers = vuln.get("identifiers", [])
        cwe = next((i["value"] for i in identifiers if i.get("type") == "cwe"), "")
        multiplier = COMPLIANCE_MULTIPLIERS.get(cwe, 1.0)

        score = base_weight * multiplier
        total_score += score

        breakdown.append({
            "name": vuln.get("name", "Unknown"),
            "severity": severity,
            "cwe": cwe,
            "base": base_weight,
            "multiplier": multiplier,
            "score": round(score, 1),
        })

    return round(total_score, 1), breakdown


def get_risk_level(score):
    """Determine risk level from score."""
    for low, high, level, color, desc in RISK_THRESHOLDS:
        if low <= score < high:
            return level, color, desc
    return "UNKNOWN", "#8e8e93", "Unable to determine risk level"


def post_mr_comment(body):
    """Post risk score as MR comment."""
    if not MR_IID or not PROJECT_ID:
        return
    url = f"{GITLAB_API}/projects/{PROJECT_ID}/merge_requests/{MR_IID}/notes"
    headers = {"PRIVATE-TOKEN": GITLAB_TOKEN, "Content-Type": "application/json"}
    data = json.dumps({"body": body}).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            print(f"[RISK] Score posted on MR !{MR_IID}")
    except (urllib.error.HTTPError, urllib.error.URLError) as err:
        print(f"[RISK] Failed to post: {err}")


def main():
    """Calculate and report risk score."""
    sast_path = "gl-sast-report.json"
    if not os.path.exists(sast_path):
        print("[RISK] No SAST report found.")
        sys.exit(0)

    with open(sast_path, "r", encoding="utf-8") as fh:
        report = json.load(fh)

    vulns = report.get("vulnerabilities", [])
    if not vulns:
        print("[RISK] No vulnerabilities to score.")
        sys.exit(0)

    score, breakdown = calculate_risk(vulns)
    level, color, description = get_risk_level(score)

    print(f"[RISK] Score: {score} | Level: {level} | {description}")

    remediation_path = "remediation-report.json"
    fixes_applied = 0
    if os.path.exists(remediation_path):
        with open(remediation_path, "r", encoding="utf-8") as fh:
            fixes_applied = json.load(fh).get("fixes_applied", 0)

    top_findings = sorted(breakdown, key=lambda x: x["score"], reverse=True)[:5]
    table_rows = "\n".join(
        f"| {f['severity']} | {f['name'][:50]} | {f['cwe']} | {f['base']} | x{f['multiplier']} | **{f['score']}** |"
        for f in top_findings
    )

    comment = (
        f"## Risk Assessment — The Guardian\n\n"
        f"**Risk Score: {score}** | **Level: {level}**\n\n"
        f"> {description}\n\n"
        f"| Severity | Finding | CWE | Base | Compliance Multiplier | Score |\n"
        f"|----------|---------|-----|------|-----------------------|-------|\n"
        f"{table_rows}\n\n"
        f"**Total findings:** {len(vulns)} | "
        f"**Auto-fixed:** {fixes_applied} | "
        f"**Remaining:** {len(vulns) - fixes_applied}\n\n"
        f"*Compliance multipliers reflect Telia regulatory exposure: "
        f"GDPR Art. 32, PCI-DSS Req. 6.5, PTS DIFS 2022:1, NIS2 Art. 21*\n"
    )

    post_mr_comment(comment)

    risk_data = {
        "score": score,
        "level": level,
        "description": description,
        "total_findings": len(vulns),
        "fixes_applied": fixes_applied,
        "breakdown": breakdown,
    }
    with open("risk-score.json", "w", encoding="utf-8") as fh:
        json.dump(risk_data, fh, indent=2, ensure_ascii=False)

    print(f"[RISK] Report saved: risk-score.json")


if __name__ == "__main__":
    main()

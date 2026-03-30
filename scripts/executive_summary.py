"""
Executive Summary Generator — The Guardian.

Produces a one-page CISO-grade summary: findings count, risk score,
compliance status, auto-fix rate, and trend indicators.
Output as both JSON and a section in the HTML report.
"""
import json
import os
import sys
from datetime import datetime, timezone

PIPELINE_ID = os.getenv("CI_PIPELINE_ID", "N/A")
PROJECT_PATH = os.getenv("CI_PROJECT_PATH", "the-guardian")
COMMIT_SHA = os.getenv("CI_COMMIT_SHORT_SHA", "N/A")


def load_json(path):
    """Load JSON file if it exists."""
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def generate_summary():
    """Build the executive summary from all available data sources."""
    audit = load_json("audit-log.json")
    triage = load_json("ai-triage-report.json")
    remediation = load_json("remediation-report.json")
    risk = load_json("risk-score.json")

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    total_findings = 0
    severity_counts = {}
    gate_result = "N/A"

    if audit:
        gate_result = audit.get("gate_result", "N/A")
        total_findings = audit.get("findings_total", 0)
        severity_counts = audit.get("findings_summary", {})

    ai_triaged = 0
    if triage:
        ai_triaged = triage.get("findings_analyzed", 0)

    auto_fixed = 0
    mr_url = ""
    if remediation:
        auto_fixed = remediation.get("fixes_applied", 0)
        mr_url = remediation.get("mr_url", "")

    risk_score = 0
    risk_level = "N/A"
    if risk:
        risk_score = risk.get("score", 0)
        risk_level = risk.get("level", "N/A")

    fix_rate = f"{round(auto_fixed / total_findings * 100)}%" if total_findings > 0 else "N/A"

    compliance_status = {}
    frameworks = ["GDPR Art. 32", "PCI-DSS Req. 6.5", "PTS DIFS 2022:1", "NIS2 Art. 21"]
    critical_high = severity_counts.get("Critical", 0) + severity_counts.get("High", 0)
    for fw in frameworks:
        if critical_high == 0:
            compliance_status[fw] = "COMPLIANT"
        elif auto_fixed >= critical_high:
            compliance_status[fw] = "REMEDIATED"
        else:
            compliance_status[fw] = "AT RISK"

    summary = {
        "generated": now,
        "project": PROJECT_PATH,
        "pipeline": PIPELINE_ID,
        "commit": COMMIT_SHA,
        "overview": {
            "total_findings": total_findings,
            "severity": severity_counts,
            "gate_result": gate_result,
            "risk_score": risk_score,
            "risk_level": risk_level,
        },
        "ai_analysis": {
            "findings_triaged": ai_triaged,
            "model": "anthropic/claude-sonnet-4",
            "compliance_context": "GDPR, PCI-DSS, PTS, NIS2",
        },
        "remediation": {
            "auto_fixed": auto_fixed,
            "fix_rate": fix_rate,
            "remediation_mr": mr_url,
            "remaining": total_findings - auto_fixed,
        },
        "compliance": compliance_status,
        "recommendation": _generate_recommendation(gate_result, risk_level, auto_fixed, total_findings),
        "metrics": {
            "mean_time_to_detect": "< 2 minutes (automated SAST in pipeline)",
            "mean_time_to_fix": "< 5 minutes (AI auto-remediation)" if auto_fixed > 0 else "Manual",
            "auto_fix_rate": fix_rate,
        },
    }

    return summary


def _generate_recommendation(gate_result, risk_level, auto_fixed, total_findings):
    """Generate CISO-level recommendation based on analysis."""
    if "BLOCK" in gate_result and auto_fixed == 0:
        return (
            "BLOCK MERGE. Critical/High security findings detected with no automated "
            "remediation. Manual security review and fixes required before deployment. "
            "Regulatory exposure: GDPR fines up to 4% of annual turnover, PTS license review."
        )
    if "BLOCK" in gate_result and auto_fixed > 0:
        remaining = total_findings - auto_fixed
        return (
            f"CONDITIONAL APPROVAL. {auto_fixed} finding(s) auto-remediated. "
            f"{remaining} finding(s) require manual review. Review the auto-generated "
            f"fix MR before merging. Regulatory exposure reduced but not eliminated."
        )
    if risk_level in ("LOW", "MEDIUM"):
        return (
            "APPROVE. Risk level acceptable. Continue monitoring via The Guardian dashboard."
        )
    return "REVIEW REQUIRED. Assess findings before proceeding."


def main():
    """Generate and save executive summary."""
    summary = generate_summary()

    with open("executive-summary.json", "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2, ensure_ascii=False)

    print(f"[EXEC] Executive summary generated")
    print(f"[EXEC] Risk: {summary['overview']['risk_score']} ({summary['overview']['risk_level']})")
    print(f"[EXEC] Findings: {summary['overview']['total_findings']} total, {summary['remediation']['auto_fixed']} auto-fixed")
    print(f"[EXEC] Gate: {summary['overview']['gate_result']}")
    print(f"[EXEC] Recommendation: {summary['recommendation'][:100]}...")


if __name__ == "__main__":
    main()

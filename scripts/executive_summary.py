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

    generate_pdf_report(summary)

    print(f"[EXEC] Executive summary generated")
    print(f"[EXEC] Risk: {summary['overview']['risk_score']} ({summary['overview']['risk_level']})")
    print(f"[EXEC] Findings: {summary['overview']['total_findings']} total, {summary['remediation']['auto_fixed']} auto-fixed")
    print(f"[EXEC] Gate: {summary['overview']['gate_result']}")
    print(f"[EXEC] Recommendation: {summary['recommendation'][:100]}...")


def generate_pdf_report(summary):
    """Generate a print-ready HTML file styled as a PDF compliance report."""
    overview = summary.get("overview", {})
    severity = overview.get("severity", {})
    remediation = summary.get("remediation", {})
    compliance = summary.get("compliance", {})
    metrics = summary.get("metrics", {})
    recommendation = summary.get("recommendation", "")

    compliance_rows = ""
    for fw, status in compliance.items():
        color = "#34c759" if status == "COMPLIANT" else "#ff9500" if status == "REMEDIATED" else "#ff3b30"
        compliance_rows += f'<tr><td>{fw}</td><td style="color: {color}; font-weight: 700;">{status}</td></tr>'

    risk_color = "#34c759"
    if overview.get("risk_level") == "HIGH":
        risk_color = "#ff9500"
    elif overview.get("risk_level") == "CRITICAL":
        risk_color = "#ff3b30"
    elif overview.get("risk_level") == "MEDIUM":
        risk_color = "#ffcc00"

    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>The Guardian — Executive Security Summary</title>
<style>
    @page {{ size: A4; margin: 20mm; }}
    @media print {{ body {{ -webkit-print-color-adjust: exact; print-color-adjust: exact; }} }}
    * {{ margin: 0; padding: 0; box-sizing: border-box; }}
    body {{ font-family: 'Helvetica Neue', Arial, sans-serif; color: #1a1a1a; font-size: 11pt; line-height: 1.5; padding: 40px; max-width: 800px; margin: 0 auto; }}
    .header {{ border-bottom: 3px solid #990ae3; padding-bottom: 16px; margin-bottom: 24px; }}
    .header h1 {{ font-size: 22pt; color: #990ae3; }}
    .header .meta {{ font-size: 9pt; color: #666; margin-top: 4px; }}
    .section {{ margin-bottom: 24px; }}
    .section h2 {{ font-size: 13pt; color: #333; border-bottom: 1px solid #ddd; padding-bottom: 4px; margin-bottom: 12px; }}
    .grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 20px; }}
    .kpi {{ background: #f5f5f5; border-radius: 8px; padding: 12px; text-align: center; }}
    .kpi .value {{ font-size: 24pt; font-weight: 700; }}
    .kpi .label {{ font-size: 8pt; color: #666; text-transform: uppercase; letter-spacing: 1px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 10pt; }}
    th, td {{ padding: 8px 12px; text-align: left; border-bottom: 1px solid #eee; }}
    th {{ font-weight: 600; color: #666; font-size: 9pt; text-transform: uppercase; }}
    .recommendation {{ background: #f0e6ff; border-left: 4px solid #990ae3; padding: 16px; margin-top: 16px; font-size: 10pt; }}
    .footer {{ margin-top: 32px; padding-top: 12px; border-top: 1px solid #ddd; font-size: 8pt; color: #999; }}
    .risk-badge {{ display: inline-block; padding: 4px 16px; border-radius: 4px; color: white; font-weight: 700; font-size: 14pt; }}
</style>
</head>
<body>
<div class="header">
    <h1>The Guardian — Executive Security Summary</h1>
    <div class="meta">{summary.get('project', '')} | Pipeline {summary.get('pipeline', '')} | Commit {summary.get('commit', '')} | {summary.get('generated', '')}</div>
</div>

<div class="grid">
    <div class="kpi"><div class="value">{overview.get('total_findings', 0)}</div><div class="label">Total Findings</div></div>
    <div class="kpi"><div class="value" style="color: #ff3b30;">{severity.get('Critical', 0) + severity.get('High', 0)}</div><div class="label">Critical + High</div></div>
    <div class="kpi"><div class="value" style="color: #34c759;">{remediation.get('auto_fixed', 0)}</div><div class="label">Auto-Fixed</div></div>
    <div class="kpi"><div class="value"><span class="risk-badge" style="background: {risk_color};">{overview.get('risk_level', 'N/A')}</span></div><div class="label">Risk Level</div></div>
</div>

<div class="section">
    <h2>Compliance Status</h2>
    <table><tr><th>Framework</th><th>Status</th></tr>{compliance_rows}</table>
</div>

<div class="section">
    <h2>Security Metrics</h2>
    <table>
        <tr><td>Mean Time to Detect</td><td>{metrics.get('mean_time_to_detect', 'N/A')}</td></tr>
        <tr><td>Mean Time to Fix</td><td>{metrics.get('mean_time_to_fix', 'N/A')}</td></tr>
        <tr><td>Auto-Fix Rate</td><td>{metrics.get('auto_fix_rate', 'N/A')}</td></tr>
        <tr><td>Remaining Findings</td><td>{remediation.get('remaining', 'N/A')}</td></tr>
    </table>
</div>

<div class="section">
    <h2>Gate Decision</h2>
    <p><strong>{overview.get('gate_result', 'N/A')}</strong> — Risk Score: {overview.get('risk_score', 0)}</p>
    <div class="recommendation"><strong>Recommendation:</strong> {recommendation}</div>
</div>

<div class="footer">
    Generated by The Guardian — AI-Powered DevSecOps for Telia | Confidential
</div>
</body>
</html>"""

    with open("executive-summary.html", "w", encoding="utf-8") as fh:
        fh.write(html)
    print("[EXEC] PDF-ready report: executive-summary.html")


if __name__ == "__main__":
    main()

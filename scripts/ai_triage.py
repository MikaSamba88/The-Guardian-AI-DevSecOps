"""
AI Security Triage — The Guardian.

Uses OpenRouter API to analyze SAST findings with Telia-specific
compliance context (GDPR, PCI-DSS, PTS). Posts structured remediation
suggestions as MR comments via GitLab API.
"""
import json
import os
import sys
import urllib.request
import urllib.parse
import urllib.error

OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY", "")
OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"
OPENROUTER_MODEL = "anthropic/claude-sonnet-4"

GITLAB_TOKEN = os.getenv("GITLAB_API_TOKEN", os.getenv("CI_JOB_TOKEN", ""))
GITLAB_API = os.getenv("CI_API_V4_URL", "https://gitlab.com/api/v4")
PROJECT_ID = os.getenv("CI_PROJECT_ID", "")
MR_IID = os.getenv("CI_MERGE_REQUEST_IID", "")
COMMIT_SHA = os.getenv("CI_COMMIT_SHA", "HEAD")
PIPELINE_ID = os.getenv("CI_PIPELINE_ID", "N/A")
COMMIT_SHORT = os.getenv("CI_COMMIT_SHORT_SHA", "N/A")

TRIAGE_PROMPT_TEMPLATE = """You are a senior security engineer at Telia, a regulated Nordic telecom operator subject to:
- GDPR (especially Article 32 — security of processing)
- PCI-DSS (Requirement 6.5 — secure coding practices)
- Swedish PTS regulations (DIFS 2022:1 — electronic communications security)
- NIS2 Directive (critical infrastructure security)

Analyze this security finding from our CI/CD SAST scanner. Provide:

1. **Severity Assessment** — Is the scanner's severity rating accurate? Adjust if needed with Telia-specific justification.
2. **Regulatory Risk** — Which specific regulations are violated and what are the consequences (fines, reporting obligations, license risk)?
3. **Business Impact** — What could an attacker achieve? Frame in telecom context (customer data, billing systems, network access).
4. **Concrete Fix** — Show exact before/after code. The fix must be production-ready.
5. **Compliance Reference** — Cite specific regulation articles/requirements.

## Finding Details
- **Name:** {name}
- **Severity:** {severity}
- **Description:** {description}
- **File:** {file}
- **Line:** {start_line}

## Source Code Context
```python
{code_context}
```

Respond in structured markdown. Be concise but thorough. Every fix must be copy-paste ready."""


def load_sast_report():
    """Load the GitLab SAST report."""
    report_path = "gl-sast-report.json"
    if not os.path.exists(report_path):
        print("[AI] No SAST report found.")
        return None

    with open(report_path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def http_request(url, headers, data=None, method="GET"):
    """Make an HTTP request using urllib (no external dependencies)."""
    if data is not None:
        data = json.dumps(data).encode("utf-8")

    req = urllib.request.Request(url, data=data, headers=headers, method=method)

    max_retries = 2
    for attempt in range(max_retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                return json.loads(resp.read().decode("utf-8")), resp.status
        except urllib.error.HTTPError as err:
            body = err.read().decode("utf-8", errors="replace")
            print(f"[HTTP] Error {err.code}: {body[:300]}")
            return None, err.code
        except (urllib.error.URLError, TimeoutError, OSError) as err:
            reason = getattr(err, "reason", str(err))
            if attempt < max_retries:
                wait = (attempt + 1) * 5
                print(f"[HTTP] Attempt {attempt + 1} failed: {reason}. Retrying in {wait}s...")
                import time
                time.sleep(wait)
            else:
                print(f"[HTTP] All {max_retries + 1} attempts failed: {reason}")
                return None, 0


def get_file_content(file_path):
    """Fetch file content from GitLab API or local filesystem."""
    if os.path.exists(file_path):
        with open(file_path, "r", encoding="utf-8") as fh:
            return fh.text if hasattr(fh, "text") else fh.read()

    if not PROJECT_ID or not GITLAB_TOKEN:
        return None

    encoded_path = urllib.parse.quote(file_path, safe="")
    url = f"{GITLAB_API}/projects/{PROJECT_ID}/repository/files/{encoded_path}/raw?ref={COMMIT_SHA}"
    headers = {"PRIVATE-TOKEN": GITLAB_TOKEN}

    data, status = http_request(url, headers)
    if status == 200 and data:
        return json.dumps(data) if not isinstance(data, str) else data

    return None


def extract_code_context(file_content, start_line, context_lines=10):
    """Extract code context around a specific line."""
    if not file_content:
        return "(source code not available)"

    lines = file_content.split("\n")
    start_idx = max(0, start_line - 1 - context_lines)
    end_idx = min(len(lines), start_line + context_lines)

    context_parts = []
    for idx in range(start_idx, end_idx):
        line_num = idx + 1
        marker = ">>>" if line_num == start_line else "   "
        context_parts.append(f"{marker} {line_num:4d} | {lines[idx]}")

    return "\n".join(context_parts)


def ai_triage_finding(finding, file_content):
    """Send a finding to OpenRouter for AI-powered triage."""
    location = finding.get("location", {})
    start_line = location.get("start_line", 1)
    code_context = extract_code_context(file_content, start_line)

    prompt = TRIAGE_PROMPT_TEMPLATE.format(
        name=finding.get("name", "N/A"),
        severity=finding.get("severity", "N/A"),
        description=finding.get("description", "N/A"),
        file=location.get("file", "N/A"),
        start_line=start_line,
        code_context=code_context,
    )

    headers = {
        "Authorization": f"Bearer {OPENROUTER_API_KEY}",
        "Content-Type": "application/json",
        "HTTP-Referer": "https://gitlab.com/the-guardian",
        "X-Title": "The Guardian - DevSecOps AI Triage",
    }

    payload = {
        "model": OPENROUTER_MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": 1200,
        "temperature": 0.2,
    }

    data, status = http_request(OPENROUTER_URL, headers, data=payload, method="POST")

    if status == 200 and data:
        return data["choices"][0]["message"]["content"]

    print(f"[AI] OpenRouter returned status {status}")
    return None


def post_mr_comment(body):
    """Post a comment on the merge request via GitLab API."""
    if not MR_IID or not PROJECT_ID:
        print("[MR] No MR_IID or PROJECT_ID — skipping MR comment.")
        return False

    url = f"{GITLAB_API}/projects/{PROJECT_ID}/merge_requests/{MR_IID}/notes"
    headers = {
        "PRIVATE-TOKEN": GITLAB_TOKEN,
        "Content-Type": "application/json",
    }
    payload = {"body": body}

    data, status = http_request(url, headers, data=payload, method="POST")

    if status in (200, 201):
        print(f"[MR] Comment posted on MR !{MR_IID}")
        return True

    print(f"[MR] Failed to post comment: status {status}")
    return False


def build_mr_comment(triage_results):
    """Build the full MR comment from triage results."""
    header = (
        "# The Guardian — AI Security Triage\n"
        f"*Automated analysis with Telia compliance context*\n"
        f"*Pipeline: {PIPELINE_ID} | Commit: {COMMIT_SHORT}*\n\n"
        "---\n\n"
    )

    findings_text = ""
    for result in triage_results:
        finding = result["finding"]
        analysis = result["analysis"]
        location = finding.get("location", {})

        findings_text += (
            f"## Finding: {finding.get('name', 'Unknown')}\n"
            f"**Severity:** {finding.get('severity', 'N/A')} | "
            f"**File:** `{location.get('file', 'N/A')}` | "
            f"**Line:** {location.get('start_line', 'N/A')}\n\n"
            f"{analysis}\n\n"
            "---\n\n"
        )

    footer = (
        f"\n*{len(triage_results)} finding(s) analyzed. "
        "All findings should be verified by a human security reviewer.*\n"
        "*Compliance frameworks evaluated: GDPR Art. 32, PCI-DSS Req. 6.5, "
        "PTS DIFS 2022:1, NIS2*\n"
    )

    return header + findings_text + footer


def main():
    """Main entry point for AI security triage."""
    if not OPENROUTER_API_KEY:
        print("[AI] OPENROUTER_API_KEY not set. Skipping AI triage.")
        sys.exit(0)

    report = load_sast_report()
    if report is None:
        sys.exit(0)

    vulns = report.get("vulnerabilities", [])
    if not vulns:
        print("[AI] No vulnerabilities found in report.")
        sys.exit(0)

    priority_vulns = [v for v in vulns if v.get("severity") in ("Critical", "High")]
    if not priority_vulns:
        priority_vulns = vulns[:5]
    priority_vulns = priority_vulns[:5]

    print(f"[AI] Triaging {len(priority_vulns)} finding(s)...")

    triage_results = []
    for vuln in priority_vulns:
        file_path = vuln.get("location", {}).get("file", "")
        file_content = get_file_content(file_path) if file_path else None

        print(f"[AI] Analyzing: {vuln.get('name', 'Unknown')} ({vuln.get('severity', '?')})")
        analysis = ai_triage_finding(vuln, file_content)

        if analysis:
            triage_results.append({"finding": vuln, "analysis": analysis})
        else:
            print(f"[AI] Failed to analyze: {vuln.get('name', 'Unknown')}")

    if triage_results:
        comment = build_mr_comment(triage_results)
        post_mr_comment(comment)

        report_data = {
            "timestamp": __import__("datetime").datetime.now(
                __import__("datetime").timezone.utc
            ).isoformat(),
            "pipeline_id": PIPELINE_ID,
            "findings_analyzed": len(triage_results),
            "model": OPENROUTER_MODEL,
            "results": [
                {
                    "finding_name": r["finding"].get("name"),
                    "severity": r["finding"].get("severity"),
                    "file": r["finding"].get("location", {}).get("file"),
                    "analysis": r["analysis"],
                }
                for r in triage_results
            ],
        }
        with open("ai-triage-report.json", "w", encoding="utf-8") as fh:
            json.dump(report_data, fh, indent=2, ensure_ascii=False)

        print(f"[AI] Triage complete. {len(triage_results)} finding(s) analyzed.")
    else:
        print("[AI] No findings could be analyzed.")

    sys.exit(0)


if __name__ == "__main__":
    main()

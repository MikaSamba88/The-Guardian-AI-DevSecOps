"""
Auto-Remediation Engine — The Guardian.

Reads SAST findings, sends each to an LLM to generate a production-ready
fix, applies the fixes to a new branch, and opens a merge request.
This closes the loop: detect -> understand -> fix -> verify.
"""
import json
import os
import sys
import re
import urllib.request
import urllib.parse
import urllib.error
import time
from datetime import datetime, timezone

OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY", "")
OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"
OPENROUTER_MODEL = "anthropic/claude-sonnet-4"

GITLAB_TOKEN = os.getenv("GITLAB_API_TOKEN", os.getenv("CI_JOB_TOKEN", ""))
GITLAB_API = os.getenv("CI_API_V4_URL", "https://gitlab.com/api/v4")
PROJECT_ID = os.getenv("CI_PROJECT_ID", "")
COMMIT_SHA = os.getenv("CI_COMMIT_SHA", "HEAD")
COMMIT_SHORT = os.getenv("CI_COMMIT_SHORT_SHA", "N/A")
PIPELINE_ID = os.getenv("CI_PIPELINE_ID", "N/A")
SOURCE_BRANCH = os.getenv("CI_COMMIT_REF_NAME", "main")
DEFAULT_BRANCH = os.getenv("CI_DEFAULT_BRANCH", "main")
MR_IID = os.getenv("CI_MERGE_REQUEST_IID", "")

REMEDIATION_BRANCH = f"guardian/auto-fix-{COMMIT_SHORT}"

REMEDIATION_PROMPT = """You are a senior security engineer fixing vulnerabilities in a Python Flask application at Telia, a regulated Nordic telecom operator.

Given this security finding, generate ONLY the fixed version of the ENTIRE function or code block that contains the vulnerability. The fix must be:
1. Production-ready — no placeholders, no TODOs
2. Backwards-compatible — same function signature, same return types
3. Secure — following OWASP best practices
4. Minimal — change only what's necessary to fix the vulnerability

## Finding
- **Name:** {name}
- **Severity:** {severity}
- **CWE:** {cwe}
- **File:** {file}
- **Line:** {start_line}
- **Description:** {description}

## Current Source Code (full file)
```python
{source_code}
```

## Instructions
Respond with ONLY a JSON object in this exact format, nothing else:
{{
  "file": "{file}",
  "original": "the exact original vulnerable code block (multiple lines, copy-paste exact from source)",
  "fixed": "the complete fixed code block that replaces the original",
  "explanation": "one sentence explaining the fix"
}}

The "original" field must be an EXACT substring of the source code above — character for character, including whitespace and newlines. The "fixed" field replaces it entirely.

Do NOT wrap the JSON in markdown code blocks. Return raw JSON only."""


def http_request(url, headers, data=None, method="GET"):
    """Make an HTTP request with retry logic."""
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
                time.sleep(wait)
            else:
                print(f"[HTTP] All {max_retries + 1} attempts failed: {reason}")
                return None, 0


def load_sast_report():
    """Load the GitLab SAST report."""
    report_path = "gl-sast-report.json"
    if not os.path.exists(report_path):
        print("[REMEDIATE] No SAST report found.")
        return None
    with open(report_path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def load_dast_report():
    """Load the GitLab DAST report and normalize to SAST format."""
    report_path = "gl-dast-report.json"
    if not os.path.exists(report_path):
        return []
    with open(report_path, "r", encoding="utf-8") as fh:
        report = json.load(fh)

    normalized = []
    for vuln in report.get("vulnerabilities", []):
        location = vuln.get("location", {})
        normalized.append({
            "name": vuln.get("name", "DAST Finding"),
            "severity": vuln.get("severity", "Medium"),
            "description": vuln.get("description", ""),
            "location": {
                "file": location.get("param", location.get("path", "app/app.py")),
                "start_line": 1,
            },
            "identifiers": vuln.get("identifiers", []),
            "source": "dast",
        })
    print(f"[REMEDIATE] Loaded {len(normalized)} DAST finding(s)")
    return normalized


def get_file_from_repo(file_path, ref=None):
    """Fetch raw file content from GitLab API."""
    if ref is None:
        ref = COMMIT_SHA
    encoded_path = urllib.parse.quote(file_path, safe="")
    url = f"{GITLAB_API}/projects/{PROJECT_ID}/repository/files/{encoded_path}/raw?ref={ref}"
    headers = {"PRIVATE-TOKEN": GITLAB_TOKEN}

    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.read().decode("utf-8")
    except (urllib.error.HTTPError, urllib.error.URLError) as err:
        print(f"[REMEDIATE] Failed to fetch {file_path}: {err}")
        return None


def create_branch(branch_name, ref):
    """Create a new branch via GitLab API."""
    url = f"{GITLAB_API}/projects/{PROJECT_ID}/repository/branches"
    headers = {"PRIVATE-TOKEN": GITLAB_TOKEN, "Content-Type": "application/json"}
    payload = {"branch": branch_name, "ref": ref}

    data, status = http_request(url, headers, data=payload, method="POST")
    if status in (200, 201):
        print(f"[REMEDIATE] Branch created: {branch_name}")
        return True
    if status == 400:
        print(f"[REMEDIATE] Branch already exists: {branch_name}")
        return True
    print(f"[REMEDIATE] Failed to create branch: status {status}")
    return False


def commit_file(branch_name, file_path, content, commit_message):
    """Commit a file update via GitLab API."""
    encoded_path = urllib.parse.quote(file_path, safe="")
    url = f"{GITLAB_API}/projects/{PROJECT_ID}/repository/files/{encoded_path}"
    headers = {"PRIVATE-TOKEN": GITLAB_TOKEN, "Content-Type": "application/json"}
    payload = {
        "branch": branch_name,
        "content": content,
        "commit_message": commit_message,
        "encoding": "text",
    }

    data, status = http_request(url, headers, data=payload, method="PUT")
    if status in (200, 201):
        print(f"[REMEDIATE] Committed fix to {file_path}")
        return True
    print(f"[REMEDIATE] Failed to commit {file_path}: status {status}")
    return False


def create_merge_request(branch_name, title, description):
    """Create a merge request via GitLab API."""
    url = f"{GITLAB_API}/projects/{PROJECT_ID}/merge_requests"
    headers = {"PRIVATE-TOKEN": GITLAB_TOKEN, "Content-Type": "application/json"}
    payload = {
        "source_branch": branch_name,
        "target_branch": DEFAULT_BRANCH,
        "title": title,
        "description": description,
        "remove_source_branch": True,
        "labels": "security,auto-remediation",
    }

    data, status = http_request(url, headers, data=payload, method="POST")
    if status in (200, 201):
        mr_url = data.get("web_url", "")
        mr_iid = data.get("iid", "?")
        print(f"[REMEDIATE] MR !{mr_iid} created: {mr_url}")
        return data
    print(f"[REMEDIATE] Failed to create MR: status {status}")
    return None


def post_validation_comment(mr_iid, fixes):
    """Post a fix-validation summary comment on the remediation MR."""
    if not mr_iid:
        return
    fix_list = "\n".join(
        f"- [{f['severity']}] {f['name']} in `{f['file']}:{f['line']}`"
        for f in fixes
    )
    body = (
        "## Fix Validation — The Guardian\n\n"
        "This MR was auto-generated. The pipeline running on this branch will "
        "re-scan the code to verify the fixes are effective.\n\n"
        f"**{len(fixes)} fix(es) applied:**\n{fix_list}\n\n"
        "**Validation criteria:**\n"
        "- SAST re-scan should show fewer Critical/High findings\n"
        "- All existing tests must still pass\n"
        "- Security gate result compared to source branch\n\n"
        "> If the pipeline passes with reduced findings, these fixes are verified. "
        "A human reviewer should still approve before merge."
    )
    url = f"{GITLAB_API}/projects/{PROJECT_ID}/merge_requests/{mr_iid}/notes"
    headers = {"PRIVATE-TOKEN": GITLAB_TOKEN, "Content-Type": "application/json"}
    http_request(url, headers, data={"body": body}, method="POST")
    print(f"[REMEDIATE] Validation comment posted on MR !{mr_iid}")


def check_existing_remediation_mrs():
    """Check if there are already open auto-remediation MRs."""
    url = f"{GITLAB_API}/projects/{PROJECT_ID}/merge_requests?state=opened&labels=auto-remediation&per_page=5"
    headers = {"PRIVATE-TOKEN": GITLAB_TOKEN}
    data, status = http_request(url, headers)
    if status == 200 and data:
        return data
    return []


def generate_fix(finding, source_code):
    """Ask the LLM to generate a fix for a vulnerability."""
    location = finding.get("location", {})
    identifiers = finding.get("identifiers", [])
    cwe = "N/A"
    for ident in identifiers:
        if ident.get("type") == "cwe":
            cwe = ident.get("value", "N/A")
            break

    prompt = REMEDIATION_PROMPT.format(
        name=finding.get("name", "N/A"),
        severity=finding.get("severity", "N/A"),
        cwe=cwe,
        file=location.get("file", "N/A"),
        start_line=location.get("start_line", "N/A"),
        description=finding.get("description", "N/A"),
        source_code=source_code,
    )

    headers = {
        "Authorization": f"Bearer {OPENROUTER_API_KEY}",
        "Content-Type": "application/json",
        "HTTP-Referer": "https://gitlab.com/the-guardian",
        "X-Title": "The Guardian - Auto Remediation",
    }

    payload = {
        "model": OPENROUTER_MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": 2000,
        "temperature": 0.1,
    }

    data, status = http_request(OPENROUTER_URL, headers, data=payload, method="POST")
    if status != 200 or not data:
        return None

    response_text = data["choices"][0]["message"]["content"].strip()

    response_text = re.sub(r"^```(?:json)?\s*\n?", "", response_text)
    response_text = re.sub(r"\n?```\s*$", "", response_text)

    for extract_attempt in range(3):
        try:
            if extract_attempt == 0:
                fix = json.loads(response_text)
            elif extract_attempt == 1:
                start = response_text.find("{")
                end = response_text.rfind("}") + 1
                if start >= 0 and end > start:
                    fix = json.loads(response_text[start:end])
                else:
                    continue
            else:
                match = re.search(r"\{[\s\S]*\}", response_text)
                if match:
                    fix = json.loads(match.group())
                else:
                    continue

            if "original" in fix and "fixed" in fix:
                return fix
            print("[REMEDIATE] LLM response missing required fields")
            return None
        except json.JSONDecodeError:
            continue

    print(f"[REMEDIATE] Could not extract JSON from LLM response")
    print(f"[REMEDIATE] Response preview: {response_text[:200]}")
    return None


def apply_fix(source_code, fix):
    """Apply a fix by replacing the original code with the fixed version."""
    original = fix.get("original", "")
    fixed = fix.get("fixed", "")

    if not original or not fixed:
        return None

    if original in source_code:
        return source_code.replace(original, fixed, 1)

    original_normalized = original.replace("\r\n", "\n").strip()
    source_normalized = source_code.replace("\r\n", "\n")
    if original_normalized in source_normalized:
        return source_normalized.replace(original_normalized, fixed.replace("\r\n", "\n").strip(), 1)

    print(f"[REMEDIATE] Could not find original code block in source")
    return None


def main():
    """Main entry point for auto-remediation."""
    if not OPENROUTER_API_KEY:
        print("[REMEDIATE] OPENROUTER_API_KEY not set. Skipping.")
        sys.exit(0)

    if not GITLAB_TOKEN or not PROJECT_ID:
        print("[REMEDIATE] GITLAB_TOKEN or PROJECT_ID not set. Skipping.")
        sys.exit(0)

    report = load_sast_report()
    if report is None:
        sys.exit(0)

    vulns = report.get("vulnerabilities", [])

    dast_vulns = load_dast_report()
    if dast_vulns:
        vulns.extend(dast_vulns)

    priority_vulns = [v for v in vulns if v.get("severity") in ("Critical", "High")]
    if not priority_vulns:
        print("[REMEDIATE] No Critical or High findings to fix.")
        sys.exit(0)

    priority_vulns = priority_vulns[:5]

    existing_mrs = check_existing_remediation_mrs()
    if existing_mrs:
        print(f"[REMEDIATE] Found {len(existing_mrs)} open remediation MR(s). Skipping to avoid duplicates.")
        for mr in existing_mrs:
            print(f"[REMEDIATE]   MR !{mr['iid']}: {mr['title']} ({mr['web_url']})")
        sys.exit(0)

    print(f"[REMEDIATE] Processing {len(priority_vulns)} finding(s) for auto-fix...")

    files_cache = {}
    fixes_by_file = {}
    fix_explanations = []

    for vuln in priority_vulns:
        file_path = vuln.get("location", {}).get("file", "")
        if not file_path:
            continue

        if file_path not in files_cache:
            content = get_file_from_repo(file_path)
            if not content:
                continue
            files_cache[file_path] = content

        source = fixes_by_file.get(file_path, files_cache[file_path])

        vuln_name = vuln.get("name", "Unknown")
        print(f"[REMEDIATE] Generating fix for: {vuln_name}")

        fix = generate_fix(vuln, source)
        if not fix:
            print(f"[REMEDIATE] No fix generated for: {vuln_name}")
            continue

        fixed_source = apply_fix(source, fix)
        if not fixed_source:
            print(f"[REMEDIATE] Fix could not be applied for: {vuln_name}")
            continue

        fixes_by_file[file_path] = fixed_source
        fix_explanations.append({
            "name": vuln_name,
            "severity": vuln.get("severity", "?"),
            "file": file_path,
            "line": vuln.get("location", {}).get("start_line", "?"),
            "explanation": fix.get("explanation", ""),
        })
        print(f"[REMEDIATE] Fix applied for: {vuln_name}")

    if not fixes_by_file:
        print("[REMEDIATE] No fixes could be generated. Exiting.")
        sys.exit(0)

    print(f"\n[REMEDIATE] {len(fix_explanations)} fix(es) ready. Creating branch and MR...")

    ref = SOURCE_BRANCH if SOURCE_BRANCH != DEFAULT_BRANCH else COMMIT_SHA
    if not create_branch(REMEDIATION_BRANCH, ref):
        sys.exit(1)

    for file_path, fixed_content in fixes_by_file.items():
        fix_names = [f["name"] for f in fix_explanations if f["file"] == file_path]
        msg = f"Auto-fix: {', '.join(fix_names[:3])}"
        if not commit_file(REMEDIATION_BRANCH, file_path, fixed_content, msg):
            print(f"[REMEDIATE] Failed to commit fixes for {file_path}")

    mr_title = f"The Guardian: auto-fix {len(fix_explanations)} security finding(s)"
    mr_body_parts = [
        "## Auto-Remediation by The Guardian\n",
        f"*Pipeline: {PIPELINE_ID} | Source commit: {COMMIT_SHORT}*\n",
        f"*Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}*\n\n",
        "### Fixes Applied\n\n",
        "| # | Severity | Finding | File | Line | Fix |\n",
        "|---|----------|---------|------|------|-----|\n",
    ]
    for i, fix in enumerate(fix_explanations, 1):
        mr_body_parts.append(
            f"| {i} | {fix['severity']} | {fix['name']} | "
            f"`{fix['file']}` | {fix['line']} | {fix['explanation']} |\n"
        )

    mr_body_parts.extend([
        "\n### What Happened\n\n",
        "1. SAST scanner detected security vulnerabilities in the codebase\n",
        "2. The Guardian AI analyzed each finding with Telia compliance context\n",
        "3. Production-ready fixes were generated and applied automatically\n",
        "4. This MR was created for human review before merge\n\n",
        "### Compliance Context\n\n",
        "Fixes address violations of:\n",
        "- **GDPR Article 32** - Security of processing\n",
        "- **PCI-DSS Requirement 6.5** - Secure coding practices\n",
        "- **PTS DIFS 2022:1** - Electronic communications security\n",
        "- **NIS2 Directive** - Critical infrastructure obligations\n\n",
        "> Review the changes carefully. All fixes are AI-generated and should be validated.\n",
    ])

    mr_description = "".join(mr_body_parts)
    mr_data = create_merge_request(REMEDIATION_BRANCH, mr_title, mr_description)

    remediation_report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "pipeline_id": PIPELINE_ID,
        "source_commit": COMMIT_SHORT,
        "remediation_branch": REMEDIATION_BRANCH,
        "mr_iid": mr_data.get("iid") if mr_data else None,
        "mr_url": mr_data.get("web_url") if mr_data else None,
        "fixes_applied": len(fix_explanations),
        "fixes": fix_explanations,
    }
    with open("remediation-report.json", "w", encoding="utf-8") as fh:
        json.dump(remediation_report, fh, indent=2, ensure_ascii=False)

    print(f"\n[REMEDIATE] Done. {len(fix_explanations)} fix(es) committed to {REMEDIATION_BRANCH}")
    if mr_data:
        print(f"[REMEDIATE] MR: {mr_data.get('web_url', 'N/A')}")
        post_validation_comment(mr_data.get("iid"), fix_explanations)


if __name__ == "__main__":
    main()

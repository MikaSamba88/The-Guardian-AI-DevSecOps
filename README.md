# The Guardian

**AI-powered DevSecOps that doesn't just find security problems — it fixes them.**

Built by **Ship Happens** for the GitLab DevSecOps AI Hackathon 2026.

---

## The Problem

Telia serves millions of customers across the Nordics. As a regulated telecom operator, every security vulnerability carries regulatory weight — GDPR fines up to 4% of global revenue, PTS license reviews, NIS2 reporting obligations. Traditional security scanning finds problems. Developers still have to fix them manually, one by one, often weeks after the code was written.

The Guardian closes that gap.

## What The Guardian Does

When a developer pushes code, The Guardian runs a complete security pipeline that does five things:

### 1. Scans Everything

Eight types of security scanning run automatically on every merge request:

- **SAST** (Static Application Security Testing) — finds vulnerabilities in source code
- **Secret Detection** — catches API keys, passwords, and tokens committed to code
- **Dependency Scanning** — checks third-party packages for known CVEs
- **Container Scanning** — analyzes the Docker image for OS-level vulnerabilities
- **DAST** (Dynamic Application Security Testing) — tests the running application with ZAP
- **Infrastructure as Code scanning** — checks Dockerfile and CI config for misconfigurations
- **SBOM generation** — produces a CycloneDX Software Bill of Materials
- **Custom Semgrep rules** — Telia-specific patterns that flag PII in logs, hardcoded credentials, and SQL injection patterns with compliance references

### 2. Understands What It Finds

Every finding is sent to an AI engine that analyzes it in Telia's regulatory context:

- Which specific GDPR article is violated (e.g., Article 32 — security of processing)
- Which PCI-DSS requirement is at risk (e.g., Req. 6.5.1 — injection flaws)
- What the Swedish PTS regulations require (DIFS 2022:1)
- What NIS2 obligations apply as critical infrastructure
- What an attacker could actually do — framed in telecom context (customer data, billing systems, network access)
- A concrete before/after code fix that a developer can copy-paste

This analysis is posted directly as a comment on the merge request, so the developer sees it without leaving GitLab.

### 3. Fixes Vulnerabilities Automatically

This is what no other tool does. When The Guardian finds Critical or High severity vulnerabilities:

1. The AI generates a production-ready code fix for each finding
2. The fix is committed to a new branch
3. A merge request is opened with a table showing every fix, the finding it addresses, and the compliance context
4. The pipeline runs on the fix branch to verify the fixes actually work
5. A validation comment is posted on the MR explaining what was fixed and what to verify

The developer reviews and merges. What used to take days happens in minutes.

### 4. Blocks Unsafe Code

A security policy gate evaluates every merge request:

- **Critical or High findings** — merge is blocked until they're resolved
- **Risk score** — each MR gets a weighted score based on finding severity multiplied by compliance impact (SQL injection in a telecom app scores higher than a missing docstring)
- **Audit trail** — every gate decision is logged as structured JSON with timestamp, pipeline ID, commit SHA, policy version, and full finding details

### 5. Reports to Leadership

The Guardian produces three reporting layers:

- **Security Dashboard** — a live HTML dashboard published to GitLab Pages showing severity distribution, compliance status, AI triage results, auto-remediation details, and security metrics
- **Executive Summary** — a print-ready compliance report for CISOs with risk score, compliance status per framework, mean-time-to-detect, mean-time-to-fix, auto-fix rate, and a clear recommendation (BLOCK/APPROVE/CONDITIONAL)
- **GitLab Issues** — findings that can't be auto-fixed are automatically created as GitLab Issues with severity labels so nothing falls through the cracks

## GitLab Duo Custom Flow

Beyond the automated pipeline, The Guardian includes an interactive AI security reviewer powered by GitLab Duo.

**How it works:**
1. A developer opens a merge request
2. Anyone comments `@ai-security-triage-gitlab-learn-labs review this MR`
3. The Duo agent reads the MR diffs, fetches full source files, and analyzes every change for security issues
4. A structured security review is posted as an MR comment with severity classifications, compliance references, and code fixes

**Why it matters:** This is on-demand security review. A developer doesn't need to wait for a security team member to be available. The agent is always available, always consistent, and always evaluates against the same compliance frameworks.

**Scalability:** The flow is publishable to GitLab's AI Catalog. Any team at Telia can enable it with one click. Each team customizes their compliance context via `AGENTS.md` — a payments team references PCI-DSS, a data team references GDPR, a network team references NIS2. The AI adapts without code changes.

## How It All Fits Together

```
Developer pushes code
        |
        v
  [Build Docker Image]
        |
        v
  [8 Security Scanners run in parallel]
  SAST | Secrets | Dependencies | Container | DAST | IaC | SBOM | Custom Rules
        |
        v
  [AI Triage]
  Analyzes each finding with Telia compliance context
  Posts MR comments with regulatory risk + code fixes
        |
        v
  [Security Gate + Risk Score]
  Blocks on Critical/High | Calculates compliance-weighted risk
        |
        v
  [Auto-Remediation]
  AI generates fixes | Commits to branch | Opens MR
        |
        v
  [Reporting]
  HTML Dashboard (GitLab Pages) | Executive Summary (PDF) | GitLab Issues
        |
        v
  [Duo Custom Flow]
  On-demand security review via @mention in any MR
```

## Pipeline at a Glance

| Stage | Jobs | What happens |
|-------|------|-------------|
| build | build_image | Multi-stage Docker build with healthcheck, pushed to registry |
| test | unit_tests, semgrep-sast, secret_detection, dependency-scanning, container_scanning, dast, kics-iac-sast, sbom_generation | 11 tests + 8 security scans + SBOM |
| triage | ai_security_triage | AI analyzes findings, posts MR comments |
| gate | security_gate, risk_assessment | Policy enforcement + compliance-weighted risk score |
| remediate | auto_remediation, create_issues | AI fixes code + opens MR, unfixable findings become Issues |
| report | security_report, executive_summary | HTML dashboard + CISO compliance report |
| pages | pages | Publishes dashboard to GitLab Pages |

## Scaling Across the Organization

The Guardian is designed for multi-repo deployment across an enterprise:

1. **CI/CD Components** — Package the pipeline as a GitLab CI/CD component. Any team includes it with one line: `include: component: the-guardian@1.0.0`
2. **AGENTS.md per repo** — Each team customizes their compliance context without changing pipeline code. The AI adapts to the team's regulatory environment.
3. **Duo Flow via AI Catalog** — Publish once, enable org-wide with one click per group.
4. **Centralized metrics** — Security dashboards aggregate across repos via GitLab Pages, giving CISOs visibility without manual reporting.

One configuration. Every team gets the same governance baseline. Security scales without scaling headcount.

## Demo Application

The `app/` directory contains a deliberately vulnerable Flask application — the "Telia Internal Customer Portal." It includes 17 planted security vulnerabilities covering SQL injection, XSS, command injection, insecure deserialization, hardcoded secrets, path traversal, mass assignment, JSONP injection, and more. Each vulnerability is clearly commented with its CWE number.

This isn't the product. It's the test case that demonstrates what The Guardian catches, analyzes, and fixes.

## Team

**Ship Happens** — Chas Academy x Telia

| Name | Role |
|------|------|
| Said Ebadi | Lead Engineer, DevOps Engineering — Chas Academy |
| Mika | DevOps Engineer — Chas Academy |
| Angelica | DevOps Engineer — Chas Academy |
| Viktor F | DevOps Engineer — Chas Academy |
| Michael Huang | Enterprise Advisor, Telia Sweden |

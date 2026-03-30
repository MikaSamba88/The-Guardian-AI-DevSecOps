# The Guardian

**AI-powered DevSecOps security triage for regulated enterprises.**

Built by **Ship Happens** (Telia) for the GitLab DevSecOps AI Hackathon.

---

## What It Does

The Guardian integrates into your GitLab CI/CD pipeline to provide:

1. **Automated Security Scanning** — SAST, Secret Detection, Dependency Scanning, and Container Scanning run on every merge request. Results appear in GitLab's native Security Dashboard and MR Security Widget.
2. **GitLab Duo Custom Flow** — An AI security reviewer agent triggered via `@mention` in MR comments. Reviews diffs, identifies vulnerabilities, and posts structured findings with Telia compliance context. Publishable via AI Catalog for org-wide adoption.
3. **AI-Powered Pipeline Triage** — Automated analysis of every SAST finding via OpenRouter + Claude, with Telia-specific regulatory context (GDPR Art. 32, PCI-DSS Req. 6.5, PTS DIFS 2022:1, NIS2).
4. **Inline MR Comments** — Concrete remediation suggestions with before/after code fixes posted directly on the merge request.
5. **Policy Gate** — Pipeline blocks on Critical and High severity findings, preventing insecure code from merging.
6. **Compliance Audit Trail** — Structured JSON audit logs for every gate evaluation, mapping findings to regulatory frameworks.
7. **Security Dashboard** — HTML report with severity breakdown, compliance status, and AI triage results.

## Architecture

```
MR Push
  |
  v
[Build Docker Image] --> [Container Scanning]
  |
  v
[pytest] --> [SAST + Secret Detection + Dependency Scanning]
                |
                v
          [AI Triage] -- OpenRouter API --> Claude Sonnet 4
                |                               |
                |                     Posts MR comments with
                |                     Telia compliance context
                v
          [Policy Gate]
                |
                +-- BLOCKED (Critical/High) --> MR cannot merge
                +-- PASSED --> Proceed
                |
                v
          [HTML Security Report + Audit Trail]

          + GitLab Duo Custom Flow (on-demand @mention review)
          + GitLab Native: Vulnerability Report, MR Security Widget
```

## Pipeline Stages

| Stage | Jobs | Purpose |
|-------|------|---------|
| build | build_image | Docker image build + push to GitLab Container Registry |
| test | unit_tests | pytest endpoint verification |
| security | semgrep-sast, secret-detection, dependency-scanning, container-scanning | GitLab security scanning templates |
| triage | ai_security_triage | AI analysis of SAST findings with compliance context |
| gate | security_gate | Policy enforcement — blocks on Critical/High |
| report | security_report | HTML dashboard generation |

## GitLab Duo Custom Flow

The `flows/security-triage-flow.yml` defines an AI security reviewer agent.

**How to use:**
1. Create a merge request with code changes
2. Comment `@ai-security-triage-ship-happens review this MR for security issues`
3. The agent reviews diffs, reads source files, and posts a structured security review

**Scalability:** Publish the flow to GitLab's AI Catalog. Any team at Telia can enable it with one click. Customize behavior per team via `AGENTS.md` — no code changes needed.

## AGENTS.md — Configurable Compliance Context

The `AGENTS.md` file provides the Duo agent with Telia-specific compliance context. Each team can customize their `AGENTS.md` to match their regulatory requirements without modifying the flow definition. This means the security review agent adapts to different business contexts across the organization.

## Demo Application

The `app/` directory contains a deliberately vulnerable Flask application ("Telia Internal Customer Portal") with 12 planted security vulnerabilities covering OWASP Top 10 categories. This demonstrates how The Guardian detects, triages, and blocks insecure code.

## CI/CD Variables

| Variable | Purpose | Type |
|----------|---------|------|
| OPENROUTER_API_KEY | AI triage API access | Masked, Protected |
| GITLAB_API_TOKEN | MR comment posting (if CI_JOB_TOKEN insufficient) | Masked, Protected |

All other variables (CI_PROJECT_ID, CI_MERGE_REQUEST_IID, etc.) are set automatically by GitLab.

## Scaling Across the Organization

The Guardian is designed for multi-repo deployment:

1. **CI/CD Components** — The pipeline configuration can be packaged as a GitLab CI/CD component. Any team includes it with one line: `include: component: the-guardian@1.0.0`
2. **AGENTS.md per repo** — Each team customizes their compliance context without changing pipeline code. A payments team references PCI-DSS. A data team references GDPR. The AI adapts.
3. **Duo Flow via AI Catalog** — The security triage flow is publishable to GitLab's AI Catalog. Enable it org-wide with one click per group.
4. **Centralized metrics** — Security dashboards aggregate across repos via GitLab Pages, giving CISOs visibility without manual reporting.

One configuration. Every team gets the same governance baseline. Security scales without scaling headcount.

## Team

**Ship Happens** — Telia | GitLab DevSecOps AI Hackathon 2026

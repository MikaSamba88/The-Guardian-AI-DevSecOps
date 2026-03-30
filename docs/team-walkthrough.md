# The Guardian — Demo Walkthrough (5 minutes)

## Before the Demo

Make sure you have these tabs open:

1. GitLab project page (The Guardian)
2. MR !24 (feature/customer-data-api) — the vulnerable MR
3. MR !23 (auto-remediation) — the auto-fix MR
4. Secure > Vulnerability Report
5. GitLab Pages dashboard URL
6. Pipeline view for the latest main pipeline

---

## Act 1: The Problem (0:00 - 0:30)

**Who speaks:** Said or Michael

**Script:**

"Telia is one of the largest telecom operators in the Nordics. We handle customer PII, billing data, and operate critical national infrastructure. A single SQL injection in a customer portal means GDPR fines up to 4% of global revenue — that's hundreds of millions — mandatory breach notification within 72 hours, and a review from the Swedish telecom authority PTS.

Today, security scanning finds problems. But developers still fix them manually, one by one, sometimes weeks later. That gap between detection and fix is where breaches happen.

The Guardian closes that gap."

---

## Act 2: The Vulnerable Code (0:30 - 1:00)

**Who speaks:** Mika or Angelica

**What to show:** Open MR !24 > Changes tab. Scroll through app.py.

**Script:**

"Here's a merge request from a developer adding new customer API endpoints. Looks normal — but it contains SQL injection, mass assignment, and JSONP callback injection. In a traditional workflow, this might get merged before anyone catches it."

**Point at:** The vulnerability comments in the code (they're clearly labeled).

---

## Act 3: The Pipeline Activates (1:00 - 2:00)

**Who speaks:** Viktor F

**What to show:** MR !24 > Pipelines tab. Click into the pipeline view.

**Script:**

"The moment the MR was created, The Guardian's pipeline triggered. Let me walk you through what happened."

**Point at each job as you mention it:**

1. "Docker image is built and pushed to the container registry."
2. "Eight security scanners run in parallel — SAST, secret detection, dependency scanning, container scanning, DAST against the running app, infrastructure scanning on our Dockerfile, SBOM generation, and our custom Telia Semgrep rules that flag PII in logs and hardcoded credentials."
3. "All of this happens automatically. No configuration per MR. No manual steps."

**Point at:** The green checkmarks on each scanner job.

---

## Act 4: AI Triage (2:00 - 2:45)

**Who speaks:** Said

**What to show:** MR !24 > scroll to the AI triage comment from The Guardian.

**Script:**

"Here's where it gets interesting. The Guardian reads every SAST finding and sends it to an AI engine with Telia's regulatory context loaded. Look at this comment."

**Point at:**

- The severity assessment ("adjusted to CRITICAL based on Telia's regulatory exposure")
- The GDPR article reference ("Article 32 — security of processing")
- The PCI-DSS requirement ("Req. 6.5.1 — injection flaws")
- The concrete before/after code fix
- The business impact ("an attacker could access 6 million customer records")

"This isn't generic scanner output. This is a security engineer's analysis — automated, in seconds, with the exact regulatory context that Telia's compliance team needs."

---

## Act 5: The Closed Loop (2:45 - 3:45)

**Who speaks:** Said

**What to show:** Open MR !23 (the auto-remediation MR).

**Script:**

"Now the part that no other tool does. The Guardian doesn't just flag problems — it fixes them."

**Point at the MR description:**

- "Five findings were auto-fixed"
- The table showing each fix: finding name, severity, file, line, and what the fix does
- "Committed to a new branch, MR opened automatically"

**Scroll to the validation comment:**

"And look — The Guardian posted a validation summary explaining what was fixed and what the pipeline needs to verify."

**Scroll to the Duo review comment:**

"GitLab Duo also reviewed the auto-generated fixes and found a remaining issue — the validation error message was leaking schema details. That's quality control on top of auto-remediation."

**Key line to say:** "From vulnerability detection to a reviewed fix — no human wrote a single line of code. What used to take a week took three minutes."

---

## Act 6: Governance and Reporting (3:45 - 4:30)

**Who speaks:** Angelica or Mika

**What to show (rapid fire, 15 seconds each):**

1. **Vulnerability Report** — Secure > Vulnerability Report. "GitLab's native security dashboard shows all findings across the project. This is built-in, zero configuration."

2. **Security Dashboard** — Open GitLab Pages URL. "Our compliance dashboard is published as a live page. Severity distribution, compliance status per framework, auto-fix rate, mean-time-to-detect, mean-time-to-fix."

3. **Executive Summary** — Download executive-summary.html from pipeline artifacts. "A print-ready compliance report for the CISO. Risk score, compliance status for GDPR, PCI-DSS, PTS, NIS2, and a clear recommendation."

4. **Audit Trail** — Download audit-log.json. "Every gate decision is logged with timestamp, pipeline ID, commit SHA, and full finding details. This is what auditors ask for."

5. **Auto-created Issues** — Issues tab. "Findings that couldn't be auto-fixed became GitLab Issues automatically. Nothing falls through the cracks."

---

## Act 7: Duo Custom Flow (4:30 - 4:50)

**Who speaks:** Viktor F or Said

**What to show:** MR comment thread where Duo was triggered.

**Script:**

"Beyond the automated pipeline, any developer can request an on-demand security review by mentioning our Duo Custom Flow agent in any MR comment. The agent reads the code changes, analyzes them against Telia's compliance frameworks, and posts a structured review."

**Point at:** The Duo agent session showing it reading the MR, fetching diffs, and analyzing the code.

"This flow is publishable to GitLab's AI Catalog. Any team at Telia can enable it with one click. Each team customizes their compliance context through AGENTS.md — no code changes needed."

---

## Act 8: The Enterprise Story (4:50 - 5:00)

**Who speaks:** Michael (Telia) or Said

**Script:**

"The Guardian is one pipeline configuration. Deploy it to every repo at Telia and every team gets the same security baseline — scanning, AI triage, auto-remediation, compliance reporting. The security team scales without scaling headcount.

We didn't just configure GitLab templates. We built an autonomous security engineer that lives in the pipeline."

---

## FAQ — Questions the Jury Might Ask

**Q: How accurate are the AI-generated fixes?**
A: They're generated with low temperature for determinism and validated by the pipeline re-running SAST on the fix branch. Duo also reviews them. The human developer has final approval before merge.

**Q: What happens if the auto-fix is wrong?**
A: The fix is in a separate MR. The pipeline runs on it and shows if findings remain. If the fix is incomplete, it's visible. The developer can modify or reject it. Nothing merges without human approval.

**Q: How does this scale to hundreds of repos?**
A: The pipeline is packageable as a GitLab CI/CD component — one include line per repo. AGENTS.md customizes compliance context per team. Duo Flow publishes to AI Catalog for org-wide activation.

**Q: Why OpenRouter instead of GitLab Duo for the pipeline triage?**
A: Duo Custom Flows are interactive (triggered by @mention). The pipeline needs automated triage on every MR without human intervention. OpenRouter gives us that. They're complementary — automated pipeline triage + interactive on-demand review.

**Q: What compliance frameworks are supported?**
A: Currently GDPR Article 32, PCI-DSS Requirement 6.5, Swedish PTS DIFS 2022:1, and NIS2 Directive. The framework list is in AGENTS.md and can be extended per team.

**Q: What's the cost per MR?**
A: Eight GitLab scanners are included in the license. AI triage and auto-remediation make 5-10 OpenRouter API calls per MR, costing roughly $0.05-0.15 per MR. Compared to a security engineer's hourly rate, that's a rounding error.

---

## Role Assignments

| Section | Speaker | Duration |
|---------|---------|----------|
| Act 1: The Problem | Said or Michael | 30 sec |
| Act 2: The Code | Mika or Angelica | 30 sec |
| Act 3: The Pipeline | Viktor F | 60 sec |
| Act 4: AI Triage | Said | 45 sec |
| Act 5: Closed Loop | Said | 60 sec |
| Act 6: Reporting | Angelica or Mika | 45 sec |
| Act 7: Duo Flow | Viktor F or Said | 20 sec |
| Act 8: Enterprise Story | Michael or Said | 10 sec |

**Total: 5 minutes**

---

## Pre-Demo Checklist

- [ ] All GitLab tabs pre-loaded (don't navigate during demo)
- [ ] Pipeline on MR !24 completed and green
- [ ] MR !23 (auto-fix) visible with comments
- [ ] GitLab Pages dashboard loading
- [ ] Executive summary artifact downloadable
- [ ] Vulnerability Report page loaded under Secure
- [ ] Issues tab showing auto-created issues
- [ ] Screen recording software ready (if recording)
- [ ] Each team member knows their section

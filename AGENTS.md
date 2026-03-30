# The Guardian — Agent Context

This project is **The Guardian**, a DevSecOps security triage system built for
Telia, a regulated Nordic telecom operator.

## Security Review Priorities

When reviewing code in this repository, prioritize findings based on
Telia's regulatory obligations:

1. **GDPR Article 32** — Security of processing. Any vulnerability that
   could expose customer personal data (names, emails, phone numbers,
   subscription details) is a compliance violation.

2. **PCI-DSS Requirement 6.5** — Secure coding practices. SQL injection,
   XSS, insecure deserialization, and hardcoded credentials all violate
   this requirement.

3. **PTS DIFS 2022:1** — Swedish telecom security regulations. Network
   exposure, command injection, and debug mode in production create
   regulatory risk with the Swedish Post and Telecom Authority.

4. **NIS2 Directive** — As critical infrastructure, Telia must demonstrate
   proactive vulnerability management and incident response readiness.

## Expected Vulnerabilities

The `app/` directory contains a deliberately vulnerable Flask application
used to demonstrate SAST scanning capabilities. Known vulnerability types:

- SQL injection (CWE-89)
- Cross-site scripting (CWE-79)
- Hardcoded secrets (CWE-798)
- Insecure deserialization (CWE-502)
- Command injection (CWE-78)
- Open redirect (CWE-601)
- Sensitive data exposure (CWE-200)
- Debug mode in production (CWE-489)

## Review Guidelines

- Provide concrete before/after code fixes
- Reference specific compliance articles
- Frame business risk in telecom context
- Recommend BLOCK for any Critical or High findings

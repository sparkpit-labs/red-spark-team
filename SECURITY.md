# Security Policy

> Responsible disclosure protects users. Never publish sensitive vulnerability details, credentials, or exploit paths in public issues, pull requests, or commits.

---

## Supported Versions

| Branch / Surface | Status | Scope |
| :--- | :--- | :--- |
| `main` | Maintained | Defensive security review documentation, Markdown templates, synthetic examples, and offline stdlib receipt checker (`tools/check_receipt.py`) |

---

## Reporting a Vulnerability & Channel Availability Status

### Mandatory Public-Surface Rule

1. **Do NOT open a public GitHub Issue, Pull Request, or public comment** to report a real or suspected vulnerability, credential exposure, or privacy leak in this repository or any other [SparkPit Labs](https://github.com/sparkpit-labs) project.
2. **Never quote exposed secrets, private keys, tokens, or personal data** in any public commit message, issue, or pull request.

### Report privately to this repository

On `sparkpit-labs/red-spark-team`, select **Security → Advisories → Report a vulnerability**. Use the private thread for follow-up.

| Channel | Verified Status for `sparkpit-labs/red-spark-team` | Notes |
| :--- | :--- | :--- |
| **GitHub Private Vulnerability Reporting** | **Enabled (primary channel)** | On December 29, 2026, a maintainer received a synthetic private report and the reporter read the maintainer’s reply on GitHub. |
| **Dedicated security inbox** | **Unavailable** | Use the private GitHub channel above. |
| **Public GitHub Issues / Pull Requests** | **Prohibited for Sensitive Reports** | Permitted strictly for non-sensitive documentation, template, or offline receipt-checker defects containing zero vulnerability details. |

### How to Proceed Safely

- **For vulnerabilities in another SparkPit Labs repository:** Inspect that specific repository's `SECURITY.md` and GitHub **Security** tab first. Submit via **Security -> Advisories -> Report a vulnerability** *only* if private vulnerability reporting is enabled on that target repository, or use an approved private contact explicitly verified and published by that project.
- **If the affected repository has no accessible, verified private channel:** Keep vulnerability details, reproduction steps, and sensitive artifacts in private custody. Never post them publicly.
- **Information to include in a private report:**
  - Affected repository name and exact commit SHA, tag, or release artifact SHA-256
  - Concise description of the affected component and trust boundary
  - Non-destructive reproduction conditions or code location (`file` and line range)
  - Potential impact vs. observed evidence classification (`Observed Fact` vs. `Inferred Risk`)
  - Suggested defensive remediation or containment (optional)

---

## Triage Expectations (No Fixed Service-Level Guarantees)

`red-spark-team` is an open-source framework maintained without guaranteed commercial response-time SLAs:

- Reports received through a verified private channel are triaged on a **best-effort basis**, prioritized by potential user impact, exploitability preconditions, and evidence confidence.
- This repository makes **no fixed 24-hour, 48-hour, or calendar resolution guarantees**. Remediation timelines depend on maintainer availability, affected project scope, independent review, and tested rollback verification.

---

## Scope of This Policy & Private Evidence Custody

`red-spark-team` is a **defensive review methodology and template repository**, not a storage location for live vulnerability data:

- **Private-first custody:** All real review authorizations, threat models of private systems, open finding ledgers, raw logs, and remediation proofs must be stored outside this public repository in authorized private storage.
- **No exploit payloads:** Proof-of-concept exploit code, active offensive scripts, and live attack payloads are excluded from committed files, templates, tests, and examples.
- **Sensitive findings handling:** Sensitive findings (such as remote code execution, authentication or tool-approval bypass, secret exposure, or unauthorized data retention) follow a private-first remediation and verification lifecycle before any public disclosure is considered.
- **Sanitized public summaries:** A public security report or advisory is always a separate, sanitized, owner-approved artifact created after remediation or verified containment—never a raw dump of private review templates.

---

## Reporter Attribution

We credit vulnerability reporters **only with their explicit permission** following coordinated resolution. This repository does not maintain a standing public acknowledgements page.

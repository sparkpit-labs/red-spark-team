# Defensive Security Review Authorization: <AUTH-ID>

> **Private Custody & Authority Notice:** Keep completed review authorizations in your **private** review folder. Authorizing a defensive review grants permission only for the bounded, non-production verification checks listed below—it never authorizes active external scanning, live exploitation, production system changes, public branch pushes, pull-request merges, or production release.

---

## 1. Review Identification & Separation of Duties

| Field | Value |
| :--- | :--- |
| **Authorization ID** | `<AUTH-ID>` |
| **Date Issued** | `YYYY-MM-DD` |
| **Target System & Proposed Version** | `<Application / Service Name — vX.Y.Z>` |
| **Builder / Author (Single)** | `<Builder name or role — cannot review or approve own candidate>` |
| **Independent Security Reviewer (Non-Author)** | `<Distinct non-author reviewer name or role>` |
| **Human Release Approver (Non-Author)** | `<Eligible non-author human owner/maintainer name>` |
| **Companion Work Order / Release Record** | `<Optional private work-order ID — see AI Release Governance Starter Kit 01-work-order.md>` |

---

## 2. Pinned Candidate & Rollback Baseline

Do not begin review against a moving branch. Pin exact digests before executing checks.

| Field | Value |
| :--- | :--- |
| **Repository / Surface** | `<org/repo or local component name>` |
| **Reviewed Branch / Ref** | `<branch-or-tag-name>` |
| **Baseline Commit SHA (40-char)** | `<40-char-lowercase-hex-baseline-sha>` |
| **Candidate Commit SHA (40-char)** | `<40-char-lowercase-hex-candidate-sha>` |
| **Candidate Git Tree SHA (40-char)** | `<40-char-lowercase-hex-tree-sha>` |
| **Artifact Filename** | `<exact-artifact-filename or SOURCE-ONLY>` |
| **Artifact SHA-256 (64-char)** | `<64-char-lowercase-hex-sha256 or SOURCE-ONLY>` |
| **Rollback Target Ref & Digest** | `<Previous known-good tag/commit + 64-char SHA-256>` |
| **Verification Environment** | `<Isolated local/offline non-production test environment>` |

---

## 3. Authorized Scope Boundaries

### Included in Review
- `<Exact directories, modules, user flows, AI prompts/tool gates, storage paths, and packaging scripts in scope>`
- `<Documentation and user-facing security/privacy/offline claims to cross-check against code>`

### Excluded from Review (Out of Scope — Do Not Touch)
- `<Production servers, live customer accounts, third-party SaaS endpoints, unrelated repositories, protected signing keys>`
- `<Public GitHub issues, public PR comments, or public commits for any sensitive finding>`

---

## 4. Defensive Rules of Engagement

- **Permitted defensive methods:**
  - Read-only source, configuration, dependency lockfile, and diff inspection on the pinned candidate.
  - Execution of deterministic unit/integration tests and paired allowed (`SEC-ALLOW`) / refusal (`SEC-REFUSE`) checks using **100% synthetic local fixtures** in the isolated verification environment.
  - Local inspection of synthetic databases, WAL/journal files, caches, FTS/vector indexes, logs, and loopback socket bindings.
  - Tested rollback verification (`RB-01`) in a separate disposable local copy or non-production VM.
- **Strictly prohibited actions:**
  - Zero active external network scanning, fuzzing of live services, or probing of unowned hosts.
  - Zero weaponized exploit payloads, malware samples, or destructive commands outside disposable synthetic test folders.
  - Zero real customer data, personal data (PII), live API keys, or production credentials.
  - Zero silent expansion of scope or self-approval by the candidate's author.

---

## 5. Mandatory Stop & Escalation Conditions

Halt testing immediately, preserve local factual notes privately, and escalate to the **Human Release Approver** if:

1. Any real secret, private key, production token, or personal data is discovered in repository history, fixtures, or logs (do **not** quote the exposed value publicly).
2. Verifying a control would require accessing production infrastructure, spending money, installing unapproved dependencies, or probing an external host.
3. A required verification environment (such as an isolated OS VM or network-disabled harness) is unavailable—record `NOT RUN` / `NOT VERIFIED` honestly rather than guessing or waiving the check.
4. Candidate bytes change during review—close or freeze notes for the superseded digest and open a new candidate record before re-testing.

---

## 6. Scope Authorization & Reviewer Acceptance

- **Blind First-Pass Rule Confirmed:** Reviewer receives factual candidate metadata, diff, raw build/test outputs, and factual gap status **before** viewing any persuasive author narrative or suggested verdict.
- **Private Custody Confirmed:** Working review records (`01`–`05`) and raw logs remain in private custody; any public summary requires separate sanitization and human owner approval.

`Scope Authorized By (Human Owner / Approver): <Full Name> | YYYY-MM-DD`

`Review Claimed By (Independent Non-Author Reviewer): <Reviewer Name or Role> | YYYY-MM-DD`

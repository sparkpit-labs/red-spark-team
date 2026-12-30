# Private Security Finding & Triage Ledger: <TRIAGE-ID>

> **Private Custody & Non-Publication Notice:** Keep this ledger and all linked logs in **private custody**. Never paste real findings, sensitive file paths, credentials, or exploit recipes into public GitHub issues, pull requests, or commits. If a public security summary is later desired, prepare a separate, sanitized, human-owner-approved summary after remediation and containment are verified.

---

## 1. Triage Context

| Field | Value |
| :--- | :--- |
| **Triage Ledger ID** | `<TRIAGE-ID>` |
| **Authorization & Threat Model Refs** | `<AUTH-ID> / <TM-ID>` |
| **Target System & Candidate Commit (40-char)** | `<System vX.Y.Z> — <40-char-lowercase-hex-candidate-sha>` |
| **Artifact Filename & SHA-256 (64-char)** | `<exact-artifact-filename or SOURCE-ONLY> — <64-char-sha256 or SOURCE-ONLY>` |
| **Independent Security Reviewer** | `<Distinct Non-Author Reviewer Name or Role>` |
| **Triage Date** | `YYYY-MM-DD` |

---

## 2. Active & Triaged Findings (Keep Severity Separate From Confidence)

Use orthogonal ratings for every entry (see [docs/PLAYBOOK.md](../docs/PLAYBOOK.md) Section 2):
- **Severity (Impact if Triggered):** `Critical` | `High` | `Medium` | `Low` | `Informational`
- **Evidence Classification:** `Observed Fact` | `Builder Claim` | `Inferred Risk` | `Not Verified`
- **Confidence:** `Confirmed` | `Probable` | `Hypothesis / Needs Verification` | `False Positive (Closed)`
- **Status:** `Open` | `Remediated & Verified` | `Accepted Risk (Human Signed)` | `False Positive (Closed)`

---

### Finding `<F-01>`: `<Concise Defensive Title>`

| Attribute | Value |
| :--- | :--- |
| **Finding ID** | `<F-01>` |
| **Severity (Impact)** | `<Critical / High / Medium / Low / Informational>` |
| **Evidence Classification** | `<Observed Fact / Builder Claim / Inferred Risk / Not Verified>` |
| **Confidence** | `<Confirmed / Probable / Hypothesis / Needs Verification>` |
| **Release Blocker?** | `<YES / NO>` |
| **Status** | `<Open / Remediated & Verified / Accepted Risk (Human Signed)>` |
| **Affected Boundary / Component** | `<e.g., TB-01 / path/to/module.py:L40-L72>` |
| **Standards Reference (Guidance Only)** | `<e.g., OWASP LLM02:2025 / NIST AI 600-1>` |

- **Observed Evidence vs. Builder Assumption:**
  - `<State exactly what the docs/builder claimed vs. what was directly observed in pinned source code, config, or synthetic local test output. If unverified, state clearly what remains Not Verified.>`
- **Safe Synthetic Verification Notes (No Weaponized Exploit Code):**
  - `<Describe the non-destructive synthetic canary input, configuration state, or code path inspected in the isolated verification environment.>`
- **Potential User / System Impact:**
  - `<Explain realistic consequence across the affected trust boundary without exaggeration.>`
- **Recommended Defensive Remediation & Required Refusal Test:**
  - **Fix:** `<Concrete deterministic control change>`
  - **Required `SEC-REFUSE` regression check:** `<Exact negative test that must fail closed on the replacement candidate>`
- **Containment / Rollback Note:**
  - `<Immediate feature flag, config disablement, or rollback target if already deployed>`

---

## 3. Unverified Security Claims & Uncertainty Log

Track high-impact builder claims (such as `"100% offline"`, `"end-to-end encrypted"`, or `"sandboxed tool execution"`) that could not be verified in the current environment so they are never silently treated as `PASS`.

| Claim ID | Quoted Builder Claim & Location | Potential Impact if False | Current Evidence Classification | Reason Not Verified & Required Verification Step | Gate Impact |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `<CLM-01>` | `<"Exact claim" — README.md:L12>` | `<High / Medium>` | `<Builder Claim / Not Verified>` | `<Why test could not run + exact offline/VM check needed>` | `<HOLD until verified or claim removed>` |

---

## 4. Investigated False Positives & Ruled-Out Hypotheses

Do not delete ruled-out concerns—record the `Observed Fact` that disproved them so subsequent reviewers do not repeat dead ends.

| ID | Initial Hypothesis / Alarm | Disproving `Observed Fact` (Exact File/Line or Synthetic Check) | Final Confidence & Status |
| :--- | :--- | :--- | :--- |
| `<FP-01>` | `<Suspected issue>` | `<Exact code/socket/test observation proving the boundary is enforced>` | `False Positive (Closed)` |

---

## 5. Escalation & Human Triage Decisions

- **Immediate Escalations Triggered:** `<NONE, or private escalation date/recipient if accidental secret exposure or scope breach occurred>`
- **Risk Acceptance Rule:** An `Independent Security Reviewer` **cannot** waive or accept an open security risk. Any `Accepted Risk (Human Signed)` status requires explicit written rationale, scope/expiration bounds, and signature from an eligible non-author **Human Release Approver** (cited in the assessment receipt as `Human Sign-Off: <Record-ID> (YYYY-MM-DD)`).

`Recorded By (Independent Security Reviewer): <Reviewer Name or Role> | YYYY-MM-DD`

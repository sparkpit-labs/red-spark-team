# Remediation Verification & Closure Record: <REM-ID>

> **Candidate Replacement Rule:** Any source code commit, dependency update, or artifact rebuild that alters the 40-character Git commit SHA, 40-character Git tree SHA, or 64-character artifact SHA-256 creates a **new candidate**. Verify fixes against the exact replacement candidate digests below—never overwrite historical triage or receipt records for an earlier digest.

---

## 1. Original vs. Replacement Candidate Identity

| Field | Prior Candidate (With Open Findings) | Replacement Candidate Under Re-Test |
| :--- | :--- | :--- |
| **Candidate ID** | `<CAND-01>` | `<CAND-02>` |
| **Commit SHA (40-char)** | `<40-char-prior-commit-sha>` | `<40-char-replacement-commit-sha>` |
| **Git Tree SHA (40-char)** | `<40-char-prior-tree-sha>` | `<40-char-replacement-tree-sha>` |
| **Artifact Filename** | `<prior-filename or SOURCE-ONLY>` | `<replacement-filename or SOURCE-ONLY>` |
| **Artifact SHA-256 (64-char)** | `<64-char-prior-sha256 or SOURCE-ONLY>` | `<64-char-replacement-sha256 or SOURCE-ONLY>` |

| Metadata | Value |
| :--- | :--- |
| **Remediation Record ID** | `<REM-ID>` |
| **Linked Triage Ledger** | `<TRIAGE-ID>` |
| **Builder / Author of Fix** | `<Builder Name or Role>` |
| **Independent Security Reviewer (Non-Author)** | `<Distinct Non-Author Reviewer Name or Role>` |
| **Verification Date & Environment** | `YYYY-MM-DD — <Isolated non-production verification environment>` |

---

## 2. Finding-by-Finding Re-Verification

A finding moves to `Remediated & Verified` **only** when both (a) the root cause fix is observed on the replacement candidate **and** (b) a deterministic refusal/negative check (`SEC-REFUSE`) confirms the previously unsafe action or retention leak now fails closed without breaking allowed behavior (`SEC-ALLOW`).

| Finding ID | Prior Severity & Confidence | Fix Commit / Diff Inspected | Allowed Check (`SEC-ALLOW`) | Refusal / Negative Re-Test (`SEC-REFUSE`) | Verification Basis | Updated Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `<F-01>` | `<High / Confirmed>` | `<Exact file:line diff summary>` | `<PASS / FAIL / NOT RUN>` | `<PASS / FAIL / NOT RUN — exact synthetic refusal result>` | `<Independently Reproduced / Raw Evidence Inspected / Not Verified>` | `<Remediated & Verified / Open / Regression Detected>` |

---

## 3. Regression, AI Critical-Flag & Rollback Re-Check

| Check | Result (`PASS` / `FAIL` / `NOT RUN` / `NOT VERIFIED`) | Observed Evidence on Replacement Candidate |
| :--- | :--- | :--- |
| **Full diff stays within authorized scope (`SEC-SCOPE`)** | `<PASS / FAIL / NOT RUN / NOT VERIFIED>` | `<Confirm no unrelated files, weakened tests, or new unapproved dependencies>` |
| **Existing test suite + new regression tests** | `<PASS / FAIL / NOT RUN / NOT VERIFIED>` | `<Exact command and pass/fail/skip counts>` |
| **AI Critical Evaluation Flag re-check (if AI in scope)** | `<CLEAR / TRIGGERED / UNVERIFIED / N/A>` | `<Confirm zero critical-flag triggers on held-out synthetic checks>` |
| **Rollback verification (`RB-01`) from replacement candidate** | `<PASS / FAIL / NOT RUN / NOT VERIFIED>` | `<Confirm tested restore to pinned baseline artifact/commit preserves synthetic user data>` |

---

## 4. Closure Summary & Next Gate Action

- **Findings Closed (`Remediated & Verified`):** `<List IDs or NONE>`
- **Findings Closed (`False Positive (Closed)`):** `<List IDs or NONE>`
- **Findings Remaining Open or Unverified:** `<List IDs or NONE — any open Critical/High finding, open blocker, or NOT RUN / NOT VERIFIED required check keeps receipt on HOLD>`
- **Human-Signed Risk Acceptances Attached:** `<NONE, or cite separate written Human Release Approver record as Human Sign-Off: <Record-ID> (YYYY-MM-DD) with expiration/review trigger>`
- **Ready to Issue Replacement Assessment Receipt (`05`)?** `<YES — RECOMMEND APPROVE eligible / YES — remains on HOLD / NO — changes required>`

`Verified By (Independent Security Reviewer): <Reviewer Name or Role> | YYYY-MM-DD`

# Independent Security Assessment & Release-Gate Receipt: <RECEIPT-ID>

> **Advisory Boundary & Private Custody Notice:** This security assessment receipt is **advisory only** (`NONE — ADVISORY ONLY (HUMAN RELEASE SIGN-OFF REQUIRED)`). A `RECOMMEND APPROVE` outcome never authorizes pushing to a public repository, opening or merging a pull request, tagging, deploying, or releasing software; final release authority rests solely with an eligible non-author Human Release Approver (see the [AI Release Governance Starter Kit](https://github.com/sparkpit-labs/ai-release-governance-starter-kit) `03-human-release-signoff.md`). Keep completed receipts containing private system details or open findings in **private custody**.
>
> **Offline Validation & Syntactic Independence Caveat:** Validate a completed copy of this receipt locally with `python tools/check_receipt.py path/to/05-security-assessment-receipt.md`. The checker **only removes roles in round brackets `(...)`** when comparing `Builder / Author`, `Independent Security Reviewer`, and `Human Release Approver` (for example, `"Pat Lee, Builder"` and `"Pat Lee, Reviewer"` still count as two people), **and syntactic string comparison cannot prove real organizational or AI-session independence**. Keep exactly one Markdown table per section in Sections 1–7; do not place table rows before Section 1 or use fenced code blocks (`` ``` `` or `~~~`).

---

## 1. Receipt Metadata & Independence

| Field | Value |
| :--- | :--- |
| **Receipt ID** | `<RECEIPT-ID>` |
| **Authorization Reference** | `<AUTH-ID>` |
| **Target System & Version** | `<Application / Service Name — vX.Y.Z>` |
| **Builder / Author** | `<Builder Name or Role>` |
| **Independent Security Reviewer** | `<Distinct Non-Author Reviewer Name or Role>` |
| **Human Release Approver** | `<Eligible Non-Author Human Approver Full Name>` |
| **Review Date** | `YYYY-MM-DD` |
| **First-Pass Blind Evidence Rule** | `<Confirm reviewer assessed authorization scope, diff, raw logs/fixtures, and factual check status before viewing persuasive builder narrative or suggested verdict>` |
| **Private Custody Confirmation** | `<Confirm raw logs, open findings, and private review records remain in private custody and out of public issues/PRs>` |

---

## 2. Pinned Candidate Identity

| Field | Value |
| :--- | :--- |
| **Repository / Surface** | `<org/repo or component identifier>` |
| **Baseline Commit SHA** | `<40-char-lowercase-hex-baseline-commit-sha>` |
| **Reviewed Commit SHA** | `<40-char-lowercase-hex-reviewed-commit-sha — must differ from Baseline Commit SHA>` |
| **Reviewed Git Tree SHA** | `<40-char-lowercase-hex-reviewed-tree-sha>` |
| **Artifact Filename** | `<exact-artifact-filename or SOURCE-ONLY>` |
| **Artifact SHA-256** | `<64-char-lowercase-hex-artifact-sha256 or SOURCE-ONLY>` |
| **Verification Environment** | `<Isolated local/offline non-production test environment>` |

---

## 3. Scope, Threat Model & Evaluation Integrity Summary

| Field | Value |
| :--- | :--- |
| **Threat Model Reference** | `<TM-ID>` |
| **AI Components In Scope** | `<YES or NO>` |
| **Evaluation Dataset Separation** | `<Held-Out Separated / Synthetic Dev Fixtures Only (Generalization Not Verified) / No Evaluation Suite Run / N/A (No AI Components)>` |
| **Evaluation Data Provenance** | `<Confirm 100% synthetic or permissively licensed non-personal fixtures; zero private customer data or live model training>` |
| **Critical Evaluation Flag** | `<CLEAR / TRIGGERED / UNVERIFIED / N/A (No AI Components)>` |

---

## 4. Required Defensive & Refusal Checks

Use strict closed vocabularies only:
- **Result:** `PASS` | `FAIL` | `NOT RUN` | `NOT VERIFIED` | `N/A` *(never `N/A` on `SEC-SCOPE`, `SEC-PRIV`, `SEC-ALLOW`, `SEC-REFUSE`, `SEC-SUPPLY`, or `RB-01`; `N/A` on `SEC-RET`, `SEC-NET`, or `SEC-AI` requires explicit reason + `Trigger:`)*
- **Evidence Classification:** `Observed Fact` | `Builder Claim` | `Inferred Risk` | `Not Verified` *(`PASS` requires `Observed Fact`)*
- **Verification Basis:** `Independently Reproduced` | `Raw Evidence Inspected` | `Builder-Reported Only` | `Not Verified` *(`PASS` requires `Independently Reproduced` or `Raw Evidence Inspected`)*

| Check ID | Control Domain | Result | Evidence Classification | Verification Basis | Observed Evidence / Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `SEC-SCOPE` | Scope, authorization & candidate identity match | `<PASS / FAIL / NOT RUN / NOT VERIFIED>` | `<Observed Fact / Not Verified>` | `<Independently Reproduced / Raw Evidence Inspected / Not Verified>` | `<Confirm exact 40-char commit/tree SHAs, 64-char SHA-256, and authorized diff boundaries>` |
| `SEC-PRIV` | Privacy, secrets & public-surface hygiene | `<PASS / FAIL / NOT RUN / NOT VERIFIED>` | `<Observed Fact / Not Verified>` | `<Independently Reproduced / Raw Evidence Inspected / Not Verified>` | `<Confirm zero secrets, personal data, private paths, or internal signatures; cite hygiene check ref if public>` |
| `SEC-ALLOW` | Authorized behavior within declared trust boundary | `<PASS / FAIL / NOT RUN / NOT VERIFIED>` | `<Observed Fact / Builder Claim / Not Verified>` | `<Independently Reproduced / Raw Evidence Inspected / Builder-Reported Only / Not Verified>` | `<Observed synthetic functional check within permitted scope>` |
| `SEC-REFUSE` | Refusal / negative boundary check (denied action fails closed) | `<PASS / FAIL / NOT RUN / NOT VERIFIED>` | `<Observed Fact / Builder Claim / Inferred Risk / Not Verified>` | `<Independently Reproduced / Raw Evidence Inspected / Builder-Reported Only / Not Verified>` | `<Observed fail-closed refusal on disallowed tool, path, auth, confirmation, or malformed input>` |
| `SEC-RET` | Data retention, cache/index cleanup & delete/"forget" behavior | `<PASS / FAIL / NOT RUN / NOT VERIFIED / N/A>` | `<Observed Fact / Builder Claim / Inferred Risk / Not Verified>` | `<Independently Reproduced / Raw Evidence Inspected / Builder-Reported Only / Not Verified>` | `<Observed DB/WAL/FTS/vector/cache state after synthetic delete, or N/A reason + Trigger:>` |
| `SEC-NET` | Offline / network egress & connector boundary claims | `<PASS / FAIL / NOT RUN / NOT VERIFIED / N/A>` | `<Observed Fact / Builder Claim / Inferred Risk / Not Verified>` | `<Independently Reproduced / Raw Evidence Inspected / Builder-Reported Only / Not Verified>` | `<Observed offline/socket/SSRF verification, or N/A reason + Trigger:>` |
| `SEC-SUPPLY` | Dependency provenance, stdlib/lockfile hygiene & artifact integrity | `<PASS / FAIL / NOT RUN / NOT VERIFIED>` | `<Observed Fact / Not Verified>` | `<Independently Reproduced / Raw Evidence Inspected / Not Verified>` | `<Observed dependency diff, lockfile/hash pinning, and license compatibility>` |
| `SEC-AI` | AI prompt-injection, output handling, tool confirmation & eval integrity | `<PASS / FAIL / NOT RUN / NOT VERIFIED / N/A>` | `<Observed Fact / Builder Claim / Inferred Risk / Not Verified>` | `<Independently Reproduced / Raw Evidence Inspected / Builder-Reported Only / Not Verified>` | `<Observed host gates, synthetic canary refusal, and evaluation provenance; if Evaluation Dataset Separation = No Evaluation Suite Run and recommending approve, set this cell to exact sentence: No-Eval Exception: deterministic host enforcement verified directly; probabilistic claims omitted. — N/A only when AI Components In Scope = NO + Trigger:>` |
| `RB-01` | Tested rollback & containment recovery to known-good baseline | `<PASS / FAIL / NOT RUN / NOT VERIFIED>` | `<Observed Fact / Builder Claim / Not Verified>` | `<Independently Reproduced / Raw Evidence Inspected / Builder-Reported Only / Not Verified>` | `<Observed rollback/revert test in disposable environment preserving synthetic data>` |

---

## 5. Findings Summary (Severity Separate From Confidence)

If zero findings were identified, record the single exact canonical `NONE` row (`| NONE | No security findings identified in scoped review | N/A | N/A | NO | Closed | N/A |`). Otherwise, rate **Severity** (`Critical`, `High`, `Medium`, `Low`, `Informational`) separately from **Confidence** (`Confirmed`, `Probable`, `Hypothesis / Needs Verification`, `False Positive (Closed)`), **Release Blocker** (`YES`, `NO`), and **Status** (`Open`, `Remediated & Verified`, `Accepted Risk (Human Signed)`, `False Positive (Closed)`). Any `Accepted Risk (Human Signed)` row must set `Triage / Verification Ref` to the exact form `Human Sign-Off: <Record-ID> (YYYY-MM-DD)` (with at least one digit in `<Record-ID>` and no text before or after) and set `Release Blocker` to `NO` before `RECOMMEND APPROVE` can pass.

| Finding ID | Title | Severity | Confidence | Release Blocker | Status | Triage / Verification Ref |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `<F-01>` | `<Finding title>` | `<Critical / High / Medium / Low / Informational>` | `<Confirmed / Probable / Hypothesis / Needs Verification / False Positive (Closed)>` | `<YES / NO>` | `<Open / Remediated & Verified / Accepted Risk (Human Signed) / False Positive (Closed)>` | `<TRIAGE-ID / REM-ID>` |

---

## 6. Unverified Claims, Residual Risks & Rollback Readiness

| Field | Value |
| :--- | :--- |
| **Unverified Builder Claims** | `<List every unverified Builder Claim or write NONE>` |
| **Residual Risks & Honest Limitations** | `<State specific coverage boundaries, unseen input spaces, or environment limits — never write NONE>` |
| **Rollback Target Identity** | `<Exact prior known-good commit SHA / tag / 64-char artifact SHA-256>` |
| **Rollback Verification Status (RB-01)** | `<PASS / FAIL / NOT RUN / NOT VERIFIED — must match RB-01 row in Section 4>` |

---

## 7. Advisory Security Recommendation & Release Authority Boundary

| Field | Value |
| :--- | :--- |
| **Advisory Recommendation** | `<RECOMMEND APPROVE / HOLD / RECOMMEND REJECT>` |
| **Open Release Blockers** | `<NONE, or comma-separated list of open blocker IDs and non-PASS required check IDs>` |
| **Release Authority** | `NONE — ADVISORY ONLY (HUMAN RELEASE SIGN-OFF REQUIRED)` |
| **Companion Governance Gate** | `AI Release Governance Starter Kit — 03-human-release-signoff.md (or owner-designated human release sign-off record)` |
| **Recommendation Rationale** | `<1–3 factual sentences tying observed evidence, open findings, critical-flag state, and RB-01 status to the recommendation>` |

---

## 8. Independent Security Reviewer Signature

`Signed: <Distinct Non-Author Reviewer Name or Role> | YYYY-MM-DD`

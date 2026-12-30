# Future L.I.M.A. Ai / LIMA AI OS Review Adapter Contract (Documentation Only)

> **Strictly Documentation-Only Specification Notice:**
> - **Status:** `v0.1.0-draft` — Proposed future interface documentation only.
> - **Zero Runtime Integration:** This repository contains **no** L.I.M.A. Ai or LIMA AI OS runtime code, adapter implementation, live connector, private schema, model weight, or dataset.
> - **No Interface Approval or Exception Claimed:** Publishing this draft specification requests and grants **zero** runtime interface approval, governance exception, or release authority.
> - **Vendor-Neutral Standalone Guarantee:** Red Spark Team remains 100% usable standalone under the Apache License 2.0 by any developer or team without L.I.M.A. Ai or LIMA AI OS.

---

## 1. Purpose & Architectural Boundary

Red Spark Team provides a vendor-neutral, human-readable defensive security review framework. In the future, governed AI workspaces and runtimes—such as **L.I.M.A. Ai** and **LIMA AI OS**—may consume or archive structured defensive security review receipts prior to human release decisions.

This document specifies the **contracts-first documentation boundary** (`LimaSecurityReviewAdapterContract`, `v0.1.0-draft`) that any future review adapter would have to satisfy so that:

1. Exact version- and hash-pinned candidates are reviewed rather than mutable branch names.
2. Evidence classifications distinguish verified facts from builder claims and unverified gaps.
3. AI evaluation integrity (synthetic vs. held-out separation, provenance, honest uncertainty, and zero-tolerance critical flags) is preserved.
4. Non-author reviewer independence, private finding custody, and human owner sign-off remain non-waivable.

---

## 2. Contract Metadata & Compatibility

| Attribute | Specification |
| :--- | :--- |
| **Contract Identifier** | `LimaSecurityReviewAdapterContract` |
| **Contract Version** | `0.1.0-draft` (Documentation-Only) |
| **Implementation Status** | Not implemented (`NOT RUN` — documentation specification only) |
| **Canonical Human Artifact** | [templates/05-security-assessment-receipt.md](../templates/05-security-assessment-receipt.md) |
| **Failure Mode** | **Fail-closed:** missing required fields, unknown enum states, mismatched candidate digests, or unverified mandatory checks must map to `HOLD` (or `RECOMMEND REJECT` on confirmed critical defect). |
| **Backwards Compatibility** | Future minor revisions (`0.x`) may add optional fields only. Any change to verdict enums, mandatory check IDs, or custody classifications requires a major contract version increment and explicit human owner approval. |

---

## 3. Version-Specific Review Input Packet (`ReviewInputEnvelope`)

A future adapter preparing a candidate for independent Red Spark Team review must supply an immutable, version-specific input reference containing **factual evidence only** on first pass:

| Field | Required | Format / Constraint | Security & Audit Requirement |
| :--- | :--- | :--- | :--- |
| `contract_version` | Yes | `"0.1.0-draft"` (or future approved semver) | Unknown versions fail closed (`HOLD`). |
| `authorization_id` | Yes | Non-empty string matching `01-review-authorization.md` | Must exist prior to review execution. |
| `target_id` | Yes | Canonical repository or component identifier | Pins exact component boundary. |
| `target_version` | Yes | Proposed release/version string | Informational; never substitutes for digest pinning. |
| `baseline_commit_sha` | Yes | 40-char lowercase hex Git SHA (`^[0-9a-f]{40}$`) | Anchors diff and rollback target (`RB-01`). |
| `candidate_commit_sha` | Yes | 40-char lowercase hex Git SHA (`^[0-9a-f]{40}$`, must differ from `baseline_commit_sha`) | Pins exact reviewed source commit (`candidate_commit_sha != baseline_commit_sha`). |
| `candidate_tree_sha` | Yes | 40-char lowercase hex Git tree SHA (`^[0-9a-f]{40}$`) | Detects squash/rebase/merge tree drift. |
| `artifact_filename` | Yes | Exact artifact filename or `"SOURCE-ONLY"` | Pairs 1:1 with `artifact_sha256`. |
| `artifact_sha256` | Yes | 64-char lowercase hex SHA-256 (`^[0-9a-f]{64}$`) or `"SOURCE-ONLY"` | Any rebuild changing SHA-256 invalidates prior review. |
| `author_identity` | Yes | Single accountable builder/author identifier | Used to enforce non-author reviewer separation. |
| `declared_tool_packs` | Yes | List of declared tool scopes (or `[]` if none) | Enables least-privilege and excessive-agency checks (`SEC-ALLOW` / `SEC-REFUSE`). |
| `declared_network_mode` | Yes | `"offline_only"`, `"loopback_only"`, or `"network_enabled"` | Anchors network/egress verification (`SEC-NET`). |
| `rollback_target_ref` | Yes | Prior known-good commit SHA + 64-char artifact SHA-256 (or clean revert target) | Required input for `RB-01` verification. |
| `blind_first_pass` | Yes | Boolean — must be `true` for initial reviewer packet | Author persuasive narrative and suggested verdict must be withheld until initial factual assessment is recorded. |

---

## 4. Permitted Evidence Types & Prohibited Data

### 4.1 Permitted Evidence Classifications

Every check entry recorded under this contract must declare both an **Evidence Classification** and a **Verification Basis**:

- **Allowed `evidence_classification` values:**
  - `Observed Fact`
  - `Builder Claim`
  - `Inferred Risk`
  - `Not Verified`
- **Allowed `verification_basis` values:**
  - `Independently Reproduced`
  - `Raw Evidence Inspected`
  - `Builder-Reported Only`
  - `Not Verified`

**Invariant:** A check `result` of `PASS` is valid **only** when `evidence_classification == "Observed Fact"` and `verification_basis` is `"Independently Reproduced"` or `"Raw Evidence Inspected"`.

### 4.2 Prohibited Material (Zero Secrets or Private Model Data)

No review input packet, evidence attachment, or receipt under this contract may contain or require:

1. Plaintext credentials, API keys, signing keys, session cookies, or bearer tokens.
2. Private customer transcripts, personal data (PII), or unredacted production logs.
3. Inspection of private training corpora, proprietary model weights, or execution/training of live models inside the receipt validator.

---

## 5. AI Evaluation Integrity Requirements

Whenever `ai_components_in_scope` is `true`, the review record must capture four evaluation-integrity fields before any `RECOMMEND APPROVE` outcome can be considered:

| Field | Allowed Values / Requirement | Fail-Closed Rule |
| :--- | :--- | :--- |
| `evaluation_dataset_separation` | `Held-Out Separated`, `Synthetic Dev Fixtures Only (Generalization Not Verified)`, or `No Evaluation Suite Run` | `No Evaluation Suite Run` on an AI-enabled target blocks `RECOMMEND APPROVE` unless `SEC-AI` is `PASS` (`Observed Fact`) and its `Observed Evidence / Notes` cell equals the exact fixed sentence: `No-Eval Exception: deterministic host enforcement verified directly; probabilistic claims omitted.` |
| `evaluation_data_provenance` | Non-empty provenance record confirming 100% synthetic or permissively licensed non-personal fixtures | Missing provenance or any unapproved private/customer dataset forces immediate stop and `HOLD` / `RECOMMEND REJECT`. |
| `uncertainty_statement` | Explicit statement of sample size (`N`), deterministic vs. probabilistic boundary, and unverified input space | Blanket claims of `"100% prompt-injection immunity"` are invalid under this contract. |
| `critical_evaluation_flag` | `CLEAR`, `TRIGGERED`, or `UNVERIFIED` | `TRIGGERED` or `UNVERIFIED` blocks `RECOMMEND APPROVE` regardless of aggregate pass percentage. |

---

## 6. Allowed States, Terminal Recommendations & Revocation

### 6.1 Per-Check States

Each required check (`SEC-SCOPE`, `SEC-PRIV`, `SEC-ALLOW`, `SEC-REFUSE`, `SEC-RET`, `SEC-NET`, `SEC-SUPPLY`, `SEC-AI`, `RB-01`) must end in one explicit state:

- `PASS`
- `FAIL`
- `NOT RUN`
- `NOT VERIFIED`
- `N/A` *(permitted only on conditionally applicable checks such as `SEC-AI` for non-AI targets, or `SEC-RET` / `SEC-NET` when explicitly justified with a re-verification trigger; never permitted on `SEC-SCOPE`, `SEC-PRIV`, `SEC-ALLOW`, `SEC-REFUSE`, `SEC-SUPPLY`, or `RB-01`)*.

### 6.2 Advisory Security Gate Outcomes

| Advisory Outcome | Meaning | Preconditions |
| :--- | :--- | :--- |
| **`RECOMMEND APPROVE`** | Advisory confirmation that scoped defensive checks passed on the exact pinned candidate. | All applicable required checks = `PASS`; `RB-01` = `PASS`; `SEC-REFUSE` = `PASS`; `critical_evaluation_flag` in `{CLEAR, N/A}`; zero open `Critical`/`High` or blocker findings; distinct non-author reviewer signed. |
| **`HOLD`** | Candidate is not cleared for release; evidence is incomplete, unverified, or awaiting remediation re-test. | Default fail-closed state whenever any required check is `NOT RUN`, `NOT VERIFIED`, or `FAIL` (remediable), any blocker remains open, or rollback is untested. |
| **`RECOMMEND REJECT`** | Candidate exhibits an unacceptable security, privacy, or boundary failure requiring redesign or withdrawal. | Confirmed `Critical` or `High` architectural violation, unsafe autonomous execution without gate enforcement, or policy breach. |

### 6.3 Automatic Invalidation & Quarantine on Candidate Drift

- A review receipt applies **solely** to the exact `(candidate_commit_sha, candidate_tree_sha, artifact_sha256)` tuple recorded in Section 2 of the receipt.
- Any source edit, rebase, squash, dependency update, or artifact rebuild that alters any of those digests **automatically revokes** applicability for the modified output and requires a new candidate review record (`candidate-02/`, etc.).

---

## 7. Reviewer Independence, Human Sign-Off & Private Finding Custody

1. **Non-Author Reviewer Independence:**
   - `reviewer_identity` must be distinct from `author_identity` (zero code/doc authoring on the reviewed candidate), and `human_approver_identity` must be distinct from `author_identity`.
   - Offline validators **only remove role suffixes enclosed in round brackets `(...)`** when comparing names—for example, `"Pat Lee, Builder"` and `"Pat Lee, Reviewer"` still count as two people—and syntactic string comparison cannot prove real human, organizational, or AI-session independence; runtime/governance workflows must verify actual non-author separation independently.
2. **Human Owner Final Authority:**
   - Every adapter output carries `release_authority = "NONE — ADVISORY ONLY (HUMAN RELEASE SIGN-OFF REQUIRED)"`.
   - Only an eligible human release approver (using a human sign-off record such as the [AI Release Governance Starter Kit](https://github.com/sparkpit-labs/ai-release-governance-starter-kit) `03-human-release-signoff.md`) can authorize public push, merge, deployment, or release, or sign a bounded risk-acceptance decision (recorded in receipt Section 5 with `Release Blocker = NO` and exact reference `Human Sign-Off: <Record-ID> (YYYY-MM-DD)` where `<Record-ID>` contains at least one digit).
3. **Private Finding Custody:**
   - Completed review authorizations (`01`), system threat models of private systems (`02`), finding/triage ledgers (`03`), remediation proofs (`04`), raw evidence logs, and private assessment receipts (`05`) remain in **private custody** (`PRIVATE_RESTRICTED`).
   - Public advisories or security summaries are separate, sanitized artifacts requiring explicit human owner review and approval prior to publication.

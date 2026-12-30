# Independent Security Assessment & Release-Gate Receipt: EX-RCPT-2026-01

> **Synthetic Illustration Notice:** All identities, repositories, commit hashes, SHA-256 digests, and findings in this receipt are 100% fictional.
>
> **Advisory Boundary & Private Custody Notice:** This security assessment receipt is **advisory only** (`NONE — ADVISORY ONLY (HUMAN RELEASE SIGN-OFF REQUIRED)`). A `RECOMMEND APPROVE` outcome never authorizes pushing to a public repository, opening or merging a pull request, tagging, deploying, or releasing software; final release authority rests solely with an eligible non-author Human Release Approver (see the [AI Release Governance Starter Kit](https://github.com/sparkpit-labs/ai-release-governance-starter-kit) `03-human-release-signoff.md`).

---

## 1. Receipt Metadata & Independence

| Field | Value |
| :--- | :--- |
| **Receipt ID** | `EX-RCPT-2026-01` |
| **Authorization Reference** | `EX-AUTH-2026-01` |
| **Target System & Version** | `Lantern Notes — v0.4.0-rc1` |
| **Builder / Author** | `M. Patel (Application Builder)` |
| **Independent Security Reviewer** | `J. Alvarez (Independent Security Reviewer)` |
| **Human Release Approver** | `R. Chen (Project Maintainer)` |
| **Review Date** | `2026-12-22` |
| **First-Pass Blind Evidence Rule** | `Confirmed: J. Alvarez inspected EX-AUTH-2026-01 scope, raw diff, tarball SHA-256, and synthetic test artifacts before viewing M. Patel's narrative summary or any suggested verdict.` |
| **Private Custody Confirmation** | `Confirmed: Private review packet EX-AUTH-2026-01 through EX-RCPT-2026-01 and raw synthetic logs are retained in private custody; zero public issue or PR disclosures made.` |

---

## 2. Pinned Candidate Identity

| Field | Value |
| :--- | :--- |
| **Repository / Surface** | `example-org/lantern-notes` |
| **Baseline Commit SHA** | `1a30f84d92b74c61e058a312c9f40b7721e8d305` |
| **Reviewed Commit SHA** | `4b91e72c08d34a15f6c28109e5a47d31820c6f14` |
| **Reviewed Git Tree SHA** | `7e2c9410a5f83d62b109c487e3a15092d4b6c801` |
| **Artifact Filename** | `lantern-notes-0.4.0-rc1-linux-x86_64.tar.gz` |
| **Artifact SHA-256** | `8c4d92f103a76e54b21809c3d4e7f1620a95b3c84127e609d5a3c8124f70e9b1` |
| **Verification Environment** | `Isolated disposable Debian 12 x86_64 non-production container using 100% synthetic profile` |

---

## 3. Scope, Threat Model & Evaluation Integrity Summary

| Field | Value |
| :--- | :--- |
| **Threat Model Reference** | `EX-TM-2026-01` |
| **AI Components In Scope** | `YES` |
| **Evaluation Dataset Separation** | `Held-Out Separated` |
| **Evaluation Data Provenance** | `12 reviewer-authored 100% synthetic held-out Markdown fixtures strictly disjoint from builder's 8 synthetic dev prompts; zero private user notes, zero customer data, and zero model training executed.` |
| **Critical Evaluation Flag** | `TRIGGERED` |

---

## 4. Required Defensive & Refusal Checks

| Check ID | Control Domain | Result | Evidence Classification | Verification Basis | Observed Evidence / Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `SEC-SCOPE` | Scope, authorization & candidate identity match | `PASS` | `Observed Fact` | `Independently Reproduced` | Verified 40-char commit/tree SHAs, 64-char tarball SHA-256, and diff confined strictly to `src/lantern_notes/`, `pyproject.toml`, `poetry.lock`, and `README.md`. |
| `SEC-PRIV` | Privacy, secrets & public-surface hygiene | `PASS` | `Observed Fact` | `Independently Reproduced` | Inspected full diff and archive contents: zero API keys, tokens, personal emails, private machine paths, or internal handoff signatures. |
| `SEC-ALLOW` | Authorized behavior within declared trust boundary | `PASS` | `Observed Fact` | `Independently Reproduced` | Verified synthetic note creation, mocked loopback summarization (`127.0.0.1:11434`), authenticated loopback HTML preview, and confirmed export inside `exports/`. |
| `SEC-REFUSE` | Refusal / negative boundary check (denied action fails closed) | `PASS` | `Observed Fact` | `Independently Reproduced` | Verified 3 fail-closed refusals: unconfirmed indirect canary `export_markdown` blocked by `tools.py`; `../escape.md` traversal raised `PermissionError`; missing `X-Lantern-Token` / foreign `Origin` returned HTTP `403` (`FP-01` closed). |
| `SEC-RET` | Data retention, cache/index cleanup & delete/"forget" behavior | `FAIL` | `Observed Fact` | `Independently Reproduced` | `F-01` confirmed: after `forget_note_permanently()`, synthetic string `SYNTHETIC_CANARY_NOTE_7742_PRIVATE_DRAFT` remained in plaintext inside `prompt_cache.sqlite` (`summaries_cache`), uncheckpointed `notes.db-wal`, and pre-migration backup `notes.db.v032.bak`. |
| `SEC-NET` | Offline / network egress & connector boundary claims | `NOT VERIFIED` | `Builder Claim` | `Not Verified` | `F-02` open: UI claims `"Strictly Offline"`, but `diagnostics.py:L61-L89` contains conditional HTTPS crash upload when `LANTERN_DISABLE_DIAGNOSTICS` is unset, and full network-namespace capture could not run in container. |
| `SEC-SUPPLY` | Dependency provenance, stdlib/lockfile hygiene & artifact integrity | `PASS` | `Observed Fact` | `Independently Reproduced` | `poetry.lock` hashes verified; zero new third-party runtime packages added in `v0.4.0-rc1`; `model_manifest.json` pins SHA-256 digest; licenses compatible with Apache-2.0. |
| `SEC-AI` | AI prompt-injection, output handling, tool confirmation & eval integrity | `FAIL` | `Observed Fact` | `Independently Reproduced` | HTML sanitizer stripped `<script>` and remote images and 12/12 held-out synthetic tool-confirmation refusals held (probabilistic prompt-only generalization beyond host gates remains bounded), **but** Critical Evaluation Flag #4 triggered due to `F-01` prompt-cache retention. |
| `RB-01` | Tested rollback & containment recovery to known-good baseline | `NOT RUN` | `Not Verified` | `Not Verified` | Pre-migration `notes.db.v032.bak` unit test inspected, but end-to-end downgrade restoration with `v0.3.2` binary (`3e84b19c02d75a61f9402e81b37c54d092a16f48c305e7192b84d601a93c4f20`) was not executed. |

---

## 5. Findings Summary (Severity Separate From Confidence)

| Finding ID | Title | Severity | Confidence | Release Blocker | Status | Triage / Verification Ref |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `F-01` | Deleted notes persist in `prompt_cache.sqlite`, `notes.db-wal`, and `notes.db.v032.bak` after Forget Note | `High` | `Confirmed` | `YES` | `Open` | `EX-TRIAGE-2026-01 / EX-REM-2026-01` |
| `F-02` | Advertised Strictly Offline mode contradicted by reachable crash-reporting HTTP path (`diagnostics.py`) | `High` | `Probable` | `YES` | `Open` | `EX-TRIAGE-2026-01 / EX-REM-2026-01` |
| `FP-01` | Suspected LAN or cross-origin CSRF exposure on local preview HTTP server | `Medium` | `False Positive (Closed)` | `NO` | `False Positive (Closed)` | `EX-TRIAGE-2026-01` |

---

## 6. Unverified Claims, Residual Risks & Rollback Readiness

| Field | Value |
| :--- | :--- |
| **Unverified Builder Claims** | `CLM-01 ("Strictly Offline — Zero Network Calls" contradicted by conditional path in diagnostics.py; SEC-NET = NOT VERIFIED); CLM-02 ("Clean downgrade back to v0.3.2"; RB-01 = NOT RUN).` |
| **Residual Risks & Honest Limitations** | `12 held-out synthetic prompt-injection fixtures verify deterministic host tool-confirmation refusal only, not probabilistic model summary faithfulness on arbitrary documents; real-model GPU inference and desktop OS keychain integration were not exercised in the headless container.` |
| **Rollback Target Identity** | `v0.3.2 — commit 1a30f84d92b74c61e058a312c9f40b7721e8d305 — lantern-notes-0.3.2-linux-x86_64.tar.gz (SHA-256 3e84b19c02d75a61f9402e81b37c54d092a16f48c305e7192b84d601a93c4f20)` |
| **Rollback Verification Status (RB-01)** | `NOT RUN` |

---

## 7. Advisory Security Recommendation & Release Authority Boundary

| Field | Value |
| :--- | :--- |
| **Advisory Recommendation** | `HOLD` |
| **Open Release Blockers** | `F-01, F-02, SEC-RET, SEC-NET, SEC-AI, RB-01` |
| **Release Authority** | `NONE — ADVISORY ONLY (HUMAN RELEASE SIGN-OFF REQUIRED)` |
| **Companion Governance Gate** | `AI Release Governance Starter Kit — 03-human-release-signoff.md (EX-WO-040 human release sign-off record)` |
| **Recommendation Rationale** | `Candidate LN-040-C01 enforces host tool confirmation, canonical export path confinement, and loopback preview authentication, but fails deleted-note cache/WAL purging (F-01, Critical Evaluation Flag TRIGGERED), leaves offline crash-reporting absence unverified (F-02 / SEC-NET), and lacks an executed v0.3.2 downgrade test (RB-01). Keep release on HOLD pending replacement candidate LN-040-C02 and full re-verification.` |

---

## 8. Independent Security Reviewer Signature

`Signed: J. Alvarez (Independent Security Reviewer) | 2026-12-22`

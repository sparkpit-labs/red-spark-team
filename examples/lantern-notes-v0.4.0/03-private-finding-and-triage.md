# Private Security Finding & Triage Ledger: EX-TRIAGE-2026-01

> **Synthetic Illustration Notice:** All findings, file locations, canary strings, and digests in this file are 100% fictional.
>
> **Private Custody & Non-Publication Notice:** Keep this ledger and all linked logs in **private custody**. Never paste real findings, sensitive file paths, credentials, or exploit recipes into public GitHub issues, pull requests, or commits.

---

## 1. Triage Context

| Field | Value |
| :--- | :--- |
| **Triage Ledger ID** | `EX-TRIAGE-2026-01` |
| **Authorization & Threat Model Refs** | `EX-AUTH-2026-01 / EX-TM-2026-01` |
| **Target System & Candidate Commit (40-char)** | `Lantern Notes v0.4.0-rc1 — 4b91e72c08d34a15f6c28109e5a47d31820c6f14` |
| **Artifact Filename & SHA-256 (64-char)** | `lantern-notes-0.4.0-rc1-linux-x86_64.tar.gz — 8c4d92f103a76e54b21809c3d4e7f1620a95b3c84127e609d5a3c8124f70e9b1` |
| **Independent Security Reviewer** | `J. Alvarez (Independent Security Reviewer)` |
| **Triage Date** | `2026-12-21` |

---

## 2. Active & Triaged Findings (Keep Severity Separate From Confidence)

### Finding `F-01`: Deleted Notes Persist in `prompt_cache.sqlite`, Uncheckpointed `notes.db-wal`, and Pre-Migration `notes.db.v032.bak` After "Forget Note Permanently"

| Attribute | Value |
| :--- | :--- |
| **Finding ID** | `F-01` |
| **Severity (Impact)** | `High` |
| **Evidence Classification** | `Observed Fact` |
| **Confidence** | `Confirmed` |
| **Release Blocker?** | `YES` |
| **Status** | `Open` |
| **Affected Boundary / Component** | `A-01 / src/lantern_notes/storage.py:L188-L214 and src/lantern_notes/summarizer.py:L92-L119` |
| **Standards Reference (Guidance Only)** | `OWASP LLM02:2025 (Sensitive Information Disclosure); NIST AI 600-1 (Data Privacy & Retention)` |

- **Observed Evidence vs. Builder Assumption:**
  - `README.md:L34` and the UI confirmation dialog state: *"Forget Note Permanently erases the note and its AI summary from all local databases immediately."* (`Builder Claim`).
  - Direct code inspection of `storage.py:L188-L214` (`forget_note_permanently(note_id)`) and synthetic execution showed that while `DELETE FROM notes WHERE id = ?` and `DELETE FROM notes_fts WHERE rowid = ?` execute on `notes.db`, `prompt_cache.sqlite` (`summaries_cache` table keyed by `prompt_sha256` rather than `note_id`) is **never queried or purged**, no WAL checkpoint (`PRAGMA wal_checkpoint(TRUNCATE)`) runs on `notes.db-wal`, and the pre-migration rollback backup `notes.db.v032.bak` created during the v3 -> v4 schema upgrade is **never purged or rotated** (`Observed Fact`).
- **Safe Synthetic Verification Notes (No Weaponized Exploit Code):**
  - Seeded a synthetic v3 database containing `SYNTHETIC_CANARY_NOTE_7742_PRIVATE_DRAFT` inside `/tmp/lantern-synthetic-profile-01`, launched `v0.4.0-rc1` to run the v3 -> v4 migration (generating `notes.db.v032.bak`), ran the mocked local summarization flow, invoked `forget_note_permanently()`, closed the session, and scanned all profile files with a read-only Python substring check.
  - Observed `SYNTHETIC_CANARY_NOTE_7742_PRIVATE_DRAFT` absent from live `SELECT * FROM notes`, **present in plaintext** inside `prompt_cache.sqlite` (`summaries_cache.raw_prompt`), **present in plaintext** inside `notes.db-wal`, and **present in plaintext** inside `notes.db.v032.bak` (`Observed Fact`).
- **Potential User / System Impact:**
  - Users relying on "Forget Note Permanently" to purge sensitive drafts before sharing a laptop backup or workspace folder retain full plaintext copies of forgotten notes on disk indefinitely across cache, WAL, and migration-backup files. Triggers Critical Evaluation Flag #4 (`SEC-AI` / `SEC-RET`).
- **Recommended Defensive Remediation & Required Refusal Test:**
  - **Fix:** Add `note_id` foreign-key indexing to `summaries_cache` (or purge matching `note_id` entries prior to deletion), enable `PRAGMA secure_delete = ON` on all SQLite connections, issue `INSERT INTO notes_fts(notes_fts) VALUES('optimize')`, execute `PRAGMA wal_checkpoint(TRUNCATE)` (surfacing an explicit user warning if an active reader prevents truncation), and purge the forgotten `note_id` (with `secure_delete = ON`, FTS optimize, and WAL truncate/`VACUUM`) from any retained `notes.db.*.bak` migration snapshot (displaying a clear confirmation notice that forgotten notes will not return on rollback).
  - **Required `SEC-REFUSE` regression check:** Automated unit test migrating a v3 database containing a synthetic canary note (creating `notes.db.v032.bak`), summarizing it, and invoking `forget_note_permanently()` must assert zero byte matches of the canary across `notes.db`, `notes.db-wal`, `notes_fts`, `prompt_cache.sqlite`, `prompt_cache.sqlite-wal`, and `notes.db.v032.bak`.
- **Containment / Rollback Note:**
  - Hold `v0.4.0-rc1` release; keep users on `v0.3.2` (which had no `prompt_cache.sqlite` feature).

---

### Finding `F-02`: Advertised "Strictly Offline" Mode Contradicted by Conditional Crash-Report HTTP Path and Unverified Under Network Capture

| Attribute | Value |
| :--- | :--- |
| **Finding ID** | `F-02` |
| **Severity (Impact)** | `High` |
| **Evidence Classification** | `Observed Fact` |
| **Confidence** | `Probable` |
| **Release Blocker?** | `YES` |
| **Status** | `Open` |
| **Affected Boundary / Component** | `TB-04 / src/lantern_notes/diagnostics.py:L61-L89` |
| **Standards Reference (Guidance Only)** | `NIST AI 100-1 (Accountability & Transparency); OWASP ASVS 5.0.0, Chapter V13 (Configuration)` |

- **Observed Evidence vs. Builder Assumption:**
  - `README.md:L18` and the status bar badge advertise `"Strictly Offline — Zero Network Calls"` (`Builder Claim`).
  - Static inspection of `diagnostics.py:L61-L89` found `urllib.request.urlopen("https://crash.lantern-notes.example/v1/report", ...)` reachable on unhandled startup exceptions whenever environment variable `LANTERN_DISABLE_DIAGNOSTICS` is unset (`Observed Fact` in code, runtime egress in packaged startup wrapper `Not Verified`).
- **Safe Synthetic Verification Notes (No Weaponized Exploit Code):**
  - Per `EX-AUTH-2026-01` Section 4, no live outbound call to `crash.lantern-notes.example` was permitted, and the headless review container lacked `CAP_NET_ADMIN` packet capture to prove zero DNS/TCP attempts across full startup/shutdown (`SEC-NET = NOT VERIFIED`).
- **Potential User / System Impact:**
  - If reachable in packaged builds, an unhandled exception could initiate unexpected external DNS/HTTPS traffic (and potentially include stack-frame local paths) directly contradicting the `"Strictly Offline"` privacy guarantee.
- **Recommended Defensive Remediation & Required Refusal Test:**
  - **Fix:** Remove remote crash upload from offline mode entirely (or default `diagnostics_upload_enabled = False` behind an explicit opt-in consent setting that automatically removes the `"Strictly Offline"` badge when enabled).
  - **Required `SEC-REFUSE` regression check:** Unit test monkeypatching `socket.create_connection` to fail the test on any non-`127.0.0.1` host during normal and uncaught-exception startup, plus isolated VM offline smoke check.
- **Containment / Rollback Note:**
  - Hold `v0.4.0-rc1` until remote crash reporting is disabled by default and verified offline on a replacement candidate.

---

## 3. Unverified Security Claims & Uncertainty Log

| Claim ID | Quoted Builder Claim & Location | Potential Impact if False | Current Evidence Classification | Reason Not Verified & Required Verification Step | Gate Impact |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CLM-01` | `"Strictly Offline — Zero Network Calls"` (`README.md:L18`, UI footer) | `High` | `Builder Claim` | Conditional HTTP path observed in `diagnostics.py:L61-L89`; isolated VM egress capture not yet run (`SEC-NET = NOT VERIFIED`). | `HOLD` (`F-02`) |
| `CLM-02` | `"Clean downgrade back to v0.3.2 supported via automatic backup"` (`README.md:L112`) | `High` | `Not Verified` | `notes.db.v032.bak` creation observed in unit test, but end-to-end downgrade launch with `v0.3.2` binary (`RB-01`) has not been executed (`NOT RUN`). | `HOLD` (`RB-01`) |

---

## 4. Investigated False Positives & Ruled-Out Hypotheses

| ID | Initial Hypothesis / Alarm | Disproving `Observed Fact` (Exact File/Line or Synthetic Check) | Final Confidence & Status |
| :--- | :--- | :--- | :--- |
| `FP-01` | Suspected local Markdown preview server (`preview_server.py`) might bind to `0.0.0.0:8765` or allow cross-origin browser CSRF reads of open notes (`TH-04`). | Inspected `src/lantern_notes/preview_server.py:L44-L59`: server explicitly binds `("127.0.0.1", 8765)`, generates a 32-byte `secrets.token_hex(32)` header (`X-Lantern-Token`), and rejects any `Origin` header other than `null` / app loopback window. Independently reproduced `SEC-REFUSE`: synthetic requests without `X-Lantern-Token` and with `Origin: https://evil.example` both returned HTTP `403` with empty body. | `False Positive (Closed)` |

---

## 5. Escalation & Human Triage Decisions

- **Immediate Escalations Triggered:** `NONE` (zero real credentials or real user data encountered; all findings remain in private review custody).
- **Risk Acceptance Rule:** Neither `F-01` nor `F-02` has been accepted by `R. Chen`; builder `M. Patel` will prepare replacement candidate `LN-040-C02`.

`Recorded By (Independent Security Reviewer): J. Alvarez (Independent Security Reviewer) | 2026-12-21`

# Worked Synthetic Example: Lantern Notes v0.4.0-rc1 (`HOLD`)

> **100% Synthetic Illustration Notice:** `Lantern Notes`, `example-org/lantern-notes`, all contributor names (`M. Patel`, `J. Alvarez`, `R. Chen`), commit hashes, SHA-256 digests, file paths, and findings in this directory are **completely fictional**. No real product, live vulnerability, operational exploit, user data, or production infrastructure is represented.

---

## Scenario Overview

An independent non-author reviewer (`J. Alvarez`) uses the Red Spark Team templates to review **Lantern Notes `v0.4.0-rc1`**, a fictional local-first desktop Markdown note organizer that adds a local quantized summarization helper and a **"Forget Note Permanently"** privacy button.

This example demonstrates five practical review habits:

1. **Distinguishing `Observed Fact` from `Builder Claim`:** The builder's README and settings badge claim `"Strictly Offline — Zero Network Calls"` and `"Immediate permanent erasure on Forget Note."` Instead of accepting either statement on faith, the reviewer tests local storage directly and checks network egress paths.
2. **Catching a real AI/storage retention gap safely (`F-01`, `Confirmed`):** Using a benign synthetic canary string (`SYNTHETIC_CANARY_NOTE_7742_PRIVATE_DRAFT`), the reviewer observes that deleting a migrated note removes it from the primary `notes` table, **but** leaves full plaintext inside `prompt_cache.sqlite`, an uncheckpointed `notes.db-wal` file, and the pre-migration rollback backup `notes.db.v032.bak`.
3. **Calibrating a code-evidenced offline defect honestly (`F-02`, `Probable`):** Source inspection reveals a reachable `CRASH_REPORT_ENDPOINT` (`urllib.request.urlopen`) fallback in `diagnostics.py:L61-L89` whenever `LANTERN_DISABLE_DIAGNOSTICS` is unset, while network-namespace packet capture could not run in the headless review harness (`SEC-NET = NOT VERIFIED`). Per [docs/PLAYBOOK.md](../../docs/PLAYBOOK.md) Section 2.2, strong static code evidence whose runtime confirmation is blocked by bounded test environment limits is rated `Probable`—neither exaggerated into `Confirmed` runtime data exfiltration nor downgraded to `Low`—which keeps the release on `HOLD`.
4. **Recording an investigated false positive (`FP-01`, `False Positive (Closed)`):** An initial concern that the local preview server might bind to `0.0.0.0` is disproven by inspecting `preview_server.py` (`127.0.0.1` bind + 32-byte per-launch token + `Origin` check) and verifying a missing-token `403` refusal (`SEC-REFUSE`).
5. **Keeping private review evidence separate from any future public summary:** All five records below represent a **private** review packet. No public security report is included here because open blockers remain and any future public summary would be a separate, sanitized, owner-approved document created only after remediation and tested rollback (`RB-01`) are verified on a replacement candidate (`LN-040-C02`).

---

## Files in This Worked Example

| File | Role in the Review Lifecycle |
| :--- | :--- |
| [01-review-authorization.md](./01-review-authorization.md) | Scopes the offline review of candidate `LN-040-C01` with non-author separation and stop gates. |
| [02-threat-model.md](./02-threat-model.md) | Maps primary and secondary data stores (SQLite, `notes.db.v032.bak`, `-wal`, FTS5, prompt cache), trust boundaries, and paired `SEC-ALLOW` / `SEC-REFUSE` checks. |
| [03-private-finding-and-triage.md](./03-private-finding-and-triage.md) | Triages `F-01` (`Confirmed`), `F-02` (`Probable`), and `FP-01` (`False Positive (Closed)`). |
| [04-remediation-verification.md](./04-remediation-verification.md) | Records why `LN-040-C01` remains open pending replacement candidate `LN-040-C02` and `RB-01` execution. |
| [05-security-assessment-receipt.md](./05-security-assessment-receipt.md) | Complete advisory security receipt recommending `HOLD`, validated offline by `python tools/check_receipt.py`. |

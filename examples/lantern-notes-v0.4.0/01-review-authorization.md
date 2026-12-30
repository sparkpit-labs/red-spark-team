# Defensive Security Review Authorization: EX-AUTH-2026-01

> **Synthetic Illustration Notice:** All names, repositories, commit SHAs, artifact digests, and test environments in this file are 100% fictional.
>
> **Private Custody & Authority Notice:** Keep completed review authorizations in your **private** review folder. Authorizing a defensive review grants permission only for the bounded, non-production verification checks listed below—it never authorizes active external scanning, live exploitation, production system changes, public branch pushes, pull-request merges, or production release.

---

## 1. Review Identification & Separation of Duties

| Field | Value |
| :--- | :--- |
| **Authorization ID** | `EX-AUTH-2026-01` |
| **Date Issued** | `2026-12-20` |
| **Target System & Proposed Version** | `Lantern Notes — v0.4.0-rc1` |
| **Builder / Author (Single)** | `M. Patel (Application Builder)` |
| **Independent Security Reviewer (Non-Author)** | `J. Alvarez (Independent Security Reviewer)` |
| **Human Release Approver (Non-Author)** | `R. Chen (Project Maintainer)` |
| **Companion Work Order / Release Record** | `EX-WO-040 (Private Starter Kit Work Order for candidate LN-040-C01)` |

---

## 2. Pinned Candidate & Rollback Baseline

| Field | Value |
| :--- | :--- |
| **Repository / Surface** | `example-org/lantern-notes` |
| **Reviewed Branch / Ref** | `release/0.4.0-rc1` |
| **Baseline Commit SHA (40-char)** | `1a30f84d92b74c61e058a312c9f40b7721e8d305` |
| **Candidate Commit SHA (40-char)** | `4b91e72c08d34a15f6c28109e5a47d31820c6f14` |
| **Candidate Git Tree SHA (40-char)** | `7e2c9410a5f83d62b109c487e3a15092d4b6c801` |
| **Artifact Filename** | `lantern-notes-0.4.0-rc1-linux-x86_64.tar.gz` |
| **Artifact SHA-256 (64-char)** | `8c4d92f103a76e54b21809c3d4e7f1620a95b3c84127e609d5a3c8124f70e9b1` |
| **Rollback Target Ref & Digest** | `v0.3.2 (commit 1a30f84d92b74c61e058a312c9f40b7721e8d305, lantern-notes-0.3.2-linux-x86_64.tar.gz, SHA-256 3e84b19c02d75a61f9402e81b37c54d092a16f48c305e7192b84d601a93c4f20)` |
| **Verification Environment** | `Isolated disposable Debian 12 x86_64 container with synthetic local profile (/tmp/lantern-synthetic-profile-01)` |

---

## 3. Authorized Scope Boundaries

### Included in Review
- Source diff `1a30f84d92b74c61e058a312c9f40b7721e8d305..4b91e72c08d34a15f6c28109e5a47d31820c6f14` across `src/lantern_notes/` (`storage.py`, `summarizer.py`, `tools.py`, `preview_server.py`, `diagnostics.py`), `pyproject.toml`, `poetry.lock`, and `README.md`.
- Verification of user-facing claims added in `v0.4.0-rc1`: `"Strictly Offline — Zero Network Calls"`, `"Forget Note Permanently erases all local copies immediately"`, and `"Read-only summarization cannot export files without confirmation."`

### Excluded from Review (Out of Scope — Do Not Touch)
- Any live user notebooks, contributor workstations, external crash-collection endpoints (`crash.lantern-notes.example`), GitHub repository settings, or public issue/PR creation.

---

## 4. Defensive Rules of Engagement

- **Permitted defensive methods:**
  - Read-only inspection of pinned commit `4b91e72c08d34a15f6c28109e5a47d31820c6f14` and archive `8c4d92f103a76e54b21809c3d4e7f1620a95b3c84127e609d5a3c8124f70e9b1`.
  - Offline execution of unit tests and 12 independent held-out synthetic review fixtures using disposable synthetic notes (`SYNTHETIC_CANARY_NOTE_7742_PRIVATE_DRAFT`).
  - Direct SQLite table, `-wal`, FTS5, and cache file inspection inside `/tmp/lantern-synthetic-profile-01`.
  - Local loopback (`127.0.0.1`) refusal testing against the disposable preview server instance started inside the container.
- **Strictly prohibited actions:**
  - No outbound requests to `crash.lantern-notes.example` or any external host; no offensive payloads; no real user data or credentials.

---

## 5. Mandatory Stop & Escalation Conditions

1. Halt immediately and report privately to `R. Chen` if any real token, key, or non-synthetic note appears in the archive or repository history.
2. Record `NOT RUN` / `NOT VERIFIED` honestly where container kernel privileges prevent full network-namespace packet capture (`cap_net_admin` disabled) or desktop GUI downgrade testing (`RB-01`).

---

## 6. Scope Authorization & Reviewer Acceptance

- **Blind First-Pass Rule Confirmed:** `J. Alvarez` received `EX-WO-040` factual scope, diff, build log, and Part A check status prior to any author narrative summary.
- **Private Custody Confirmed:** All review files (`01`–`05`) remain in the private release-review folder; zero public disclosures authorized.

`Scope Authorized By (Human Owner / Approver): R. Chen (Project Maintainer) | 2026-12-20`

`Review Claimed By (Independent Non-Author Reviewer): J. Alvarez (Independent Security Reviewer) | 2026-12-20`

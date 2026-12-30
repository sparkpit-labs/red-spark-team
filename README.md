# Red Spark Team — Defensive Security Review Framework

> Practical, vendor-neutral defensive security review playbook, Markdown templates, worked synthetic example, and offline receipt checker for small AI and software applications.

**Red Spark Team** is the open-source defensive security review framework maintained by [SparkPit Labs](https://github.com/sparkpit-labs). It helps an independent reviewer evaluate a small AI-enabled or conventional software application, separate observed evidence from builder assumptions, check both allowed behavior and refusal boundaries, and produce a clear, defensible advisory release recommendation (`RECOMMEND APPROVE`, `HOLD`, or `RECOMMEND REJECT`).

It complements—and never replaces—the [AI Release Governance Starter Kit](https://github.com/sparkpit-labs/ai-release-governance-starter-kit), which governs work-order authorization, blind non-author review packets, public publishing hygiene gates, and final human release sign-off.

---

## What This Framework Provides (and What It Does Not)

### Included in This Repository (Actual Artifacts)

- **Defensive Security Review Playbook ([docs/PLAYBOOK.md](./docs/PLAYBOOK.md)):** Proportionate review checks for scope and authorization, asset and data inventory, local AI/desktop and web/API threat modeling, trust boundaries, privacy, access control, secrets handling, dependency provenance, prompt injection and unsafe output handling, tool permission and confirmation gates, local data retention and delete/"forget" verification, offline and network egress claims, artifact identity, and tested rollback (`RB-01`).
- **AI-Specific Review & Evaluation Methodology ([docs/AI_REVIEW_METHODOLOGY.md](./docs/AI_REVIEW_METHODOLOGY.md)):** Focused guidance for model-driven software covering untrusted context boundaries, tool-pack scoping, human confirmation binding, synthetic vs. held-out evaluation separation, dataset provenance, honest uncertainty reporting, and critical-flag release gates.
- **Reusable Plain-Markdown Review Templates ([templates/](./templates/01-review-authorization.md)):** Five copy-ready templates covering scoped review authorization, threat modeling, private finding and false-positive triage, remediation verification, and an advisory security assessment receipt.
- **Synthetic Worked Example ([examples/lantern-notes-v0.4.0/](./examples/lantern-notes-v0.4.0/README.md)):** A 100% fictional desktop AI note-summarizer review showing how an independent reviewer catches retained deleted notes across a local prompt cache, `-wal` journal, and pre-migration `.bak` snapshot, calibrates a probable offline-egress defect found in static code, closes a false positive with evidence, and recommends `HOLD`.
- **Offline Receipt Checker ([tools/check_receipt.py](./tools/check_receipt.py)) & Synthetic Unit Tests ([tests/test_check_receipt.py](./tests/test_check_receipt.py)):** A deterministic Python 3 standard-library CLI that checks explicitly supplied local Markdown receipt files for required sections, single-table framing, closed status vocabularies, placeholder cleanup, `(role)`-stripped syntactic author/reviewer separation, evidence-to-verdict consistency, and a limited, partial list of accidental secret markers (without echoing raw cell or sensitive values; a PASS does not demonstrate secret-free content).
- **Future LIMA Review Adapter Specification ([docs/LIMA_INTEGRATION_CONTRACT.md](./docs/LIMA_INTEGRATION_CONTRACT.md)):** A documentation-only future interface contract (`v0.1.0-draft`) describing how future L.I.M.A. Ai or LIMA AI OS assurance workflows could consume and emit compatible review receipts while keeping this repository standalone and vendor-neutral.

### Explicit Non-Goals & Honest Limitations

- **Not a vulnerability scanner or offensive toolkit:** This repository contains zero exploit payloads, active network scanners, fuzzers, repository crawlers, or offensive red-team automation.
- **Not a runtime enforcement engine or hosted CI gate:** `tools/check_receipt.py` validates the structural completeness and verdict consistency of a Markdown receipt only; it does **not** scan source code, detect vulnerabilities, verify runtime controls, or run automatically in hosted CI (any future hosted workflow requires separate repository owner authorization). Furthermore, `tools/check_receipt.py` **only removes role suffixes in round brackets `(...)`** when comparing `Builder / Author`, `Independent Security Reviewer`, and `Human Release Approver`—for example, `"Pat Lee, Builder"` and `"Pat Lee, Reviewer"` still count as two people—and syntactic string comparison cannot prove real organizational or session independence (which remains a human governance responsibility). Its secret-marker check covers only a limited, partial list of common patterns, so a PASS result does **not** demonstrate that a receipt is free of secrets. Additionally, free-text prose outside tables can conflict with structured table values, and a finding's `Remediated & Verified` status is distinct from its evidence confidence.
- **Not compliance certification or security warranty:** Citations to official OWASP and NIST publications anchor proportionate engineering review checks only. Using this framework does **not** establish NIST compliance, OWASP certification, regulatory conformity, or proof that software is free of defects.
- **Not a public vulnerability database:** Real security findings, raw logs, and reproduction artifacts remain in private custody. Only 100% synthetic examples live in this public repository.

---

## Quick Start: Review a Small AI Application Tomorrow

1. **Create a private review folder outside the public repo** and copy the five templates from [templates/](./templates/01-review-authorization.md):
   - [01-review-authorization.md](./templates/01-review-authorization.md)
   - [02-threat-model.md](./templates/02-threat-model.md)
   - [03-private-finding-and-triage.md](./templates/03-private-finding-and-triage.md)
   - [04-remediation-verification.md](./templates/04-remediation-verification.md)
   - [05-security-assessment-receipt.md](./templates/05-security-assessment-receipt.md)
2. **Pin scope, candidate identity, and rules of engagement (`01`):** Record the single builder/author, a distinct non-author security reviewer, the human release approver, the exact 40-character baseline and candidate Git commit SHAs, the 40-character candidate Git tree SHA, the 64-character artifact SHA-256 (if packaged), permitted offline/non-production verification boundaries, and mandatory stop gates. Never test with real user data, production credentials, or live external targets.
3. **Map assets, trust boundaries, and AI/system threats (`02`):** Follow [docs/PLAYBOOK.md](./docs/PLAYBOOK.md) and [docs/AI_REVIEW_METHODOLOGY.md](./docs/AI_REVIEW_METHODOLOGY.md) to inventory data stores (including local caches, WAL files, vector indexes, and logs), model/tool boundaries, network claims, and dependency provenance. Define paired **allowed checks** (`SEC-ALLOW`) and **refusal / negative checks** (`SEC-REFUSE`).
4. **Execute defensive checks and separate facts from assumptions (`03`):** Classify every check outcome using four epistemic labels:
   - `Observed Fact` — directly verified in pinned code, configuration, local artifact state, or deterministic test output.
   - `Builder Claim` — stated in documentation, comments, or author notes without independent verification yet (*never sufficient for `PASS`*).
   - `Inferred Risk` — plausible failure path deduced from design or missing guardrails where runtime reproduction is out of scope.
   - `Not Verified` — check not run or blocked by environment constraints (*keeps release recommendation on `HOLD`*).
   Record **Impact / Severity** (`Critical`, `High`, `Medium`, `Low`, `Informational`) separately from **Confidence** (`Confirmed`, `Probable`, `Hypothesis / Needs Verification`, `False Positive (Closed)`).
5. **Verify fixes and rollback on the exact replacement candidate (`04`):** If changes are made, treat the new commit or artifact hash as a new candidate, re-run affected refusal and regression checks, and verify tested rollback recovery (`RB-01`) to the previous known-good baseline.
6. **Complete and validate the advisory receipt (`05`):** Record `RECOMMEND APPROVE`, `HOLD`, or `RECOMMEND REJECT` in `05-security-assessment-receipt.md`, run the offline receipt checker locally, and deliver the private review packet to the human release approver:

```bash
python tools/check_receipt.py path/to/private-review/05-security-assessment-receipt.md
```

---

## How This Complements the AI Release Governance Starter Kit

| Concern | Where It Lives | Authority Boundary |
| :--- | :--- | :--- |
| Work-order scope, blind non-author code/build review, five-gate public publishing hygiene, and final `APPROVE` / `HOLD` / `REJECT` decision | [AI Release Governance Starter Kit](https://github.com/sparkpit-labs/ai-release-governance-starter-kit) (`v2.0.0`) | **Human Release Sign-Off (`03-human-release-signoff.md`) holds sole release authority.** |
| Threat modeling, AI/tool/privacy/offline/retention checks, private vulnerability triage, remediation re-testing, and advisory security assessment receipt | **Red Spark Team** (this repository) | **Advisory only (`NONE — ADVISORY ONLY`). Feeds security evidence into the human release gate.** |

An independent security reviewer can use Red Spark Team standalone on any small project or attach `05-security-assessment-receipt.md` directly as supporting security evidence for a Starter Kit release review.

---

## Repository Structure

```text
red-spark-team/
├── .gitignore                                       # Ignores local Python bytecode (__pycache__/)
├── README.md                                        # Framework overview, quick start, and scope boundaries
├── SECURITY.md                                      # Private disclosure policy and verified channel status
├── CONTRIBUTING.md                                  # Safe contribution rules, hygiene checklist, and DCO
├── LICENSE                                          # Apache License 2.0
├── docs/
│   ├── PLAYBOOK.md                                  # Defensive security review playbook (classical + AI systems)
│   ├── AI_REVIEW_METHODOLOGY.md                     # AI-specific defensive review and evaluation integrity guide
│   └── LIMA_INTEGRATION_CONTRACT.md                 # Documentation-only future L.I.M.A. Ai / LIMA AI OS adapter spec
├── templates/
│   ├── 01-review-authorization.md                   # Scoped review authorization and stop gates
│   ├── 02-threat-model.md                           # Asset inventory, trust boundaries, and paired checks
│   ├── 03-private-finding-and-triage.md             # Private finding triage (severity vs. confidence + false positives)
│   ├── 04-remediation-verification.md               # Fix verification, refusal re-test, and closure record
│   └── 05-security-assessment-receipt.md            # Advisory security assessment and release-gate receipt
├── examples/
│   └── lantern-notes-v0.4.0/                        # 100% synthetic worked example ending in a defensible HOLD
│       ├── README.md
│       ├── 01-review-authorization.md
│       ├── 02-threat-model.md
│       ├── 03-private-finding-and-triage.md
│       ├── 04-remediation-verification.md
│       └── 05-security-assessment-receipt.md
├── tools/
│   └── check_receipt.py                             # Offline Python 3 stdlib validator for completed receipt files
└── tests/
    └── test_check_receipt.py                        # Synthetic unit tests for check_receipt.py
```

---

## Offline Receipt Checker Usage

`tools/check_receipt.py` uses only the Python 3 standard library (`Python 3.10+`), makes zero network calls, never walks directories or scans repositories, and reads only the explicit local regular Markdown file path(s) you pass on the command line (refusing URIs, UNC/device paths such as `\\server\share` or `//server/share`, Windows mapped/SUBST drives, and failed or denied Windows volume-identity lookups before `Path.lstat()`, and halting top-down at symlink, junction, or reparse-point ancestors before touching child paths; note that non-symlink POSIX kernel network mounts cannot be detected by stdlib `lstat` alone, so run reviews on local storage):

```bash
# Show CLI usage and explicit capability limitations
python tools/check_receipt.py --help

# Validate the synthetic worked example receipt (expected exit code 0)
python tools/check_receipt.py examples/lantern-notes-v0.4.0/05-security-assessment-receipt.md

# Confirm an unfilled blank template fails closed (expected exit code 1)
python tools/check_receipt.py templates/05-security-assessment-receipt.md

# Run the offline synthetic unit test suite
python -m unittest discover -s tests -v
```

---

## Security Disclosure

If you discover a security vulnerability or accidental sensitive exposure in a SparkPit Labs project:

1. **Do NOT open a public GitHub issue, pull request, or public comment.**
2. **For this repository**, go to **Security → Advisories → Report a vulnerability** on GitHub. Private vulnerability reporting is enabled. On December 29, 2026, a maintainer received a synthetic report and the reporter read the private reply. No dedicated security inbox is available.
3. For another SparkPit Labs repository, use GitHub Private Vulnerability Reporting on that repository **only when verified enabled**, or use an approved private contact published by that project. If no verified private channel is active, hold sensitive details privately rather than posting them publicly.

See [SECURITY.md](./SECURITY.md) for the complete disclosure and private-custody policy.

---

## Contributing & License

Contributions that improve defensive review clarity, templates, synthetic examples, or deterministic offline receipt validation are welcome. Read [CONTRIBUTING.md](./CONTRIBUTING.md) before opening a non-sensitive issue or pull request.

Licensed under the **Apache License 2.0**. See [LICENSE](./LICENSE) for full terms.

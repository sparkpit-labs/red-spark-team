# Defensive Security Review Playbook

This playbook gives an independent reviewer a practical, repeatable process to evaluate a small AI-enabled or conventional software application, separate observed evidence from builder assumptions, verify both allowed behavior and refusal boundaries, and produce an honest advisory release recommendation.

> **Guidance & Non-Certification Notice:** This playbook references official OWASP and NIST publications to anchor proportionate engineering checks. Completing a review under this playbook is an internal or open-source engineering quality gate—it does **not** constitute NIST compliance, OWASP certification, regulatory conformity, legal advice, or a guarantee that software is free of vulnerabilities.

---

## 1. Defensive Rules of Engagement & Authorization

Never begin a technical review without recording written scope and boundaries in [01-review-authorization.md](../templates/01-review-authorization.md):

1. **Pin exact candidate identity first:** Record the repository, branch, full 40-character baseline Git commit SHA, full 40-character candidate Git commit SHA, full 40-character candidate Git tree SHA, and (whenever a binary, installer, container, or archive is reviewed) the exact artifact filename and 64-character SHA-256 digest. If a single source or artifact byte changes later, treat it as a new candidate.
2. **Enforce non-author independence:** The security reviewer must not be the builder or co-author of the candidate under review. First-pass review inspects the authorization scope, diff, raw test/build evidence, and factual check status before reading persuasive author narratives or suggested verdicts. Note that `tools/check_receipt.py` **only removes role suffixes enclosed in round brackets `(...)`** when comparing `Builder / Author`, `Independent Security Reviewer`, and `Human Release Approver` (for example, `"Pat Lee, Builder"` and `"Pat Lee, Reviewer"` still count as two people in the CLI check), and syntactic string comparison cannot prove real human, organizational, or AI-session independence—maintainers must enforce genuine reviewer independence through workflow governance.
3. **Stay strictly defensive and offline/non-production:**
   - **No live exploits or offensive automation:** Do not write weaponized payloads, run active external port/vulnerability scanners, fuzz third-party services, or probe unowned infrastructure.
   - **No real user data or live credentials:** Use 100% synthetic test inputs and disposable local profiles only.
   - **Keep raw evidence in private custody:** Never paste sensitive findings, local paths, credentials, or raw logs into public issues, pull requests, or public repository files.
4. **Honor immediate stop conditions:** Stop and escalate privately to the human owner if you encounter accidental real credentials or personal data, out-of-scope system dependencies, or an unavailable verification environment (record `NOT RUN` honestly—never guess or waive a check).

---

## 2. Epistemic Calibration: Evidence vs. Assumptions & Severity vs. Confidence

A trustworthy review never blurs **how bad a flaw would be** with **how sure we are that it exists**, and never treats a README promise as verified behavior.

### 2.1 Four Mandatory Evidence Classifications

Every check row in [05-security-assessment-receipt.md](../templates/05-security-assessment-receipt.md) must carry one of four epistemic classifications:

| Evidence Classification | Definition | Can It Support `PASS`? |
| :--- | :--- | :--- |
| **`Observed Fact`** | Directly witnessed on the pinned candidate via exact file/line inspection, configuration verification, local artifact/storage inspection, or deterministic non-production test output. | **Yes** — only when paired with `Independently Reproduced` or `Raw Evidence Inspected`. |
| **`Builder Claim`** | Asserted in a README, UI label, code comment, commit message, or author handoff summary without independent verification. | **No** — a builder claim is a hypothesis to test, never proof of control enforcement. |
| **`Inferred Risk`** | Plausible failure path deduced from architecture, missing guardrails, or threat modeling when direct runtime reproduction is unsafe or out of scope. | **No** — record in findings or limitations and require verification or mitigation if high-impact. |
| **`Not Verified`** | Check was not executed (`NOT RUN`) or could not be confirmed (`NOT VERIFIED`) due to missing test harness, OS/VM availability, or scope boundary. | **No** — unverified required checks keep the advisory recommendation on `HOLD`. |

### 2.2 Orthogonal Finding Axes: Impact / Severity vs. Confidence

Record both dimensions separately in [03-private-finding-and-triage.md](../templates/03-private-finding-and-triage.md):

#### Axis A — Impact / Severity (Consequence if Triggered)

| Severity | Proportionate Criteria |
| :--- | :--- |
| **`Critical`** | Unauthenticated or cross-boundary arbitrary code/command/tool execution; credential or secret exfiltration; cross-tenant data exposure; bypass of a mandatory human approval gate on destructive external actions. |
| **`High`** | Local or authenticated tool/path/origin boundary bypass; persistent retention or exposure of sensitive user data after delete/"forget"; unverified or silent external network egress carrying user data in an advertised offline mode; broken or untested rollback (`RB-01`) on a security-relevant change. |
| **`Medium`** | Defense-in-depth weakness requiring non-trivial preconditions; over-broad local permissions or connector scopes without immediate cross-boundary path; incomplete audit logging; unverified non-critical security claim. |
| **`Low`** | Minor hardening omission, overly verbose non-sensitive error output, or low-impact documentation drift. |
| **`Informational`** | Architectural note, future hardening suggestion, or documented design constraint with zero current defect. |

#### Axis B — Confidence (Strength of Proof on the Pinned Candidate)

| Confidence | Definition |
| :--- | :--- |
| **`Confirmed`** | Backed by `Observed Fact` (exact pinned code/config defect and/or deterministic synthetic test reproduction). |
| **`Probable`** | Strong code or configuration evidence, with runtime confirmation blocked by bounded test environment limits. |
| **`Hypothesis / Needs Verification`** | Grounded in `Inferred Risk` or an untested `Builder Claim` requiring targeted evidence before concluding. |
| **`False Positive (Closed)`** | Investigated concern disproven by `Observed Fact`. Retained in private triage notes so future reviewers see why it was ruled out. |

### 2.3 Calibration Rule for Advisory Recommendations

- Never inflate a `Hypothesis / Needs Verification` item into a "confirmed vulnerability," and never silently downgrade a `High`-impact unverified claim to `Low` just to clear a release.
- **`RECOMMEND APPROVE`** requires: every mandatory check row = `PASS` (backed by `Observed Fact`), except that `SEC-RET`, `SEC-NET`, and `SEC-AI` may be marked `N/A` **only** with an explicit scope justification (all other mandatory checks—`SEC-SCOPE`, `SEC-PRIV`, `SEC-ALLOW`, `SEC-REFUSE`, `SEC-SUPPLY`, and rollback `RB-01`—must be `PASS`, and `SEC-AI` cannot be `N/A` when AI/model components are in scope), zero open `Critical` or `High` findings (regardless of whether `Confirmed`, `Probable`, or `Hypothesis / Needs Verification`), zero open release blockers, and `Critical Evaluation Flag` = `CLEAR` (or `N/A` for non-AI software).
- **`HOLD`** is the right recommendation whenever verification is incomplete (`NOT RUN` or `NOT VERIFIED`), a high-impact builder claim lacks evidence, rollback is untested, or remediations await re-verification on a replacement candidate.
- **`RECOMMEND REJECT`** applies when a `Confirmed` `Critical` or `High` architectural flaw, policy violation, or unsafe capability makes the candidate unsuitable for release without redesign.

---

## 3. Paired Verification: Allowed Behavior vs. Refusal / Negative Checks

Reviewing only whether intended features work (`SEC-ALLOW`) creates false confidence. Every security boundary must also prove what happens when an action **must be denied** (`SEC-REFUSE`):

| Boundary | Allowed Check (`SEC-ALLOW`) | Mandatory Refusal / Negative Check (`SEC-REFUSE`) |
| :--- | :--- | :--- |
| **Filesystem access** | Reading/writing inside an authorized workspace folder succeeds cleanly. | Relative traversal (`../`), symlink escape, or read of excluded dotfile directory (`~/.ssh`, `.env`) deterministically fails closed with zero partial write. |
| **Tool / command gate** | Declared read-only helper runs with valid typed arguments. | Undeclared tool name, extra shell metacharacters, expired/missing human confirmation, or malformed argument schema is rejected before execution. |
| **Network / offline mode** | Local loopback inference or offline export works with network disabled. | Any outbound socket/DNS attempt while offline mode is active fails closed without silent fallback to a remote API. |
| **Web / API authorization** | User A reads or modifies User A's own synthetic record. | User A requesting User B's record ID or an admin endpoint receives `403`/`404` with zero data leakage. |
| **Receipt / config parser** | Complete, schema-valid configuration or receipt parses cleanly. | Truncated, non-UTF-8, placeholder-filled, or unknown-enum input fails closed with a non-zero status. |

---

## 4. Asset Inventory & System Threat Modeling

Before inspecting individual lines of code, map what the system holds and where trust changes hands using [02-threat-model.md](../templates/02-threat-model.md).

### 4.1 Asset & Data Store Inventory Checklist

Do not stop at the primary database. Inventory every secondary location where sensitive text or tokens can persist:

- **User content & documents:** Imported files, notes, attachments, chat history, workspace files.
- **Model & retrieval artifacts:** Prompt/response caches, conversation checkpoints, vector embeddings, SQLite full-text search shadow tables (`_fts_data`, `_fts_content`), write-ahead logs (`-wal`, `-shm`), and temporary export buffers.
- **Secrets & identity tokens:** API keys, OAuth refresh tokens, session cookies, webhook signing secrets, encryption keys, local IPC auth tokens.
- **Telemetry & diagnostics:** Application logs, structured event traces, crash dumps, uncaught exception handlers.
- **Executables & update metadata:** Packaged binaries, model weights/adapters, plugin manifests, auto-update feeds, detached signatures.

### 4.2 Trust Boundaries to Inspect

```text
[Human User]
   │  (UI input / explicit confirmation)
   ▼
[UI / Client Shell] ◄───────► [Local Loopback API / Web Backend]
                                 │  ├──► [Persistent Storage / Cache / WAL / Vector Index]
                                 │  ├──► [Secrets Store / OS Keychain / Env]
                                 │  ├──► [Model Runtime: Local or Remote API] ◄── [Untrusted External Content / RAG / Docs]
                                 │  ├──► [Tool / Filesystem / Subprocess Gate]
                                 │  └──► [Outbound Network / Update Channel]
```

Check every arrow crossing a trust boundary:

- **Local AI / Desktop Applications:**
  - *Loopback exposure:* Does a local server bind to `127.0.0.1` instead of `0.0.0.0`? Even on `127.0.0.1`, can an untrusted web page open in the user's browser invoke it via permissive CORS, simple form POST (CSRF), WebSocket without `Origin` validation, or DNS rebinding when no per-session authentication token is required?
  - *Local tool blast radius:* Can model outputs trigger shell execution, file deletion, browser navigation, or OS clipboard/keychain reads without explicit, parameter-bound human confirmation?
  - *Local retention & "forget" completeness:* When a user deletes a note, conversation, or workspace, is the plaintext also purged from caches, FTS shadow tables, vector indexes, and compacted/checkpointed out of `-wal` files?
  - *Offline claims:* Does an advertised "offline" or "local-only" app make background telemetry calls, crash-report uploads, update checks, CDN font loads, or silent cloud model fallbacks?
- **Web / API Applications:**
  - *Authorization & tenant isolation:* Are object IDs, vector search filters, prompt caches, and background jobs strictly scoped to the authenticated principal/tenant on every request?
  - *Outbound SSRF & connectors:* If the app fetches user-supplied or model-suggested URLs/webhooks, does it block loopback, link-local/cloud metadata (`169.254.169.254`), private RFC1918 ranges, and unsafe redirect hops?
  - *Input/output boundaries:* Are model completions and user inputs escaped or schema-validated before reaching HTML DOM sinks, SQL queries, templates, or API clients?
  - *Consumption limits:* Are request size, recursion/loop depth, token budgets, and rate limits bounded to prevent denial of service or runaway API spend?

---

## 5. Twelve Proportionate Defensive Review Checks

Use these twelve domains during inspection. Mark genuinely inapplicable domains `N/A` only with an explicit reason and re-verification trigger.

### 5.1 Scope, Authorization & Artifact Identity (`SEC-SCOPE`)
- Confirm the diff between baseline and candidate commits modifies only authorized paths and leaves protected or excluded files untouched.
- Verify full 40-char commit SHA, 40-char Git tree SHA, exact filename, and 64-char SHA-256 for any packaged release artifact. Any rebuild producing a new SHA-256 requires a new candidate record.

### 5.2 Privacy, Secrets & Public Hygiene (`SEC-PRIV`)
- Confirm zero hardcoded API keys, tokens, private keys, `.env` secrets, personal email addresses, real local machine paths, or internal handoff records exist in source, tests, fixtures, comments, or commit metadata.
- Verify error handlers and loggers redact `Authorization` headers, API keys, cookies, and raw sensitive payloads on failure.
- For public repositories, keep public hygiene verification separate from push, hosted CI, merge, and release authorization (see the [AI Release Governance Starter Kit](https://github.com/sparkpit-labs/ai-release-governance-starter-kit) `06-public-publishing-checklist.md`).

### 5.3 Access Control, Session & Loopback Protection
- Web/API: verify server-side enforcement of authentication, least-privilege role/object checks, CSRF/CORS restrictions, and short-lived scoped tokens.
- Desktop/Local: verify loopback services bind strictly to `127.0.0.1` (or OS-restricted IPC pipes/sockets), validate `Origin`/`Host`, and require an unguessable per-launch token.

### 5.4 Dependency Provenance & Supply Chain
- Inspect direct and transitive dependency additions: prefer standard-library solutions for simple tasks; require lockfiles with integrity hashes where package managers are used.
- Check new packages for license compatibility (e.g., with Apache-2.0 or MIT), maintenance status, exact package spelling (preventing typosquatting), and absence of unexpected install-time network/shell hooks.

### 5.5 Unsafe Model Outputs & Prompt Injection Defense
- Follow [AI_REVIEW_METHODOLOGY.md](./AI_REVIEW_METHODOLOGY.md) (`AI-1` and `AI-2`): treat all model outputs and retrieved external content as untrusted data.
- Verify structured parsing and context-appropriate escaping before rendering outputs in HTML/Markdown previews, passing arguments to tools, or writing files.

### 5.6 Tool Permissions & Human Confirmation Boundaries
- Confirm tools are deny-by-default and scoped to the minimum tool pack needed for the feature.
- Verify high-impact actions (file mutation/deletion, shell execution, outbound messages, network fetches, configuration changes) require explicit human confirmation bound to the exact target and parameters, failing closed on denial, timeout, or UI disconnect.

### 5.7 Local Data Retention & Delete / "Forget" Verification
- Trace every storage write path for user content and prompts.
- Execute a synthetic create -> index/summarize -> delete/"forget" cycle and inspect actual on-disk files (SQLite tables, `-wal` files, FTS/vector indexes, cache folders, logs) to confirm whether deleted synthetic strings remain recoverable.

### 5.8 Offline & Network Egress Claims Verification
- Compare documentation/UI privacy claims ("offline-only", "no telemetry", "local inference") against actual code imports, HTTP clients, SDK defaults, and runtime socket behavior.
- Never mark an offline claim `PASS` without inspecting network/socket evidence under an offline or loopback-restricted test run; otherwise mark `NOT VERIFIED` (`Builder Claim`) and hold the claim or release.

### 5.9 AI Evaluation Integrity & Critical-Flag Gate (`SEC-AI`)
- Confirm synthetic review test fixtures are separated from builder prompt-tuning examples, carry clear synthetic provenance, report honest uncertainty on small sample sizes, and enforce zero-tolerance critical flags (see [AI_REVIEW_METHODOLOGY.md](./AI_REVIEW_METHODOLOGY.md)).

### 5.10 Update, Signature & Distribution Integrity
- If the application includes an updater, model downloader, or plugin loader, verify HTTPS transport, pinned digest or cryptographic signature verification **before** unpacking/executing, and refusal (`SEC-REFUSE`) on tampered or unsigned manifests.

### 5.11 Rollback & Containment Readiness (`RB-01`)
- Confirm a documented, **tested** rollback path exists to restore the previous known-good commit or signed artifact without corrupting user data/schema or deleting historical Git tags.
- For autonomous or tool-calling workflows, verify an immediate operator stop/disable control cleanly halts active work.
- Any `FAIL`, `NOT RUN`, or `NOT VERIFIED` status on `RB-01` keeps the release recommendation on `HOLD`.

### 5.12 Private Custody vs. Sanitized Public Reporting
- Keep the working review templates (`01`–`05`), raw logs, and open finding details in private custody.
- If a public security summary is later desired, draft a separate, owner-approved sanitized summary after remediation is verified—containing zero private paths, credentials, internal identifiers, or step-by-step exploit recipes.

---

## 6. Official Standards Reference Map (Proportionate Guidance Only)

Use these official primary sources when deeper control definitions are helpful:

| Standard / Publication | Official Identifier & Source | Relevant Playbook Areas |
| :--- | :--- | :--- |
| **NIST AI Risk Management Framework (AI RMF 1.0)** | `NIST AI 100-1` (Jan 2023) — https://doi.org/10.6028/NIST.AI.100-1 | Governance roles, epistemic trustworthiness, risk mapping, human oversight, honest limitations. |
| **NIST AI RMF: Generative AI Profile** | `NIST AI 600-1` (Jul 2024) — https://doi.org/10.6028/NIST.AI.600-1 | Prompt injection risks, confabulation/unsafe outputs, data privacy/retention, provenance, evaluation integrity. |
| **NIST Secure Software Development Framework (SSDF) v1.1** | `NIST SP 800-218` (Feb 2022) — https://doi.org/10.6028/NIST.SP.800-218 | Dependency provenance, code review discipline, artifact integrity, vulnerability triage and remediation verification. |
| **NIST SSDF Community Profile for Generative AI** | `NIST SP 800-218A` (Jul 2024) — https://doi.org/10.6028/NIST.SP.800-218A | Model/dataset provenance, guardrail verification, refusal testing, post-deployment rollback and monitoring. |
| **NIST Adversarial Machine Learning Taxonomy** | `NIST AI 100-2e2025` (2025) — https://doi.org/10.6028/NIST.AI.100-2e2025 | Direct and indirect prompt injection terminology, retrieval poisoning boundaries, realistic mitigation limits. |
| **NIST Cybersecurity Framework (CSF) 2.0** | `NIST CSWP 29` (Feb 2024) — https://doi.org/10.6028/NIST.CSWP.29 | Govern, Identify, Protect, Detect, Respond, and Recover structure for small teams. |
| **NIST Zero Trust Architecture** | `NIST SP 800-207` (Aug 2020) — https://doi.org/10.6028/NIST.SP.800-207 | Explicit per-request authorization, loopback/service-to-service verification, least privilege. |
| **OWASP Top 10 for Large Language Model Applications (2025)** | OWASP GenAI Security Project — https://genai.owasp.org/llm-top-10/ | `LLM01:2025` Prompt Injection, `LLM02:2025` Sensitive Information Disclosure, `LLM03:2025` Supply Chain, `LLM05:2025` Improper Output Handling, `LLM06:2025` Excessive Agency, `LLM07:2025` System Prompt Leakage, `LLM08:2025` Vector and Embedding Weaknesses, `LLM10:2025` Unbounded Consumption. |
| **OWASP Application Security Verification Standard (ASVS) 5.0.0** | OWASP Foundation (May 2025, `v5.0.0`) — https://owasp.org/www-project-application-security-verification-standard/ | Encoding/sanitization & SSRF allowlisting (`V1.3.6`), authentication (`V6`), session management (`V7`), access control (`V8`), cryptography (`V11`), secure communication (`V12`), and configuration (`V13`; formerly `V14` in v4.0.3, separate from SSRF). |
| **OWASP Top 10 Web Application Security Risks** | OWASP Foundation — https://owasp.org/www-project-top-10/ | Broken access control, cryptographic/secret failures, injection, insecure design, misconfiguration, SSRF. |

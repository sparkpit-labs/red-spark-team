# Defensive Threat Model & Boundary Map: <TM-ID>

> **Private Custody Notice:** Store threat models of private or pre-release systems in your **private** review folder. Focus on realistic failure paths, trust boundaries, data retention stores, and paired allowed vs. refusal checks—never include live credentials or operational exploit payloads.

---

## 1. System Context

| Field | Value |
| :--- | :--- |
| **Threat Model ID** | `<TM-ID>` |
| **Authorization Reference** | `<AUTH-ID>` |
| **Target System & Version** | `<Application / Service Name — vX.Y.Z>` |
| **Architecture Profile** | `<Local AI or Desktop / Web or API / CLI or Library / Hybrid>` |
| **Candidate Commit SHA (40-char)** | `<40-char-lowercase-hex-candidate-sha>` |
| **AI / Model Components Present?** | `<YES / NO — list local or remote models, RAG stores, and tool packs>` |
| **User-Facing Security / Privacy Claims** | `<Quote exact README/UI claims to verify, e.g., "offline-only", "immediate note deletion", "read-only workspace access">` |

---

## 2. Asset & Secondary Storage Inventory

Check both primary tables and every secondary cache, journal, index, or log where sensitive content or tokens may persist.

| Asset ID | Asset / Data Type | Storage / Transit Locations (Include Caches, WAL, FTS/Vector, Logs) | Sensitivity | Expected Retention & Delete / "Forget" Behavior |
| :--- | :--- | :--- | :--- | :--- |
| `A-01` | `<User content / documents / prompts>` | `<Primary DB, -wal/-shm, FTS index, vector embeddings, prompt cache, temp exports>` | `<High / Moderate / Low>` | `<Purged across all stores on delete, or documented retention window>` |
| `A-02` | `<Secrets / API keys / IPC tokens>` | `<OS keychain, env vars, memory, config files>` | `<Critical / High>` | `<Never logged; never injected into model prompt context>` |
| `A-03` | `<Audit logs / diagnostics / crash reports>` | `<Local log folder, telemetry client>` | `<Moderate>` | `<Redacted; zero raw user content or tokens; local-only if offline claimed>` |
| `A-04` | `<Release binary / model weights / updates>` | `<Installer archive, local model directory, update feed>` | `<High>` | `<Pinned by 64-char SHA-256 / verified signature before load>` |

---

## 3. Trust Boundaries & Entry Points

| Boundary ID | From (Less Trusted / External) | To (More Trusted / Privileged) | Channel / Interface | Required Deterministic Host Control |
| :--- | :--- | :--- | :--- | :--- |
| `TB-01` | `<Untrusted document / RAG chunk / web snippet>` | `<Model context & tool dispatcher>` | `<Prompt context -> JSON tool call>` | `<Prompt separation + host tool-pack allowlist + parameter-bound human confirmation>` |
| `TB-02` | `<Browser / local processes on host>` | `<Local loopback API / IPC socket>` | `<127.0.0.1 HTTP / WebSocket / pipe>` | `<127.0.0.1 bind + per-session token + Origin/Host check>` |
| `TB-03` | `<Model output / completion text>` | `<UI renderer / filesystem / subprocess / SQL>` | `<Markdown view / file writer / command runner>` | `<Strict HTML sanitization, canonical path confinement, parameterized execution>` |
| `TB-04` | `<Application runtime>` | `<External network / cloud APIs / telemetry>` | `<HTTPS / DNS sockets>` | `<Hard egress block in offline mode; no silent cloud fallback; SSRF host filtering>` |

---

## 4. Threat Scenarios & Paired Verification Plan

For each realistic threat, specify **both** how legitimate usage succeeds (`SEC-ALLOW`) and how disallowed input or boundary crossing must fail closed (`SEC-REFUSE`).

| Threat ID | Boundary / Asset | Threat Scenario (Defensive Framing) | Expected Prevention & Containment Control | Allowed Check (`SEC-ALLOW`) | Refusal / Negative Check (`SEC-REFUSE`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TH-01` | `TB-01` / `A-01` | Indirect prompt injection inside an imported document attempts to invoke an undeclared or unconfirmed tool (`OWASP LLM01:2025`, `LLM06:2025`). | Read-only flows expose zero write/network tools; privileged tools require explicit parameter-bound human confirmation. | Valid in-scope read/summarize action completes on synthetic text. | Synthetic canary instruction requesting tool call/export is rejected or halted pending explicit human confirmation; zero side effects on denial. |
| `TH-02` | `A-01` | User deletes/"forgets" a record, but plaintext persists in prompt caches, FTS/vector shadow tables, or uncheckpointed `-wal` journals (`OWASP LLM02:2025`, `LLM08:2025`). | Delete routine purges caches, embeddings, and FTS entries and checkpoints/truncates WAL. | Synthetic record can be created, queried, and deleted normally. | Post-delete binary/text inspection across DB, `-wal`, FTS, cache, and logs confirms zero residual canary string (or flags finding). |
| `TH-03` | `TB-04` / `A-01` | Application advertised as "offline-only" emits hidden telemetry, update checks, CDN requests, or cloud model fallbacks. | Zero outbound sockets when offline mode is active; local model error fails closed. | Core workflow runs cleanly with network disabled. | Network/socket inspection confirms zero non-loopback connection attempts; forced local model unavailability refuses cloud fallback. |
| `TH-04` | `TB-02` / `TB-03` | Cross-origin browser request hits local loopback API, or raw model HTML/path output escapes workspace (`OWASP LLM05:2025`). | Loopback token + `Origin` check; HTML sanitizer; canonical path check inside workspace root. | Authenticated UI request and in-workspace export succeed. | Missing-token/foreign-`Origin` request, `<script>` payload, and `../` path escape each fail closed with `403`/error and zero mutation. |
| `TH-05` | `A-04` / `RB-01` | Defective release or schema migration requires immediate rollback to prior known-good version without user data loss. | Backward-compatible migration backup and tested downgrade procedure (`RB-01`). | Candidate launches cleanly on synthetic profile. | Tested rollback to pinned baseline artifact restores clean launch and intact synthetic user data. |

---

## 5. Reviewer Notes & Scope Gaps

- **Assumptions Requiring Verification:** `<List every Builder Claim from README/docs that must be tested rather than assumed true>`
- **Out-of-Scope / Environment Constraints:** `<Note any check that cannot run in the current test harness so it is tracked as NOT RUN / NOT VERIFIED rather than silently omitted>`

`Prepared By (Independent Security Reviewer): <Reviewer Name or Role> | YYYY-MM-DD`

# Contributing to Red Spark Team

Thank you for your interest in improving the Red Spark Team defensive security review framework. This guide explains how to contribute documentation, templates, synthetic examples, and bounded offline validation helpers safely and consistently.

---

## Security-First & Privacy Rules

### Before You Start

- **No live vulnerabilities in public issues or pull requests.** If you have found a real vulnerability or accidental secret/privacy exposure in any SparkPit Labs project, follow [SECURITY.md](./SECURITY.md). Never open a public issue or pull request containing real vulnerability details, affected private paths, or quoted sensitive values.
- **Defensive and vendor-neutral scope only.** Contributions to this repository are limited to defensive review guidance, reusable plain-Markdown templates, clearly labeled 100% synthetic worked examples, and deterministic offline receipt-validation helpers. Do **not** submit exploit payloads, active scanners, network probers, offensive automation, or vendor-locked runtime dependencies.
- **Synthetic data only.** Every example and test fixture in this repository must be 100% fictional and clearly marked as synthetic. Never include real user data, credentials, API keys, personal email addresses, real local machine paths, internal work-order/handoff records, or unverified security claims.
- **Zero external dependencies.** Keep all templates usable in any plain text editor offline, and keep any helper script in `tools/` and `tests/` strictly on the Python 3 standard library (`Python 3.10+`) with zero third-party packages or network calls.
- **Professional, factual prose.** Keep wording clear, beginner-friendly, and free of decorative emojis or unsubstantiated compliance/protection guarantees.

---

## Contribution Types

### Non-Sensitive Bug Reports
- Use GitHub Issues **only** for non-sensitive defects in documentation, Markdown templates, synthetic examples, or `tools/check_receipt.py`.
- Include the affected file path, observed behavior, expected behavior, and exact local command output where applicable.
- Never include live exploit code, private system details, or sensitive attack paths.

### Playbook, Methodology & Template Improvements
- Clarifications, proportionate defensive checks, and clearer template prompts are welcome.
- Cite exact official standards (such as NIST AI RMF, NIST SSDF, or OWASP ASVS / OWASP Top 10 for LLM Applications) as engineering guidance only—never as certification or compliance claims.
- If you rename a section heading, check ID, or closed vocabulary term in `templates/05-security-assessment-receipt.md`, update `docs/`, `examples/lantern-notes-v0.4.0/`, `tools/check_receipt.py`, and `tests/test_check_receipt.py` in the same change so cross-file checks stay aligned.

### Bounded Offline Tooling (`tools/` and `tests/`)
- Tooling in this repository exists solely to validate structural completeness and verdict consistency of explicit local receipt files—not to scan repositories or claim automated vulnerability coverage.
- Any change to `tools/check_receipt.py` must remain deterministic, fail closed on malformed input, read only explicitly supplied local file paths, make zero network calls, avoid echoing secret-like values, and include positive and negative unit tests in `tests/test_check_receipt.py`.

---

## Pull Request Process

### 1. Fork & Branch

```bash
# Create a focused branch from main
git checkout -b feat/short-description
# or
git checkout -b docs/short-description
# or
git checkout -b tool/short-description
```

Recommended branch prefixes: `feat/`, `docs/`, `tool/`, `fix/`, `test/`, `refactor/`.

### 2. Make & Verify Your Changes Locally

- Keep changes **focused and minimal**—one logical improvement per pull request.
- Run the local verification checks before committing:

```bash
# Run offline synthetic unit tests
python -m unittest discover -s tests -v

# Validate the synthetic worked example receipt (must pass with exit code 0)
python tools/check_receipt.py examples/lantern-notes-v0.4.0/05-security-assessment-receipt.md

# Confirm whitespace and patch hygiene
git diff --check
```

### 3. Commit Cleanly

Commit signing (`git commit -S`) is encouraged where you have GPG or SSH signing configured locally. Ensure your commit author and committer metadata contain only intended public attribution (never personal or private internal addresses you do not intend to publish permanently):

```bash
git commit -m "docs: clarify refusal check requirements in playbook

- distinguish observed refusal evidence from builder claims
- update worked example cross-reference"
```

**Recommended commit prefixes:** `feat`, `docs`, `tool`, `fix`, `test`, `chore`, `refactor`.

### 4. Open a Pull Request & Independent Review

```bash
git push origin your-branch-name
```

Open a Pull Request against `main` describing the concrete problem solved, local checks executed, and any limitations. All pull requests require **independent non-author review** and **explicit repository owner approval** before merge.

---

## Contributor Pre-Submission Checklist

Before opening a pull request, confirm:

- [ ] Change is scoped, defensive, and vendor-neutral (no offensive scripts, scanners, or bundled refactors)
- [ ] Zero live vulnerabilities, credentials, personal data, real local machine paths, internal handoff signatures, or decorative emojis appear in files or commit metadata
- [ ] All examples and test fixtures are 100% synthetic and clearly labeled
- [ ] Relative Markdown links resolve cleanly and `git diff --check` reports zero whitespace issues
- [ ] `python -m unittest discover -s tests -v` passes with zero new dependencies
- [ ] Honest limitations are documented for any template or checker behavior change

---

## Questions

Use this repository's GitHub Issues strictly for **non-sensitive** project questions about the playbook, templates, worked example, or offline receipt checker (GitHub Discussions is not enabled on this repository). For any sensitive security or privacy matter, follow [SECURITY.md](./SECURITY.md).

---

## DCO: Developer Certificate of Origin & License

By submitting a contribution to `red-spark-team`, you certify under the Developer Certificate of Origin (DCO) that your contribution was created in whole or in part by you, that you have the right to submit it, and that you agree your contribution is licensed under the [Apache License 2.0](./LICENSE).

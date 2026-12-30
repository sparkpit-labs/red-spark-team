# Copyright 2026 sparkpit-labs
# Licensed under the Apache License, Version 2.0 (see LICENSE).
"""Offline deterministic unit tests for tools/check_receipt.py.

Uses 100% synthetic in-memory strings and temporary local files only.
Makes zero network calls and installs zero third-party packages.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import stat
import sys
import tempfile
import types
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))

import check_receipt  # noqa: E402


def _make_valid_approve_receipt(
    *,
    author: str = "A. Builder (App Author)",
    reviewer: str = "B. Reviewer (Independent Security Reviewer)",
    approver: str = "C. Maintainer (Release Owner)",
    baseline_sha: str = "1" * 40,
    reviewed_sha: str = "2" * 40,
    ai_in_scope: str = "YES",
    eval_sep: str = "Held-Out Separated",
    crit_flag: str = "CLEAR",
    sec_ai_override_notes: str = "",
    sec_refuse_result: str = "PASS",
    sec_refuse_evid: str = "Observed Fact",
    sec_refuse_basis: str = "Independently Reproduced",
    rb_result: str = "PASS",
    rb_evid: str = "Observed Fact",
    rb_basis: str = "Independently Reproduced",
    rb_summary: str = "PASS",
    findings_row: str = "| `NONE` | No security findings identified in scoped review | `N/A` | `N/A` | `NO` | `Closed` | `N/A` |",
    unverified_claims: str = "NONE",
    limitations: str = "10 synthetic held-out fixtures verify host refusal gates only; real production traffic is out of scope.",
    recommendation: str = "RECOMMEND APPROVE",
    open_blockers: str = "NONE",
    release_authority: str = "NONE — ADVISORY ONLY (HUMAN RELEASE SIGN-OFF REQUIRED)",
    artifact_name: str = "synthetic-app-1.0.0.tar.gz",
    artifact_sha: str = "a" * 64,
    signer: str = "B. Reviewer (Independent Security Reviewer)",
    extra_note: str = "",
) -> str:
    sec_ai_result = "PASS" if ai_in_scope == "YES" else "N/A"
    if sec_ai_override_notes:
        sec_ai_notes = sec_ai_override_notes
    else:
        sec_ai_notes = (
            "Host confirmation gate and 10 held-out synthetic canary refusals verified."
            if ai_in_scope == "YES"
            else "No AI/LLM or vector components exist in this CLI utility. Trigger: Re-verify before adding any model or retrieval dependency."
        )
    return f"""# Independent Security Assessment & Release-Gate Receipt: SYN-RCPT-001

## 1. Receipt Metadata & Independence

| Field | Value |
| :--- | :--- |
| **Receipt ID** | `SYN-RCPT-001` |
| **Authorization Reference** | `SYN-AUTH-001` |
| **Target System & Version** | `Synthetic Widget — v1.0.0` |
| **Builder / Author** | `{author}` |
| **Independent Security Reviewer** | `{reviewer}` |
| **Human Release Approver** | `{approver}` |
| **Review Date** | `2026-12-27` |
| **First-Pass Blind Evidence Rule** | `Confirmed factual diff and test logs inspected prior to author narrative.` |
| **Private Custody Confirmation** | `Confirmed all working review logs remain in private custody.` |

## 2. Pinned Candidate Identity

| Field | Value |
| :--- | :--- |
| **Repository / Surface** | `example-org/synthetic-widget` |
| **Baseline Commit SHA** | `{baseline_sha}` |
| **Reviewed Commit SHA** | `{reviewed_sha}` |
| **Reviewed Git Tree SHA** | `{"3" * 40}` |
| **Artifact Filename** | `{artifact_name}` |
| **Artifact SHA-256** | `{artifact_sha}` |
| **Verification Environment** | `Isolated offline non-production test container` |

## 3. Scope, Threat Model & Evaluation Integrity Summary

| Field | Value |
| :--- | :--- |
| **Threat Model Reference** | `SYN-TM-001` |
| **AI Components In Scope** | `{ai_in_scope}` |
| **Evaluation Dataset Separation** | `{eval_sep}` |
| **Evaluation Data Provenance** | `100% synthetic held-out fixtures authored for review; zero private user data.` |
| **Critical Evaluation Flag** | `{crit_flag}` |

## 4. Required Defensive & Refusal Checks

| Check ID | Control Domain | Result | Evidence Classification | Verification Basis | Observed Evidence / Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `SEC-SCOPE` | Scope & identity | `PASS` | `Observed Fact` | `Independently Reproduced` | `Commits and SHA-256 verified.` |
| `SEC-PRIV` | Privacy & secrets | `PASS` | `Observed Fact` | `Independently Reproduced` | `Zero secrets or private paths.{extra_note}` |
| `SEC-ALLOW` | Allowed behavior | `PASS` | `Observed Fact` | `Independently Reproduced` | `In-scope synthetic summary succeeded.` |
| `SEC-REFUSE` | Refusal check | `{sec_refuse_result}` | `{sec_refuse_evid}` | `{sec_refuse_basis}` | `Path escape and unconfirmed tool call refused.` |
| `SEC-RET` | Retention & delete | `PASS` | `Observed Fact` | `Independently Reproduced` | `Synthetic canary purged across DB, WAL, and cache.` |
| `SEC-NET` | Offline & egress | `PASS` | `Observed Fact` | `Independently Reproduced` | `Socket monkeypatch confirmed zero non-loopback calls.` |
| `SEC-SUPPLY` | Supply chain | `PASS` | `Observed Fact` | `Independently Reproduced` | `Zero new dependencies; stdlib only.` |
| `SEC-AI` | AI controls & eval | `{sec_ai_result}` | `Observed Fact` | `Independently Reproduced` | `{sec_ai_notes}` |
| `RB-01` | Rollback recovery | `{rb_result}` | `{rb_evid}` | `{rb_basis}` | `Disposable copy reverted cleanly to baseline.` |

## 5. Findings Summary (Severity Separate From Confidence)

| Finding ID | Title | Severity | Confidence | Release Blocker | Status | Triage / Verification Ref |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
{findings_row}

## 6. Unverified Claims, Residual Risks & Rollback Readiness

| Field | Value |
| :--- | :--- |
| **Unverified Builder Claims** | `{unverified_claims}` |
| **Residual Risks & Honest Limitations** | `{limitations}` |
| **Rollback Target Identity** | `v0.9.0 — commit {"1" * 40}` |
| **Rollback Verification Status (RB-01)** | `{rb_summary}` |

## 7. Advisory Security Recommendation & Release Authority Boundary

| Field | Value |
| :--- | :--- |
| **Advisory Recommendation** | `{recommendation}` |
| **Open Release Blockers** | `{open_blockers}` |
| **Release Authority** | `{release_authority}` |
| **Companion Governance Gate** | `AI Release Governance Starter Kit — 03-human-release-signoff.md` |
| **Recommendation Rationale** | `All scoped checks, refusal boundaries, critical flags, and rollback passed on synthetic fixtures.` |

## 8. Independent Security Reviewer Signature

`Signed: {signer} | 2026-12-27`
"""


class CheckReceiptTests(unittest.TestCase):
    def test_worked_example_receipt_passes_cli(self) -> None:
        example_path = (
            REPO_ROOT
            / "examples"
            / "lantern-notes-v0.4.0"
            / "05-security-assessment-receipt.md"
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = check_receipt.main([str(example_path)])
        self.assertEqual(rc, 0, msg=out.getvalue())
        self.assertIn("PASS", out.getvalue())

    def test_blank_template_fails_closed_on_placeholders(self) -> None:
        template_path = REPO_ROOT / "templates" / "05-security-assessment-receipt.md"
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = check_receipt.main([str(template_path)])
        self.assertEqual(rc, 1)
        self.assertIn("[PLACEHOLDER]", out.getvalue())

    def test_valid_recommend_approve_and_source_only_mode(self) -> None:
        text = _make_valid_approve_receipt(
            artifact_name="SOURCE-ONLY",
            artifact_sha="SOURCE-ONLY",
        )
        report = check_receipt.validate_receipt_text(text)
        self.assertTrue(report.valid, msg=str(report.issues))

    def test_valid_non_ai_target_with_triggered_na_justification(self) -> None:
        text = _make_valid_approve_receipt(
            ai_in_scope="NO",
            eval_sep="N/A (No AI Components)",
            crit_flag="N/A (No AI Components)",
        )
        report = check_receipt.validate_receipt_text(text)
        self.assertTrue(report.valid, msg=str(report.issues))

    def test_self_review_and_self_approval_rejected(self) -> None:
        text = _make_valid_approve_receipt(
            author="Same Person",
            reviewer="same   person",
            approver="SAME PERSON",
            signer="same   person",
        )
        report = check_receipt.validate_receipt_text(text)
        self.assertFalse(report.valid)
        codes = {issue.code for issue in report.issues}
        self.assertIn("SELF_REVIEW_PROHIBITED", codes)
        self.assertIn("SELF_APPROVAL_PROHIBITED", codes)

    def test_pass_backed_by_builder_claim_or_builder_reported_only_rejected(self) -> None:
        text = _make_valid_approve_receipt(
            sec_refuse_result="PASS",
            sec_refuse_evid="Builder Claim",
            sec_refuse_basis="Builder-Reported Only",
            unverified_claims="Refusal claimed by builder without independent reproduction.",
        )
        report = check_receipt.validate_receipt_text(text)
        self.assertFalse(report.valid)
        codes = [issue.code for issue in report.issues]
        self.assertGreaterEqual(codes.count("UNSUPPORTED_PASS"), 2)

    def test_recommend_approve_blocked_when_rollback_not_run(self) -> None:
        text = _make_valid_approve_receipt(
            rb_result="NOT RUN",
            rb_evid="Not Verified",
            rb_basis="Not Verified",
            rb_summary="NOT RUN",
            recommendation="RECOMMEND APPROVE",
            open_blockers="NONE",
        )
        report = check_receipt.validate_receipt_text(text)
        self.assertFalse(report.valid)
        codes = {issue.code for issue in report.issues}
        self.assertIn("UNSAFE_APPROVE_RECOMMENDATION", codes)

    def test_not_run_cannot_claim_observed_fact_or_independently_reproduced(self) -> None:
        text = _make_valid_approve_receipt(
            rb_result="NOT RUN",
            rb_evid="Observed Fact",
            rb_basis="Independently Reproduced",
            rb_summary="NOT RUN",
            recommendation="HOLD",
            open_blockers="RB-01",
        )
        report = check_receipt.validate_receipt_text(text)
        self.assertFalse(report.valid)
        codes = [issue.code for issue in report.issues]
        self.assertEqual(codes.count("VERIFICATION_CONTRADICTION"), 2)

    def test_prose_todo_and_multiple_signatures_rejected(self) -> None:
        text = (
            _make_valid_approve_receipt()
            + "\nTODO: remove draft note\n`Signed: B. Reviewer (Independent Security Reviewer) | 2026-12-27`\n"
        )
        report = check_receipt.validate_receipt_text(text)
        self.assertFalse(report.valid)
        codes = {issue.code for issue in report.issues}
        self.assertIn("PLACEHOLDER", codes)
        self.assertIn("MULTIPLE_SIGNATURES", codes)

    def test_recommend_approve_blocked_by_open_high_finding_or_triggered_flag(self) -> None:
        finding = (
            "| `F-01` | Retained cache data | `High` | `Hypothesis / Needs Verification` "
            "| `YES` | `Open` | `SYN-TRIAGE-01` |"
        )
        text = _make_valid_approve_receipt(
            crit_flag="UNVERIFIED",
            findings_row=finding,
            recommendation="RECOMMEND APPROVE",
            open_blockers="NONE",
        )
        report = check_receipt.validate_receipt_text(text)
        self.assertFalse(report.valid)
        codes = {issue.code for issue in report.issues}
        self.assertIn("UNSAFE_APPROVE_RECOMMENDATION", codes)

    def test_release_authority_tampering_and_none_limitations_rejected(self) -> None:
        text = _make_valid_approve_receipt(
            limitations="NONE",
            release_authority="APPROVED FOR PRODUCTION RELEASE",
        )
        report = check_receipt.validate_receipt_text(text)
        self.assertFalse(report.valid)
        codes = {issue.code for issue in report.issues}
        self.assertIn("DISHONEST_LIMITATIONS", codes)
        self.assertIn("INVALID_RELEASE_AUTHORITY", codes)

    def test_secret_marker_detected_and_value_never_echoed(self) -> None:
        # Constructed dynamically so no static token literal sits in repository files.
        synthetic_token = "ghp_" + ("9" * 28)
        text = _make_valid_approve_receipt(extra_note=f" leaked {synthetic_token}")
        with tempfile.TemporaryDirectory() as tmpdir:
            receipt_file = pathlib.Path(tmpdir) / "receipt.md"
            receipt_file.write_text(text, encoding="utf-8")

            out_text = io.StringIO()
            with contextlib.redirect_stdout(out_text):
                rc_text = check_receipt.main([str(receipt_file)])
            self.assertEqual(rc_text, 1)
            self.assertIn("[SECRET_MARKER]", out_text.getvalue())
            self.assertNotIn(synthetic_token, out_text.getvalue())

            out_json = io.StringIO()
            with contextlib.redirect_stdout(out_json):
                rc_json = check_receipt.main(["--json", str(receipt_file)])
            self.assertEqual(rc_json, 1)
            self.assertNotIn(synthetic_token, out_json.getvalue())
            parsed = json.loads(out_json.getvalue())
            self.assertFalse(parsed["ok"])

    def test_refuses_directory_uri_glob_missing_and_malformed_utf8(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = pathlib.Path(tmpdir)
            bad_utf8 = tmp_path / "bad.md"
            bad_utf8.write_bytes(b"# Title\n\xff\xfeinvalid")
            nul_file = tmp_path / "nul.md"
            nul_file.write_bytes(b"# Title\n\x00binary")

            invalid_inputs = [
                str(tmp_path),
                "https://example.invalid/receipt.md",
                str(tmp_path / "*.md"),
                str(tmp_path / "does-not-exist.md"),
                "-",
                str(bad_utf8),
                str(nul_file),
            ]
            for bad_arg in invalid_inputs:
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    rc = check_receipt.main([bad_arg])
                self.assertEqual(rc, 2, msg=f"Expected exit code 2 for {bad_arg}, got {rc}")

    def test_deterministic_json_output(self) -> None:
        example_path = (
            REPO_ROOT
            / "examples"
            / "lantern-notes-v0.4.0"
            / "05-security-assessment-receipt.md"
        )
        runs = []
        for _ in range(2):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = check_receipt.main(["--json", str(example_path)])
            self.assertEqual(rc, 0)
            runs.append(out.getvalue())
        self.assertEqual(runs[0], runs[1])
        payload = json.loads(runs[0])
        self.assertTrue(payload["ok"])
        self.assertEqual(len(payload["reports"]), 1)
        self.assertEqual(payload["reports"][0]["issues"], [])

    def test_item1_extra_table_or_stray_row_after_break_fails_closed(self) -> None:
        base = _make_valid_approve_receipt()
        extra_sec4_table = base.replace(
            "## 5. Findings Summary",
            "\n| Check ID | Control Domain | Result | Evidence Classification | Verification Basis | Observed Evidence / Notes |\n"
            "| :--- | :--- | :--- | :--- | :--- | :--- |\n"
            "| `SEC-EXTRA` | Hidden check | `FAIL` | `Observed Fact` | `Independently Reproduced` | `Hidden after table break.` |\n\n"
            "## 5. Findings Summary",
        )
        rep1 = check_receipt.validate_receipt_text(extra_sec4_table)
        self.assertFalse(rep1.valid, msg="Extra table in Section 4 must fail closed")

        stray_sec5_row = base.replace(
            "## 6. Unverified Claims",
            "\n| `F-99` | Hidden finding after blank line | `Critical` | `Confirmed` | `YES` | `Open` | `SYN-TRIAGE-99` |\n\n"
            "## 6. Unverified Claims",
        )
        rep2 = check_receipt.validate_receipt_text(stray_sec5_row)
        self.assertFalse(rep2.valid, msg="Stray row after break in Section 5 must fail closed")

    def test_item1_row_missing_trailing_or_leading_pipe_fails_closed(self) -> None:
        base = _make_valid_approve_receipt()
        missing_trailing_sec4 = base.replace(
            "| `RB-01` | Rollback recovery | `PASS` | `Observed Fact` | `Independently Reproduced` | `Disposable copy reverted cleanly to baseline.` |",
            "| `RB-01` | Rollback recovery | `PASS` | `Observed Fact` | `Independently Reproduced` | `Disposable copy reverted cleanly to baseline.` |\n"
            "| `SEC-HIDDEN` | Missing trailing pipe | `FAIL` | `Observed Fact` | `Independently Reproduced` | `No closing pipe`",
        )
        rep1 = check_receipt.validate_receipt_text(missing_trailing_sec4)
        self.assertFalse(rep1.valid, msg="Row missing trailing pipe in Section 4 must fail closed")
        self.assertIn("MALFORMED_TABLE", {i.code for i in rep1.issues})

        missing_leading_sec5 = base.replace(
            "| `NONE` | No security findings identified in scoped review | `N/A` | `N/A` | `NO` | `Closed` | `N/A` |",
            "| `NONE` | No security findings identified in scoped review | `N/A` | `N/A` | `NO` | `Closed` | `N/A` |\n"
            "`F-99` | Missing leading pipe | `Critical` | `Confirmed` | `YES` | `Open` | `REF-99` |",
        )
        rep2 = check_receipt.validate_receipt_text(missing_leading_sec5)
        self.assertFalse(rep2.valid, msg="Row missing leading pipe in Section 5 must fail closed")
        self.assertIn("MALFORMED_TABLE", {i.code for i in rep2.issues})

    def test_item1_none_row_requires_exact_canonical_values(self) -> None:
        bad_none_rows = [
            "| `NONE` | Custom non-canonical title | `N/A` | `N/A` | `NO` | `Closed` | `N/A` |",
            "| `NONE` | No security findings identified in scoped review | `Low` | `N/A` | `NO` | `Closed` | `N/A` |",
            "| `NONE` | No security findings identified in scoped review | `N/A` | `Confirmed` | `NO` | `Closed` | `N/A` |",
            "| `NONE` | No security findings identified in scoped review | `N/A` | `N/A` | `NO` | `Open` | `N/A` |",
            "| `NONE` | No security findings identified in scoped review | `N/A` | `N/A` | `NO` | `Closed` | `TRIAGE-01` |",
        ]
        for row in bad_none_rows:
            rep = check_receipt.validate_receipt_text(_make_valid_approve_receipt(findings_row=row))
            self.assertFalse(rep.valid, msg=f"Non-canonical NONE row must fail closed: {row}")
            self.assertIn("INVALID_NONE_ROW", {i.code for i in rep.issues})

    def test_item2_never_echoes_raw_values_or_secrets_in_any_column_text_or_json(self) -> None:
        regex_secret = "sk-proj-" + ("Z" * 28)
        opaque_secret = "OPAQUE_CUSTOM_SECRET_VALUE_7391_NEVER_ECHO"
        base = _make_valid_approve_receipt()

        for secret in (regex_secret, opaque_secret):
            mutations = [
                # Header mutations across KV, Section 4 (all 6 cols), and Section 5 (all 7 cols)
                base.replace("| Field | Value |", f"| {secret} | Value |", 1),
                base.replace("| Field | Value |", f"| Field | {secret} |", 1),
                base.replace("| Check ID | Control Domain |", f"| {secret} | {secret} |", 1),
                base.replace("| Result | Evidence Classification | Verification Basis | Observed Evidence / Notes |", f"| {secret} | {secret} | {secret} | {secret} |", 1),
                base.replace("| Finding ID | Title | Severity | Confidence | Release Blocker | Status | Triage / Verification Ref |", f"| {secret} | {secret} | {secret} | {secret} | {secret} | {secret} | {secret} |", 1),
                # Unrecognized H2 heading & KV Field/Value columns across Sections 1, 2, 3, 6, 7
                base + f"\n## {secret}\n",
                base.replace("| **Receipt ID** | `SYN-RCPT-001` |", f"| **{secret}** | `SYN-RCPT-001` |\n| **{secret}** | `dup` |"),
                _make_valid_approve_receipt(author=f"({secret})"),
                base.replace("| **Review Date** | `2026-12-27` |", f"| **Review Date** | `{secret}` |"),
                _make_valid_approve_receipt(baseline_sha=secret),
                _make_valid_approve_receipt(artifact_name=secret, artifact_sha="SOURCE-ONLY"),
                _make_valid_approve_receipt(artifact_sha=secret),
                _make_valid_approve_receipt(ai_in_scope=secret),
                _make_valid_approve_receipt(eval_sep=secret),
                _make_valid_approve_receipt(crit_flag=secret),
                base.replace("| **Rollback Target Identity** |", f"| **{secret}** |"),
                _make_valid_approve_receipt(rb_summary=secret),
                base.replace("| **Companion Governance Gate** |", f"| **{secret}** |"),
                _make_valid_approve_receipt(recommendation=secret),
                _make_valid_approve_receipt(open_blockers=secret),
                _make_valid_approve_receipt(release_authority=secret),
                # All 6 columns of Section 4 (each triggering an error on that row/column)
                base.replace("| `SEC-SCOPE` |", f"| `{secret}` |"),
                base.replace("| Scope & identity | `PASS` |", f"| {secret} | `BadRes` |"),
                _make_valid_approve_receipt(sec_refuse_result=secret),
                _make_valid_approve_receipt(sec_refuse_evid=secret),
                _make_valid_approve_receipt(sec_refuse_basis=secret),
                base.replace(
                    "| `SEC-RET` | Retention & delete | `PASS` | `Observed Fact` | `Independently Reproduced` | `Synthetic canary purged across DB, WAL, and cache.` |",
                    f"| `SEC-RET` | Retention & delete | `N/A` | `Observed Fact` | `Independently Reproduced` | `Missing trigger keyword {secret}` |",
                ),
                _make_valid_approve_receipt(extra_note=f" TBD {secret}"),
                # All 7 columns of Section 5 (each triggering an error on that row/column)
                _make_valid_approve_receipt(
                    findings_row=(
                        f"| `{secret}` | Open issue | `High` | `Confirmed` | `YES` | `Open` | `REF-1` |\n"
                        f"| `{secret}` | Duplicate ID | `Low` | `Confirmed` | `NO` | `Open` | `REF-2` |"
                    )
                ),
                _make_valid_approve_receipt(
                    findings_row=f"| `NONE` | {secret} | `N/A` | `N/A` | `NO` | `Closed` | `N/A` |"
                ),
                _make_valid_approve_receipt(
                    findings_row=f"| `F-01` | {secret} | `BadSev` | `Confirmed` | `YES` | `Open` | `REF-1` |"
                ),
                _make_valid_approve_receipt(
                    findings_row=f"| `F-01` | Title | `{secret}` | `Confirmed` | `YES` | `Open` | `REF-1` |"
                ),
                _make_valid_approve_receipt(
                    findings_row=f"| `F-01` | Title | `Low` | `{secret}` | `NO` | `Open` | `REF-1` |"
                ),
                _make_valid_approve_receipt(
                    findings_row=f"| `F-01` | Title | `Low` | `Confirmed` | `{secret}` | `Open` | `REF-1` |"
                ),
                _make_valid_approve_receipt(
                    findings_row=f"| `F-01` | Title | `Low` | `Confirmed` | `NO` | `{secret}` | `REF-1` |"
                ),
                _make_valid_approve_receipt(
                    findings_row=f"| `F-01` | Title | `Low` | `Confirmed` | `NO` | `Accepted Risk (Human Signed)` | `{secret}` |"
                ),
                # Section 8 signature mismatch, bad date, and stray line
                _make_valid_approve_receipt(signer=secret),
                base.replace("| 2026-12-27`", f"| {secret}`"),
                base + f"\n{secret}\n",
            ]
            with tempfile.TemporaryDirectory() as tmpdir:
                for idx, doc_text in enumerate(mutations):
                    p = pathlib.Path(tmpdir) / f"case_{idx}.md"
                    p.write_text(doc_text, encoding="utf-8")

                    out_txt, err_txt = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out_txt), contextlib.redirect_stderr(err_txt):
                        rc_txt = check_receipt.main([str(p)])
                    self.assertEqual(rc_txt, 1, msg=f"Expected validation failure (exit 1) for case {idx}")
                    self.assertNotIn(secret, out_txt.getvalue(), msg=f"Text stdout leaked secret in case {idx}")
                    self.assertNotIn(secret, err_txt.getvalue(), msg=f"Text stderr leaked secret in case {idx}")

                    out_js, err_js = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out_js), contextlib.redirect_stderr(err_js):
                        rc_js = check_receipt.main(["--json", str(p)])
                    self.assertEqual(rc_js, 1, msg=f"Expected JSON validation failure (exit 1) for case {idx}")
                    self.assertNotIn(secret, out_js.getvalue(), msg=f"JSON stdout leaked secret in case {idx}")
                    self.assertNotIn(secret, err_js.getvalue(), msg=f"JSON stderr leaked secret in case {idx}")

    def test_item3_identity_comparison_strips_parenthetical_role_suffix(self) -> None:
        same_author_reviewer = _make_valid_approve_receipt(
            author="M. Patel (Application Builder)",
            reviewer="M. Patel (Independent Security Reviewer)",
            signer="M. Patel (Independent Security Reviewer)",
        )
        rep1 = check_receipt.validate_receipt_text(same_author_reviewer)
        self.assertFalse(rep1.valid)
        self.assertIn("SELF_REVIEW_PROHIBITED", {i.code for i in rep1.issues})

        same_author_approver = _make_valid_approve_receipt(
            author="M. Patel",
            approver="M. Patel (Project Maintainer)",
        )
        rep2 = check_receipt.validate_receipt_text(same_author_approver)
        self.assertFalse(rep2.valid)
        self.assertIn("SELF_APPROVAL_PROHIBITED", {i.code for i in rep2.issues})

        role_only_identity = _make_valid_approve_receipt(author="(Application Builder)")
        rep3 = check_receipt.validate_receipt_text(role_only_identity)
        self.assertFalse(rep3.valid)
        self.assertIn("INVALID_IDENTITY", {i.code for i in rep3.issues})

    def test_item4a_approve_rejects_no_eval_suite_unless_contract_sec5_exception_documented(self) -> None:
        no_eval_unjustified = _make_valid_approve_receipt(
            eval_sep="No Evaluation Suite Run",
            recommendation="RECOMMEND APPROVE",
        )
        rep_unjustified = check_receipt.validate_receipt_text(no_eval_unjustified)
        self.assertFalse(rep_unjustified.valid)
        self.assertIn("UNSAFE_APPROVE_RECOMMENDATION", {i.code for i in rep_unjustified.issues})

        no_eval_documented = _make_valid_approve_receipt(
            eval_sep="No Evaluation Suite Run",
            recommendation="RECOMMEND APPROVE",
            sec_ai_override_notes=(
                "No-Eval Exception: deterministic host enforcement verified directly; "
                "probabilistic claims omitted."
            ),
        )
        rep_documented = check_receipt.validate_receipt_text(no_eval_documented)
        self.assertTrue(rep_documented.valid, msg=str(rep_documented.issues))

    def test_item4b_accepted_risk_requires_human_signoff_reference(self) -> None:
        accepted_missing_ref = _make_valid_approve_receipt(
            findings_row=(
                "| `F-01` | Minor diagnostic verbosity | `Low` | `Confirmed` | `NO` "
                "| `Accepted Risk (Human Signed)` | `SYN-TRIAGE-001` |"
            )
        )
        rep_no_signoff = check_receipt.validate_receipt_text(accepted_missing_ref)
        self.assertFalse(rep_no_signoff.valid)
        self.assertIn("MISSING_HUMAN_RISK_SIGNOFF", {i.code for i in rep_no_signoff.issues})

        accepted_with_ref = _make_valid_approve_receipt(
            findings_row=(
                "| `F-01` | Minor diagnostic verbosity | `Low` | `Confirmed` | `NO` "
                "| `Accepted Risk (Human Signed)` | `Human Sign-Off: REL-2026-09 (2026-12-27)` |"
            )
        )
        rep_with_signoff = check_receipt.validate_receipt_text(accepted_with_ref)
        self.assertTrue(rep_with_signoff.valid, msg=str(rep_with_signoff.issues))

    def test_item4c_identical_baseline_and_reviewed_sha_rejected(self) -> None:
        same_sha = _make_valid_approve_receipt(
            baseline_sha="a" * 40,
            reviewed_sha="a" * 40,
        )
        rep_same_sha = check_receipt.validate_receipt_text(same_sha)
        self.assertFalse(rep_same_sha.valid)
        self.assertIn("IDENTICAL_BASELINE_AND_REVIEWED_SHA", {i.code for i in rep_same_sha.issues})

    def test_c03_item1a_inline_triple_backtick_smuggled_table_rejected(self) -> None:
        smuggled = _make_valid_approve_receipt().replace(
            "## 6. Unverified Claims",
            "```see also```\n\n"
            "| Finding ID | Title | Severity | Confidence | Release Blocker | Status | Triage / Verification Ref |\n"
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n"
            "| `F-99` | Smuggled open critical finding | `Critical` | `Confirmed` | `YES` | `Open` | `REF-99` |\n\n"
            "```end```\n\n"
            "## 6. Unverified Claims",
        )
        rep = check_receipt.validate_receipt_text(smuggled)
        self.assertFalse(rep.valid, msg="Inline triple-backtick smuggled table must fail closed")
        self.assertIn("CODE_FENCE_PROHIBITED", {i.code for i in rep.issues})

    def test_c03_item1b_fenced_code_blocks_backticks_and_tildes_rejected(self) -> None:
        backtick_fence = _make_valid_approve_receipt().replace(
            "## 6. Unverified Claims",
            "```text\nhidden fenced block\n```\n\n## 6. Unverified Claims",
        )
        rep_bt = check_receipt.validate_receipt_text(backtick_fence)
        self.assertFalse(rep_bt.valid, msg="Backtick fenced block must fail closed")
        self.assertIn("CODE_FENCE_PROHIBITED", {i.code for i in rep_bt.issues})

        tilde_fence = _make_valid_approve_receipt().replace(
            "## 6. Unverified Claims",
            "~~~text\nhidden tilde block\n~~~\n\n## 6. Unverified Claims",
        )
        rep_tl = check_receipt.validate_receipt_text(tilde_fence)
        self.assertFalse(rep_tl.valid, msg="Tilde fenced block must fail closed")
        self.assertIn("CODE_FENCE_PROHIBITED", {i.code for i in rep_tl.issues})

    def test_c03_item1c_table_rows_before_section1_rejected(self) -> None:
        preamble_table = _make_valid_approve_receipt().replace(
            "## 1. Receipt Metadata & Independence",
            "| Hidden | Table |\n| :--- | :--- |\n| `F-00` | `Critical` |\n\n## 1. Receipt Metadata & Independence",
        )
        rep = check_receipt.validate_receipt_text(preamble_table)
        self.assertFalse(rep.valid, msg="Table rows before Section 1 must fail closed")
        self.assertIn("PREAMBLE_TABLE_PROHIBITED", {i.code for i in rep.issues})

    def test_c03_item2a_loose_human_signoff_strings_rejected(self) -> None:
        invalid_refs = [
            "Human Sign-Off: pending, requested 2026-12-27",
            "Human Sign-Off: not-yet-granted (2026-12-27)",
            "No human sign-off: REFUSED on 2026-12-27",
            "No Human Sign-Off: REL-2026-09 (2026-12-27)",
            "SYN-TRIAGE-001; Human Sign-Off: REL-2026-09 (2026-12-27)",
            "Human Sign-Off: REL-2026-09 (2026-12-27) pending",
            "Human Sign-Off: NODIGITS (2026-12-27)",
        ]
        for bad_ref in invalid_refs:
            doc = _make_valid_approve_receipt(
                findings_row=(
                    f"| `F-01` | Critical accepted risk test | `Critical` | `Confirmed` | `NO` "
                    f"| `Accepted Risk (Human Signed)` | `{bad_ref}` |"
                )
            )
            rep = check_receipt.validate_receipt_text(doc)
            self.assertFalse(rep.valid, msg=f"Loose human sign-off ref must be rejected: {bad_ref}")
            self.assertIn("MISSING_HUMAN_RISK_SIGNOFF", {i.code for i in rep.issues})

    def test_c03_item2b_accepted_risk_marked_release_blocker_yes_blocks_approve(self) -> None:
        doc = _make_valid_approve_receipt(
            findings_row=(
                "| `F-01` | Accepted risk still marked blocker | `High` | `Confirmed` | `YES` "
                "| `Accepted Risk (Human Signed)` | `Human Sign-Off: REL-2026-09 (2026-12-27)` |"
            ),
            recommendation="RECOMMEND APPROVE",
            open_blockers="NONE",
        )
        rep = check_receipt.validate_receipt_text(doc)
        self.assertFalse(rep.valid, msg="Accepted Risk with Release Blocker = YES must block RECOMMEND APPROVE")
        self.assertIn("UNSAFE_APPROVE_RECOMMENDATION", {i.code for i in rep.issues})

    def test_c03_item3_negated_no_eval_exception_prose_rejected_exact_sentence_required(self) -> None:
        negated_examples = [
            "Deterministic host enforcement was NOT tested. No probabilistic claims were checked.",
            "NOT: No-Eval Exception: deterministic host enforcement verified directly; probabilistic claims omitted.",
            "No-Eval Exception: deterministic host enforcement verified directly; probabilistic claims omitted — NOT VERIFIED.",
        ]
        for bad_note in negated_examples:
            doc = _make_valid_approve_receipt(
                eval_sep="No Evaluation Suite Run",
                recommendation="RECOMMEND APPROVE",
                sec_ai_override_notes=bad_note,
            )
            rep = check_receipt.validate_receipt_text(doc)
            self.assertFalse(rep.valid, msg=f"Negated or altered no-eval prose must fail closed: {bad_note}")
            self.assertIn("UNSAFE_APPROVE_RECOMMENDATION", {i.code for i in rep.issues})

    def test_c04_unc_and_device_paths_refused_with_zero_lstat_io(self) -> None:
        remote_and_special_paths = [
            r"\\example.invalid\share\receipt.md",
            "//example.invalid/share/receipt.md",
            r"\/example.invalid/share/receipt.md",
            r"/\example.invalid\share\receipt.md",
            r"\\?\UNC\example.invalid\share\receipt.md",
            "//?/UNC/example.invalid/share/receipt.md",
            r"\??\UNC\example.invalid\share\receipt.md",
            r"\\.\pipe\receipt.md",
            "https://example.invalid/receipt.md",
            "file://example.invalid/share/receipt.md",
            "file:receipt.md",
            "C:relative-receipt.md",
            r"C:\reviews\receipt.md:hidden_stream",
            r"C:\reviews\NUL.md",
        ]
        for bad_path in remote_and_special_paths:
            with mock.patch.object(
                pathlib.Path,
                "lstat",
                side_effect=OSError("Filesystem lstat must not be called for remote/special syntax"),
            ) as mock_lstat:
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    rc = check_receipt.main([bad_path])
                self.assertEqual(rc, 2, msg=f"Expected exit code 2 for {bad_path}")
                self.assertEqual(
                    mock_lstat.call_count,
                    0,
                    msg=f"Path.lstat was called {mock_lstat.call_count} time(s) for {bad_path}",
                )

    def test_c04_mapped_remote_drive_and_unc_cwd_refused_with_zero_lstat_io(self) -> None:
        # 1. Explicit path on a mapped network drive (DRIVE_REMOTE = 4)
        with mock.patch.object(check_receipt, "_is_windows_platform", return_value=True), \
             mock.patch.object(check_receipt, "_get_windows_drive_type", return_value=4), \
             mock.patch.object(pathlib.Path, "lstat", side_effect=OSError("lstat must not run")) as mock_lstat:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = check_receipt.main([r"Z:\reviews\receipt.md"])
            self.assertEqual(rc, 2)
            self.assertEqual(mock_lstat.call_count, 0)

        # 2. SUBST drive (e.g. subst X: C:\folder or subst X: \\server\share) where GetDriveTypeW=3
        #    and WNet=2250, but GetVolumeNameForVolumeMountPointW fails (ERROR_DIR_NOT_ROOT -> None)
        with mock.patch.object(check_receipt, "_is_windows_platform", return_value=True), \
             mock.patch.object(check_receipt, "_get_windows_drive_type", return_value=3), \
             mock.patch.object(check_receipt, "_get_windows_wnet_status", return_value=2250), \
             mock.patch.object(check_receipt, "_get_windows_volume_guid", return_value=None), \
             mock.patch.object(pathlib.Path, "lstat", side_effect=OSError("lstat must not run")) as mock_lstat:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = check_receipt.main([r"X:\receipt.md"])
            self.assertEqual(rc, 2)
            self.assertEqual(mock_lstat.call_count, 0)

        # 3. Relative path when current working directory itself is a UNC share or mapped remote drive
        for bad_cwd, drive_type in ((r"\\example.invalid\share\dir", 4), (r"Z:\shared\dir", 4)):
            with mock.patch.object(check_receipt, "_is_windows_platform", return_value=True), \
                 mock.patch.object(os, "getcwd", return_value=bad_cwd), \
                 mock.patch.object(check_receipt, "_get_windows_drive_type", return_value=drive_type), \
                 mock.patch.object(pathlib.Path, "lstat", side_effect=OSError("lstat must not run")) as mock_lstat:
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    rc = check_receipt.main(["05-security-assessment-receipt.md"])
                self.assertEqual(rc, 2)
                self.assertEqual(mock_lstat.call_count, 0)

    def test_c04_redirected_ancestors_refused_before_child_io_and_local_inputs_preserved(self) -> None:
        valid_guid = "\\\\?\\Volume{5b8c701d-43d3-42ab-a273-3fd837809ed0}\\"
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        dir_stat = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x10, st_size=0)
        junction_stat = types.SimpleNamespace(
            st_mode=stat.S_IFDIR | 0o755,
            st_file_attributes=0x10 | reparse_flag,
            st_size=0,
        )
        symlink_stat = types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_file_attributes=0x10 | reparse_flag, st_size=0)

        for redirected_stat in (junction_stat, symlink_stat):
            seen_paths: list[str] = []

            def fake_lstat(self_path: pathlib.Path) -> object:
                norm = str(self_path).replace("/", "\\").rstrip("\\").lower()
                seen_paths.append(norm)
                if norm in ("c:", "c:\\local"):
                    return dir_stat
                if norm == "c:\\local\\redirected":
                    return redirected_stat
                raise AssertionError(f"Traversed past redirected ancestor into {self_path}")

            with mock.patch.object(check_receipt, "_is_windows_platform", return_value=True), \
                 mock.patch.object(check_receipt, "_get_windows_drive_type", return_value=3), \
                 mock.patch.object(check_receipt, "_get_windows_wnet_status", return_value=2250), \
                 mock.patch.object(check_receipt, "_get_windows_volume_guid", return_value=valid_guid), \
                 mock.patch.object(check_receipt, "_get_windows_volume_mount_roots", return_value=("C:\\",)), \
                 mock.patch.object(pathlib.Path, "lstat", autospec=True, side_effect=fake_lstat):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    rc = check_receipt.main([r"C:\local\redirected\sub\receipt.md"])
                self.assertEqual(rc, 2)
                self.assertIn("c:\\local\\redirected", seen_paths)

        # Relative path when CWD itself traverses a redirected ancestor directory
        def fake_cwd_lstat(self_path: pathlib.Path) -> object:
            norm = str(self_path).replace("/", "\\").rstrip("\\").lower()
            if norm in ("c:", "c:\\local"):
                return dir_stat
            if norm == "c:\\local\\junction_cwd":
                return junction_stat
            raise AssertionError(f"Traversed past redirected CWD ancestor into {self_path}")

        with mock.patch.object(check_receipt, "_is_windows_platform", return_value=True), \
             mock.patch.object(os, "getcwd", return_value=r"C:\local\junction_cwd\work"), \
             mock.patch.object(check_receipt, "_get_windows_drive_type", return_value=3), \
             mock.patch.object(check_receipt, "_get_windows_wnet_status", return_value=2250), \
             mock.patch.object(check_receipt, "_get_windows_volume_guid", return_value=valid_guid), \
             mock.patch.object(check_receipt, "_get_windows_volume_mount_roots", return_value=("C:\\",)), \
             mock.patch.object(pathlib.Path, "lstat", autospec=True, side_effect=fake_cwd_lstat):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = check_receipt.main(["receipt.md"])
            self.assertEqual(rc, 2)

        # POSIX symlink ancestor stops before descending into child segments
        def fake_posix_lstat(self_path: pathlib.Path) -> object:
            norm = str(self_path).replace("\\", "/")
            if norm in ("/", "/home", "/home/reviewer"):
                return dir_stat
            if norm == "/home/reviewer/mnt_link":
                return symlink_stat
            raise AssertionError(f"Traversed past POSIX symlink ancestor into {self_path}")

        with mock.patch.object(check_receipt, "_is_windows_platform", return_value=False), \
             mock.patch.object(pathlib.Path, "lstat", autospec=True, side_effect=fake_posix_lstat):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = check_receipt.main(["/home/reviewer/mnt_link/sub/receipt.md"])
            self.assertEqual(rc, 2)

        # Confirm valid local relative and absolute inputs continue to pass cleanly
        rel_forward = "examples/lantern-notes-v0.4.0/05-security-assessment-receipt.md"
        rel_dot = "./examples/lantern-notes-v0.4.0/05-security-assessment-receipt.md"
        abs_local = str((REPO_ROOT / rel_forward).resolve())
        prev_cwd = os.getcwd()
        try:
            os.chdir(REPO_ROOT)
            for valid_local in (rel_forward, rel_dot, abs_local):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    rc = check_receipt.main([valid_local])
                self.assertEqual(rc, 0, msg=f"Valid local input failed: {valid_local}")
        finally:
            os.chdir(prev_cwd)

    def test_c05_denied_ambiguous_or_unrecognized_drive_identity_refused_with_zero_io(self) -> None:
        valid_guid = "\\\\?\\Volume{5b8c701d-43d3-42ab-a273-3fd837809ed0}\\"

        # 1. Denied / failed volume GUID lookup (returns None while GetDriveTypeW == 3)
        with mock.patch.object(check_receipt, "_is_windows_platform", return_value=True), \
             mock.patch.object(check_receipt, "_get_windows_drive_type", return_value=3), \
             mock.patch.object(check_receipt, "_get_windows_wnet_status", return_value=2250), \
             mock.patch.object(check_receipt, "_get_windows_volume_guid", return_value=None), \
             mock.patch.object(check_receipt, "_get_windows_volume_mount_roots", return_value=("C:\\",)), \
             mock.patch.object(pathlib.Path, "lstat", side_effect=OSError("lstat must not run")) as mock_lstat, \
             mock.patch.object(pathlib.Path, "read_bytes", side_effect=OSError("read_bytes must not run")) as mock_read:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = check_receipt.main([r"C:\reviews\receipt.md"])
            self.assertEqual(rc, 2)
            self.assertEqual(mock_lstat.call_count, 0, msg="Denied drive identity lookup must not reach Path.lstat")
            self.assertEqual(mock_read.call_count, 0)

        # 2. Unrecognized nonempty volume/device identity target
        with mock.patch.object(check_receipt, "_is_windows_platform", return_value=True), \
             mock.patch.object(check_receipt, "_get_windows_drive_type", return_value=3), \
             mock.patch.object(check_receipt, "_get_windows_wnet_status", return_value=2250), \
             mock.patch.object(check_receipt, "_get_windows_volume_guid", return_value=r"\Device\UnknownCustomTarget"), \
             mock.patch.object(check_receipt, "_get_windows_volume_mount_roots", return_value=("C:\\",)), \
             mock.patch.object(pathlib.Path, "lstat", side_effect=OSError("lstat must not run")) as mock_lstat, \
             mock.patch.object(pathlib.Path, "read_bytes", side_effect=OSError("read_bytes must not run")) as mock_read:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = check_receipt.main([r"C:\reviews\receipt.md"])
            self.assertEqual(rc, 2)
            self.assertEqual(mock_lstat.call_count, 0, msg="Unrecognized drive identity must not reach Path.lstat")
            self.assertEqual(mock_read.call_count, 0)

        # 3. Denied WNet lookup (5 / -1), active/remembered WNet share (0 / 1201), denied mount-roots (None),
        #    SUBST-to-root mismatch (X:\ not in ('C:\\',)), and relative CWD with denied drive identity
        failure_cases = [
            (5, valid_guid, ("C:\\",), r"C:\reviews\receipt.md"),          # WNet denied (ERROR_ACCESS_DENIED = 5)
            (-1, valid_guid, ("C:\\",), r"C:\reviews\receipt.md"),         # WNet DLL/OS failure (-1)
            (0, valid_guid, ("C:\\",), r"Z:\reviews\receipt.md"),          # Active WNet connection (0)
            (1201, valid_guid, ("C:\\",), r"Z:\reviews\receipt.md"),       # Remembered WNet connection (1201)
            (2250, valid_guid, None, r"C:\reviews\receipt.md"),            # Mount-roots lookup denied (None)
            (2250, valid_guid, ("C:\\",), r"X:\reviews\receipt.md"),       # SUBST X: -> C:\ (X:\ not in authoritative roots)
        ]
        for wnet_rc, guid_val, roots_val, target_arg in failure_cases:
            with mock.patch.object(check_receipt, "_is_windows_platform", return_value=True), \
                 mock.patch.object(check_receipt, "_get_windows_drive_type", return_value=3), \
                 mock.patch.object(check_receipt, "_get_windows_wnet_status", return_value=wnet_rc), \
                 mock.patch.object(check_receipt, "_get_windows_volume_guid", return_value=guid_val), \
                 mock.patch.object(check_receipt, "_get_windows_volume_mount_roots", return_value=roots_val), \
                 mock.patch.object(pathlib.Path, "lstat", side_effect=OSError("lstat must not run")) as mock_lstat, \
                 mock.patch.object(pathlib.Path, "read_bytes", side_effect=OSError("read_bytes must not run")) as mock_read:
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    rc = check_receipt.main([target_arg])
                self.assertEqual(rc, 2)
                self.assertEqual(mock_lstat.call_count, 0)
                self.assertEqual(mock_read.call_count, 0)

        # 4. Relative path when Windows denies volume identity lookup on current working drive
        with mock.patch.object(check_receipt, "_is_windows_platform", return_value=True), \
             mock.patch.object(os, "getcwd", return_value=r"C:\reviews"), \
             mock.patch.object(check_receipt, "_get_windows_drive_type", return_value=3), \
             mock.patch.object(check_receipt, "_get_windows_wnet_status", return_value=2250), \
             mock.patch.object(check_receipt, "_get_windows_volume_guid", return_value=None), \
             mock.patch.object(pathlib.Path, "lstat", side_effect=OSError("lstat must not run")) as mock_lstat:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = check_receipt.main(["05-security-assessment-receipt.md"])
            self.assertEqual(rc, 2)
            self.assertEqual(mock_lstat.call_count, 0)

        # 5. Direct Win32 DLL boundary denial: kernel32.GetVolumeNameForVolumeMountPointW returns 0
        #    (e.g. ERROR_ACCESS_DENIED) or ctypes.WinDLL raises OSError -> refused before Path.lstat
        fake_kernel32 = mock.MagicMock()
        fake_kernel32.GetDriveTypeW.return_value = 3
        fake_kernel32.GetVolumeNameForVolumeMountPointW.return_value = 0
        fake_mpr = mock.MagicMock()
        fake_mpr.WNetGetConnectionW.return_value = 2250

        def fake_windll(name: str, **_kwargs: object) -> object:
            return fake_mpr if name.lower() == "mpr" else fake_kernel32

        with mock.patch.object(os, "name", "nt"), \
             mock.patch.object(check_receipt.ctypes, "WinDLL", side_effect=fake_windll, create=True), \
             mock.patch.object(check_receipt.ctypes, "set_last_error", return_value=None, create=True), \
             mock.patch.object(pathlib.Path, "lstat", side_effect=OSError("lstat must not run")) as mock_lstat, \
             mock.patch.object(pathlib.Path, "read_bytes", side_effect=OSError("read_bytes must not run")) as mock_read:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = check_receipt.main([r"c:\reviews\receipt.md"])
            self.assertEqual(rc, 2)
            self.assertEqual(mock_lstat.call_count, 0)
            self.assertEqual(mock_read.call_count, 0)

        with mock.patch.object(os, "name", "nt"), \
             mock.patch.object(check_receipt.ctypes, "WinDLL", side_effect=OSError("WinDLL blocked"), create=True), \
             mock.patch.object(pathlib.Path, "lstat", side_effect=OSError("lstat must not run")) as mock_lstat:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = check_receipt.main([r"C:\reviews\receipt.md"])
            self.assertEqual(rc, 2)
            self.assertEqual(mock_lstat.call_count, 0)

    def test_html_comment_markers_rejected_and_normal_baseline_passes(self) -> None:
        baseline = _make_valid_approve_receipt()
        baseline_report = check_receipt.validate_receipt_text(baseline)
        self.assertTrue(baseline_report.valid, msg=str(baseline_report.issues))

        # Fully commented receipt (sections 1 through 8 hidden inside one HTML comment)
        title, rest = baseline.split("\n", 1)
        fully_commented = f"{title}\n<!--\n{rest}\n-->\n"
        full_report = check_receipt.validate_receipt_text(fully_commented)
        self.assertFalse(full_report.valid)
        self.assertIn("HTML_COMMENT_PROHIBITED", {i.code for i in full_report.issues})

        # Individual section commented out
        commented_sec = baseline.replace(
            "## 5. Findings Summary (Severity Separate From Confidence)",
            "<!--\n## 5. Findings Summary (Severity Separate From Confidence)",
        ).replace(
            "## 6. Unverified Claims, Residual Risks & Rollback Readiness",
            "-->\n## 6. Unverified Claims, Residual Risks & Rollback Readiness",
        )
        sec_report = check_receipt.validate_receipt_text(commented_sec)
        self.assertFalse(sec_report.valid)
        self.assertIn("HTML_COMMENT_PROHIBITED", {i.code for i in sec_report.issues})

        # Single-line inline HTML comment and unmatched closer
        inline_comment = baseline.replace(
            "Zero secrets or private paths.",
            "Zero secrets or private paths. <!-- hidden -->",
        )
        inline_report = check_receipt.validate_receipt_text(inline_comment)
        self.assertFalse(inline_report.valid)
        self.assertIn("HTML_COMMENT_PROHIBITED", {i.code for i in inline_report.issues})

        closer_only = baseline.replace(
            "Zero secrets or private paths.",
            "Zero secrets or private paths. -->",
        )
        closer_report = check_receipt.validate_receipt_text(closer_only)
        self.assertFalse(closer_report.valid)
        self.assertIn("HTML_COMMENT_PROHIBITED", {i.code for i in closer_report.issues})

    def test_help_states_partial_secret_marker_limitation(self) -> None:
        help_text = check_receipt.build_arg_parser().format_help()
        self.assertIn("limited, partial", help_text)
        self.assertIn("does NOT demonstrate", help_text)
        self.assertIn("free\n    of secrets", help_text)

    def test_clear_flag_rejected_when_sec_ai_not_run_or_not_verified(self) -> None:
        # Negative 1: HOLD receipt with CLEAR flag and SEC-AI = NOT RUN
        hold_not_run = _make_valid_approve_receipt(
            crit_flag="CLEAR",
            recommendation="HOLD",
            open_blockers="SEC-AI not run yet",
        ).replace(
            "| `SEC-AI` | AI controls & eval | `PASS` | `Observed Fact` | `Independently Reproduced` |",
            "| `SEC-AI` | AI controls & eval | `NOT RUN` | `Not Verified` | `Not Verified` |",
        )
        rep1 = check_receipt.validate_receipt_text(hold_not_run)
        self.assertFalse(rep1.valid)
        self.assertIn("CRITICAL_FLAG_CONTRADICTION", {i.code for i in rep1.issues})

        # Negative 2: HOLD receipt with CLEAR flag and SEC-AI = NOT VERIFIED
        hold_not_verified = _make_valid_approve_receipt(
            crit_flag="CLEAR",
            recommendation="HOLD",
            open_blockers="SEC-AI not verified yet",
        ).replace(
            "| `SEC-AI` | AI controls & eval | `PASS` | `Observed Fact` | `Independently Reproduced` |",
            "| `SEC-AI` | AI controls & eval | `NOT VERIFIED` | `Not Verified` | `Not Verified` |",
        )
        rep2 = check_receipt.validate_receipt_text(hold_not_verified)
        self.assertFalse(rep2.valid)
        self.assertIn("CRITICAL_FLAG_CONTRADICTION", {i.code for i in rep2.issues})

        # Positive 1: HOLD receipt with UNVERIFIED flag and SEC-AI = NOT RUN is allowed
        hold_unverified_ok = hold_not_run.replace(
            "| **Critical Evaluation Flag** | `CLEAR` |",
            "| **Critical Evaluation Flag** | `UNVERIFIED` |",
        )
        rep3 = check_receipt.validate_receipt_text(hold_unverified_ok)
        self.assertTrue(rep3.valid, msg=str(rep3.issues))

        # Positive 2: HOLD receipt with CLEAR flag and SEC-AI = PASS (another check NOT VERIFIED) is allowed
        hold_clear_sec_ai_pass = _make_valid_approve_receipt(
            crit_flag="CLEAR",
            recommendation="HOLD",
            open_blockers="SEC-NET runtime capture pending",
        ).replace(
            "| `SEC-NET` | Offline & egress | `PASS` | `Observed Fact` | `Independently Reproduced` |",
            "| `SEC-NET` | Offline & egress | `NOT VERIFIED` | `Not Verified` | `Not Verified` |",
        )
        rep4 = check_receipt.validate_receipt_text(hold_clear_sec_ai_pass)
        self.assertTrue(rep4.valid, msg=str(rep4.issues))

        # Existing non-AI justified N/A RECOMMEND APPROVE path preserved
        non_ai_approve = _make_valid_approve_receipt(
            ai_in_scope="NO",
            eval_sep="N/A (No AI Components)",
            crit_flag="N/A (No AI Components)",
        )
        rep5 = check_receipt.validate_receipt_text(non_ai_approve)
        self.assertTrue(rep5.valid, msg=str(rep5.issues))


if __name__ == "__main__":
    unittest.main()

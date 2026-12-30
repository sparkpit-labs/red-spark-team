#!/usr/bin/env python3
# Copyright 2026 sparkpit-labs
# Licensed under the Apache License, Version 2.0 (see LICENSE).
"""Offline structural and epistemic consistency validator for Red Spark Team receipts.

- Reads ONLY explicitly supplied local regular UTF-8 Markdown files: rejects
  URIs, UNC/network-share and device paths ('\\\\server\\share', '//server/share',
  '\\\\?\\...', '\\??\\...'), drive-relative paths, alternate data streams,
  and reserved DOS devices lexically BEFORE any filesystem call; positively
  verifies Windows drives via GetDriveTypeW, WNetGetConnectionW (not connected),
  and MountPointManager Volume GUID + authoritative mount-root round-trip
  (failing closed before Path.lstat() if any lookup is denied, fails, or reports
  a mapped/SUBST alias); and walks ancestor directories top-down to refuse
  symlinks, junctions, and reparse points before touching child paths.

Scope and Honest Limitations:
- Deterministic, zero-dependency Python 3 standard-library helper.
- Makes zero network calls, inspects zero environment variables or git state,
  never walks directories or scans other repositories, and never mutates files.
- Never echoes raw cell, field, header, heading, or secret-marker values in text
  or JSON error output.
- Compares normalized identities with round-bracket '(role)' suffixes removed to
  catch obvious self-review/self-approval entries (comma/dash titles like
  'Pat Lee, Builder' vs. 'Pat Lee, Reviewer' still compare as distinct strings,
  and syntactic comparison CANNOT prove true organizational or session
  independence).
- Validates receipt completeness and verdict consistency ONLY. Does NOT scan
  application source code, detect vulnerabilities, verify runtime security
  controls, or authorize software releases.
"""

from __future__ import annotations

import argparse
import ctypes
import datetime
import json
import os
import pathlib
import re
import stat
import sys
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

MAX_FILE_BYTES = 524_288  # 512 KiB fail-closed ceiling for regular Markdown files

REQUIRED_SECTIONS: Tuple[str, ...] = (
    "1. Receipt Metadata & Independence",
    "2. Pinned Candidate Identity",
    "3. Scope, Threat Model & Evaluation Integrity Summary",
    "4. Required Defensive & Refusal Checks",
    "5. Findings Summary (Severity Separate From Confidence)",
    "6. Unverified Claims, Residual Risks & Rollback Readiness",
    "7. Advisory Security Recommendation & Release Authority Boundary",
    "8. Independent Security Reviewer Signature",
)
REQUIRED_SECTIONS_SET = frozenset(REQUIRED_SECTIONS)

SECTION1_FIELDS: Tuple[str, ...] = (
    "Receipt ID",
    "Authorization Reference",
    "Target System & Version",
    "Builder / Author",
    "Independent Security Reviewer",
    "Human Release Approver",
    "Review Date",
    "First-Pass Blind Evidence Rule",
    "Private Custody Confirmation",
)

SECTION2_FIELDS: Tuple[str, ...] = (
    "Repository / Surface",
    "Baseline Commit SHA",
    "Reviewed Commit SHA",
    "Reviewed Git Tree SHA",
    "Artifact Filename",
    "Artifact SHA-256",
    "Verification Environment",
)

SECTION3_FIELDS: Tuple[str, ...] = (
    "Threat Model Reference",
    "AI Components In Scope",
    "Evaluation Dataset Separation",
    "Evaluation Data Provenance",
    "Critical Evaluation Flag",
)

SECTION6_FIELDS: Tuple[str, ...] = (
    "Unverified Builder Claims",
    "Residual Risks & Honest Limitations",
    "Rollback Target Identity",
    "Rollback Verification Status (RB-01)",
)

SECTION7_FIELDS: Tuple[str, ...] = (
    "Advisory Recommendation",
    "Open Release Blockers",
    "Release Authority",
    "Companion Governance Gate",
    "Recommendation Rationale",
)

REQUIRED_CHECKS: Tuple[str, ...] = (
    "SEC-SCOPE",
    "SEC-PRIV",
    "SEC-ALLOW",
    "SEC-REFUSE",
    "SEC-RET",
    "SEC-NET",
    "SEC-SUPPLY",
    "SEC-AI",
    "RB-01",
)
REQUIRED_CHECKS_SET = frozenset(REQUIRED_CHECKS)

NON_WAIVABLE_CHECKS = frozenset(
    {"SEC-SCOPE", "SEC-PRIV", "SEC-ALLOW", "SEC-REFUSE", "SEC-SUPPLY", "RB-01"}
)

CANONICAL_NONE_ROW: Tuple[str, str, str, str, str, str, str] = (
    "NONE",
    "No security findings identified in scoped review",
    "N/A",
    "N/A",
    "NO",
    "Closed",
    "N/A",
)

ALLOWED_CHECK_RESULTS = frozenset({"PASS", "FAIL", "NOT RUN", "NOT VERIFIED", "N/A"})
ALLOWED_EVIDENCE_CLASSES = frozenset(
    {"Observed Fact", "Builder Claim", "Inferred Risk", "Not Verified"}
)
ALLOWED_VERIFICATION_BASES = frozenset(
    {
        "Independently Reproduced",
        "Raw Evidence Inspected",
        "Builder-Reported Only",
        "Not Verified",
    }
)
PASS_VERIFICATION_BASES = frozenset(
    {"Independently Reproduced", "Raw Evidence Inspected"}
)

ALLOWED_EVAL_SEPARATION = frozenset(
    {
        "Held-Out Separated",
        "Synthetic Dev Fixtures Only (Generalization Not Verified)",
        "No Evaluation Suite Run",
        "N/A (No AI Components)",
    }
)
ALLOWED_CRITICAL_FLAGS = frozenset(
    {"CLEAR", "TRIGGERED", "UNVERIFIED", "N/A (No AI Components)"}
)

ALLOWED_SEVERITIES = frozenset(
    {"Critical", "High", "Medium", "Low", "Informational"}
)
ALLOWED_CONFIDENCES = frozenset(
    {
        "Confirmed",
        "Probable",
        "Hypothesis / Needs Verification",
        "False Positive (Closed)",
    }
)
ALLOWED_BLOCKER_VALUES = frozenset({"YES", "NO"})
ALLOWED_FINDING_STATUSES = frozenset(
    {
        "Open",
        "Remediated & Verified",
        "Accepted Risk (Human Signed)",
        "False Positive (Closed)",
    }
)

ALLOWED_RECOMMENDATIONS = frozenset(
    {"RECOMMEND APPROVE", "HOLD", "RECOMMEND REJECT"}
)
REQUIRED_RELEASE_AUTHORITY = (
    "NONE — ADVISORY ONLY (HUMAN RELEASE SIGN-OFF REQUIRED)"
)
REQUIRED_NO_EVAL_EXCEPTION_SENTENCE = (
    "No-Eval Exception: deterministic host enforcement verified directly; "
    "probabilistic claims omitted."
)

HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
CHECK_ID_RE = re.compile(r"^(?:RB-01|SEC-[A-Z0-9-]{2,20})$")
H2_RE = re.compile(r"^##\s+(.+?)\s*$")
HR_RE = re.compile(r"^-{3,}\s*$")
CODE_FENCE_LINE_RE = re.compile(r"^(?:>\s*)*(?:`{3,}|~{3,})")
HTML_COMMENT_MARKER_RE = re.compile(r"<!--|-->")
LEADING_BLOCKQUOTE_RE = re.compile(r"^(?:>\s*)+")
UNESCAPED_PIPE_RE = re.compile(r"(?<!\\)\|")
SEPARATOR_CELL_RE = re.compile(r"^:?-{3,}:?$")
SIGNATURE_RE = re.compile(r"^Signed:\s+(.+?)\s+\|\s+(\d{4}-\d{2}-\d{2})$")
URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
SCHEME_COLON_RE = re.compile(r"^[A-Za-z]{2,}[A-Za-z0-9+.-]*:")
MULTI_LEADING_SLASH_RE = re.compile(r"^[\\/]{2,}")
NT_NAMESPACE_RE = re.compile(r"^[\\/]\?\?(?:[\\/]|$)")
WIN_DRIVE_ABS_RE = re.compile(r"^[A-Za-z]:[\\/]")
WIN_DRIVE_REL_RE = re.compile(r"^[A-Za-z]:(?![\\/])")
WIN_DOS_DEVICE_RE = re.compile(
    r"^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9]|LPT[1-9])(?:\..*)?$",
    re.IGNORECASE,
)
WIN_ALLOWED_DRIVE_TYPES = frozenset({2, 3, 6})  # DRIVE_REMOVABLE, DRIVE_FIXED, DRIVE_RAMDISK
WIN_WNET_NOT_MAPPED_CODES = frozenset({2250, 1222})  # ERROR_NOT_CONNECTED, ERROR_NO_NETWORK
WIN_VOLUME_GUID_RE = re.compile(
    r"^\\\\\?\\Volume\{[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\}\\$"
)
WIN_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
BALANCED_PARENS_RE = re.compile(r"\([^()]*\)")
HUMAN_SIGNOFF_REF_RE = re.compile(
    r"^Human Sign-Off: ([A-Za-z0-9][A-Za-z0-9_./-]*) \((\d{4}-\d{2}-\d{2})\)$"
)

PLACEHOLDER_WORD_RE = re.compile(r"\b(?:TBD|TODO|FIXME|XXX|YYYY-MM-DD)\b")
PENDING_BRACKET_RE = re.compile(r"\[PENDING\b", re.IGNORECASE)
ANGLE_TEMPLATE_RE = re.compile(
    r"<(?:[A-Z0-9][A-Z0-9 _./|-]{1,}|"
    r"40-char-[^>]+|64-char-[^>]+|exact-[^>]+|org/repo[^>]*|"
    r"path/to/[^>]+|1[–-]3 [^>]+)>"
)

# High-confidence credential markers. Matched values are NEVER captured or printed.
SECRET_MARKER_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{15,}\b"),
)


@dataclass(frozen=True)
class Issue:
    line: int
    code: str
    message: str

    def to_dict(self) -> Dict[str, object]:
        return {"code": self.code, "line": self.line, "message": self.message}


@dataclass(frozen=True)
class ValidationReport:
    path: str
    valid: bool
    issues: Tuple[Issue, ...]

    def to_dict(self) -> Dict[str, object]:
        return {
            "issues": [issue.to_dict() for issue in self.issues],
            "path": self.path,
            "valid": self.valid,
        }


def _strip_formatting(cell: str) -> str:
    text = cell.strip().replace(r"\|", "|")
    if len(text) >= 4 and text.startswith("**") and text.endswith("**"):
        text = text[2:-2].strip()
    if len(text) >= 2 and text.startswith("`") and text.endswith("`") and "`" not in text[1:-1]:
        text = text[1:-1].strip()
    return text


def _normalize_full_identity(value: str) -> str:
    return " ".join(value.strip().lower().split())


def _extract_base_identity(value: str) -> Tuple[Optional[str], bool]:
    """Strip parenthetical '(role)' suffixes for syntactic identity comparison.

    Returns (normalized_base_identity, balanced_parens_ok).
    """
    cleaned = value.strip()
    prev = None
    while prev != cleaned:
        prev = cleaned
        cleaned = BALANCED_PARENS_RE.sub(" ", cleaned)
    if "(" in cleaned or ")" in cleaned:
        return None, False
    normalized = " ".join(cleaned.strip().lower().split())
    if not normalized:
        return None, True
    return normalized, True


def _is_valid_iso_date(value: str) -> bool:
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", value):
        return False
    try:
        datetime.date.fromisoformat(value)
        return True
    except ValueError:
        return False


def _has_valid_human_signoff_ref(value: str) -> bool:
    match = HUMAN_SIGNOFF_REF_RE.match(value.strip())
    if not match:
        return False
    ref_id, iso_date = match.group(1), match.group(2)
    if not any(ch.isdigit() for ch in ref_id):
        return False
    lowered_id = ref_id.lower()
    if any(
        bad in lowered_id
        for bad in ("pending", "refus", "deni", "not-", "none", "null", "tbd", "todo")
    ):
        return False
    return _is_valid_iso_date(iso_date)


def _has_contract_sec5_exception(notes: str) -> bool:
    return notes.strip() == REQUIRED_NO_EVAL_EXCEPTION_SENTENCE


def _has_placeholder(text: str) -> bool:
    stripped = text.strip()
    if stripped.startswith("`") and stripped.endswith("`") and len(stripped) >= 2:
        stripped = stripped[1:-1].strip()
    if stripped.startswith("<") and stripped.endswith(">") and len(stripped) >= 3:
        return True
    if PLACEHOLDER_WORD_RE.search(stripped):
        return True
    if PENDING_BRACKET_RE.search(stripped):
        return True
    if ANGLE_TEMPLATE_RE.search(stripped):
        return True
    return False


def _safe_check_label(chk_id: str, row_idx: int) -> str:
    if chk_id in REQUIRED_CHECKS_SET:
        return f"check '{chk_id}'"
    return f"Section 4 row {row_idx}"


def _is_windows_platform() -> bool:
    return os.name == "nt"


def _get_windows_drive_type(drive_root: str) -> int:
    """Query Win32 GetDriveTypeW for 'X:\\'. Returns 0 (DRIVE_UNKNOWN) on failure."""
    if os.name != "nt" or not hasattr(ctypes, "WinDLL"):
        return 0
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        fn = kernel32.GetDriveTypeW
        fn.argtypes = [ctypes.c_wchar_p]
        fn.restype = ctypes.c_uint
        return int(fn(drive_root))
    except (OSError, AttributeError):
        return 0


def _get_windows_wnet_status(drive_colon: str) -> int:
    """Query Win32 WNetGetConnectionW for 'X:'.

    Returns 2250 (ERROR_NOT_CONNECTED) or 1222 (ERROR_NO_NETWORK) when 'X:' has
    no network-provider mapping. Returns -1 on DLL/OS failure so callers fail closed.
    """
    if os.name != "nt" or not hasattr(ctypes, "WinDLL"):
        return -1
    try:
        mpr = ctypes.WinDLL("mpr", use_last_error=True)
        fn = mpr.WNetGetConnectionW
        fn.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_ulong)]
        fn.restype = ctypes.c_ulong
        buf = ctypes.create_unicode_buffer(1024)
        length = ctypes.c_ulong(1024)
        return int(fn(drive_colon, buf, ctypes.byref(length)))
    except (OSError, AttributeError):
        return -1


def _get_windows_volume_guid(drive_root: str) -> Optional[str]:
    """Query MountPointManager volume GUID ('\\\\?\\Volume{GUID}\\') for 'X:\\'."""
    if os.name != "nt" or not hasattr(ctypes, "WinDLL"):
        return None
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        fn = kernel32.GetVolumeNameForVolumeMountPointW
        fn.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_ulong]
        fn.restype = ctypes.c_int
        buf = ctypes.create_unicode_buffer(128)
        ctypes.set_last_error(0)
        ok = int(fn(drive_root, buf, 128))
        if ok == 0 or not buf.value:
            return None
        return buf.value
    except (OSError, AttributeError):
        return None


def _get_windows_volume_mount_roots(volume_guid: str) -> Optional[Tuple[str, ...]]:
    """Query authoritative MountPointManager mount paths for '\\\\?\\Volume{GUID}\\'."""
    if os.name != "nt" or not hasattr(ctypes, "WinDLL"):
        return None
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        fn = kernel32.GetVolumePathNamesForVolumeNameW
        fn.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_ulong,
            ctypes.POINTER(ctypes.c_ulong),
        ]
        fn.restype = ctypes.c_int
        buf_len = 1024
        buf = ctypes.create_unicode_buffer(buf_len)
        ret_len = ctypes.c_ulong(0)
        ctypes.set_last_error(0)
        ok = int(fn(volume_guid, buf, buf_len, ctypes.byref(ret_len)))
        if ok == 0 and ctypes.get_last_error() == 234 and 1024 < ret_len.value <= 32768:
            buf_len = int(ret_len.value)
            buf = ctypes.create_unicode_buffer(buf_len)
            ctypes.set_last_error(0)
            ok = int(fn(volume_guid, buf, buf_len, ctypes.byref(ret_len)))
        if ok == 0 or ret_len.value == 0 or ret_len.value > buf_len:
            return None
        raw = ctypes.wstring_at(buf, ret_len.value)
        roots = tuple(entry for entry in raw.split("\x00") if entry)
        return roots if roots else None
    except (OSError, AttributeError):
        return None


def _reject_nonlocal_or_special_syntax(raw_path: str) -> Optional[str]:
    """Reject remote, UNC, URI, device, wildcard, and stream syntax BEFORE any I/O."""
    if not raw_path or raw_path == "-":
        return "Explicit local file path required (stdin '-' is not supported)."
    if any(ord(ch) < 32 for ch in raw_path):
        return "Control characters are prohibited in file paths."
    if any(ch in raw_path for ch in ("*", "?", "[")):
        return "Wildcard/glob patterns are prohibited; supply explicit file paths."
    if MULTI_LEADING_SLASH_RE.match(raw_path) or NT_NAMESPACE_RE.match(raw_path):
        return "UNC, network-share, and Win32/NT device paths are prohibited; supply a local file path."
    if URI_SCHEME_RE.match(raw_path) or SCHEME_COLON_RE.match(raw_path):
        return "Remote or URI paths are prohibited; supply a local file path."
    if WIN_DRIVE_REL_RE.match(raw_path):
        return "Drive-relative paths ('X:file') are prohibited; supply an explicit path."
    if WIN_DRIVE_ABS_RE.match(raw_path):
        if ":" in raw_path[2:]:
            return "Alternate data streams and extra colons in paths are prohibited."
    elif _is_windows_platform() and ":" in raw_path:
        return "Colons and alternate data streams are prohibited in relative paths."

    check_tail = raw_path[2:] if WIN_DRIVE_ABS_RE.match(raw_path) else raw_path
    for comp in re.split(r"[\\/]+", check_tail):
        trimmed = comp.rstrip(" .")
        if trimmed and WIN_DOS_DEVICE_RE.match(trimmed):
            return "Reserved DOS device names are prohibited."
    return None


def _validate_windows_local_drive(drive_colon: str) -> Optional[str]:
    """Positively verify 'X:' is an authoritative local MountPointManager volume root.

    Fails closed BEFORE any Path.lstat() call whenever drive-type, WNet provider,
    volume-GUID, or authoritative mount-root verification fails, is denied by
    Windows, or indicates a mapped network or SUBST virtual drive.
    """
    expected_drive = drive_colon.upper()
    expected_root = f"{expected_drive}\\"
    drive_type = _get_windows_drive_type(expected_root)
    if drive_type == 4:
        return "Mapped network/remote drives are refused in offline mode."
    if drive_type not in WIN_ALLOWED_DRIVE_TYPES:
        return "Drive root is not an allowed local volume."

    wnet_status = _get_windows_wnet_status(expected_drive)
    if wnet_status not in WIN_WNET_NOT_MAPPED_CODES:
        return "Drive has a network-provider mapping or network-status lookup was denied."

    volume_guid = _get_windows_volume_guid(expected_root)
    if not volume_guid or not WIN_VOLUME_GUID_RE.match(volume_guid):
        return "Local volume GUID identity could not be verified (SUBST, unmounted, or lookup denied)."

    mount_roots = _get_windows_volume_mount_roots(volume_guid)
    if not mount_roots:
        return "Authoritative MountPointManager volume roots could not be verified."

    normalized_roots = {root.replace("/", "\\").upper() for root in mount_roots}
    if expected_root not in normalized_roots:
        return "Drive root is not an authoritative MountPointManager root for its volume (SUBST alias refused)."

    return None


def _is_redirected_stat(path_obj: pathlib.Path, st: object, allow_darwin_root_alias: bool = False) -> bool:
    mode = getattr(st, "st_mode", 0)
    if stat.S_ISLNK(mode):
        if allow_darwin_root_alias and sys.platform == "darwin":
            try:
                target = os.readlink(path_obj)
            except OSError:
                return True
            if str(path_obj) in ("/tmp", "/var", "/etc") and target in (
                "private/tmp",
                "private/var",
                "private/etc",
            ):
                return False
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    if file_attrs & WIN_REPARSE_ATTR:
        return True
    return False


def _load_explicit_regular_file(raw_arg: str) -> Tuple[Optional[str], Optional[str]]:
    syntax_err = _reject_nonlocal_or_special_syntax(raw_arg)
    if syntax_err is not None:
        return None, syntax_err

    if raw_arg.endswith(("/", "\\")):
        return None, "Directories are refused; this tool does not scan directories."

    is_win = _is_windows_platform()
    if is_win:
        if WIN_DRIVE_ABS_RE.match(raw_arg):
            drive = raw_arg[:2].upper()
            drive_err = _validate_windows_local_drive(drive)
            if drive_err is not None:
                return None, drive_err
            base_segments: List[str] = []
            rel_segments = [s for s in re.split(r"[\\/]+", raw_arg[2:]) if s and s != "."]
        else:
            try:
                cwd = os.getcwd()
            except OSError:
                return None, "Current working directory could not be determined."
            cwd_err = _reject_nonlocal_or_special_syntax(cwd)
            if cwd_err is not None or not WIN_DRIVE_ABS_RE.match(cwd):
                return None, "Current working directory is not on a local drive; supply an explicit local drive path."
            drive = cwd[:2].upper()
            drive_err = _validate_windows_local_drive(drive)
            if drive_err is not None:
                return None, drive_err
            if raw_arg[:1] in ("\\", "/"):
                base_segments = []
            else:
                base_segments = [s for s in re.split(r"[\\/]+", cwd[2:]) if s and s != "."]
            rel_segments = [s for s in re.split(r"[\\/]+", raw_arg) if s and s != "."]

        anchor_str = f"{drive}\\"
        sep = "\\"
    else:
        if raw_arg.startswith("/"):
            base_segments = []
            rel_segments = [s for s in raw_arg.split("/") if s and s != "."]
        else:
            try:
                cwd = os.getcwd()
            except OSError:
                return None, "Current working directory could not be determined."
            cwd_err = _reject_nonlocal_or_special_syntax(cwd)
            if cwd_err is not None or not cwd.startswith("/"):
                return None, "Current working directory is not a valid local path."
            base_segments = [s for s in cwd.split("/") if s and s != "."]
            rel_segments = [s for s in raw_arg.split("/") if s and s != "."]

        anchor_str = "/"
        sep = "/"

    if not rel_segments:
        return None, "Directories are refused; this tool does not scan directories."

    # Top-down ancestor verification: stop at any symlink, junction, or reparse point
    # BEFORE issuing lstat on deeper child paths.
    anchor_path = pathlib.Path(anchor_str)
    try:
        anchor_st = anchor_path.lstat()
    except OSError:
        return None, "File does not exist or cannot be stat'd."
    if _is_redirected_stat(anchor_path, anchor_st) or not stat.S_ISDIR(anchor_st.st_mode):
        return None, "Drive or root anchor is redirected or invalid."

    verified_stack: List[str] = []
    for seg in base_segments:
        if seg == "..":
            if verified_stack:
                verified_stack.pop()
            continue
        cur_base = pathlib.Path(anchor_str + sep.join(verified_stack + [seg]))
        try:
            b_st = cur_base.lstat()
        except OSError:
            return None, "Working directory ancestor does not exist or cannot be stat'd."
        if _is_redirected_stat(cur_base, b_st, allow_darwin_root_alias=(len(verified_stack) == 0)):
            return None, "Redirected ancestor directory (symlink, junction, or reparse point) is refused in offline mode."
        if not stat.S_ISDIR(b_st.st_mode):
            return None, "Working directory ancestor is not a directory."
        verified_stack.append(seg)

    target_path: Optional[pathlib.Path] = None
    target_stat: Optional[object] = None

    for idx, seg in enumerate(rel_segments):
        is_last = idx == len(rel_segments) - 1
        if seg == "..":
            if is_last:
                return None, "Directories are refused; this tool does not scan directories."
            if verified_stack:
                verified_stack.pop()
            continue

        cur_path = pathlib.Path(anchor_str + sep.join(verified_stack + [seg]))
        try:
            st = cur_path.lstat()
        except OSError:
            return None, "File does not exist or cannot be stat'd."

        if not is_last:
            if _is_redirected_stat(cur_path, st, allow_darwin_root_alias=(len(verified_stack) == 0)):
                return None, "Redirected ancestor directory (symlink, junction, or reparse point) is refused in offline mode."
            if not stat.S_ISDIR(st.st_mode):
                return None, "Intermediate path component is not a directory."
            verified_stack.append(seg)
        else:
            if _is_redirected_stat(cur_path, st, allow_darwin_root_alias=False):
                return None, "Symbolic links and reparse-point files are refused; supply a regular file directly."
            if stat.S_ISDIR(st.st_mode):
                return None, "Directories are refused; this tool does not scan directories."
            if not stat.S_ISREG(st.st_mode):
                return None, "Path is not a regular file."
            target_path = cur_path
            target_stat = st

    if target_path is None or target_stat is None:
        return None, "File does not exist or cannot be stat'd."

    st_size = getattr(target_stat, "st_size", 0)
    if st_size == 0:
        return None, "File is empty."
    if st_size > MAX_FILE_BYTES:
        return None, f"File exceeds {MAX_FILE_BYTES}-byte safety limit."

    try:
        if not is_win and hasattr(os, "O_NOFOLLOW"):
            fd = os.open(target_path, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                raw_bytes = os.read(fd, MAX_FILE_BYTES + 1)
            finally:
                os.close(fd)
            if len(raw_bytes) > MAX_FILE_BYTES:
                return None, f"File exceeds {MAX_FILE_BYTES}-byte safety limit."
        else:
            raw_bytes = target_path.read_bytes()
    except OSError:
        return None, "File could not be read."

    if b"\x00" in raw_bytes:
        return None, "Binary NUL byte detected; expected UTF-8 Markdown text."

    try:
        content = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None, "Malformed UTF-8 byte sequence detected."

    return content, None


def _classify_table_line(line: str) -> Tuple[str, Optional[List[str]]]:
    """Classify a non-empty line with respect to pipe-framed GFM table syntax.

    Returns (kind, cells) where kind is one of:
    - 'ROW': valid '| col1 | col2 |' framed table row with unescaped outer pipes
    - 'MISSING_TRAILING_PIPE': starts with '|' but lacks an unescaped trailing '|'
    - 'MISSING_LEADING_PIPE': ends with an unescaped '|' but lacks leading '|'
    - 'UNFRAMED_PIPES': contains 2+ unescaped '|' separators without outer pipes
    - 'TEXT': ordinary non-table line
    """
    stripped = line.strip()
    parts = UNESCAPED_PIPE_RE.split(stripped)
    starts_pipe = stripped.startswith("|")
    ends_unescaped_pipe = len(parts) >= 2 and parts[-1] == "" and len(stripped) >= 2

    if starts_pipe and ends_unescaped_pipe:
        if len(parts) < 3:
            return "MISSING_TRAILING_PIPE", None
        return "ROW", [cell.strip() for cell in parts[1:-1]]
    if starts_pipe:
        return "MISSING_TRAILING_PIPE", None
    if ends_unescaped_pipe:
        return "MISSING_LEADING_PIPE", None
    if not stripped.startswith(("- ", "* ", "> ")) and len(parts) >= 3:
        return "UNFRAMED_PIPES", None
    return "TEXT", None


def _extract_single_table(
    section_lines: Sequence[Tuple[int, str]],
    section_name: str,
    issues: List[Issue],
) -> Optional[Tuple[List[str], List[Tuple[int, List[str]]]]]:
    """Parse exactly one Markdown table in a section and fail closed on extra/malformed rows."""
    table_lines: List[Tuple[int, List[str]]] = []
    state = "BEFORE_TABLE"  # BEFORE_TABLE -> IN_TABLE -> AFTER_TABLE

    for line_no, raw_line in section_lines[1:]:
        stripped = raw_line.strip()
        if not stripped:
            if state == "IN_TABLE":
                state = "AFTER_TABLE"
            continue
        if HR_RE.match(stripped):
            if state == "IN_TABLE":
                state = "AFTER_TABLE"
            continue

        kind, cells = _classify_table_line(raw_line)
        if kind == "ROW" and cells is not None:
            if state in {"BEFORE_TABLE", "IN_TABLE"}:
                state = "IN_TABLE"
                table_lines.append((line_no, cells))
            else:
                issues.append(
                    Issue(
                        line_no,
                        "EXTRA_TABLE_OR_ROW",
                        f"Section '{section_name}' contains an extra table or stray row after the primary table.",
                    )
                )
        elif kind == "MISSING_TRAILING_PIPE":
            issues.append(
                Issue(
                    line_no,
                    "MALFORMED_TABLE",
                    f"Table row in '{section_name}' is missing a trailing pipe ('|').",
                )
            )
        elif kind == "MISSING_LEADING_PIPE":
            issues.append(
                Issue(
                    line_no,
                    "MALFORMED_TABLE",
                    f"Table row in '{section_name}' is missing a leading pipe ('|').",
                )
            )
        elif kind == "UNFRAMED_PIPES":
            issues.append(
                Issue(
                    line_no,
                    "MALFORMED_TABLE",
                    f"Pipe-delimited row in '{section_name}' is missing leading and trailing pipes.",
                )
            )
        else:
            if state == "IN_TABLE":
                issues.append(
                    Issue(
                        line_no,
                        "MALFORMED_TABLE",
                        f"Interrupted or malformed line inside table in '{section_name}'.",
                    )
                )
            elif state == "AFTER_TABLE":
                issues.append(
                    Issue(
                        line_no,
                        "EXTRA_TABLE_OR_ROW",
                        f"Unexpected stray content after table in '{section_name}'.",
                    )
                )

    if len(table_lines) < 2:
        line_ref = section_lines[0][0] if section_lines else 1
        issues.append(
            Issue(line_ref, "MISSING_TABLE", f"Section '{section_name}' is missing its required Markdown table.")
        )
        return None

    header_line_no, header_cells = table_lines[0]
    sep_line_no, sep_cells = table_lines[1]
    expected_cols = len(header_cells)
    if len(sep_cells) != expected_cols or not all(
        SEPARATOR_CELL_RE.match(c) for c in sep_cells
    ):
        issues.append(
            Issue(
                sep_line_no,
                "MALFORMED_TABLE",
                f"Section '{section_name}' has a malformed Markdown table separator row.",
            )
        )
        return None

    data_rows: List[Tuple[int, List[str]]] = []
    for row_line_no, row_cells in table_lines[2:]:
        if len(row_cells) != expected_cols:
            issues.append(
                Issue(
                    row_line_no,
                    "MALFORMED_TABLE",
                    f"Table row in '{section_name}' has {len(row_cells)} columns; expected {expected_cols}.",
                )
            )
            continue
        data_rows.append((row_line_no, [_strip_formatting(c) for c in row_cells]))

    if not data_rows:
        issues.append(
            Issue(
                header_line_no,
                "EMPTY_TABLE",
                f"Table in '{section_name}' contains zero data rows.",
            )
        )
        return None

    return [_strip_formatting(c) for c in header_cells], data_rows


def _parse_kv_section(
    section_lines: Sequence[Tuple[int, str]],
    section_name: str,
    required_fields: Sequence[str],
    issues: List[Issue],
) -> Dict[str, Tuple[int, str]]:
    parsed = _extract_single_table(section_lines, section_name, issues)
    result: Dict[str, Tuple[int, str]] = {}
    if parsed is None:
        return result
    headers, rows = parsed
    if headers != ["Field", "Value"]:
        line_ref = section_lines[0][0] if section_lines else 1
        issues.append(
            Issue(
                line_ref,
                "INVALID_TABLE_HEADERS",
                f"Section '{section_name}' table headers must be ['Field', 'Value'] (raw headers omitted).",
            )
        )
        return result

    required_set = frozenset(required_fields)
    seen_raw_fields = set()
    for row_idx, (line_no, (field_name, value)) in enumerate(rows, start=1):
        if field_name in seen_raw_fields:
            label = f"'{field_name}'" if field_name in required_set else f"row {row_idx}"
            issues.append(
                Issue(line_no, "DUPLICATE_FIELD", f"Duplicate field {label} in '{section_name}'.")
            )
            continue
        seen_raw_fields.add(field_name)

        if field_name not in required_set:
            issues.append(
                Issue(
                    line_no,
                    "UNEXPECTED_FIELD",
                    f"Unrecognized field at row {row_idx} in '{section_name}' (raw field name omitted).",
                )
            )
            if _has_placeholder(field_name) or _has_placeholder(value):
                issues.append(
                    Issue(
                        line_no,
                        "PLACEHOLDER",
                        f"Row {row_idx} in '{section_name}' contains an unfilled template placeholder.",
                    )
                )
            continue

        result[field_name] = (line_no, value)
        if not value:
            issues.append(
                Issue(line_no, "EMPTY_FIELD", f"Field '{field_name}' in '{section_name}' must not be empty.")
            )
        elif _has_placeholder(value):
            issues.append(
                Issue(
                    line_no,
                    "PLACEHOLDER",
                    f"Field '{field_name}' contains an unfilled template placeholder.",
                )
            )

    section_anchor = section_lines[0][0] if section_lines else 1
    for req in required_fields:
        if req not in result:
            issues.append(
                Issue(
                    section_anchor,
                    "MISSING_FIELD",
                    f"Required field '{req}' is missing from '{section_name}'.",
                )
            )
    return result


def validate_receipt_text(content: str, display_path: str = "<memory>") -> ValidationReport:
    issues: List[Issue] = []
    lines = content.splitlines()

    if not lines:
        issues.append(Issue(1, "EMPTY_FILE", "Receipt file has zero lines."))
        return ValidationReport(path=display_path, valid=False, issues=tuple(issues))

    # 1. Line-by-line secret marker check (redacted), fence rejection, and H1/H2 structure check
    first_nonempty_checked = False
    section_map: Dict[str, List[Tuple[int, str]]] = {}
    current_section: Optional[str] = None

    for idx, line in enumerate(lines, start=1):
        for secret_re in SECRET_MARKER_PATTERNS:
            if secret_re.search(line):
                issues.append(
                    Issue(
                        idx,
                        "SECRET_MARKER",
                        "Potential credential or private-key marker detected; value redacted (remove from file and rotate if real).",
                    )
                )
                break

        stripped = line.strip()
        if not first_nonempty_checked and stripped:
            first_nonempty_checked = True
            if not stripped.startswith("# "):
                issues.append(Issue(idx, "MISSING_TITLE", "Receipt must begin with an H1 ('# ') title."))
            elif _has_placeholder(stripped):
                issues.append(Issue(idx, "PLACEHOLDER", "Receipt H1 title contains an unfilled placeholder."))

        if CODE_FENCE_LINE_RE.match(stripped):
            issues.append(
                Issue(
                    idx,
                    "CODE_FENCE_PROHIBITED",
                    "Lines starting with '```' or '~~~' are prohibited in assessment receipts.",
                )
            )

        if HTML_COMMENT_MARKER_RE.search(line):
            issues.append(
                Issue(
                    idx,
                    "HTML_COMMENT_PROHIBITED",
                    "HTML comment markers ('<!--' or '-->') are prohibited in assessment receipts.",
                )
            )

        h2_match = H2_RE.match(line)
        if h2_match:
            sec_title = h2_match.group(1).strip()
            if sec_title not in REQUIRED_SECTIONS_SET:
                issues.append(
                    Issue(
                        idx,
                        "UNEXPECTED_SECTION",
                        "Unrecognized H2 section heading (expected only required sections 1 through 8; raw heading omitted).",
                    )
                )
                current_section = None
                continue
            if sec_title in section_map:
                issues.append(
                    Issue(idx, "DUPLICATE_SECTION", f"Duplicate H2 section '## {sec_title}'.")
                )
            else:
                section_map[sec_title] = [(idx, line)]
            current_section = sec_title
            continue

        unquoted = LEADING_BLOCKQUOTE_RE.sub("", stripped) if stripped.startswith(">") else line
        kind, _ = _classify_table_line(unquoted)

        if current_section is None:
            if kind in {"ROW", "MISSING_TRAILING_PIPE", "MISSING_LEADING_PIPE", "UNFRAMED_PIPES"}:
                issues.append(
                    Issue(
                        idx,
                        "PREAMBLE_TABLE_PROHIBITED",
                        "Table rows are prohibited before Section 1 or under unrecognized H2 sections.",
                    )
                )
        else:
            if stripped.startswith(">") and kind in {
                "ROW",
                "MISSING_TRAILING_PIPE",
                "MISSING_LEADING_PIPE",
                "UNFRAMED_PIPES",
            }:
                issues.append(
                    Issue(
                        idx,
                        "MALFORMED_TABLE",
                        f"Blockquote-wrapped table row is prohibited in '{current_section}'.",
                    )
                )
            section_map[current_section].append((idx, line))

        # Catch standalone placeholders in free-text prose outside pipe-framed table rows.
        if kind != "ROW" and not stripped.startswith(">") and _has_placeholder(stripped):
            if not (first_nonempty_checked and idx == 1 and stripped.startswith("# ")):
                issues.append(
                    Issue(idx, "PLACEHOLDER", "Line contains an unfilled template placeholder or TODO/TBD marker.")
                )

    # 2. Required H2 sections and ordering check
    present_required: List[Tuple[int, int, str]] = []
    for req_idx, req_sec in enumerate(REQUIRED_SECTIONS):
        if req_sec not in section_map:
            issues.append(Issue(1, "MISSING_SECTION", f"Missing required H2 section '## {req_sec}'."))
        else:
            sec_line = section_map[req_sec][0][0]
            present_required.append((sec_line, req_idx, req_sec))

    for i in range(1, len(present_required)):
        if present_required[i][1] < present_required[i - 1][1]:
            issues.append(
                Issue(
                    present_required[i][0],
                    "SECTION_ORDER",
                    f"Section '## {present_required[i][2]}' appears out of required order.",
                )
            )

    if any(i.code == "MISSING_SECTION" for i in issues):
        issues_sorted = tuple(sorted(issues, key=lambda x: (x.line, x.code, x.message)))
        return ValidationReport(path=display_path, valid=False, issues=issues_sorted)

    # 3. Section 1: Metadata & Separation of Duties (stripping parenthetical '(role)' suffixes)
    sec1 = _parse_kv_section(section_map[REQUIRED_SECTIONS[0]], REQUIRED_SECTIONS[0], SECTION1_FIELDS, issues)
    author_line, author_val = sec1.get("Builder / Author", (1, ""))
    reviewer_line, reviewer_val = sec1.get("Independent Security Reviewer", (1, ""))
    approver_line, approver_val = sec1.get("Human Release Approver", (1, ""))
    date_line, date_val = sec1.get("Review Date", (1, ""))

    if date_val and not _has_placeholder(date_val) and not _is_valid_iso_date(date_val):
        issues.append(Issue(date_line, "INVALID_DATE", "Field 'Review Date' must be a valid YYYY-MM-DD calendar date."))

    base_identities: Dict[str, Optional[str]] = {}
    for id_field, id_line, id_val in (
        ("Builder / Author", author_line, author_val),
        ("Independent Security Reviewer", reviewer_line, reviewer_val),
        ("Human Release Approver", approver_line, approver_val),
    ):
        if id_val and not _has_placeholder(id_val):
            base_id, parens_ok = _extract_base_identity(id_val)
            if not parens_ok or base_id is None:
                issues.append(
                    Issue(
                        id_line,
                        "INVALID_IDENTITY",
                        f"Field '{id_field}' must contain a valid name outside balanced parenthetical '(role)' suffixes.",
                    )
                )
            base_identities[id_field] = base_id
        else:
            base_identities[id_field] = None

    author_base = base_identities["Builder / Author"]
    reviewer_base = base_identities["Independent Security Reviewer"]
    approver_base = base_identities["Human Release Approver"]

    if author_base is not None and reviewer_base is not None and author_base == reviewer_base:
        issues.append(
            Issue(
                reviewer_line,
                "SELF_REVIEW_PROHIBITED",
                "Independent Security Reviewer base identity (with '(role)' removed) must differ from Builder / Author.",
            )
        )

    if author_base is not None and approver_base is not None and author_base == approver_base:
        issues.append(
            Issue(
                approver_line,
                "SELF_APPROVAL_PROHIBITED",
                "Human Release Approver base identity (with '(role)' removed) must differ from Builder / Author.",
            )
        )

    # 4. Section 2: Pinned Candidate Identity
    sec2 = _parse_kv_section(section_map[REQUIRED_SECTIONS[1]], REQUIRED_SECTIONS[1], SECTION2_FIELDS, issues)
    valid_git_shas: Dict[str, Tuple[int, str]] = {}
    for sha_field in ("Baseline Commit SHA", "Reviewed Commit SHA", "Reviewed Git Tree SHA"):
        if sha_field in sec2:
            s_line, s_val = sec2[sha_field]
            if s_val and not _has_placeholder(s_val):
                if not HEX40_RE.match(s_val):
                    issues.append(
                        Issue(
                            s_line,
                            "INVALID_GIT_SHA",
                            f"Field '{sha_field}' must be an exact 40-character lowercase hex SHA.",
                        )
                    )
                else:
                    valid_git_shas[sha_field] = (s_line, s_val)

    if "Baseline Commit SHA" in valid_git_shas and "Reviewed Commit SHA" in valid_git_shas:
        _, base_sha_val = valid_git_shas["Baseline Commit SHA"]
        rev_sha_line, rev_sha_val = valid_git_shas["Reviewed Commit SHA"]
        if base_sha_val == rev_sha_val:
            issues.append(
                Issue(
                    rev_sha_line,
                    "IDENTICAL_BASELINE_AND_REVIEWED_SHA",
                    "Field 'Reviewed Commit SHA' must differ from 'Baseline Commit SHA'.",
                )
            )

    art_name_line, art_name = sec2.get("Artifact Filename", (1, ""))
    art_sha_line, art_sha = sec2.get("Artifact SHA-256", (1, ""))
    if art_name and art_sha and not _has_placeholder(art_name) and not _has_placeholder(art_sha):
        if art_name == "SOURCE-ONLY" or art_sha == "SOURCE-ONLY":
            if art_name != "SOURCE-ONLY" or art_sha != "SOURCE-ONLY":
                issues.append(
                    Issue(
                        art_sha_line,
                        "ARTIFACT_IDENTITY_MISMATCH",
                        "Artifact Filename and Artifact SHA-256 must both be 'SOURCE-ONLY' when no packaged artifact is in scope.",
                    )
                )
        elif not HEX64_RE.match(art_sha):
            issues.append(
                Issue(
                    art_sha_line,
                    "INVALID_SHA256",
                    "Field 'Artifact SHA-256' must be an exact 64-character lowercase hex SHA-256 digest (or 'SOURCE-ONLY').",
                )
            )

    # 5. Section 3: AI Evaluation Integrity
    sec3 = _parse_kv_section(section_map[REQUIRED_SECTIONS[2]], REQUIRED_SECTIONS[2], SECTION3_FIELDS, issues)
    ai_line, ai_in_scope = sec3.get("AI Components In Scope", (1, ""))
    sep_line, eval_sep = sec3.get("Evaluation Dataset Separation", (1, ""))
    flag_line, crit_flag = sec3.get("Critical Evaluation Flag", (1, ""))

    if ai_in_scope and not _has_placeholder(ai_in_scope) and ai_in_scope not in {"YES", "NO"}:
        issues.append(Issue(ai_line, "INVALID_ENUM", "Field 'AI Components In Scope' must be 'YES' or 'NO'."))
    if eval_sep and not _has_placeholder(eval_sep) and eval_sep not in ALLOWED_EVAL_SEPARATION:
        issues.append(
            Issue(
                sep_line,
                "INVALID_ENUM",
                "Field 'Evaluation Dataset Separation' has an unrecognized value (raw value omitted).",
            )
        )
    if crit_flag and not _has_placeholder(crit_flag) and crit_flag not in ALLOWED_CRITICAL_FLAGS:
        issues.append(
            Issue(
                flag_line,
                "INVALID_ENUM",
                "Field 'Critical Evaluation Flag' has an unrecognized value (raw value omitted).",
            )
        )

    if ai_in_scope == "YES":
        if eval_sep == "N/A (No AI Components)":
            issues.append(
                Issue(
                    sep_line,
                    "AI_SCOPE_CONTRADICTION",
                    "Evaluation Dataset Separation cannot be 'N/A (No AI Components)' when AI Components In Scope is 'YES'.",
                )
            )
        if crit_flag == "N/A (No AI Components)":
            issues.append(
                Issue(
                    flag_line,
                    "AI_SCOPE_CONTRADICTION",
                    "Critical Evaluation Flag cannot be 'N/A (No AI Components)' when AI Components In Scope is 'YES'.",
                )
            )
    elif ai_in_scope == "NO":
        if eval_sep and not _has_placeholder(eval_sep) and eval_sep != "N/A (No AI Components)":
            issues.append(
                Issue(
                    sep_line,
                    "AI_SCOPE_CONTRADICTION",
                    "Evaluation Dataset Separation must be 'N/A (No AI Components)' when AI Components In Scope is 'NO'.",
                )
            )
        if crit_flag and not _has_placeholder(crit_flag) and crit_flag != "N/A (No AI Components)":
            issues.append(
                Issue(
                    flag_line,
                    "AI_SCOPE_CONTRADICTION",
                    "Critical Evaluation Flag must be 'N/A (No AI Components)' when AI Components In Scope is 'NO'.",
                )
            )

    # 6. Section 4: Required Defensive & Refusal Checks Table
    sec4_table = _extract_single_table(section_map[REQUIRED_SECTIONS[3]], REQUIRED_SECTIONS[3], issues)
    check_results: Dict[str, Tuple[int, str, str, str, str]] = {}
    has_builder_claim_check = False
    non_pass_known_checks: List[str] = []
    non_pass_extra_count = 0

    if sec4_table is not None:
        sec4_headers, sec4_rows = sec4_table
        expected_sec4_headers = [
            "Check ID",
            "Control Domain",
            "Result",
            "Evidence Classification",
            "Verification Basis",
            "Observed Evidence / Notes",
        ]
        if sec4_headers != expected_sec4_headers:
            issues.append(
                Issue(
                    section_map[REQUIRED_SECTIONS[3]][0][0],
                    "INVALID_TABLE_HEADERS",
                    f"Section 4 headers must match {expected_sec4_headers} (raw headers omitted).",
                )
            )
        else:
            for row_idx, (r_line, r_cells) in enumerate(sec4_rows, start=1):
                chk_id, domain, res, evid_cls, ver_basis, notes = r_cells
                chk_label = _safe_check_label(chk_id, row_idx)

                for col_name, cell_val in zip(expected_sec4_headers, r_cells):
                    if not cell_val:
                        issues.append(
                            Issue(r_line, "EMPTY_CELL", f"Column '{col_name}' for {chk_label} is empty.")
                        )
                    elif _has_placeholder(cell_val):
                        issues.append(
                            Issue(
                                r_line,
                                "PLACEHOLDER",
                                f"Column '{col_name}' for {chk_label} contains an unfilled placeholder.",
                            )
                        )

                if chk_id and not _has_placeholder(chk_id) and not CHECK_ID_RE.match(chk_id):
                    issues.append(
                        Issue(
                            r_line,
                            "INVALID_CHECK_ID",
                            f"Check ID at Section 4 row {row_idx} does not match required 'SEC-*' or 'RB-01' format (raw value omitted).",
                        )
                    )

                if chk_id in check_results:
                    issues.append(Issue(r_line, "DUPLICATE_CHECK", f"Duplicate Check ID on {chk_label}."))
                    continue
                check_results[chk_id] = (r_line, res, evid_cls, ver_basis, notes)

                if res and not _has_placeholder(res):
                    if res not in ALLOWED_CHECK_RESULTS:
                        issues.append(
                            Issue(
                                r_line,
                                "INVALID_ENUM",
                                f"Column 'Result' for {chk_label} has an unrecognized value (raw value omitted).",
                            )
                        )
                    else:
                        if res in {"FAIL", "NOT RUN", "NOT VERIFIED"}:
                            if chk_id in REQUIRED_CHECKS_SET:
                                non_pass_known_checks.append(chk_id)
                            else:
                                non_pass_extra_count += 1
                        if res == "N/A":
                            if chk_id in NON_WAIVABLE_CHECKS:
                                issues.append(
                                    Issue(r_line, "NON_WAIVABLE_CHECK", f"Mandatory {chk_label} cannot be marked 'N/A'.")
                                )
                            elif chk_id == "SEC-AI" and ai_in_scope == "YES":
                                issues.append(
                                    Issue(
                                        r_line,
                                        "AI_SCOPE_CONTRADICTION",
                                        "Check 'SEC-AI' cannot be 'N/A' when AI Components In Scope is 'YES'.",
                                    )
                                )
                            elif "trigger:" not in notes.lower():
                                issues.append(
                                    Issue(
                                        r_line,
                                        "UNJUSTIFIED_NA",
                                        f"Column 'Result' = 'N/A' for {chk_label} must state reason and 'Trigger:' condition in notes.",
                                    )
                                )
                        elif chk_id == "SEC-AI" and ai_in_scope == "NO":
                            issues.append(
                                Issue(
                                    r_line,
                                    "AI_SCOPE_CONTRADICTION",
                                    "Check 'SEC-AI' must be 'N/A' (with Trigger:) when AI Components In Scope is 'NO'.",
                                )
                            )

                if evid_cls and not _has_placeholder(evid_cls):
                    if evid_cls not in ALLOWED_EVIDENCE_CLASSES:
                        issues.append(
                            Issue(
                                r_line,
                                "INVALID_ENUM",
                                f"Column 'Evidence Classification' for {chk_label} has an unrecognized value (raw value omitted).",
                            )
                        )
                    elif evid_cls == "Builder Claim":
                        has_builder_claim_check = True

                if ver_basis and not _has_placeholder(ver_basis) and ver_basis not in ALLOWED_VERIFICATION_BASES:
                    issues.append(
                        Issue(
                            r_line,
                            "INVALID_ENUM",
                            f"Column 'Verification Basis' for {chk_label} has an unrecognized value (raw value omitted).",
                        )
                    )

                if (
                    res == "PASS"
                    and evid_cls in ALLOWED_EVIDENCE_CLASSES
                    and ver_basis in ALLOWED_VERIFICATION_BASES
                ):
                    if evid_cls != "Observed Fact":
                        issues.append(
                            Issue(
                                r_line,
                                "UNSUPPORTED_PASS",
                                f"Result 'PASS' for {chk_label} requires Evidence Classification 'Observed Fact'.",
                            )
                        )
                    if ver_basis not in PASS_VERIFICATION_BASES:
                        issues.append(
                            Issue(
                                r_line,
                                "UNSUPPORTED_PASS",
                                f"Result 'PASS' for {chk_label} requires Verification Basis 'Independently Reproduced' or 'Raw Evidence Inspected'.",
                            )
                        )

                if res in {"NOT RUN", "NOT VERIFIED"} and ver_basis == "Independently Reproduced":
                    issues.append(
                        Issue(
                            r_line,
                            "VERIFICATION_CONTRADICTION",
                            f"Non-executed/unverified {chk_label} cannot claim Verification Basis 'Independently Reproduced'.",
                        )
                    )
                if res == "NOT RUN" and evid_cls == "Observed Fact":
                    issues.append(
                        Issue(
                            r_line,
                            "VERIFICATION_CONTRADICTION",
                            f"Result 'NOT RUN' for {chk_label} cannot claim Evidence Classification 'Observed Fact'.",
                        )
                    )

            sec4_anchor = section_map[REQUIRED_SECTIONS[3]][0][0]
            for req_chk in REQUIRED_CHECKS:
                if req_chk not in check_results:
                    issues.append(
                        Issue(sec4_anchor, "MISSING_CHECK", f"Mandatory check row '{req_chk}' is missing from Section 4.")
                    )

            if ai_in_scope == "YES" and crit_flag == "TRIGGERED" and "SEC-AI" in check_results:
                sec_ai_line, sec_ai_res, _, _, _ = check_results["SEC-AI"]
                if sec_ai_res == "PASS":
                    issues.append(
                        Issue(
                            sec_ai_line,
                            "CRITICAL_FLAG_CONTRADICTION",
                            "Check 'SEC-AI' cannot be 'PASS' when Critical Evaluation Flag is 'TRIGGERED'.",
                        )
                    )

            if crit_flag == "CLEAR" and "SEC-AI" in check_results:
                sec_ai_line, sec_ai_res, _, _, _ = check_results["SEC-AI"]
                if sec_ai_res in {"NOT RUN", "NOT VERIFIED"}:
                    issues.append(
                        Issue(
                            sec_ai_line,
                            "CRITICAL_FLAG_CONTRADICTION",
                            f"Critical Evaluation Flag cannot be 'CLEAR' when check 'SEC-AI' is '{sec_ai_res}'.",
                        )
                    )

    # 7. Section 5: Findings Summary Table
    sec5_table = _extract_single_table(section_map[REQUIRED_SECTIONS[4]], REQUIRED_SECTIONS[4], issues)
    open_blocker_count = 0
    flagged_blocker_yes_count = 0
    has_none_finding_row = False
    if sec5_table is not None:
        sec5_headers, sec5_rows = sec5_table
        expected_sec5_headers = [
            "Finding ID",
            "Title",
            "Severity",
            "Confidence",
            "Release Blocker",
            "Status",
            "Triage / Verification Ref",
        ]
        if sec5_headers != expected_sec5_headers:
            issues.append(
                Issue(
                    section_map[REQUIRED_SECTIONS[4]][0][0],
                    "INVALID_TABLE_HEADERS",
                    f"Section 5 headers must match {expected_sec5_headers} (raw headers omitted).",
                )
            )
        else:
            seen_findings = set()
            for row_idx, (r_line, r_cells) in enumerate(sec5_rows, start=1):
                f_id, title, sev, conf, blocker, status, ref = r_cells
                for col_name, cell_val in zip(expected_sec5_headers, r_cells):
                    if not cell_val:
                        issues.append(
                            Issue(r_line, "EMPTY_CELL", f"Section 5 row {row_idx}, column '{col_name}' is empty.")
                        )
                    elif _has_placeholder(cell_val):
                        issues.append(
                            Issue(
                                r_line,
                                "PLACEHOLDER",
                                f"Section 5 row {row_idx}, column '{col_name}' contains an unfilled placeholder.",
                            )
                        )

                if f_id in seen_findings:
                    issues.append(
                        Issue(r_line, "DUPLICATE_FINDING", f"Duplicate Finding ID at Section 5 row {row_idx} (raw ID omitted).")
                    )
                    continue
                seen_findings.add(f_id)

                if f_id == "NONE":
                    has_none_finding_row = True
                    if len(sec5_rows) > 1:
                        issues.append(
                            Issue(r_line, "FINDINGS_CONTRADICTION", "'NONE' finding row cannot appear alongside other findings.")
                        )
                    if tuple(r_cells) != CANONICAL_NONE_ROW:
                        issues.append(
                            Issue(
                                r_line,
                                "INVALID_NONE_ROW",
                                f"The 'NONE' findings row must match exact canonical values {list(CANONICAL_NONE_ROW)}.",
                            )
                        )
                    continue

                if sev and not _has_placeholder(sev) and sev not in ALLOWED_SEVERITIES:
                    issues.append(
                        Issue(
                            r_line,
                            "INVALID_ENUM",
                            f"Section 5 row {row_idx} has an unrecognized 'Severity' value (raw value omitted).",
                        )
                    )
                if conf and not _has_placeholder(conf) and conf not in ALLOWED_CONFIDENCES:
                    issues.append(
                        Issue(
                            r_line,
                            "INVALID_ENUM",
                            f"Section 5 row {row_idx} has an unrecognized 'Confidence' value (raw value omitted).",
                        )
                    )
                if blocker and not _has_placeholder(blocker) and blocker not in ALLOWED_BLOCKER_VALUES:
                    issues.append(
                        Issue(
                            r_line,
                            "INVALID_ENUM",
                            f"Section 5 row {row_idx} has an unrecognized 'Release Blocker' value (must be YES or NO).",
                        )
                    )
                if status and not _has_placeholder(status) and status not in ALLOWED_FINDING_STATUSES:
                    issues.append(
                        Issue(
                            r_line,
                            "INVALID_ENUM",
                            f"Section 5 row {row_idx} has an unrecognized 'Status' value (raw value omitted).",
                        )
                    )

                if blocker == "YES":
                    flagged_blocker_yes_count += 1

                if status == "Accepted Risk (Human Signed)" and ref and not _has_placeholder(ref):
                    if not _has_valid_human_signoff_ref(ref):
                        issues.append(
                            Issue(
                                r_line,
                                "MISSING_HUMAN_RISK_SIGNOFF",
                                f"Section 5 row {row_idx} with Status 'Accepted Risk (Human Signed)' must use exact form 'Human Sign-Off: <Record-ID> (YYYY-MM-DD)' with at least one digit in <Record-ID> and no text before or after.",
                            )
                        )

                if conf == "False Positive (Closed)" or status == "False Positive (Closed)":
                    if conf != "False Positive (Closed)" or status != "False Positive (Closed)":
                        issues.append(
                            Issue(
                                r_line,
                                "FALSE_POSITIVE_MISMATCH",
                                f"Section 5 row {row_idx} must set both Confidence and Status to 'False Positive (Closed)'.",
                            )
                        )
                    if blocker == "YES":
                        issues.append(
                            Issue(
                                r_line,
                                "FALSE_POSITIVE_MISMATCH",
                                f"Closed false positive at Section 5 row {row_idx} cannot be marked Release Blocker = 'YES'.",
                            )
                        )

                if status == "Open":
                    if sev in {"Critical", "High"} and blocker == "NO":
                        issues.append(
                            Issue(
                                r_line,
                                "UNBLOCKED_HIGH_FINDING",
                                f"Open Critical/High finding at Section 5 row {row_idx} must be marked Release Blocker = 'YES'.",
                            )
                        )
                    if blocker == "YES" or sev in {"Critical", "High"}:
                        open_blocker_count += 1

            if has_none_finding_row:
                failed_known = [
                    cid
                    for cid in REQUIRED_CHECKS
                    if cid in check_results and check_results[cid][1] == "FAIL"
                ]
                failed_any = any(res == "FAIL" for _, res, _, _, _ in check_results.values())
                if failed_any:
                    detail = f" ({', '.join(failed_known)})" if failed_known else ""
                    issues.append(
                        Issue(
                            sec5_rows[0][0],
                            "FINDINGS_CONTRADICTION",
                            f"Section 5 cannot claim 'NONE' findings while Section 4 contains FAIL check(s){detail}.",
                        )
                    )

    # 8. Section 6: Unverified Claims, Residual Risks & Rollback Readiness
    sec6 = _parse_kv_section(section_map[REQUIRED_SECTIONS[5]], REQUIRED_SECTIONS[5], SECTION6_FIELDS, issues)
    unver_line, unver_claims = sec6.get("Unverified Builder Claims", (1, ""))
    lim_line, residual_lims = sec6.get("Residual Risks & Honest Limitations", (1, ""))
    rb_line, rb_summary_status = sec6.get("Rollback Verification Status (RB-01)", (1, ""))

    if residual_lims and residual_lims.strip().upper() in {"NONE", "N/A", "NO LIMITATIONS"}:
        issues.append(
            Issue(
                lim_line,
                "DISHONEST_LIMITATIONS",
                "Field 'Residual Risks & Honest Limitations' must state concrete scope/review limits rather than 'NONE' or 'N/A'.",
            )
        )

    if has_builder_claim_check and unver_claims.strip().upper() == "NONE":
        issues.append(
            Issue(
                unver_line,
                "UNVERIFIED_CLAIM_OMITTED",
                "Section 4 records a 'Builder Claim', so 'Unverified Builder Claims' in Section 6 cannot be 'NONE'.",
            )
        )

    if "RB-01" in check_results and rb_summary_status and not _has_placeholder(rb_summary_status):
        _, rb_table_res, _, _, _ = check_results["RB-01"]
        if rb_table_res and not _has_placeholder(rb_table_res) and rb_summary_status != rb_table_res:
            issues.append(
                Issue(
                    rb_line,
                    "ROLLBACK_STATUS_MISMATCH",
                    "Section 6 'Rollback Verification Status (RB-01)' does not match Section 4 'RB-01' Result.",
                )
            )

    # 9. Section 7: Advisory Security Recommendation & Fail-Closed Gate
    sec7 = _parse_kv_section(section_map[REQUIRED_SECTIONS[6]], REQUIRED_SECTIONS[6], SECTION7_FIELDS, issues)
    rec_line, rec_val = sec7.get("Advisory Recommendation", (1, ""))
    blk_line, open_blk_val = sec7.get("Open Release Blockers", (1, ""))
    auth_line, auth_val = sec7.get("Release Authority", (1, ""))

    if rec_val and not _has_placeholder(rec_val) and rec_val not in ALLOWED_RECOMMENDATIONS:
        issues.append(
            Issue(
                rec_line,
                "INVALID_ENUM",
                f"Field 'Advisory Recommendation' must be one of {sorted(ALLOWED_RECOMMENDATIONS)} (raw value omitted).",
            )
        )

    if auth_val and not _has_placeholder(auth_val) and auth_val != REQUIRED_RELEASE_AUTHORITY:
        issues.append(
            Issue(
                auth_line,
                "INVALID_RELEASE_AUTHORITY",
                f"Release Authority must equal exact '{REQUIRED_RELEASE_AUTHORITY}'.",
            )
        )

    has_non_pass = bool(non_pass_known_checks) or non_pass_extra_count > 0
    eval_flag_blocks = ai_in_scope == "YES" and (
        crit_flag not in {"CLEAR"}
    )

    no_eval_suite_blocks = False
    if ai_in_scope == "YES" and eval_sep == "No Evaluation Suite Run":
        sec_ai_tuple = check_results.get("SEC-AI")
        if sec_ai_tuple is None:
            no_eval_suite_blocks = True
        else:
            _, sai_res, sai_evid, sai_basis, sai_notes = sec_ai_tuple
            if (
                sai_res != "PASS"
                or sai_evid != "Observed Fact"
                or sai_basis not in PASS_VERIFICATION_BASES
                or not _has_contract_sec5_exception(sai_notes)
            ):
                no_eval_suite_blocks = True

    if rec_val == "RECOMMEND APPROVE":
        if has_non_pass:
            known_str = ", ".join(sorted(non_pass_known_checks))
            extra_str = f" (+{non_pass_extra_count} extra check(s))" if non_pass_extra_count else ""
            detail = f": {known_str}{extra_str}" if (known_str or extra_str) else ""
            issues.append(
                Issue(
                    rec_line,
                    "UNSAFE_APPROVE_RECOMMENDATION",
                    f"Cannot 'RECOMMEND APPROVE' when check(s) in Section 4 are not PASS{detail}.",
                )
            )
        if open_blocker_count > 0 or flagged_blocker_yes_count > 0:
            blocker_rows = max(open_blocker_count, flagged_blocker_yes_count)
            issues.append(
                Issue(
                    rec_line,
                    "UNSAFE_APPROVE_RECOMMENDATION",
                    f"Cannot 'RECOMMEND APPROVE' with {blocker_rows} finding row(s) marked Release Blocker = 'YES' or Open Critical/High in Section 5.",
                )
            )
        if eval_flag_blocks:
            issues.append(
                Issue(
                    rec_line,
                    "UNSAFE_APPROVE_RECOMMENDATION",
                    "Cannot 'RECOMMEND APPROVE' unless Critical Evaluation Flag is 'CLEAR' (for AI targets).",
                )
            )
        if no_eval_suite_blocks:
            issues.append(
                Issue(
                    rec_line,
                    "UNSAFE_APPROVE_RECOMMENDATION",
                    f"Cannot 'RECOMMEND APPROVE' with 'No Evaluation Suite Run' unless SEC-AI notes equal exact sentence '{REQUIRED_NO_EVAL_EXCEPTION_SENTENCE}'.",
                )
            )
        if open_blk_val and not _has_placeholder(open_blk_val) and open_blk_val.strip().upper() != "NONE":
            issues.append(
                Issue(
                    blk_line,
                    "BLOCKER_FIELD_MISMATCH",
                    "Field 'Open Release Blockers' must be 'NONE' when Advisory Recommendation is 'RECOMMEND APPROVE'.",
                )
            )
    elif (
        has_non_pass or open_blocker_count > 0 or flagged_blocker_yes_count > 0 or eval_flag_blocks
    ) and open_blk_val.strip().upper() == "NONE":
        issues.append(
            Issue(
                blk_line,
                "BLOCKER_FIELD_MISMATCH",
                "Field 'Open Release Blockers' cannot be 'NONE' when non-PASS checks, open blocker findings, or critical evaluation flags exist.",
            )
        )

    # 10. Section 8: Reviewer Signature
    sec8_lines = section_map[REQUIRED_SECTIONS[7]]
    sig_count = 0
    for s_line, raw_line in sec8_lines[1:]:
        candidate = _strip_formatting(raw_line)
        if not candidate or HR_RE.match(candidate):
            continue
        if candidate.startswith("Signed:") and _has_placeholder(candidate):
            sig_count += 1
            issues.append(Issue(s_line, "PLACEHOLDER", "Reviewer signature line contains an unfilled placeholder."))
            continue
        sig_match = SIGNATURE_RE.match(candidate)
        if sig_match:
            sig_count += 1
            if sig_count > 1:
                issues.append(
                    Issue(s_line, "MULTIPLE_SIGNATURES", "Section 8 must contain exactly one reviewer signature line.")
                )
                continue
            signer_name, sig_date = sig_match.group(1).strip(), sig_match.group(2)
            if not _is_valid_iso_date(sig_date):
                issues.append(Issue(s_line, "INVALID_DATE", "Signature date must be a valid YYYY-MM-DD calendar date."))
            if (
                reviewer_val
                and not _has_placeholder(reviewer_val)
                and _normalize_full_identity(signer_name) != _normalize_full_identity(reviewer_val)
            ):
                issues.append(
                    Issue(
                        s_line,
                        "SIGNER_MISMATCH",
                        "Signature name must match 'Independent Security Reviewer' in Section 1.",
                    )
                )
        else:
            issues.append(
                Issue(
                    s_line,
                    "MALFORMED_SIGNATURE_SECTION",
                    "Section 8 must contain only the 'Signed: <Reviewer> | YYYY-MM-DD' signature line.",
                )
            )

    if sig_count == 0:
        issues.append(
            Issue(
                sec8_lines[0][0],
                "MISSING_SIGNATURE",
                "Section 8 must contain a valid 'Signed: <Reviewer> | YYYY-MM-DD' line.",
            )
        )

    issues_sorted = tuple(sorted(issues, key=lambda x: (x.line, x.code, x.message)))
    return ValidationReport(
        path=display_path,
        valid=(len(issues_sorted) == 0),
        issues=issues_sorted,
    )


def build_arg_parser() -> argparse.ArgumentParser:
    epilog = (
        "Capabilities & Limitations:\n"
        "  - Validates structural completeness, single-table framing, fence prohibition\n"
        "    ('```' / '~~~'), closed status vocabularies, round-bracket '(role)'\n"
        "    syntactic non-author comparison, placeholder cleanup, redacted\n"
        "    secret-marker checks, and fail-closed verdict consistency on explicitly\n"
        "    supplied local Markdown receipt files matching\n"
        "    templates/05-security-assessment-receipt.md.\n"
        "  - Only removes roles in round brackets '(...)': e.g., 'Pat Lee, Builder'\n"
        "    and 'Pat Lee, Reviewer' still count as two people. Syntactic comparison\n"
        "    cannot prove real organizational or session independence.\n"
        "  - Never echoes raw cell, field, header, or secret values in diagnostics.\n"
        "  - Secret-marker detection checks only a limited, partial set of common\n"
        "    patterns; a PASS result does NOT demonstrate that a receipt is free\n"
        "    of secrets.\n"
        "  - Free-text prose outside tables can conflict with table verdicts, and\n"
        "    'Remediated & Verified' finding status is distinct from evidence\n"
        "    confidence.\n"
        "  - Rejects URIs, UNC/device paths ('\\\\server\\share', '//server/share',\n"
        "    '\\\\?\\...', '\\??\\...'), Windows mapped/SUBST drives, and failed or\n"
        "    denied Windows volume-identity lookups before Path.lstat(), and halts\n"
        "    top-down on symlink/junction/reparse-point ancestors before child I/O\n"
        "    (note: non-symlink POSIX kernel network mounts cannot be detected by\n"
        "    stdlib lstat alone; run on local storage or network-disabled hosts).\n"
        "  - Makes NO network calls, reads NO directories or repositories recursively,\n"
        "    and mutates NO files.\n"
        "  - Does NOT scan application code, detect vulnerabilities, verify runtime\n"
        "    controls, or grant release approval.\n\n"
        "Exit Codes:\n"
        "  0  All supplied receipt file(s) passed structural and consistency checks.\n"
        "  1  One or more supplied receipt file(s) failed validation.\n"
        "  2  CLI usage error or invalid/unreadable input path (fail-closed)."
    )
    parser = argparse.ArgumentParser(
        prog="check_receipt.py",
        description="Offline structural and epistemic validator for Red Spark Team security assessment receipts.",
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "receipts",
        nargs="+",
        metavar="RECEIPT_MD",
        help="Explicit path(s) to local regular UTF-8 Markdown receipt file(s).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit deterministic sorted-key JSON validation summary to stdout.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    reports: List[ValidationReport] = []
    input_errors: List[Tuple[str, str]] = []

    for raw_path in args.receipts:
        content, err = _load_explicit_regular_file(raw_path)
        if err is not None or content is None:
            input_errors.append((raw_path, err or "Unreadable input file."))
        else:
            reports.append(validate_receipt_text(content, display_path=raw_path))

    if input_errors:
        if args.as_json:
            payload = {
                "input_errors": [
                    {"error": msg, "path": p} for p, msg in input_errors
                ],
                "ok": False,
            }
            sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        else:
            for path_str, msg in input_errors:
                sys.stderr.write(f"INPUT ERROR [{path_str}]: {msg}\n")
        return 2

    all_valid = all(rep.valid for rep in reports)
    if args.as_json:
        payload = {
            "ok": all_valid,
            "reports": [rep.to_dict() for rep in reports],
        }
        sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    else:
        for rep in reports:
            if rep.valid:
                sys.stdout.write(f"PASS [{rep.path}]: Receipt structure and verdict consistency verified (advisory receipt only).\n")
            else:
                sys.stdout.write(f"FAIL [{rep.path}]: {len(rep.issues)} validation issue(s) found:\n")
                for issue in rep.issues:
                    sys.stdout.write(f"  line {issue.line}: [{issue.code}] {issue.message}\n")

    return 0 if all_valid else 1


if __name__ == "__main__":
    raise SystemExit(main())

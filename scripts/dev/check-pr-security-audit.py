#!/usr/bin/env python3
"""GitHub PR Risk-Scaled Dual-Provider Transparent Security Audit Gate & seal helper.

Validates Pull Requests targeting the protected base branch using only Python
standard-library primitives (`hashlib`, `hmac`, `secrets`, `datetime`, `urllib`,
`argparse`, `json`, `re`):

- **Risk scaling:**
  - PRs touching ONLY documentation (`docs/**/*.md` excluding workflow governance,
    or root `README.md`/`MODERN_UI.md`/`RELEASE_NOTES.md`/`CONTRIBUTING.md`) or
    test suites (`tests/**`, `src/Kp2aModern.Tests/**`, `src/Kp2aAutofillParser.Tests/**`)
    qualify for `"light"` mode: one authorized independent `peer` `PASS` audit/review
    on exact `HEAD` (any `FAIL`/`BLOCKED` still blocks merge).
  - All other PRs (anything touching production code, passwords, encryption, sync,
    autofill, signing, CI `.github/**`, `scripts/**`, manifests, build files, or
    agent/workflow governance) require `"full"` mode: independent `PASS` audits on
    exact `HEAD` from two distinct allowlisted providers (`antigravity`, `claude`,
    `codex`, `human`) covering both `Audit-Role: peer` and `Audit-Role: author`,
    even when both providers post through the same GitHub user account.
- **Cryptographic commit-reveal & blindness enforcement (`full` mode):**
  - Every non-`human` `author` `PASS` report requires an unedited authorized
    `<!-- agent-handoff:v1 ... -->` issue comment pre-committing
    `author_audit_commitment: sha256:<hex>` for `HEAD` posted at or before the
    peer audit, and an author reveal posted strictly after the peer audit
    (with the peer audit not edited after the reveal).
  - The full `author` report (marker, commit, allowlisted provider, `author` role,
    `PASS` status, and all 5 required `###` headings) is verified strictly inside
    `<!-- sealed-audit-start -->...<!-- sealed-audit-end -->` in constant time.
- **2-hour handoff timeout enforcement (`--check-timeouts`):**
  - Scans open non-draft PRs targeting the protected base branch for active
    `action-required:<agent>` labels older than 2 hours (measured from the latest
    of the authorized handoff comment and the label-added event), notes any
    authorized `<!-- agent-started:v1 ... -->` marker, posts an idempotent
    `<!-- agent-timeout:v1 ... -->` escalation, and swaps the label to
    `action-required:human`.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
import posixpath
import re
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

CONTEXT_NAME = "security-audit/transparent-review"
AUTHORIZED_ASSOCIATIONS = {"OWNER", "MEMBER", "COLLABORATOR"}
ALLOWED_PROVIDERS = {"antigravity", "claude", "codex", "human"}
AGENT_PROVIDERS = ALLOWED_PROVIDERS - {"human"}
ACTION_REQUIRED_PREFIX = "action-required:"
HUMAN_ACTION_LABEL = f"{ACTION_REQUIRED_PREFIX}human"
DEFAULT_TIMEOUT_MINUTES = 120
EPOCH_MIN = datetime.min.replace(tzinfo=timezone.utc)

LIGHT_ROOT_DOCS = {"README.md", "MODERN_UI.md", "RELEASE_NOTES.md", "CONTRIBUTING.md"}
LIGHT_TEST_PREFIXES = ("tests/", "src/Kp2aModern.Tests/", "src/Kp2aAutofillParser.Tests/")
GOVERNANCE_DOCS = {"docs/CROSS_AGENT_WORKFLOW.md"}

REPORT_MARKER_RE = re.compile(
    r"(?:^[ ]{0,3}<!--\s*security-audit-report\s*-->[ \t]*$|^[ ]{0,3}#{1,6}[ \t]+Security Audit(?:[ \t]+#+)?[ \t]*$)",
    re.IGNORECASE | re.MULTILINE,
)
RAW_COMMIT_LINE_RE = re.compile(
    r"^[ ]{0,3}(?:[-*][ \t]*)?\*{0,2}Audited-Commit\*{0,2}[ \t]*:(.*)$",
    re.IGNORECASE | re.MULTILINE,
)
COMMIT_LINE_RE = re.compile(
    r"^[ ]{0,3}(?:[-*][ \t]*)?\*{0,2}Audited-Commit\*{0,2}[ \t]*:[ \t]*(?:\*{1,2}[ \t]*)?`?([0-9a-fA-F]{12,40})`?\*{0,2}[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)
SHORT_HEX_TOKEN_RE = re.compile(r"`?([0-9a-fA-F]{4,40})`?")

RAW_STATUS_LINE_RE = re.compile(
    r"^[ ]{0,3}(?:[-*][ \t]*)?\*{0,2}Audit-Status\*{0,2}[ \t]*:(.*)$",
    re.IGNORECASE | re.MULTILINE,
)
STATUS_LINE_RE = re.compile(
    r"^[ ]{0,3}(?:[-*][ \t]*)?\*{0,2}Audit-Status\*{0,2}[ \t]*:[ \t]*(?:\*{1,2}[ \t]*)?`?(PASS|FAIL|BLOCKED)`?\*{0,2}[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)
PROVIDER_LINE_RE = re.compile(
    r"^[ ]{0,3}(?:[-*][ \t]*)?\*{0,2}Audited-By\*{0,2}[ \t]*:[ \t]*(?:\*{1,2}[ \t]*)?`?([a-z0-9][a-z0-9._-]{1,31})`?\*{0,2}[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)
ROLE_LINE_RE = re.compile(
    r"^[ ]{0,3}(?:[-*][ \t]*)?\*{0,2}Audit-Role\*{0,2}[ \t]*:[ \t]*(?:\*{1,2}[ \t]*)?`?(author|peer)`?\*{0,2}[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)
RAW_NONCE_LINE_RE = re.compile(
    r"^[ ]{0,3}(?:[-*][ \t]*)?\*{0,2}Audit-Commitment-Nonce\*{0,2}[ \t]*:(.*)$",
    re.IGNORECASE | re.MULTILINE,
)
NONCE_LINE_RE = re.compile(
    r"^[ ]{0,3}(?:[-*][ \t]*)?\*{0,2}Audit-Commitment-Nonce\*{0,2}[ \t]*:[ \t]*(?:\*{1,2}[ \t]*)?`?([0-9a-fA-F]{16,128})`?\*{0,2}[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)
FULL_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")

EXACT_REPORT_COMMENT_RE = re.compile(r"^\s*security-audit-report\s*$", re.IGNORECASE)
HANDOFF_COMMENT_PREFIX_RE = re.compile(r"^\s*agent-handoff:v1\s*(?:\n|$)", re.IGNORECASE)
STARTED_COMMENT_PREFIX_RE = re.compile(r"^\s*agent-started:v1\s*(?:\n|$)", re.IGNORECASE)
TIMEOUT_COMMENT_PREFIX_RE = re.compile(r"^\s*agent-timeout:v1\s*(?:\n|$)", re.IGNORECASE)

HANDOFF_RAW_SHA_RE = re.compile(r"^[ \t]*head_sha[ \t]*:(.*)$", re.IGNORECASE | re.MULTILINE)
HANDOFF_SHA_RE = re.compile(r"^[ \t]*head_sha[ \t]*:[ \t]*`?([0-9a-fA-F]{12,40})`?[ \t]*$", re.IGNORECASE | re.MULTILINE)
HANDOFF_RAW_COMMITMENT_RE = re.compile(r"^[ \t]*author_audit_commitment[ \t]*:(.*)$", re.IGNORECASE | re.MULTILINE)
HANDOFF_NONE_COMMITMENT_RE = re.compile(r"^[ \t]*`?none`?[ \t]*$", re.IGNORECASE)
HANDOFF_COMMITMENT_RE = re.compile(
    r"^[ \t]*author_audit_commitment[ \t]*:[ \t]*`?sha256:([0-9a-fA-F]{64})`?[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)
HANDOFF_RAW_AUTHOR_RE = re.compile(r"^[ \t]*author[ \t]*:(.*)$", re.IGNORECASE | re.MULTILINE)
HANDOFF_AUTHOR_RE = re.compile(
    r"^[ \t]*author[ \t]*:[ \t]*`?([a-z0-9][a-z0-9._-]{1,31})`?[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)
HANDOFF_TO_RE = re.compile(
    r"^[ \t]*to[ \t]*:[ \t]*`?([a-z0-9][a-z0-9._-]{1,31})`?[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)
HANDOFF_STATUS_RE = re.compile(
    r"^[ \t]*status[ \t]*:[ \t]*`?([a-z0-9_-]{1,32})`?[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)
HANDOFF_ID_RE = re.compile(
    r"^[ \t]*id[ \t]*:[ \t]*`?([a-z0-9._-]{1,64})`?[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)

STARTED_AGENT_RE = re.compile(
    r"^[ \t]*agent[ \t]*:[ \t]*`?([a-z0-9][a-z0-9._-]{1,31})`?[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)
TIMEOUT_AGENT_RE = re.compile(
    r"^[ \t]*agent[ \t]*:[ \t]*`?([a-z0-9][a-z0-9._-]{1,31})`?[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)

SEALED_START_RE = re.compile(r"^[ ]{0,3}<!--\s*sealed-audit-start\s*-->[ \t]*$", re.IGNORECASE)
SEALED_END_RE = re.compile(r"^[ ]{0,3}<!--\s*sealed-audit-end\s*-->[ \t]*$", re.IGNORECASE)

REQUIRED_SECTION_RES: List[Tuple[str, re.Pattern[str]]] = [
    (
        "Scope / Threat Surface",
        re.compile(r"^[ ]{0,3}#{2,4}[ \t][^\n]*\b(scope|threat[ \t]+surface|attack[ \t]+surface)\b", re.IGNORECASE | re.MULTILINE),
    ),
    (
        "Secrets / Memory / Clipboard",
        re.compile(r"^[ ]{0,3}#{2,4}[ \t][^\n]*\b(secrets?|memory|clipboard|crypto)\b", re.IGNORECASE | re.MULTILINE),
    ),
    (
        "Input / Validation / UI Safety",
        re.compile(
            r"^[ ]{0,3}#{2,4}[ \t][^\n]*\b(input|validation|injection|plain[ \t]*text|ui[ \t]+safety)\b",
            re.IGNORECASE | re.MULTILINE,
        ),
    ),
    (
        "Regression / Verification",
        re.compile(r"^[ ]{0,3}#{2,4}[ \t][^\n]*\b(regression|tests?|verification)\b", re.IGNORECASE | re.MULTILINE),
    ),
    ("Findings", re.compile(r"^[ ]{0,3}#{2,4}[ \t][^\n]*\bfindings\b", re.IGNORECASE | re.MULTILINE)),
]

# CommonMark-compliant fenced code block and paragraph-interrupting block delimiters.
FENCE_OPEN_RE = re.compile(r"^[ ]{0,3}(?:(`{3,})[^`\n]*|(~{3,})[^\n]*)$")
FENCE_CLOSE_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})[ \t]*$")
LIST_FENCE_OPEN_RE = re.compile(
    r"^[ ]{0,3}(?:[-*+]|\d{1,9}[.)])[ \t]+(?:(`{3,})[^`\n]*|(~{3,})[^\n]*)$"
)
LIST_FENCE_CLOSE_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})[ \t]*$")
HTML_BLOCK_OPEN_RE = re.compile(r"^[ ]{0,3}<!--")
ATX_HEADING_RE = re.compile(r"^[ ]{0,3}#{1,6}(?:[ \t]|$)")
THEMATIC_BREAK_RE = re.compile(r"^[ ]{0,3}(?:(?:\*[ \t]*){3,}|(?:-[ \t]*){3,}|(?:_[ \t]*){3,})$")
LIST_ITEM_START_RE = re.compile(r"^[ ]{0,3}(?:[-*+]|\d{1,9}[.)])[ \t]+")
IGNORED_REVIEW_STATES = {"DISMISSED", "PENDING"}


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _split_lines_strict(text: str) -> List[str]:
    """Split strictly on '\\n' after CRLF/CR normalization (preserves U+2028, U+0085, form feed)."""
    return _normalize_newlines(text).split("\n")


def canonicalize_audit_text(text: str) -> str:
    """Normalize line endings and outer whitespace for deterministic commitment hashing."""
    return _normalize_newlines(text).strip()


def compute_commitment_digest(nonce: str, report_text: str) -> str:
    """Return lowercase SHA-256 hex digest over `<nonce>\\n<canonical_report>`."""
    canonical = canonicalize_audit_text(report_text)
    payload = f"{nonce.lower()}\n{canonical}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def parse_iso_timestamp(ts: str) -> Optional[datetime]:
    """Parse an ISO-8601 GitHub timestamp using stdlib datetime."""
    cleaned = ts.strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


GOVERNANCE_DOCS_LOWER = {p.lower() for p in GOVERNANCE_DOCS}
AGENT_GOVERNANCE_NAMES = {
    "agents.md",
    "agents.override.md",
    "claude.md",
    "claude.local.md",
    "gemini.md",
}
REPO_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
TEST_DISALLOWED_FILE_NAMES = {
    "cmakelists.txt",
    "cmakepresets.json",
    "cmakeuserpresets.json",
    "makefile",
    "package.json",
    "package-lock.json",
    "packages.lock.json",
    "tsconfig.json",
    "global.json",
    "pipfile",
    "pipfile.lock",
    "pyproject.toml",
    "setup.cfg",
    "setup.py",
}
LIGHT_TEST_ALLOWED_EXTS = (
    ".cpp",
    ".cc",
    ".cxx",
    ".h",
    ".hpp",
    ".cs",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".json",
    ".txt",
    ".md",
    ".kdb",
    ".kdbx",
    ".key",
    ".keyx",
    ".xml",
    ".1pux",
    ".wordlist",
    ".csv",
    ".html",
)


def is_valid_repo_name(repo: str) -> bool:
    """Validate owner/repo format and reject dot-only path segments."""
    if not REPO_NAME_RE.match(repo):
        return False
    owner, name = repo.split("/", 1)
    return owner not in {".", ".."} and name not in {".", ".."}


def extract_changed_paths(
    pr_files: List[Any],
    expected_count: Optional[int] = None,
) -> Optional[List[str]]:
    """Extract both `filename` and `previous_filename` from GitHub PR file entries; fail closed on truncation."""
    if not isinstance(pr_files, list) or not pr_files:
        return None
    if expected_count is not None and len(pr_files) < expected_count:
        return None

    paths: List[str] = []
    for item in pr_files:
        if not isinstance(item, dict):
            return None
        fname = item.get("filename")
        if not isinstance(fname, str) or not fname.strip():
            return None
        paths.append(fname)
        prev = item.get("previous_filename")
        if prev is not None:
            if not isinstance(prev, str) or not prev.strip():
                return None
            paths.append(prev)
    return paths


def _is_disallowed_test_config_or_manifest(base: str) -> bool:
    if base in TEST_DISALLOWED_FILE_NAMES:
        return True
    if ".config." in base or base.endswith(".config"):
        return True
    if base.startswith(("tsconfig.", "directory.build.")):
        return True
    if ("requirements" in base or "constraints" in base) and base.endswith(".txt"):
        return True
    if base.endswith((".runner.json", ".runtimeconfig.json", ".deps.json")):
        return True
    return False


def classify_pr_risk(changed_files: Optional[List[str]]) -> str:
    """Return 'light' only when changed_files is non-empty and every file is docs-only or tests-only."""
    if not changed_files:
        return "full"

    for raw_path in changed_files:
        norm = posixpath.normpath(raw_path.replace("\\", "/").lstrip("/"))
        if not norm or norm.startswith("..") or "/../" in norm:
            return "full"
        lower = norm.lower()
        parts = lower.split("/")
        base = parts[-1]
        if lower in GOVERNANCE_DOCS_LOWER:
            return "full"
        if base in AGENT_GOVERNANCE_NAMES or any(part.startswith(".") for part in parts):
            return "full"
        if norm in LIGHT_ROOT_DOCS:
            continue
        if norm.startswith("docs/") and lower.endswith(".md"):
            continue
        if any(norm.startswith(prefix) for prefix in LIGHT_TEST_PREFIXES):
            if _is_disallowed_test_config_or_manifest(base):
                return "full"
            if not base.endswith(LIGHT_TEST_ALLOWED_EXTS):
                return "full"
            continue
        return "full"

    return "light"


def _match_fence_open(line: str) -> Optional[Tuple[str, int, bool]]:
    m = FENCE_OPEN_RE.match(line)
    if m:
        token = m.group(1) or m.group(2)
        return token[0], len(token), False
    lm = LIST_FENCE_OPEN_RE.match(line)
    if lm:
        token = lm.group(1) or lm.group(2)
        return token[0], len(token), True
    return None


def _is_fence_close(line: str, fence_char: str, fence_len: int, from_list: bool = False) -> bool:
    pattern = LIST_FENCE_CLOSE_RE if from_list else FENCE_CLOSE_RE
    m = pattern.match(line)
    return bool(m and m.group(1)[0] == fence_char and len(m.group(1)) >= fence_len)


def _find_exact_tick_run(line: str, start: int, tick_len: int) -> Optional[int]:
    """Return index right after the first backtick run of exact length `tick_len` at/after `start`, or None."""
    n = len(line)
    pos = start
    while pos < n:
        idx = line.find("`", pos)
        if idx == -1:
            return None
        close_end = idx
        while close_end < n and line[close_end] == "`":
            close_end += 1
        if close_end - idx == tick_len:
            return close_end
        pos = close_end
    return None


def _is_paragraph_interrupting_block(line: str) -> bool:
    """Return True if `line` opens a CommonMark block that interrupts an active paragraph."""
    if line.strip() == "" or line.startswith("\t") or line.startswith("    "):
        return True
    if line.lstrip(" ").startswith(">") or _match_fence_open(line) is not None:
        return True
    if (
        HTML_BLOCK_OPEN_RE.match(line)
        or ATX_HEADING_RE.match(line)
        or THEMATIC_BREAK_RE.match(line)
        or LIST_ITEM_START_RE.match(line)
    ):
        return True
    return False


def _index_paragraph_tick_runs(lines: List[str], start_idx: int) -> Tuple[Dict[int, int], int]:
    """Scan once forward through the current paragraph and map each backtick run length to its last line index."""
    last_line_for_len: Dict[int, int] = {}
    end_idx = len(lines)
    for idx in range(start_idx, len(lines)):
        line = lines[idx]
        if idx > start_idx and _is_paragraph_interrupting_block(line):
            end_idx = idx
            break
        n = len(line)
        pos = 0
        while pos < n:
            tick = line.find("`", pos)
            if tick == -1:
                break
            end = tick
            while end < n and line[end] == "`":
                end += 1
            last_line_for_len[end - tick] = idx
            pos = end
    return last_line_for_len, end_idx


def _scan_markdown_lines(
    body: str,
    *,
    preserve_handoff: bool = False,
    preserve_started: bool = False,
    preserve_timeout: bool = False,
    extract_sealed: bool = False,
) -> Tuple[str, bool, Optional[str], Dict[str, List[str]]]:
    """Shared CommonMark-ordered single-pass O(N) scanner for fences, quotes, indented code, HTML comments, and sealed blocks.

    Returns `(cleaned_text, ended_in_unclosed_comment, sealed_payload, structured_blocks)`.
    Inline code spans (`...`, including multi-line spans bounded by paragraph-interrupting
    blocks) are skipped when searching for `<!--` so quoting a comment opener inside
    backticks does not open an HTML comment.
    """
    cleaned_lines: List[str] = []
    fence_char: Optional[str] = None
    fence_len = 0
    fence_from_list = False
    in_html_comment = False
    keep_comment_kind: Optional[str] = None
    keep_comment_offset = 0
    html_buf: List[str] = []
    code_span_ticks = 0
    para_last_tick_line: Optional[Dict[int, int]] = None
    para_end_idx = -1

    capturing_sealed = False
    inner_fence_char: Optional[str] = None
    inner_fence_len = 0
    inner_fence_from_list = False
    sealed_lines: List[str] = []
    sealed_result: Optional[str] = None
    structured_blocks: Dict[str, List[str]] = {"handoff": [], "started": [], "timeout": []}

    def _match_structured_comment(inner: str) -> Optional[Tuple[str, int]]:
        if preserve_handoff:
            m = HANDOFF_COMMENT_PREFIX_RE.match(inner)
            if m:
                return "handoff", m.end()
        if preserve_started:
            m = STARTED_COMMENT_PREFIX_RE.match(inner)
            if m:
                return "started", m.end()
        if preserve_timeout:
            m = TIMEOUT_COMMENT_PREFIX_RE.match(inner)
            if m:
                return "timeout", m.end()
        return None

    lines = _split_lines_strict(body)
    for line_idx, raw_line in enumerate(lines):
        if extract_sealed and capturing_sealed:
            if inner_fence_char is None:
                if SEALED_END_RE.match(raw_line):
                    sealed_result = "\n".join(sealed_lines)
                    capturing_sealed = False
                    continue
                inner_open = _match_fence_open(raw_line)
                if inner_open is not None:
                    inner_fence_char, inner_fence_len, inner_fence_from_list = inner_open
            else:
                if _is_fence_close(raw_line, inner_fence_char, inner_fence_len, inner_fence_from_list):
                    inner_fence_char = None
                    inner_fence_len = 0
                    inner_fence_from_list = False
            sealed_lines.append(raw_line)
            continue

        if fence_char is not None:
            if _is_fence_close(raw_line, fence_char, fence_len, fence_from_list):
                fence_char = None
                fence_len = 0
                fence_from_list = False
            continue

        if not in_html_comment:
            if _is_paragraph_interrupting_block(raw_line):
                code_span_ticks = 0
                para_last_tick_line = None
                para_end_idx = -1
            if raw_line.startswith("\t") or raw_line.startswith("    "):
                continue
            if raw_line.lstrip(" ").startswith(">"):
                continue
            opened = _match_fence_open(raw_line)
            if opened is not None:
                fence_char, fence_len, fence_from_list = opened
                continue
            if extract_sealed and sealed_result is None and SEALED_START_RE.match(raw_line):
                capturing_sealed = True
                inner_fence_char = None
                inner_fence_len = 0
                inner_fence_from_list = False
                sealed_lines = []
                continue

        # Scan the line for HTML comment boundaries (`<!--` / `-->`) while respecting inline code spans.
        pos = 0
        out_parts: List[str] = []
        line_len = len(raw_line)
        while pos < line_len:
            if in_html_comment:
                end_idx = raw_line.find("-->", pos)
                if end_idx == -1:
                    if keep_comment_kind is not None:
                        html_buf.append(raw_line[pos:])
                    pos = line_len
                else:
                    if keep_comment_kind is not None:
                        html_buf.append(raw_line[pos:end_idx])
                        full_inner = "\n".join(html_buf)
                        structured_blocks[keep_comment_kind].append(full_inner[keep_comment_offset:])
                        out_parts.append("<!--" + full_inner + "-->")
                    in_html_comment = False
                    keep_comment_kind = None
                    keep_comment_offset = 0
                    html_buf = []
                    pos = end_idx + 3
            elif code_span_ticks > 0:
                close_end = _find_exact_tick_run(raw_line, pos, code_span_ticks)
                if close_end is not None:
                    out_parts.append(raw_line[pos:close_end])
                    code_span_ticks = 0
                    pos = close_end
                else:
                    out_parts.append(raw_line[pos:])
                    pos = line_len
            else:
                next_comment = raw_line.find("<!--", pos)
                next_tick = raw_line.find("`", pos)
                if next_tick != -1 and (next_comment == -1 or next_tick < next_comment):
                    run_end = next_tick
                    while run_end < line_len and raw_line[run_end] == "`":
                        run_end += 1
                    tick_len = run_end - next_tick
                    code_end = _find_exact_tick_run(raw_line, run_end, tick_len)
                    if code_end is not None:
                        out_parts.append(raw_line[pos:code_end])
                        pos = code_end
                        continue
                    if para_last_tick_line is None or line_idx >= para_end_idx:
                        para_last_tick_line, para_end_idx = _index_paragraph_tick_runs(lines, line_idx)
                    if para_last_tick_line.get(tick_len, -1) > line_idx:
                        code_span_ticks = tick_len
                        out_parts.append(raw_line[pos:])
                        pos = line_len
                        continue
                    # Unmatched backtick(s): treat literally and advance past the run
                    out_parts.append(raw_line[pos:run_end])
                    pos = run_end
                    continue

                if next_comment == -1:
                    out_parts.append(raw_line[pos:])
                    pos = line_len
                elif raw_line.startswith("<!-->", next_comment):
                    # CommonMark empty comment `<!-->` closes immediately
                    out_parts.append(raw_line[pos:next_comment])
                    pos = next_comment + 5
                elif raw_line.startswith("<!--->", next_comment):
                    # CommonMark empty comment `<!--->` closes immediately
                    out_parts.append(raw_line[pos:next_comment])
                    pos = next_comment + 6
                else:
                    out_parts.append(raw_line[pos:next_comment])
                    after_open = next_comment + 4
                    end_idx = raw_line.find("-->", after_open)
                    if end_idx != -1:
                        inner = raw_line[after_open:end_idx]
                        matched = _match_structured_comment(inner)
                        if matched is not None:
                            structured_blocks[matched[0]].append(inner[matched[1] :])
                            out_parts.append(raw_line[next_comment : end_idx + 3])
                        elif EXACT_REPORT_COMMENT_RE.match(inner):
                            out_parts.append(raw_line[next_comment : end_idx + 3])
                        pos = end_idx + 3
                    else:
                        in_html_comment = True
                        rest = raw_line[after_open:]
                        matched = _match_structured_comment(rest)
                        if matched is not None:
                            keep_comment_kind, keep_comment_offset = matched
                            html_buf = [rest]
                        else:
                            keep_comment_kind = None
                            keep_comment_offset = 0
                            html_buf = []
                        pos = line_len

        emitted = "".join(out_parts)
        if emitted or (not in_html_comment and raw_line == ""):
            cleaned_lines.append(emitted)

    return "\n".join(cleaned_lines), in_html_comment, sealed_result, structured_blocks


def strip_non_authoritative_markdown_checked(
    body: str,
    *,
    preserve_handoff: bool = False,
    preserve_started: bool = False,
    preserve_timeout: bool = False,
) -> Tuple[str, bool]:
    cleaned, unclosed, _, _ = _scan_markdown_lines(
        body,
        preserve_handoff=preserve_handoff,
        preserve_started=preserve_started,
        preserve_timeout=preserve_timeout,
        extract_sealed=False,
    )
    return cleaned, unclosed


def strip_non_authoritative_markdown(
    body: str,
    *,
    preserve_handoff: bool = False,
    preserve_started: bool = False,
    preserve_timeout: bool = False,
) -> str:
    cleaned, _ = strip_non_authoritative_markdown_checked(
        body,
        preserve_handoff=preserve_handoff,
        preserve_started=preserve_started,
        preserve_timeout=preserve_timeout,
    )
    return cleaned


def extract_structured_comments(body: str, kind: str) -> List[str]:
    """Extract closed structured HTML comment payloads (`handoff`, `started`, or `timeout`) outside code/quotes in O(N)."""
    _, _, _, blocks = _scan_markdown_lines(
        body,
        preserve_handoff=(kind == "handoff"),
        preserve_started=(kind == "started"),
        preserve_timeout=(kind == "timeout"),
        extract_sealed=False,
    )
    return blocks[kind]


def extract_sealed_payload(raw_body: str) -> Optional[str]:
    _, _, sealed, _ = _scan_markdown_lines(raw_body, preserve_handoff=False, extract_sealed=True)
    return sealed


def _entry_created_timestamp(item: Dict[str, Any]) -> str:
    return str(item.get("created_at") or item.get("submitted_at") or item.get("updated_at") or "")


def _entry_created_dt(item: Dict[str, Any]) -> datetime:
    return parse_iso_timestamp(_entry_created_timestamp(item)) or EPOCH_MIN


def _entry_updated_dt(item: Dict[str, Any]) -> Optional[datetime]:
    raw = str(item.get("updated_at") or "")
    return parse_iso_timestamp(raw) if raw else None


def _entry_numeric_id(item: Dict[str, Any]) -> int:
    raw_id = item.get("id")
    if isinstance(raw_id, int):
        return raw_id
    if isinstance(raw_id, str) and raw_id.isascii() and raw_id.isdigit():
        return int(raw_id)
    return 0


def _entry_is_blocking_tiebreak(item: Dict[str, Any]) -> int:
    """Return 1 if an authorized entry carries a blocking verdict so same-second ties fail closed."""
    assoc = str(item.get("author_association") or "NONE").upper()
    if assoc not in AUTHORIZED_ASSOCIATIONS:
        return 0
    review_state = str(item.get("state") or "").strip().upper()
    if review_state in IGNORED_REVIEW_STATES:
        return 0
    if review_state == "CHANGES_REQUESTED":
        return 1
    sanitized, ended_unclosed = strip_non_authoritative_markdown_checked(item.get("body") or "")
    if ended_unclosed:
        return 1
    if not REPORT_MARKER_RE.search(sanitized):
        return 0
    verdict, status_err = _check_status_lines(sanitized)
    return 1 if (status_err is not None or verdict != "PASS") else 0


def inspect_handoff_commitments(
    head_sha: str,
    entries: List[Dict[str, Any]],
) -> Tuple[
    Optional[Tuple[str, str, str, Optional[str]]],
    Optional[str],
    Optional[Tuple[str, Optional[str]]],
]:
    """Inspect authorized issue-comment handoffs for `head_sha`.

    Returns `(earliest_commitment, declared_author, error)` where `earliest_commitment` is
    `(sha256_hex, created_ts, updated_ts, commitment_declared_author)` and `declared_author`
    is the validated `author:` provider declared by authorized HEAD handoffs.
    """
    chronological = sorted(entries, key=lambda e: (_entry_created_dt(e), _entry_numeric_id(e)))
    head_lower = head_sha.lower()
    short_head = head_sha[:7].lower()
    earliest_commitment: Optional[Tuple[str, str, str, Optional[str]]] = None
    declared_author: Optional[str] = None

    for entry in chronological:
        if "state" in entry:
            continue
        assoc = str(entry.get("author_association") or "NONE").upper()
        if assoc not in AUTHORIZED_ASSOCIATIONS:
            continue
        matched_head_handoff = False
        commitment_hex: Optional[str] = None
        entry_author: Optional[str] = None

        for block in extract_structured_comments(entry.get("body") or "", "handoff"):
            raw_shas = HANDOFF_RAW_SHA_RE.findall(block)
            valid_shas = [s.lower() for s in HANDOFF_SHA_RE.findall(block)]
            raw_commitments = HANDOFF_RAW_COMMITMENT_RE.findall(block)
            valid_commitments = [c.lower() for c in HANDOFF_COMMITMENT_RE.findall(block)]

            # Catch malformed/short head_sha when this handoff is attempting to reference HEAD
            if raw_shas and len(valid_shas) != len(raw_shas):
                for raw_val in raw_shas:
                    tok = SHORT_HEX_TOKEN_RE.search(raw_val)
                    if tok and head_lower.startswith(tok.group(1).lower()):
                        return None, None, (
                            f"Handoff comment for {short_head} has malformed or <12-char head_sha.",
                            entry.get("html_url"),
                        )
                continue

            if not valid_shas or not any(head_lower.startswith(s) for s in valid_shas):
                continue

            matched_head_handoff = True
            non_none_raw_commitments = [
                raw_val for raw_val in raw_commitments if not HANDOFF_NONE_COMMITMENT_RE.match(raw_val)
            ]
            if non_none_raw_commitments and len(valid_commitments) != len(non_none_raw_commitments):
                return None, None, (
                    f"Handoff comment for {short_head} has malformed author_audit_commitment (expected sha256:<64 hex>).",
                    entry.get("html_url"),
                )
            unique_block_commitments = list(dict.fromkeys(valid_commitments))
            if len(unique_block_commitments) > 1:
                return None, None, (
                    f"Handoff comment for {short_head} contains conflicting author_audit_commitment values.",
                    entry.get("html_url"),
                )
            if unique_block_commitments:
                if commitment_hex is not None and commitment_hex != unique_block_commitments[0]:
                    return None, None, (
                        f"Handoff comment for {short_head} contains conflicting author_audit_commitment values.",
                        entry.get("html_url"),
                    )
                commitment_hex = unique_block_commitments[0]

            raw_authors = HANDOFF_RAW_AUTHOR_RE.findall(block)
            valid_authors = [a.lower() for a in HANDOFF_AUTHOR_RE.findall(block)]
            if raw_authors:
                if len(valid_authors) != len(raw_authors):
                    return None, None, (
                        f"Handoff comment for {short_head} has malformed 'author:' field.",
                        entry.get("html_url"),
                    )
                for auth in valid_authors:
                    if auth not in ALLOWED_PROVIDERS:
                        return None, None, (
                            f"Handoff comment for {short_head} has unknown author provider '{auth}'.",
                            entry.get("html_url"),
                        )
                    if entry_author is not None and entry_author != auth:
                        return None, None, (
                            f"Handoff comment for {short_head} contains conflicting 'author:' values.",
                            entry.get("html_url"),
                        )
                    entry_author = auth

        if not matched_head_handoff:
            continue

        created_ts = str(entry.get("created_at") or "")
        updated_ts = str(entry.get("updated_at") or "")
        created_dt = parse_iso_timestamp(created_ts)
        updated_dt = parse_iso_timestamp(updated_ts)

        if created_dt is not None and updated_dt is not None and updated_dt > created_dt:
            return None, None, (
                f"Handoff comment for {short_head} was edited after creation; push a new commit to re-audit a clean HEAD SHA.",
                entry.get("html_url"),
            )

        if entry_author is not None:
            if declared_author is not None and declared_author != entry_author:
                return None, None, (
                    f"Conflicting handoff 'author:' providers ('{declared_author}' vs '{entry_author}') for {short_head}.",
                    entry.get("html_url"),
                )
            declared_author = entry_author

        if commitment_hex is not None:
            if created_dt is None or updated_dt is None:
                return None, None, (
                    f"Author audit commitment comment for {short_head} is missing valid created_at/updated_at timestamps.",
                    entry.get("html_url"),
                )
            if earliest_commitment is not None and earliest_commitment[0] != commitment_hex:
                return None, None, (
                    f"Conflicting author_audit_commitment values for {short_head}.",
                    entry.get("html_url"),
                )
            if earliest_commitment is None:
                earliest_commitment = (commitment_hex, created_ts, updated_ts, entry_author)

    return earliest_commitment, declared_author, None


def _unique_normalized_matches(pattern: re.Pattern[str], text: str, *, upper: bool = False) -> List[str]:
    values: List[str] = []
    for raw in pattern.findall(text):
        norm = raw.upper() if upper else raw.lower()
        if norm not in values:
            values.append(norm)
    return values


def _classify_commit_lines(head_sha: str, sanitized_body: str) -> Tuple[str, Optional[str]]:
    """Classify a report's Audited-Commit lines as 'current', 'stale', or 'malformed'."""
    head_lower = head_sha.lower()
    raw_lines = RAW_COMMIT_LINE_RE.findall(sanitized_body)
    if not raw_lines:
        return "malformed", "missing 'Audited-Commit'"
    all_valid = COMMIT_LINE_RE.findall(sanitized_body)
    if not all_valid or len(all_valid) != len(raw_lines):
        return "malformed", "malformed or <12-char 'Audited-Commit'"
    valid_shas = list(dict.fromkeys(s.lower() for s in all_valid))
    if len(valid_shas) > 1:
        if any(head_lower.startswith(s) for s in valid_shas):
            return "malformed", "conflicting 'Audited-Commit' values"
        return "stale", valid_shas[0]

    only_sha = valid_shas[0]
    if head_lower.startswith(only_sha):
        return "current", only_sha
    return "stale", only_sha


def _check_status_lines(sanitized_body: str) -> Tuple[Optional[str], Optional[str]]:
    """Return `(verdict_if_clean, blocking_error)` checking ALL raw Audit-Status lines."""
    raw_lines = RAW_STATUS_LINE_RE.findall(sanitized_body)
    if not raw_lines:
        return None, "missing 'Audit-Status: PASS|FAIL'"
    all_valid = STATUS_LINE_RE.findall(sanitized_body)
    if len(all_valid) != len(raw_lines):
        return None, "unparseable 'Audit-Status' line"
    valid_statuses = list(dict.fromkeys(s.upper() for s in all_valid))
    non_pass = [s for s in valid_statuses if s != "PASS"]
    if non_pass:
        return non_pass[0], f"reported Audit-Status: {non_pass[0]}"
    return "PASS", None


def _raw_has_hidden_blocking_verdict(head_sha: str, raw_body: str, sanitized_body: str) -> bool:
    """Defense-in-depth: detect blocking non-PASS verdicts for HEAD even with non-standard headings or stripped formatting."""
    norm_raw = _normalize_newlines(raw_body)
    if not RAW_STATUS_LINE_RE.search(norm_raw):
        return False
    raw_verdict, raw_status_err = _check_status_lines(norm_raw)
    if raw_status_err is None and raw_verdict == "PASS":
        return False
    raw_commit_kind, raw_commit_detail = _classify_commit_lines(head_sha, norm_raw)
    if raw_commit_kind == "stale":
        return False
    if raw_commit_kind == "malformed":
        if raw_commit_detail != "conflicting 'Audited-Commit' values":
            if not REPORT_MARKER_RE.search(norm_raw):
                return False
            raw_commits = RAW_COMMIT_LINE_RE.findall(norm_raw)
            # Do not block review prose that quotes a placeholder template such as `<HEAD>` or `<40-char-head-sha>`
            if raw_commits and all("<" in val and ">" in val for val in raw_commits):
                return False
    if REPORT_MARKER_RE.search(sanitized_body):
        san_commit_kind, _ = _classify_commit_lines(head_sha, sanitized_body)
        san_verdict, san_err = _check_status_lines(sanitized_body)
        if san_commit_kind != "stale" and (san_err is not None or san_verdict != "PASS"):
            return False
    return True


def validate_single_report(
    head_sha: str,
    provider: str,
    role: str,
    entry: Dict[str, Any],
    sanitized_body: str,
    ended_in_unclosed_comment: bool,
    review_state: str,
    risk_tier: str,
    expected_commitment: Optional[Tuple[str, str, str, Optional[str]]],
    declared_author: Optional[str],
    independent_peer_pairs: List[Tuple[Dict[str, Any], Dict[str, Any]]],
    earliest_author_entry: Optional[Dict[str, Any]],
) -> Optional[str]:
    """Validate one provider's latest report on `head_sha`. Return error string or None if PASS."""
    short_head = head_sha[:7].lower()

    if ended_in_unclosed_comment:
        return f"Security Audit by '{provider}' for {short_head} contains an unclosed HTML comment."

    verdict, status_err = _check_status_lines(sanitized_body)
    if status_err is not None or verdict != "PASS":
        return f"Security Audit by '{provider}' for {short_head} {status_err or 'did not PASS'}."

    providers = _unique_normalized_matches(PROVIDER_LINE_RE, sanitized_body)
    if providers != [provider]:
        return f"Security Audit by '{provider}' contains conflicting 'Audited-By' values for {short_head}."

    roles = _unique_normalized_matches(ROLE_LINE_RE, sanitized_body)
    if roles != [role]:
        return f"Security Audit by '{provider}' contains conflicting 'Audit-Role' values for {short_head}."

    if review_state == "CHANGES_REQUESTED":
        return f"Security Audit by '{provider}' in CHANGES_REQUESTED review cannot grant PASS for {short_head}."

    missing_sections = [name for name, pattern in REQUIRED_SECTION_RES if not pattern.search(sanitized_body)]
    if missing_sections:
        joined = ", ".join(missing_sections)
        return f"Security Audit by '{provider}' missing required section(s): {joined}."[:138]

    if role == "peer" and declared_author is not None and provider == declared_author:
        return f"Peer audit by '{provider}' cannot self-approve PR authored by '{declared_author}' for {short_head}."

    if role == "author" and declared_author is not None and provider != declared_author:
        return f"Author audit provider '{provider}' does not match handoff author '{declared_author}' on {short_head}."

    if role == "author" and risk_tier == "full":
        if expected_commitment is None:
            if provider != "human":
                return f"Missing pre-committed author_audit_commitment handoff for '{provider}' on {short_head}."
            return None

        expected_hex, commit_created_ts, commit_updated_ts, commit_declared_author = expected_commitment

        if commit_declared_author is not None and commit_declared_author != provider:
            return f"Author audit provider '{provider}' does not match handoff author '{commit_declared_author}' on {short_head}."

        commit_created_dt = parse_iso_timestamp(commit_created_ts)
        commit_updated_dt = parse_iso_timestamp(commit_updated_ts)
        if commit_created_dt is None or commit_updated_dt is None:
            return f"Author audit commitment comment for {short_head} is missing valid timestamps."
        if commit_updated_dt > commit_created_dt:
            return f"Author audit commitment comment was edited after creation for {short_head}."

        author_reveal_entry = earliest_author_entry or entry
        author_created_dt = parse_iso_timestamp(_entry_created_timestamp(author_reveal_entry))
        for earliest_peer, latest_peer in independent_peer_pairs:
            if "state" in latest_peer:
                return f"Full-mode peer audit for {short_head} must be an issue comment (PR reviews omit updated_at)."
            earliest_peer_dt = parse_iso_timestamp(_entry_created_timestamp(earliest_peer))
            latest_peer_dt = parse_iso_timestamp(_entry_created_timestamp(latest_peer))
            latest_peer_updated_dt = _entry_updated_dt(latest_peer)
            if (
                earliest_peer_dt is None
                or latest_peer_dt is None
                or latest_peer_updated_dt is None
                or author_created_dt is None
            ):
                return f"Missing timestamps to verify blind audit order for {short_head}."
            if commit_created_dt > earliest_peer_dt:
                return f"Author audit commitment was posted after peer audit for {short_head}."
            if author_created_dt <= earliest_peer_dt or author_created_dt <= latest_peer_dt:
                return f"Author audit was revealed before peer audit posted for {short_head}."
            if latest_peer_updated_dt >= author_created_dt:
                return f"Peer audit was edited after author reveal for {short_head}."

        nonce_matches = _unique_normalized_matches(NONCE_LINE_RE, sanitized_body)
        if len(nonce_matches) != 1:
            return f"Author audit by '{provider}' for {short_head} must contain one 'Audit-Commitment-Nonce'."
        nonce = nonce_matches[0]
        sealed_payload = extract_sealed_payload(entry.get("body") or "")
        if sealed_payload is None:
            return f"Author audit by '{provider}' for {short_head} is missing sealed-audit start/end markers."
        actual_hex = compute_commitment_digest(nonce, sealed_payload)
        if not hmac.compare_digest(expected_hex, actual_hex):
            return f"Author audit commitment mismatch for '{provider}' on {short_head}."

        # Validate the entire author audit strictly from inside the sealed payload (blocks header-only stub bypass).
        sealed_sanitized, sealed_unclosed = strip_non_authoritative_markdown_checked(sealed_payload)
        sealed_commit_kind, _ = _classify_commit_lines(head_sha, sealed_sanitized)
        sealed_verdict, sealed_status_err = _check_status_lines(sealed_sanitized)
        sealed_providers = _unique_normalized_matches(PROVIDER_LINE_RE, sealed_sanitized)
        sealed_roles = _unique_normalized_matches(ROLE_LINE_RE, sealed_sanitized)
        sealed_missing = [name for name, pattern in REQUIRED_SECTION_RES if not pattern.search(sealed_sanitized)]
        if (
            sealed_unclosed
            or not REPORT_MARKER_RE.search(sealed_sanitized)
            or sealed_commit_kind != "current"
            or sealed_status_err is not None
            or sealed_verdict != "PASS"
            or sealed_providers != [provider]
            or sealed_roles != ["author"]
            or sealed_missing
        ):
            return f"Sealed author payload for '{provider}' on {short_head} does not match full PASS audit report."

    return None


def evaluate_audit_entries(
    head_sha: str,
    entries: List[Dict[str, Any]],
    changed_files: Optional[List[str]] = None,
) -> Tuple[bool, str, Optional[str]]:
    """Evaluate PR comments/reviews for `head_sha` under risk-scaled rules ('full' or 'light')."""
    if not head_sha:
        return False, "Missing PR head commit SHA.", None

    short_head = head_sha[:7].lower()
    risk_tier = classify_pr_risk(changed_files)

    expected_commitment, declared_author, handoff_error = inspect_handoff_commitments(head_sha, entries)
    if handoff_error is not None:
        return False, handoff_error[0], handoff_error[1]

    # Partition authorized entries first so untrusted outsider comments are never scanned when authorized reports exist.
    authorized_candidates: List[Dict[str, Any]] = []
    unauthorized_candidates: List[Dict[str, Any]] = []
    for entry in entries:
        review_state = str(entry.get("state") or "").strip().upper()
        if review_state in IGNORED_REVIEW_STATES:
            continue
        assoc = str(entry.get("author_association") or "NONE").upper()
        if assoc in AUTHORIZED_ASSOCIATIONS:
            authorized_candidates.append(entry)
        else:
            unauthorized_candidates.append(entry)

    # Order strictly by creation time (with same-second ties breaking fail-closed toward blocking entries, then id).
    ordered = sorted(
        authorized_candidates,
        key=lambda e: (_entry_created_dt(e), _entry_is_blocking_tiebreak(e), _entry_numeric_id(e)),
        reverse=True,
    )

    authorized_reports: List[Tuple[Dict[str, Any], str, bool, str]] = []

    for entry in ordered:
        review_state = str(entry.get("state") or "").strip().upper()
        raw_body = entry.get("body") or ""
        sanitized_body, ended_unclosed = strip_non_authoritative_markdown_checked(raw_body)
        if _raw_has_hidden_blocking_verdict(head_sha, raw_body, sanitized_body):
            return (
                False,
                f"Blocking Security Audit verdict detected (hidden or non-standard format; edit/delete comment) for {short_head}."[:140],
                entry.get("html_url"),
            )
        if not REPORT_MARKER_RE.search(sanitized_body):
            continue
        authorized_reports.append((entry, sanitized_body, ended_unclosed, review_state))

    if not authorized_reports:
        unauthorized_found = any(
            REPORT_MARKER_RE.search(strip_non_authoritative_markdown(entry.get("body") or ""))
            for entry in unauthorized_candidates
        )
        if unauthorized_found:
            return False, f"Audit comment rejected (author must be OWNER/MEMBER/COLLABORATOR) for {short_head}.", None
        needed = "peer review/audit" if risk_tier == "light" else "author + peer"
        return False, f"Missing transparent Security Audit comments ({needed}) for {short_head}.", None

    # Partition reports into current HEAD, malformed commit lines (fail-closed!), and clearly stale SHAs.
    current_head_reports: List[Tuple[Dict[str, Any], str, bool, str]] = []
    malformed_commit_reports: List[Tuple[Dict[str, Any], str, bool, str, str]] = []
    earliest_author_by_provider: Dict[str, Dict[str, Any]] = {}
    earliest_sealed_reveal_entry: Optional[Dict[str, Any]] = None

    def _record_earliest_author(prov: str, item: Dict[str, Any]) -> None:
        prev = earliest_author_by_provider.get(prov)
        if prev is None or _entry_created_dt(item) < _entry_created_dt(prev):
            earliest_author_by_provider[prov] = item

    for entry, sanitized_body, ended_unclosed, review_state in authorized_reports:
        kind, detail = _classify_commit_lines(head_sha, sanitized_body)
        if kind == "current":
            current_head_reports.append((entry, sanitized_body, ended_unclosed, review_state))
        elif kind == "malformed":
            malformed_commit_reports.append(
                (entry, sanitized_body, ended_unclosed, detail or "malformed commit", review_state)
            )
        if kind != "stale":
            # Any non-stale non-peer report (even with short SHA or missing Audit-Role) counts as an early author reveal.
            entry_provs = _unique_normalized_matches(PROVIDER_LINE_RE, sanitized_body)
            entry_roles = _unique_normalized_matches(ROLE_LINE_RE, sanitized_body)
            if entry_roles != ["peer"]:
                for prov in entry_provs:
                    if prov in ALLOWED_PROVIDERS:
                        _record_earliest_author(prov, entry)
            if extract_sealed_payload(entry.get("body") or "") is not None:
                if earliest_sealed_reveal_entry is None or _entry_created_dt(entry) < _entry_created_dt(
                    earliest_sealed_reveal_entry
                ):
                    earliest_sealed_reveal_entry = entry

    # Fail closed if ANY malformed-commit report is blocking (non-PASS / unparseable status / CHANGES_REQUESTED / unclosed HTML comment)
    # OR is newer than the newest current-HEAD report.
    newest_current_dt = _entry_created_dt(current_head_reports[0][0]) if current_head_reports else EPOCH_MIN
    for entry, sanitized_body, ended_unclosed, detail, review_state in malformed_commit_reports:
        verdict, status_err = _check_status_lines(sanitized_body)
        is_blocking = (
            ended_unclosed or status_err is not None or verdict != "PASS" or review_state == "CHANGES_REQUESTED"
        )
        is_newer = not current_head_reports or _entry_created_dt(entry) >= newest_current_dt
        if is_blocking or is_newer:
            return (
                False,
                f"Audit rejected ({detail}; requires 12-40 hex Audited-Commit; edit/delete invalid comment) for {short_head}."[:140],
                entry.get("html_url"),
            )

    if not current_head_reports:
        latest, latest_body, _, _ = authorized_reports[0]
        latest_url = latest.get("html_url")
        _, stale_sha = _classify_commit_lines(head_sha, latest_body)
        return (
            False,
            f"Stale Security Audit ({(stale_sha or 'unknown')[:7]} != {short_head}); re-audit latest commit.",
            latest_url,
        )

    # Keep newest report per allowlisted Audited-By provider for current HEAD, plus earliest peer entries per provider.
    # Fail closed immediately on unknown provider, conflicting metadata, or any blocking/unparseable status.
    latest_by_provider: Dict[str, Tuple[str, Dict[str, Any], str, bool, str]] = {}
    earliest_peer_by_provider: Dict[str, Dict[str, Any]] = {}
    metadata_error: Optional[Tuple[str, Optional[str]]] = None

    for entry, sanitized_body, ended_unclosed, review_state in current_head_reports:
        providers = _unique_normalized_matches(PROVIDER_LINE_RE, sanitized_body)
        roles = _unique_normalized_matches(ROLE_LINE_RE, sanitized_body)
        verdict, status_err = _check_status_lines(sanitized_body)
        is_blocking = (
            ended_unclosed or status_err is not None or verdict != "PASS" or review_state == "CHANGES_REQUESTED"
        )

        if len(providers) != 1 or providers[0] not in ALLOWED_PROVIDERS or len(roles) != 1:
            if is_blocking:
                reason = verdict or review_state or status_err or ("unclosed HTML comment" if ended_unclosed else "FAIL")
                return (
                    False,
                    f"Blocking Security Audit ({reason}) for {short_head} blocks merge (missing/invalid Audited-By/Audit-Role).",
                    entry.get("html_url"),
                )
            if metadata_error is None:
                if not providers:
                    metadata_error = (
                        f"Security Audit for {short_head} is missing 'Audited-By: <antigravity|claude|codex|human>'.",
                        entry.get("html_url"),
                    )
                elif len(providers) > 1:
                    metadata_error = (
                        f"Security Audit for {short_head} contains conflicting 'Audited-By' values.",
                        entry.get("html_url"),
                    )
                elif providers[0] not in ALLOWED_PROVIDERS:
                    metadata_error = (
                        f"Security Audit provider '{providers[0]}' not in allowed list ({', '.join(sorted(ALLOWED_PROVIDERS))}).",
                        entry.get("html_url"),
                    )
                elif not roles:
                    metadata_error = (
                        f"Security Audit by '{providers[0]}' for {short_head} is missing 'Audit-Role: author|peer'.",
                        entry.get("html_url"),
                    )
                else:
                    metadata_error = (
                        f"Security Audit by '{providers[0]}' for {short_head} contains conflicting 'Audit-Role' values.",
                        entry.get("html_url"),
                    )
            continue

        provider = providers[0]
        role = roles[0]
        if role == "peer":
            prev = earliest_peer_by_provider.get(provider)
            if prev is None or _entry_created_dt(entry) < _entry_created_dt(prev):
                earliest_peer_by_provider[provider] = entry
        else:
            _record_earliest_author(provider, entry)
        if provider not in latest_by_provider:
            latest_by_provider[provider] = (role, entry, sanitized_body, ended_unclosed, review_state)

    if not latest_by_provider:
        assert metadata_error is not None
        return False, metadata_error[0], metadata_error[1]

    # Validate each provider's newest audit on HEAD; any FAIL/invalid blocks merge immediately.
    passing_authors: List[str] = []
    passing_peers: List[str] = []
    newest_url: Optional[str] = current_head_reports[0][0].get("html_url")

    ordered_providers = sorted(latest_by_provider.items(), key=lambda kv: 0 if kv[1][0] == "peer" else 1)
    for provider, (role, entry, sanitized_body, ended_unclosed, review_state) in ordered_providers:
        independent_peer_pairs = [
            (earliest_peer_by_provider[peer_prov], peer_latest_entry)
            for peer_prov, (peer_role, peer_latest_entry, _, _, _) in latest_by_provider.items()
            if peer_role == "peer" and peer_prov != provider and peer_prov in earliest_peer_by_provider
        ]
        earliest_author_entry = earliest_author_by_provider.get(provider)
        if role == "author" and earliest_sealed_reveal_entry is not None:
            if earliest_author_entry is None or _entry_created_dt(earliest_sealed_reveal_entry) < _entry_created_dt(
                earliest_author_entry
            ):
                earliest_author_entry = earliest_sealed_reveal_entry
        err = validate_single_report(
            head_sha,
            provider,
            role,
            entry,
            sanitized_body,
            ended_unclosed,
            review_state,
            risk_tier,
            expected_commitment,
            declared_author,
            independent_peer_pairs,
            earliest_author_entry,
        )
        if err is not None:
            return False, err, entry.get("html_url")
        if role == "author":
            passing_authors.append(provider)
        else:
            passing_peers.append(provider)

    if not passing_peers:
        authors_str = ", ".join(sorted(passing_authors))
        return (
            False,
            f"Waiting for independent peer Security Audit (have author: {authors_str}) for {short_head}.",
            newest_url,
        )

    if risk_tier == "light":
        if declared_author is None:
            return (
                False,
                f"Light-mode PR requires an authorized handoff declaring 'author:' for {short_head}.",
                newest_url,
            )
        independent_peers = [p for p in passing_peers if p != declared_author]
        if not independent_peers:
            return (
                False,
                f"Light-mode peer review cannot self-approve PR authored by '{declared_author}' for {short_head}.",
                newest_url,
            )
        peer_list = ",".join(sorted(independent_peers))
        return (
            True,
            f"Light docs/tests peer review PASS (peer: {peer_list}) for {short_head}."[:140],
            newest_url,
        )

    if not passing_authors:
        peers_str = ", ".join(sorted(passing_peers))
        return (
            False,
            f"Waiting for author Security Audit reveal (have peer: {peers_str}) for {short_head}.",
            newest_url,
        )

    author_list = ",".join(sorted(passing_authors))
    peer_list = ",".join(sorted(passing_peers))
    commitment_note = " [commitment verified]" if expected_commitment is not None else ""
    return (
        True,
        f"Dual security audit PASS (author: {author_list}; peer: {peer_list}){commitment_note} for {short_head}."[:140],
        newest_url,
    )


def github_request(
    method: str,
    url: str,
    token: str,
    payload: Optional[Dict[str, Any]] = None,
) -> Any:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "keepasswm-security-audit-gate",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw else None


def fetch_paginated(base_url: str, token: str) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    page = 1
    while True:
        sep = "&" if "?" in base_url else "?"
        url = f"{base_url}{sep}per_page=100&page={page}"
        batch = github_request("GET", url, token)
        if not isinstance(batch, list) or not batch:
            break
        results.extend(batch)
        if len(batch) < 100:
            break
        page += 1
    return results


def print_audit_template(head_sha: str) -> None:
    print(
        f"""
Required transparent Security Audit PR comment format for commit {head_sha}
(Full PRs require BOTH `Audit-Role: peer` and sealed `Audit-Role: author` from two distinct allowlisted providers;
docs/tests-only PRs require one `Audit-Role: peer` review/audit):

<!-- security-audit-report -->
## Security Audit
- **Audited-Commit:** `{head_sha}`
- **Audited-By:** `<antigravity|claude|codex|human>`
- **Audit-Role:** `<peer|author>`
- **Audit-Status:** `PASS`

### Scope & Threat Surface
- Summary of audited diff, threat boundaries, and untrusted inputs.

### Secrets, Memory & Clipboard
- Confirmation of secret lifetime, zeroization, and lock/clipboard hygiene.

### Input Validation & UI Safety
- Confirmation of escaping, scheme allowlists, path containment, and bounds checks.

### Regression Verification
- Commands run and pass counts (including added regression tests).

### Findings
- `None` (only High/Medium findings block; Low findings get a fix or short reply).
"""
    )


def should_ignore_status_forbidden(event_name: str, http_code: int) -> bool:
    """Fork PRs on pull_request receive a read-only GITHUB_TOKEN (HTTP 403 on statuses)."""
    return http_code == 403 and event_name == "pull_request"


def _read_text_input(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def validate_author_report_for_sealing(raw_report: str) -> Optional[str]:
    """Validate that an author report will pass gate extraction and content checks before sealing."""
    canonical = canonicalize_audit_text(raw_report)
    nonce = "0" * 32
    sealed_markdown = (
        f"- **Audit-Commitment-Nonce:** `{nonce}`\n\n"
        f"<!-- sealed-audit-start -->\n{canonical}\n<!-- sealed-audit-end -->\n"
    )
    extracted = extract_sealed_payload(sealed_markdown)
    if extracted is None:
        return "Report could not be extracted from sealed-audit markers (check for unclosed code fences)."
    if compute_commitment_digest(nonce, canonical) != compute_commitment_digest(nonce, extracted):
        return "Roundtrip commitment hash mismatch after sealed-payload extraction."

    sanitized, ended_unclosed = strip_non_authoritative_markdown_checked(extracted)
    if ended_unclosed:
        return "Report contains an unclosed HTML comment outside inline code/fences."
    if RAW_NONCE_LINE_RE.search(sanitized) or NONCE_LINE_RE.search(sanitized):
        return "Report must not already contain an 'Audit-Commitment-Nonce' line before sealing."
    if not REPORT_MARKER_RE.search(sanitized):
        return "Report is missing '<!-- security-audit-report -->' or '## Security Audit'."

    raw_commits = RAW_COMMIT_LINE_RE.findall(sanitized)
    valid_commits = _unique_normalized_matches(COMMIT_LINE_RE, sanitized)
    if not raw_commits or len(valid_commits) != 1 or len(COMMIT_LINE_RE.findall(sanitized)) != len(raw_commits):
        return "Report must contain a single valid 12-40 hex 'Audited-Commit' line."

    verdict, status_err = _check_status_lines(sanitized)
    if status_err is not None or verdict != "PASS":
        return f"Only PASS author reports may be sealed ({status_err or verdict})."
    if _raw_has_hidden_blocking_verdict(valid_commits[0], sealed_markdown, sanitized):
        return "Report contains a non-PASS Audit-Status line inside stripped markdown that the gate would reject."

    providers = _unique_normalized_matches(PROVIDER_LINE_RE, sanitized)
    if len(providers) != 1 or providers[0] not in ALLOWED_PROVIDERS:
        return f"Report must specify one allowed 'Audited-By' provider ({', '.join(sorted(ALLOWED_PROVIDERS))})."

    roles = _unique_normalized_matches(ROLE_LINE_RE, sanitized)
    if roles != ["author"]:
        return "Sealed author report must declare 'Audit-Role: author'."

    missing = [name for name, pattern in REQUIRED_SECTION_RES if not pattern.search(sanitized)]
    if missing:
        return f"Report is missing required section(s): {', '.join(missing)}."
    return None


def seal_file_cli(path: str) -> int:
    raw = _read_text_input(path)
    err = validate_author_report_for_sealing(raw)
    if err is not None:
        print(f"ERROR: refusing to seal invalid author audit report: {err}", file=sys.stderr)
        return 1
    nonce = secrets.token_hex(16)
    canonical = canonicalize_audit_text(raw)
    digest = compute_commitment_digest(nonce, canonical)
    sealed_markdown = (
        f"- **Audit-Commitment-Nonce:** `{nonce}`\n\n"
        f"<!-- sealed-audit-start -->\n{canonical}\n<!-- sealed-audit-end -->\n"
    )
    print(
        json.dumps(
            {
                "nonce": nonce,
                "commitment": f"sha256:{digest}",
                "sealed_markdown": sealed_markdown,
            },
            indent=2,
        )
    )
    return 0


def verify_seal_cli(path: str, nonce: str, commitment: str) -> int:
    raw = _read_text_input(path)
    expected = commitment.strip().lower()
    if expected.startswith("sha256:"):
        expected = expected[len("sha256:") :]
    actual = compute_commitment_digest(nonce.strip(), raw)
    if hmac.compare_digest(expected, actual):
        print(f"OK: commitment verified (sha256:{actual}).")
        return 0
    print(f"FAIL: commitment mismatch (expected sha256:{expected}, got sha256:{actual}).", file=sys.stderr)
    if extract_sealed_payload(raw) is not None or NONCE_LINE_RE.search(raw):
        print(
            "Hint: input appears to contain sealed-audit markers or a nonce header; "
            "--verify-seal expects the original unsealed report markdown passed to --seal.",
            file=sys.stderr,
        )
    return 1


def _is_github_actions_bot(entry: Dict[str, Any]) -> bool:
    user = entry.get("user")
    if not isinstance(user, dict):
        return False
    return str(user.get("login") or "").lower() == "github-actions[bot]" and str(user.get("type") or "") == "Bot"


def _format_utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _extract_pr_action_labels(pr: Dict[str, Any]) -> Tuple[List[Tuple[str, str]], bool]:
    """Return `(agent_labels, has_human_label)` where `agent_labels` is `[(provider, exact_label_name), ...]`."""
    agent_labels: List[Tuple[str, str]] = []
    seen_agents: set[str] = set()
    has_human = False
    for raw_label in pr.get("labels") or []:
        if not isinstance(raw_label, dict):
            continue
        name = str(raw_label.get("name") or "").strip()
        lower = name.lower()
        if not lower.startswith(ACTION_REQUIRED_PREFIX):
            continue
        target = lower[len(ACTION_REQUIRED_PREFIX) :]
        if target == "human":
            has_human = True
        elif target in AGENT_PROVIDERS and target not in seen_agents:
            seen_agents.add(target)
            agent_labels.append((target, name))
    return agent_labels, has_human


def _latest_label_added_dt(events: List[Dict[str, Any]], label_name_lower: str) -> Optional[datetime]:
    latest: Optional[datetime] = None
    for ev in events:
        if not isinstance(ev, dict) or str(ev.get("event") or "").lower() != "labeled":
            continue
        label = ev.get("label")
        if not isinstance(label, dict):
            continue
        if str(label.get("name") or "").strip().lower() != label_name_lower:
            continue
        dt = parse_iso_timestamp(str(ev.get("created_at") or ""))
        if dt is not None and (latest is None or dt > latest):
            latest = dt
    return latest


def _latest_handoff_to_agent(
    comments: List[Dict[str, Any]],
    agent: str,
) -> Tuple[Optional[datetime], Optional[str]]:
    """Return `(created_dt, handoff_id)` for the latest authorized non-terminal handoff targeting `agent`."""
    latest_dt: Optional[datetime] = None
    latest_id: Optional[str] = None
    for entry in comments:
        if not isinstance(entry, dict) or "state" in entry:
            continue
        assoc = str(entry.get("author_association") or "NONE").upper()
        if assoc not in AUTHORIZED_ASSOCIATIONS:
            continue
        dt = parse_iso_timestamp(str(entry.get("created_at") or ""))
        if dt is None:
            continue
        for block in extract_structured_comments(entry.get("body") or "", "handoff"):
            targets = _unique_normalized_matches(HANDOFF_TO_RE, block)
            if agent not in targets:
                continue
            statuses = _unique_normalized_matches(HANDOFF_STATUS_RE, block)
            if any(st in {"blocked", "ready_for_human"} for st in statuses):
                continue
            ids = _unique_normalized_matches(HANDOFF_ID_RE, block)
            if latest_dt is None or dt >= latest_dt:
                latest_dt = dt
                latest_id = ids[0] if ids else None
    return latest_dt, latest_id


def _latest_started_after(
    comments: List[Dict[str, Any]],
    agent: str,
    since_dt: datetime,
    pr_head_sha: str,
) -> Optional[datetime]:
    """Return latest authorized `agent-started:v1` timestamp for `agent` at or after `since_dt`."""
    latest_dt: Optional[datetime] = None
    head_lower = pr_head_sha.lower() if FULL_HEX_SHA_RE.match(pr_head_sha) else ""
    for entry in comments:
        if not isinstance(entry, dict) or "state" in entry:
            continue
        assoc = str(entry.get("author_association") or "NONE").upper()
        if assoc not in AUTHORIZED_ASSOCIATIONS:
            continue
        dt = parse_iso_timestamp(str(entry.get("created_at") or ""))
        if dt is None or dt < since_dt:
            continue
        for block in extract_structured_comments(entry.get("body") or "", "started"):
            agents = _unique_normalized_matches(STARTED_AGENT_RE, block)
            if agents != [agent]:
                continue
            shas = _unique_normalized_matches(HANDOFF_SHA_RE, block)
            if head_lower and shas and not any(head_lower.startswith(s) for s in shas):
                continue
            if latest_dt is None or dt > latest_dt:
                latest_dt = dt
    return latest_dt


def _has_escalation_since(
    comments: List[Dict[str, Any]],
    agent: str,
    since_dt: datetime,
) -> bool:
    """Return True if a trusted timeout or blocked handoff comment already exists at or after `since_dt`."""
    for entry in comments:
        if not isinstance(entry, dict) or "state" in entry:
            continue
        dt = parse_iso_timestamp(str(entry.get("created_at") or ""))
        if dt is None or dt < since_dt:
            continue
        assoc = str(entry.get("author_association") or "NONE").upper()
        is_authorized = assoc in AUTHORIZED_ASSOCIATIONS
        is_bot = _is_github_actions_bot(entry)
        if not (is_authorized or is_bot):
            continue
        body = entry.get("body") or ""
        for block in extract_structured_comments(body, "timeout"):
            agents = _unique_normalized_matches(TIMEOUT_AGENT_RE, block)
            if not agents or agent in agents:
                return True
        if is_authorized:
            for block in extract_structured_comments(body, "handoff"):
                statuses = _unique_normalized_matches(HANDOFF_STATUS_RE, block)
                if "blocked" in statuses:
                    return True
    return False


def evaluate_pr_timeout(
    pr: Dict[str, Any],
    comments: List[Dict[str, Any]],
    events: List[Dict[str, Any]],
    now: datetime,
    *,
    timeout_minutes: int = DEFAULT_TIMEOUT_MINUTES,
) -> Optional[Dict[str, Any]]:
    """Evaluate whether an open non-draft PR has exceeded the cross-agent handoff timeout.

    Returns an action dict `{labels_to_remove, add_human_label, should_post_comment,
    comment_body, timed_out_agents}` or `None` when no action is needed.
    """
    if pr.get("draft"):
        return None
    agent_labels, has_human = _extract_pr_action_labels(pr)
    if not agent_labels:
        return None

    now_utc = now.astimezone(timezone.utc) if now.tzinfo else now.replace(tzinfo=timezone.utc)
    threshold = timedelta(minutes=timeout_minutes)
    head_sha = str((pr.get("head") or {}).get("sha") or "")
    short_head = head_sha[:12].lower() if FULL_HEX_SHA_RE.match(head_sha) else "unknown"
    head_field = head_sha.lower() if FULL_HEX_SHA_RE.match(head_sha) else "unknown"

    evaluated: List[Dict[str, Any]] = []
    for agent, label_name in agent_labels:
        label_dt = _latest_label_added_dt(events, label_name.lower())
        handoff_dt, handoff_id = _latest_handoff_to_agent(comments, agent)
        candidates = [dt for dt in (label_dt, handoff_dt) if dt is not None]
        if candidates:
            turn_start = max(candidates)
        else:
            fallback = parse_iso_timestamp(str(pr.get("created_at") or ""))
            if fallback is None:
                continue
            turn_start = fallback
        already_escalated = _has_escalation_since(comments, agent, turn_start)
        elapsed = now_utc - turn_start
        is_timed_out = elapsed >= threshold
        started_dt = _latest_started_after(comments, agent, turn_start, head_sha)
        evaluated.append(
            {
                "agent": agent,
                "label": label_name,
                "turn_start": turn_start,
                "handoff_id": handoff_id,
                "already_escalated": already_escalated,
                "is_timed_out": is_timed_out,
                "started_dt": started_dt,
            }
        )

    if not evaluated:
        return None

    # If action-required:human is already present, only clean up stale agent labels from a prior timeout escalation.
    if has_human:
        stale_labels = [item["label"] for item in evaluated if item["already_escalated"]]
        if not stale_labels:
            return None
        return {
            "labels_to_remove": stale_labels,
            "add_human_label": False,
            "should_post_comment": False,
            "comment_body": "",
            "timed_out_agents": [item["agent"] for item in evaluated if item["already_escalated"]],
        }

    # Skip if any active agent label is still within the timeout window (avoids racing mid-swap).
    if any(not item["is_timed_out"] for item in evaluated):
        return None

    unnotified = [item for item in evaluated if not item["already_escalated"]]
    comment_body = ""
    if unnotified:
        duration_label = "2 hours" if timeout_minutes == 120 else f"{timeout_minutes} minutes"
        marker_lines = ["<!-- agent-timeout:v1"]
        summary_lines: List[str] = []
        for item in unnotified:
            turn_iso = _format_utc_iso(item["turn_start"])
            started_iso = _format_utc_iso(item["started_dt"]) if item["started_dt"] is not None else "none"
            marker_lines.append(f"agent: {item['agent']}")
            if item["handoff_id"]:
                marker_lines.append(f"in_reply_to: {item['handoff_id']}")
            marker_lines.append(f"head_sha: {head_field}")
            marker_lines.append(f"turn_started_at: {turn_iso}")
            marker_lines.append(f"started_at: {started_iso}")
            marker_lines.append(f"timeout_minutes: {timeout_minutes}")
            if item["started_dt"] is not None:
                started_note = f"`{item['agent']}` posted a started comment at `{started_iso}` but did not finish"
            else:
                started_note = f"`{item['agent']}` did not post a started comment or complete its turn"
            summary_lines.append(
                f"- `{item['label']}` has been active since `{turn_iso}` on `{short_head}` ({started_note} within {duration_label})."
            )
        marker_lines.append("-->")
        retry_labels = ", ".join(f"`{item['label']}`" for item in unnotified)
        comment_body = (
            "\n".join(marker_lines)
            + f"\n**Timeout escalation ({duration_label}):**\n"
            + "\n".join(summary_lines)
            + f"\n\nSwapping label to `{HUMAN_ACTION_LABEL}`. To retry, remove `{HUMAN_ACTION_LABEL}` and add {retry_labels}."
        )

    return {
        "labels_to_remove": [item["label"] for item in evaluated],
        "add_human_label": True,
        "should_post_comment": bool(unnotified),
        "comment_body": comment_body,
        "timed_out_agents": [item["agent"] for item in evaluated],
    }


def check_timeouts_cli(
    *,
    timeout_minutes: int = DEFAULT_TIMEOUT_MINUTES,
    dry_run: bool = False,
) -> int:
    if timeout_minutes < 1:
        print(f"ERROR: --timeout-minutes must be >= 1 (got {timeout_minutes}).", file=sys.stderr)
        return 2

    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    target_branch = os.environ.get("TARGET_BRANCH", "").strip()

    if not repo or not token:
        print("ERROR: GITHUB_REPOSITORY and GITHUB_TOKEN are required for --check-timeouts.", file=sys.stderr)
        return 2
    if not is_valid_repo_name(repo):
        print(f"ERROR: GITHUB_REPOSITORY must be owner/repo format (got '{repo}').", file=sys.stderr)
        return 2
    parsed_api = urllib.parse.urlparse(api_url)
    if parsed_api.scheme != "https" or not parsed_api.netloc:
        print(f"ERROR: GITHUB_API_URL must be an https:// URL (got '{api_url}').", file=sys.stderr)
        return 2

    if not target_branch:
        repo_meta = github_request("GET", f"{api_url}/repos/{repo}", token)
        target_branch = str((repo_meta or {}).get("default_branch") or "").strip()
        if not target_branch:
            print(f"ERROR: could not determine default branch for '{repo}'.", file=sys.stderr)
            return 2

    encoded_base = urllib.parse.quote(target_branch, safe="")
    open_prs = fetch_paginated(f"{api_url}/repos/{repo}/pulls?state=open&base={encoded_base}", token)
    now = datetime.now(timezone.utc)
    errors = 0
    escalated = 0

    for pr in open_prs:
        if not isinstance(pr, dict) or pr.get("draft"):
            continue
        if (pr.get("base") or {}).get("ref") != target_branch:
            continue
        agent_labels, _ = _extract_pr_action_labels(pr)
        if not agent_labels:
            continue
        pr_num = pr.get("number")
        if not isinstance(pr_num, int) or pr_num <= 0:
            continue
        try:
            comments = fetch_paginated(f"{api_url}/repos/{repo}/issues/{pr_num}/comments", token)
            events = fetch_paginated(f"{api_url}/repos/{repo}/issues/{pr_num}/events", token)
            action = evaluate_pr_timeout(pr, comments, events, now, timeout_minutes=timeout_minutes)
            if action is None:
                print(f"PR #{pr_num}: no timeout escalation needed.")
                continue
            escalated += 1
            if dry_run:
                print(
                    f"[dry-run] PR #{pr_num}: would escalate {action['timed_out_agents']} "
                    f"(post_comment={action['should_post_comment']}, add_human={action['add_human_label']}, "
                    f"remove={action['labels_to_remove']})."
                )
                continue
            if action["should_post_comment"]:
                github_request(
                    "POST",
                    f"{api_url}/repos/{repo}/issues/{pr_num}/comments",
                    token,
                    {"body": action["comment_body"]},
                )
            if action["add_human_label"]:
                github_request(
                    "POST",
                    f"{api_url}/repos/{repo}/issues/{pr_num}/labels",
                    token,
                    {"labels": [HUMAN_ACTION_LABEL]},
                )
            for label_name in action["labels_to_remove"]:
                encoded_label = urllib.parse.quote(label_name, safe="")
                try:
                    github_request("DELETE", f"{api_url}/repos/{repo}/issues/{pr_num}/labels/{encoded_label}", token)
                except urllib.error.HTTPError as exc:
                    if exc.code != 404:
                        raise
            print(
                f"PR #{pr_num}: escalated {action['timed_out_agents']} to {HUMAN_ACTION_LABEL} "
                f"(posted_comment={action['should_post_comment']}, removed={action['labels_to_remove']})."
            )
        except urllib.error.HTTPError as exc:
            errors += 1
            err_body = exc.read().decode("utf-8", errors="replace")[:300]
            print(f"ERROR processing timeout check for PR #{pr_num}: HTTP {exc.code}: {err_body}", file=sys.stderr)
        except Exception as exc:
            errors += 1
            print(f"ERROR processing timeout check for PR #{pr_num}: {exc}", file=sys.stderr)

    print(
        f"Checked {len(open_prs)} open PR(s) targeting '{target_branch}' in {repo}: "
        f"{escalated} escalation(s), {errors} error(s)."
    )
    return 1 if errors else 0


def _make_report(
    head: str,
    provider: str,
    role: str,
    status: str = "PASS",
    extra_sections: str = "",
) -> str:
    return (
        "<!-- security-audit-report -->\n"
        "## Security Audit\n"
        f"- **Audited-Commit:** `{head}`\n"
        f"- **Audited-By:** `{provider}`\n"
        f"- **Audit-Role:** `{role}`\n"
        f"- **Audit-Status:** `{status}`\n\n"
        "### Scope & Threat Surface\nReviewed diff and trust boundaries.\n"
        "### Secrets, Memory & Clipboard\nNo secret retention or clipboard leaks.\n"
        "### Input Validation & UI Safety\nPlainText rendering and URL parsing enforced.\n"
        "### Regression Verification\nAll unit & regression tests pass.\n"
        "### Findings\nNone.\n"
        f"{extra_sections}"
    )


def _make_sealed_round(
    head: str,
    author_provider: str,
    author_report: str,
    *,
    nonce: str = "0123456789abcdef0123456789abcdef",
    commit_ts: str = "2026-12-09T10:00:00Z",
    commit_updated_ts: Optional[str] = None,
    reveal_ts: str = "2026-12-09T10:10:00Z",
) -> Tuple[Dict[str, Any], Dict[str, Any], str]:
    digest = compute_commitment_digest(nonce, author_report)
    handoff_body = (
        f"<!-- agent-handoff:v1\n"
        f"id: pr1-r1\n"
        f"from: {author_provider}\n"
        f"to: claude\n"
        f"author: {author_provider}\n"
        f"head_sha: {head}\n"
        f"round: 1\n"
        f"status: waiting_for_peer\n"
        f"author_audit_commitment: sha256:{digest}\n"
        f"-->\n"
        "Ready for blind peer review and security audit."
    )
    reveal_body = (
        f"- **Audit-Commitment-Nonce:** `{nonce}`\n\n"
        f"<!-- sealed-audit-start -->\n{canonicalize_audit_text(author_report)}\n<!-- sealed-audit-end -->\n"
    )
    handoff_entry = {
        "body": handoff_body,
        "author_association": "OWNER",
        "user": {"login": "wmdanor"},
        "created_at": commit_ts,
        "updated_at": commit_updated_ts if commit_updated_ts is not None else commit_ts,
        "html_url": "https://example.invalid/comment/handoff",
    }
    reveal_entry = {
        "body": reveal_body,
        "author_association": "OWNER",
        "user": {"login": "wmdanor"},
        "created_at": reveal_ts,
        "updated_at": reveal_ts,
        "html_url": "https://example.invalid/comment/reveal",
    }
    return handoff_entry, reveal_entry, digest


def run_self_test() -> int:
    head = "0123456789abcdef0123456789abcdef01234567"
    author_body = _make_report(head, "antigravity", "author")
    peer_body = _make_report(head, "claude", "peer")
    peer_entry = {
        "body": peer_body,
        "author_association": "OWNER",
        "user": {"login": "wmdanor"},
        "created_at": "2026-12-09T10:05:00Z",
        "updated_at": "2026-12-09T10:05:00Z",
        "html_url": "https://example.invalid/comment/peer",
    }
    handoff_entry, reveal_entry, digest = _make_sealed_round(head, "antigravity", author_body)
    light_handoff = {
        "body": (
            f"<!-- agent-handoff:v1\nid: pr1-r1-light\nfrom: antigravity\nto: claude\n"
            f"author: antigravity\nhead_sha: {head}\nrisk: light\nround: 1\n"
            f"status: waiting_for_peer\nauthor_audit_commitment: none\n-->\n"
            "Ready for light peer review."
        ),
        "author_association": "OWNER",
        "user": {"login": "wmdanor"},
        "created_at": "2026-12-09T10:00:00Z",
        "updated_at": "2026-12-09T10:00:00Z",
        "html_url": "https://example.invalid/comment/light-handoff",
    }

    # 1. Risk classification (light vs full)
    assert classify_pr_risk(["README.md", "docs/GUIDE.md"]) == "light"
    assert classify_pr_risk(["tests/TestVaultSession.cpp", "src/Kp2aModern.Tests/FooTests.cs"]) == "light"
    assert classify_pr_risk(["docs/CROSS_AGENT_WORKFLOW.md"]) == "full"
    assert classify_pr_risk(["README.md", "src/core/VaultSession.cpp"]) == "full"
    assert classify_pr_risk([".github/workflows/ci.yml"]) == "full"
    assert classify_pr_risk(["scripts/dev/check-pr-security-audit.py"]) == "full"
    assert classify_pr_risk(["AGENTS.md"]) == "full"
    assert classify_pr_risk([]) == "full"
    assert classify_pr_risk(None) == "full"

    # 2. Light PR (docs/tests only) passes with authorized handoff declaring author + independent peer PASS (also allows commitment: none)
    ok, msg, _ = evaluate_audit_entries(
        head, [light_handoff, peer_entry], changed_files=["README.md", "tests/unit.test.ts"]
    )
    assert ok and "Light docs/tests peer review PASS" in msg, msg

    # 3. Light PR still blocks on FAIL
    fail_peer_entry = {**peer_entry, "body": _make_report(head, "claude", "peer", status="FAIL")}
    ok, msg, _ = evaluate_audit_entries(head, [light_handoff, fail_peer_entry], changed_files=["README.md"])
    assert not ok and "FAIL" in msg, msg

    # 4. Missing audit comment
    ok, msg, _ = evaluate_audit_entries(head, [])
    assert not ok and "Missing transparent Security Audit" in msg, msg

    # 5. Unauthorized commenter (NONE association)
    ok, msg, _ = evaluate_audit_entries(
        head,
        [{**peer_entry, "author_association": "NONE"}, {**reveal_entry, "author_association": "NONE"}],
    )
    assert not ok and "author must be OWNER/MEMBER/COLLABORATOR" in msg, msg

    # 6. Stale SHA from previous commit
    stale_entry = {**peer_entry, "body": _make_report("deadbeef0000", "claude", "peer")}
    ok, msg, _ = evaluate_audit_entries(head, [stale_entry])
    assert not ok and "Stale Security Audit" in msg, msg

    # 7. Single author or single peer alone fails in full mode
    ok, msg, _ = evaluate_audit_entries(head, [handoff_entry, reveal_entry])
    assert not ok and "Waiting for independent peer" in msg, msg
    ok, msg, _ = evaluate_audit_entries(head, [peer_entry])
    assert not ok and "Waiting for author" in msg, msg

    # 8. Valid full dual-provider commit-reveal round on SAME GitHub account PASSES
    ok, msg, url = evaluate_audit_entries(head, [handoff_entry, peer_entry, reveal_entry])
    assert ok and "antigravity" in msg and "claude" in msg and "[commitment verified]" in msg and url == reveal_entry["html_url"], (ok, msg, url)

    # 9. Non-human author without commitment FAILS closed (fixes optional-commitment bypass)
    ok, msg, _ = evaluate_audit_entries(
        head,
        [peer_entry, {"body": author_body, "author_association": "OWNER", "created_at": "2026-12-09T10:10:00Z"}],
    )
    assert not ok and "Missing pre-committed author_audit_commitment" in msg, msg

    # 10. Explicit human author exception passes without cryptographic seal when independent peer passes
    human_author_entry = {
        "body": _make_report(head, "human", "author"),
        "author_association": "OWNER",
        "created_at": "2026-12-09T10:10:00Z",
    }
    ok, msg, _ = evaluate_audit_entries(head, [peer_entry, human_author_entry])
    assert ok and "human" in msg and "claude" in msg, msg

    # 11. Author reveal posted BEFORE peer audit FAILS closed (blindness order enforced!)
    early_handoff, early_reveal, _ = _make_sealed_round(
        head, "antigravity", author_body, commit_ts="2026-12-09T10:00:00Z", reveal_ts="2026-12-09T10:04:00Z"
    )
    ok, msg, _ = evaluate_audit_entries(head, [early_handoff, early_reveal, peer_entry])
    assert not ok and "revealed before peer audit" in msg, msg

    # 12. Peer audit edited AFTER author reveal FAILS closed
    edited_peer = {**peer_entry, "updated_at": "2026-12-09T10:15:00Z"}
    ok, msg, _ = evaluate_audit_entries(head, [handoff_entry, edited_peer, reveal_entry])
    assert not ok and "Peer audit was edited after author reveal" in msg, msg

    # 13. Provider allowlist rejects aliases like 'claude-code' or 'antigravity-2'
    alias_peer = {**peer_entry, "body": _make_report(head, "claude-code", "peer")}
    ok, msg, _ = evaluate_audit_entries(head, [handoff_entry, alias_peer, reveal_entry])
    assert not ok, msg
    ok, msg, _ = evaluate_audit_entries(head, [alias_peer])
    assert not ok and "not in allowed list" in msg, msg

    # 14. Same provider posting both author and peer fails
    same_provider_peer = {**peer_entry, "body": _make_report(head, "antigravity", "peer")}
    ok, msg, _ = evaluate_audit_entries(head, [handoff_entry, same_provider_peer, reveal_entry])
    assert not ok and ("Waiting for independent peer" in msg or "cannot self-approve" in msg), msg

    # 15. Newer FAIL with malformed/short/missing/conflicting Audited-Commit STILL BLOCKS after prior PASS!
    bad_commit_fails = [
        _make_report(head[:7], "claude", "peer", status="FAIL"),
        _make_report(head, "claude", "peer", status="FAIL").replace(f"`{head}`", f"`{head}` (HEAD)"),
        _make_report(head, "claude", "peer", status="FAIL").replace(f"`{head}`", f"[{head[:12]}](https://example.invalid)"),
        _make_report(head, "claude", "peer", status="FAIL").replace(f"- **Audited-Commit:** `{head}`\n", ""),
        _make_report(head, "claude", "peer", status="FAIL") + "\n- **Audited-Commit:** `deadbeef0000`\n",
    ]
    for bad_fail in bad_commit_fails:
        newer_bad = {
            "body": bad_fail,
            "author_association": "OWNER",
            "created_at": "2026-12-09T10:15:00Z",
            "updated_at": "2026-12-09T10:15:00Z",
        }
        ok, msg, _ = evaluate_audit_entries(head, [handoff_entry, peer_entry, reveal_entry, newer_bad])
        assert not ok and "Audited-Commit" in msg and "edit/delete" in msg, (bad_fail[:80], msg)

    # 16. Newer FAIL with trailing text on Audit-Status & missing Audited-By/Audit-Role STILL BLOCKS!
    trailing_fail = (
        "<!-- security-audit-report -->\n"
        "## Security Audit\n"
        f"- **Audited-Commit:** `{head}`\n"
        "- **Audit-Status:** `FAIL` (see F1)\n"
    )
    ok, msg, _ = evaluate_audit_entries(
        head,
        [handoff_entry, peer_entry, reveal_entry, {"body": trailing_fail, "author_association": "OWNER", "created_at": "2026-12-09T10:15:00Z"}],
    )
    assert not ok and "Blocking Security Audit" in msg, msg

    # 17. Editing an older PASS does NOT let it supersede a newer FAIL (ordered by created_at!)
    older_pass_edited = {**peer_entry, "created_at": "2026-12-09T10:05:00Z", "updated_at": "2026-12-09T10:09:00Z"}
    newer_fail = {
        "body": _make_report(head, "claude", "peer", status="FAIL"),
        "author_association": "OWNER",
        "created_at": "2026-12-09T10:08:00Z",
        "updated_at": "2026-12-09T10:08:00Z",
    }
    ok, msg, _ = evaluate_audit_entries(head, [handoff_entry, older_pass_edited, newer_fail, reveal_entry])
    assert not ok and "FAIL" in msg, msg

    # 18. Newer PASS overrides older FAIL from the same provider
    older_fail = {
        "body": _make_report(head, "claude", "peer", status="FAIL"),
        "author_association": "OWNER",
        "created_at": "2026-12-09T10:02:00Z",
    }
    ok, msg, _ = evaluate_audit_entries(head, [handoff_entry, older_fail, peer_entry, reveal_entry])
    assert ok, msg

    # 19. Duplicate Audit-Status: PASS followed by FAIL fails closed
    dup_status_peer = {**peer_entry, "body": peer_body + "\n- **Audit-Status:** `FAIL`\n"}
    ok, msg, _ = evaluate_audit_entries(head, [handoff_entry, dup_status_peer, reveal_entry])
    assert not ok and "FAIL" in msg, msg

    # 20. Inline code containing `<!--` or column-0 ```inline``` does NOT break parsing or hide a FAIL!
    inline_code_report = _make_report(
        head,
        "antigravity",
        "author",
        extra_sections="\nVerified `<!--` handling and ```inline``` backticks.\n",
    )
    assert validate_author_report_for_sealing(inline_code_report) is None
    ic_handoff, ic_reveal, _ = _make_sealed_round(head, "antigravity", inline_code_report)
    ok, msg, _ = evaluate_audit_entries(head, [ic_handoff, peer_entry, ic_reveal])
    assert ok and "[commitment verified]" in msg, msg

    hidden_fail_after_inline_code = (
        peer_body
        + "\nMentioning `<!--` in inline code and ```inline``` at col 0:\n"
        + "```inline```\n"
        + "- **Audit-Status:** `FAIL`\n"
    )
    ok, msg, _ = evaluate_audit_entries(
        head,
        [handoff_entry, {**peer_entry, "body": hidden_fail_after_inline_code}, reveal_entry],
    )
    assert not ok and "FAIL" in msg, msg

    # 21. Unicode line separators (U+2028, U+0085, form feed) roundtrip cleanly in --seal / reveal!
    unicode_sep_report = _make_report(
        head,
        "antigravity",
        "author",
        extra_sections="\nLine with\u2028sep and\u0085nel and\x0cff.\n",
    )
    assert validate_author_report_for_sealing(unicode_sep_report) is None
    u_handoff, u_reveal, _ = _make_sealed_round(head, "antigravity", unicode_sep_report)
    ok, msg, _ = evaluate_audit_entries(head, [u_handoff, peer_entry, u_reveal])
    assert ok and "[commitment verified]" in msg, msg

    # 22. --seal rejects invalid reports (missing section, unclosed HTML comment, wrong role, pre-existing nonce line)
    assert validate_author_report_for_sealing(author_body.replace("### Findings\nNone.\n", "")) is not None
    assert validate_author_report_for_sealing(author_body + "\n<!-- unclosed comment\n") is not None
    assert validate_author_report_for_sealing(peer_body) is not None
    assert validate_author_report_for_sealing("- **Audit-Commitment-Nonce:** `0123456789abcdef0123456789abcdef`\n" + author_body) is not None

    # 23. Fences, indented code, blockquotes, closed/unclosed HTML comments, and HTML+fence desyncs are ignored
    plain_peer = peer_body.replace("<!-- security-audit-report -->\n", "")
    for non_auth in (
        f"```markdown\n{peer_body}\n```\n",
        f"~~~\n{peer_body}\n~~~\n",
        "\n".join(f"> {line}" for line in peer_body.splitlines()),
        "\n".join(f"    {line}" for line in peer_body.splitlines()),
        "\n".join(f"\t{line}" for line in peer_body.splitlines()),
        f"<!--\n{plain_peer}\n-->\n",
        f"<!--\n{plain_peer}\n",
        f"<!--\n{plain_peer}\n```\n-->\n",
        f"<!-- ``` -->\n```markdown\n{peer_body}\n```\n",
    ):
        ok, msg, _ = evaluate_audit_entries(head, [{**peer_entry, "body": non_auth}])
        assert not ok and "Missing transparent Security Audit" in msg, (non_auth[:40], msg)

    # 24. DISMISSED, PENDING, and CHANGES_REQUESTED reviews enforced
    ok, msg, _ = evaluate_audit_entries(
        head,
        [{**peer_entry, "state": "DISMISSED"}, {**reveal_entry, "state": "PENDING"}],
    )
    assert not ok and "Missing transparent Security Audit" in msg, msg
    ok, msg, _ = evaluate_audit_entries(
        head,
        [handoff_entry, {**peer_entry, "state": "CHANGES_REQUESTED"}, reveal_entry],
    )
    assert not ok and "CHANGES_REQUESTED" in msg, msg

    # 25. Tampering, header-only stub, edited handoff, post-peer commitment, PR-review commitment all FAIL
    tampered_reveal = {**reveal_entry, "body": reveal_entry["body"].replace("None.", "Edited later.")}
    ok, msg, _ = evaluate_audit_entries(head, [handoff_entry, peer_entry, tampered_reveal])
    assert not ok and "commitment mismatch" in msg, msg

    header_stub = (
        f"<!-- security-audit-report -->\n## Security Audit\n"
        f"- **Audited-Commit:** `{head}`\n- **Audited-By:** `antigravity`\n"
        f"- **Audit-Role:** `author`\n- **Audit-Status:** `PASS`\n"
    )
    stub_h, stub_r, _ = _make_sealed_round(head, "antigravity", header_stub)
    stub_r["body"] += (
        "\n### Scope & Threat Surface\nx\n### Secrets, Memory & Clipboard\nx\n"
        "### Input Validation & UI Safety\nx\n### Regression Verification\nx\n### Findings\nNone.\n"
    )
    ok, msg, _ = evaluate_audit_entries(head, [stub_h, peer_entry, stub_r])
    assert not ok and "does not match full PASS audit report" in msg, msg

    edited_h = {**handoff_entry, "updated_at": "2026-12-09T10:06:00Z"}
    ok, msg, _ = evaluate_audit_entries(head, [edited_h, peer_entry, reveal_entry])
    assert not ok and "push a new commit" in msg, msg

    post_peer_h, post_peer_r, _ = _make_sealed_round(
        head, "antigravity", author_body, commit_ts="2026-12-09T10:06:00Z", reveal_ts="2026-12-09T10:10:00Z"
    )
    ok, msg, _ = evaluate_audit_entries(head, [peer_entry, post_peer_h, post_peer_r])
    assert not ok and "posted after peer audit" in msg, msg

    pr_review_handoff = {
        "body": handoff_entry["body"],
        "state": "COMMENTED",
        "author_association": "OWNER",
        "submitted_at": "2026-12-09T10:00:00Z",
    }
    ok, msg, _ = evaluate_audit_entries(head, [pr_review_handoff, peer_entry, reveal_entry])
    assert not ok and "Missing pre-committed author_audit_commitment" in msg, msg

    # 26. Malformed handoff commitment or short head_sha fails closed
    bad_com_h = {**handoff_entry, "body": handoff_entry["body"].replace(f"sha256:{digest}", digest)}
    ok, msg, _ = evaluate_audit_entries(head, [bad_com_h, peer_entry, reveal_entry])
    assert not ok and "malformed author_audit_commitment" in msg, msg

    short_sha_h = {**handoff_entry, "body": handoff_entry["body"].replace(head, head[:7])}
    ok, msg, _ = evaluate_audit_entries(head, [short_sha_h, peer_entry, reveal_entry])
    assert not ok and "malformed or <12-char head_sha" in msg, msg

    # 27. Re-posting an early author reveal after peer posts STILL FAILS (earliest author reveal is locked)
    early_h, early_r, _ = _make_sealed_round(
        head, "antigravity", author_body, commit_ts="2026-12-09T10:00:00Z", reveal_ts="2026-12-09T10:03:00Z"
    )
    reposted_r = {**early_r, "created_at": "2026-12-09T10:12:00Z", "updated_at": "2026-12-09T10:12:00Z"}
    ok, msg, _ = evaluate_audit_entries(head, [early_h, early_r, peer_entry, reposted_r])
    assert not ok and "revealed before peer audit" in msg, msg

    # 28. Same-provider 'peer' comment at t1 cannot satisfy blindness for author reveal at t2 before real peer at t3
    fake_self_peer = {
        "body": _make_report(head, "antigravity", "peer"),
        "author_association": "OWNER",
        "created_at": "2026-12-09T10:01:00Z",
        "updated_at": "2026-12-09T10:01:00Z",
    }
    early_author_r = {**early_r, "created_at": "2026-12-09T10:02:00Z", "updated_at": "2026-12-09T10:02:00Z"}
    ok, msg, _ = evaluate_audit_entries(head, [early_h, fake_self_peer, early_author_r, peer_entry])
    assert not ok and "revealed before peer audit" in msg, msg

    # 29. Renamed governance/CI files (previous_filename), truncated file lists, case-insensitive governance, and unclosed HTML comment blocking
    renamed_gov = extract_changed_paths(
        [{"filename": "docs/old.md", "previous_filename": "docs/CROSS_AGENT_WORKFLOW.md"}],
        expected_count=1,
    )
    assert classify_pr_risk(renamed_gov) == "full"
    assert classify_pr_risk(["docs/cross_agent_workflow.md"]) == "full"
    assert extract_changed_paths([{"filename": "README.md"}], expected_count=2) is None
    assert classify_pr_risk(extract_changed_paths([{"filename": "README.md"}], expected_count=2)) == "full"

    unclosed_malformed = {
        "body": (
            "<!-- security-audit-report -->\n## Security Audit\n"
            f"- **Audited-Commit:** `{head}`\n- **Audit-Status:** `PASS`\n<!-- hides rest"
        ),
        "author_association": "OWNER",
        "created_at": "2026-12-09T10:15:00Z",
    }
    ok, msg, _ = evaluate_audit_entries(head, [handoff_entry, peer_entry, reveal_entry, unclosed_malformed])
    assert not ok and "Blocking Security Audit" in msg, msg

    # 30. Post-reveal new peer PASS comment after earlier peer FAIL/stub FAILS (M1)
    early_peer_fail = {
        "body": _make_report(head, "claude", "peer", status="FAIL"),
        "author_association": "OWNER",
        "created_at": "2026-12-09T10:02:00Z",
        "updated_at": "2026-12-09T10:02:00Z",
    }
    post_reveal_peer_pass = {
        "body": peer_body,
        "author_association": "OWNER",
        "created_at": "2026-12-09T10:12:00Z",
        "updated_at": "2026-12-09T10:12:00Z",
    }
    ok, msg, _ = evaluate_audit_entries(head, [handoff_entry, early_peer_fail, reveal_entry, post_reveal_peer_pass])
    assert not ok and "revealed before peer audit" in msg, msg

    # 31. Full-mode peer audit submitted as PR review (omits updated_at) FAILS (M2), and test build files require full (L1)
    pr_review_peer = {
        "body": peer_body,
        "state": "APPROVED",
        "author_association": "OWNER",
        "submitted_at": "2026-12-09T10:05:00Z",
    }
    ok, msg, _ = evaluate_audit_entries(head, [handoff_entry, pr_review_peer, reveal_entry])
    assert not ok and "must be an issue comment" in msg, msg
    assert classify_pr_risk(["tests/CMakeLists.txt"]) == "full"
    assert classify_pr_risk(["src/Kp2aModern.Tests/Kp2aModern.Tests.csproj"]) == "full"

    # 32. Fork PRs on pull_request have a read-only GITHUB_TOKEN (HTTP 403 on statuses)
    assert should_ignore_status_forbidden("pull_request", 403)
    assert not should_ignore_status_forbidden("issue_comment", 403)
    assert not should_ignore_status_forbidden("pull_request_review", 403)
    assert not should_ignore_status_forbidden("pull_request", 500)
    assert not should_ignore_status_forbidden("", 403)

    # 33. Light mode requires declared handoff author and rejects self-review; full mode enforces declared author on unsealed human reports (G1/L1/R2-3)
    ok, msg, _ = evaluate_audit_entries(head, [peer_entry], changed_files=["README.md"])
    assert not ok and "declaring 'author:'" in msg, msg

    self_light_peer = {**peer_entry, "body": _make_report(head, "antigravity", "peer")}
    ok, msg, _ = evaluate_audit_entries(head, [light_handoff, self_light_peer], changed_files=["src/Kp2aModern.Tests/A.cs"])
    assert not ok and "cannot self-approve" in msg, msg

    ok, msg, _ = evaluate_audit_entries(head, [light_handoff, peer_entry, human_author_entry])
    assert not ok and "does not match handoff author" in msg, msg

    # 34. List-item fences, double list fences, `<!-->`, and multi-line code spans cannot hide a FAIL; template `<HEAD>` quotes do not falsely block (G2/R2-1)
    list_fence_fail = (
        "1. ```sh\n"
        "   run\n"
        "   ```\n\n"
        "## Security Audit\n"
        f"- **Audited-Commit:** `{head}`\n"
        "- **Audited-By:** `claude`\n"
        "- **Audit-Role:** `peer`\n"
        "- **Audit-Status:** `FAIL`\n"
    )
    double_list_fence_fail = list_fence_fail + "\n- ```sh\n  more\n  ```\n"
    empty_html_comment_fail = f"Note <!--> done\n\n{plain_peer.replace('PASS', 'FAIL')}"
    multiline_code_span_fail = f"Check `foo\n<!-- bar` baz\n\n{plain_peer.replace('PASS', 'FAIL')}"
    for tricky_fail in (list_fence_fail, double_list_fence_fail, empty_html_comment_fail, multiline_code_span_fail):
        tricky_entry = {
            "body": tricky_fail,
            "author_association": "OWNER",
            "created_at": "2026-12-09T10:15:00Z",
            "updated_at": "2026-12-09T10:15:00Z",
        }
        ok, msg, _ = evaluate_audit_entries(head, [handoff_entry, peer_entry, reveal_entry, tricky_entry])
        assert not ok, (tricky_fail[:40], msg)

    # Quoting a FAIL example with `<HEAD>` inside a review comment must NOT falsely block a clean PR
    quoted_template_review = {
        "body": "````markdown\n1. ```sh\n   run\n   ```\n\n## Security Audit\n- **Audited-Commit:** `<HEAD>`\n- **Audit-Status:** `FAIL`\n````\n",
        "author_association": "OWNER",
        "created_at": "2026-12-09T10:15:00Z",
        "updated_at": "2026-12-09T10:15:00Z",
    }
    ok, msg, _ = evaluate_audit_entries(head, [handoff_entry, peer_entry, reveal_entry, quoted_template_review])
    assert ok, msg

    # 35. Decorated, alternate-level, setext, and bold FAIL headings block (H1/L5/R2-2/R3-4), while prose headings and heading-only fences do not (L4c/L7/R3-1)
    for heading in (
        "# Security Audit",
        "### Security Audit",
        "## Security Audit (Round 2)",
        "## Security Audit: FAIL",
        "## Security Audit Report",
        "Security Audit\n---",
        "**Security Audit**",
    ):
        alt_fail = {
            "body": f"{heading}\n- **Audited-Commit:** `{head}`\n- **Audited-By:** `claude`\n- **Audit-Role:** `peer`\n- **Audit-Status:** `FAIL`\n",
            "author_association": "OWNER",
            "created_at": "2026-12-09T10:15:00Z",
            "updated_at": "2026-12-09T10:15:00Z",
        }
        ok, msg, _ = evaluate_audit_entries(head, [handoff_entry, peer_entry, reveal_entry, alt_fail])
        assert not ok, (heading, msg)

    for harmless in (
        "## Security Audit results\nBoth peer and author audits passed cleanly.\n",
        "```markdown\n## Security Audit\n```\n",
        "```markdown\n<!-- security-audit-report -->\n```\n",
    ):
        harmless_entry = {
            "body": harmless,
            "author_association": "OWNER",
            "created_at": "2026-12-09T10:15:00Z",
            "updated_at": "2026-12-09T10:15:00Z",
        }
        ok, msg, _ = evaluate_audit_entries(head, [handoff_entry, peer_entry, reveal_entry, harmless_entry])
        assert ok, (harmless[:40], msg)

    # 36. Early author reveal with malformed 7-char SHA or missing Audit-Role still counts as early reveal (G4)
    early_short_sha = {
        "body": _make_report(head[:7], "antigravity", "author"),
        "author_association": "OWNER",
        "created_at": "2026-12-09T10:03:00Z",
        "updated_at": "2026-12-09T10:03:00Z",
    }
    ok, msg, _ = evaluate_audit_entries(head, [handoff_entry, early_short_sha, peer_entry, reveal_entry])
    assert not ok and "revealed before peer audit" in msg, msg

    early_no_role = {
        "body": author_body.replace("- **Audit-Role:** `author`\n", ""),
        "author_association": "OWNER",
        "created_at": "2026-12-09T10:03:00Z",
        "updated_at": "2026-12-09T10:03:00Z",
    }
    ok, msg, _ = evaluate_audit_entries(head, [handoff_entry, early_no_role, peer_entry, reveal_entry])
    assert not ok and "revealed before peer audit" in msg, msg

    # 37. Same-second PASS/FAIL tie fails closed (L4d), conflicting handoff commitments fail closed, and dot-only repo names are rejected
    same_sec_fail = {
        "body": _make_report(head, "claude", "peer", status="FAIL"),
        "author_association": "OWNER",
        "created_at": "2026-12-09T10:05:00Z",
        "updated_at": "2026-12-09T10:05:00Z",
    }
    ok, msg, _ = evaluate_audit_entries(head, [handoff_entry, peer_entry, same_sec_fail, reveal_entry])
    assert not ok and "FAIL" in msg, msg

    dup_com_h = {
        **handoff_entry,
        "body": handoff_entry["body"].replace(
            f"author_audit_commitment: sha256:{digest}",
            f"author_audit_commitment: sha256:{digest}\nauthor_audit_commitment: sha256:{'a' * 64}",
        ),
    }
    ok, msg, _ = evaluate_audit_entries(head, [dup_com_h, peer_entry, reveal_entry])
    assert not ok and "conflicting author_audit_commitment" in msg, msg

    assert is_valid_repo_name("wmdanor/keepasswm-desktop")
    assert not is_valid_repo_name("./repo")
    assert not is_valid_repo_name("owner/..")
    assert not is_valid_repo_name("../..")

    # 38. Nested agent instructions, dot-files/dot-folders, and test build/dependency/config files always classify as full (G3/H3/L2/L6/R3-3/F1)
    for full_path in (
        "docs/AGENTS.md",
        "docs/CLAUDE.md",
        "docs/CLAUDE.local.md",
        "tests/CLAUDE.md",
        "tests/AGENTS.override.md",
        "docs/sub/GEMINI.md",
        "tests/.claude/settings.json",
        "tests/.mcp.json",
        "tests/.eslintrc.json",
        "tests/.vscode/tasks.json",
        "docs/.cursor/rules/x.md",
        "docs/.agents/skill.md",
        "src/Kp2aModern.Tests/CLAUDE.local.md",
        "src/Kp2aModern.Tests/nuget.config",
        "src/Kp2aModern.Tests/Directory.Build.rsp",
        "tests/xunit.runner.json",
        "tests/vitest.config.ts",
        "tests/jest.config.js",
        "tests/babel.config.js",
        "tests/e2e/playwright.config.ts",
        "tests/CMakePresets.json",
        "tests/package.json",
        "tests/tsconfig.e2e.json",
        "tests/e2e/requirements.txt",
        "tests/dev-requirements.txt",
        "tests/requirements-dev.txt",
        "tests/constraints.txt",
        "src/Kp2aModern.Tests/packages.lock.json",
        "src/Kp2aModern.Tests/app.runtimeconfig.json",
        "tests/helper.py",
        "tests/run.sh",
    ):
        assert classify_pr_risk([full_path]) == "full", full_path

    # 39. CommonMark Type-2 HTML block (`<!--`) interrupts paragraph even after unclosed backtick (F2), and --seal rejects hidden FAIL lines
    hidden_pass_after_tick = (
        "unclosed `tick\n"
        "<!--\n"
        f"{plain_peer}\n"
        "-->\n"
        "closing `tick\n"
    )
    ok, msg, _ = evaluate_audit_entries(
        head,
        [light_handoff, {**peer_entry, "body": hidden_pass_after_tick}],
        changed_files=["README.md"],
    )
    assert not ok and "Missing transparent Security Audit" in msg, msg

    quoted_fail_in_author = author_body + "\n```markdown\n- **Audit-Status:** `FAIL`\n```\n"
    assert validate_author_report_for_sealing(quoted_fail_in_author) is not None

    # 40. Linear-time ReDoS & backtick-scan resistance against large untrusted and authorized comments (M1/R3-2)
    import time

    redos_payload = (
        "## Security Audit" + (" " * 20000) + "x\n"
        "Audit-Status:" + (" " * 20000) + "x\n"
        "Audited-Commit:" + (" " * 20000) + "x\n"
    )
    backtick_payload = "\n".join(f"{'`' * ((i % 20) + 1)} line {i}" for i in range(2000))
    comment_tick_payload = "x <!--\n--> `\n" * 2000
    section_redos_peer = {
        **peer_entry,
        "body": peer_body.replace("### Findings", "### " + (" " * 20000) + "x"),
    }
    t0 = time.monotonic()
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            handoff_entry,
            peer_entry,
            reveal_entry,
            {"body": redos_payload, "author_association": "NONE", "created_at": "2026-12-09T10:15:00Z"},
            {"body": backtick_payload, "author_association": "NONE", "created_at": "2026-12-09T10:16:00Z"},
            {"body": comment_tick_payload, "author_association": "NONE", "created_at": "2026-12-09T10:17:00Z"},
        ],
    )
    elapsed_with_auth = time.monotonic() - t0
    assert ok and elapsed_with_auth < 1.0, (ok, msg, elapsed_with_auth)

    t1 = time.monotonic()
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            {"body": redos_payload, "author_association": "NONE", "created_at": "2026-12-09T10:15:00Z"},
            {"body": comment_tick_payload, "author_association": "NONE", "created_at": "2026-12-09T10:16:00Z"},
            {"body": backtick_payload, "author_association": "OWNER", "created_at": "2026-12-09T10:17:00Z"},
            section_redos_peer,
        ],
    )
    elapsed_direct = time.monotonic() - t1
    assert not ok and elapsed_direct < 1.0, (ok, msg, elapsed_direct)

    # 41. Visible stale FAIL in the same comment cannot mask a hidden FAIL for HEAD (H2)
    stale_plus_hidden_head_fail = (
        "## Security Audit\n"
        "- **Audited-Commit:** `deadbeef0000`\n"
        "- **Audited-By:** `claude`\n"
        "- **Audit-Role:** `peer`\n"
        "- **Audit-Status:** `FAIL`\n\n"
        "```markdown\n"
        "## Security Audit\n"
        f"- **Audited-Commit:** `{head}`\n"
        "- **Audited-By:** `claude`\n"
        "- **Audit-Role:** `peer`\n"
        "- **Audit-Status:** `FAIL`\n"
        "```\n"
    )
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            handoff_entry,
            peer_entry,
            reveal_entry,
            {
                "body": stale_plus_hidden_head_fail,
                "author_association": "OWNER",
                "created_at": "2026-12-09T10:15:00Z",
                "updated_at": "2026-12-09T10:15:00Z",
            },
        ],
    )
    assert not ok and "edit/delete comment" in msg, msg

    # 42. Timeout checker: <2h no-op, >=2h escalates, draft & human-only PRs skipped
    base_pr = {
        "number": 42,
        "draft": False,
        "head": {"sha": head},
        "base": {"ref": "main"},
        "labels": [{"name": "action-required:claude"}],
        "created_at": "2026-12-09T09:50:00Z",
        "updated_at": "2026-12-09T10:00:00Z",
    }
    label_events = [
        {"event": "labeled", "label": {"name": "action-required:claude"}, "created_at": "2026-12-09T10:00:05Z"},
    ]
    t_119m = parse_iso_timestamp("2026-12-09T11:59:00Z")
    t_121m = parse_iso_timestamp("2026-12-09T12:01:00Z")
    assert t_119m is not None and t_121m is not None
    assert evaluate_pr_timeout(base_pr, [handoff_entry], label_events, t_119m) is None
    act = evaluate_pr_timeout(base_pr, [handoff_entry], label_events, t_121m)
    assert act is not None, act
    assert act["should_post_comment"] and act["add_human_label"], act
    assert act["labels_to_remove"] == ["action-required:claude"], act
    assert "<!-- agent-timeout:v1" in act["comment_body"] and "started_at: none" in act["comment_body"], act
    assert "did not post a started comment" in act["comment_body"], act
    assert evaluate_pr_timeout({**base_pr, "draft": True}, [handoff_entry], label_events, t_121m) is None
    assert (
        evaluate_pr_timeout(
            {**base_pr, "labels": [{"name": "action-required:human"}]}, [handoff_entry], label_events, t_121m
        )
        is None
    )

    # 43. agent-started:v1 handling: authorized started comment noted (still times out if unfinished), outsider/stale/fenced ignored
    started_comment = {
        "body": (
            f"<!-- agent-started:v1\nin_reply_to: pr1-r1\nagent: claude\nhead_sha: {head}\n-->\n"
            f"**Claude** started working on `{head[:12]}`."
        ),
        "author_association": "OWNER",
        "user": {"login": "wmdanor", "type": "User"},
        "created_at": "2026-12-09T10:04:00Z",
        "updated_at": "2026-12-09T10:04:00Z",
    }
    act_started = evaluate_pr_timeout(base_pr, [handoff_entry, started_comment], label_events, t_121m)
    assert act_started is not None and "started_at: 2026-12-09T10:04:00Z" in act_started["comment_body"], act_started
    assert "posted a started comment at `2026-12-09T10:04:00Z` but did not finish" in act_started["comment_body"], act_started

    outsider_started = {**started_comment, "author_association": "NONE"}
    stale_round_started = {**started_comment, "created_at": "2026-12-09T09:55:00Z"}
    fenced_started = {**started_comment, "body": f"```markdown\n{started_comment['body']}\n```\n"}
    for ignored_started in (outsider_started, stale_round_started, fenced_started):
        act_ign = evaluate_pr_timeout(base_pr, [handoff_entry, ignored_started], label_events, t_121m)
        assert act_ign is not None and "started_at: none" in act_ign["comment_body"], act_ign

    # 44. Recovery clock reset (label re-apply & newer handoff) + mid-swap race protection
    retriggered_events = label_events + [
        {"event": "unlabeled", "label": {"name": "action-required:claude"}, "created_at": "2026-12-09T11:50:00Z"},
        {"event": "labeled", "label": {"name": "action-required:claude"}, "created_at": "2026-12-09T11:50:05Z"},
    ]
    assert evaluate_pr_timeout(base_pr, [handoff_entry], retriggered_events, t_121m) is None
    t_after_retry = parse_iso_timestamp("2026-12-09T13:55:00Z")
    assert t_after_retry is not None
    act_retry_timeout = evaluate_pr_timeout(base_pr, [handoff_entry], retriggered_events, t_after_retry)
    assert act_retry_timeout is not None and "turn_started_at: 2026-12-09T11:50:05Z" in act_retry_timeout["comment_body"], act_retry_timeout

    newer_handoff = {**handoff_entry, "created_at": "2026-12-09T11:00:00Z", "updated_at": "2026-12-09T11:00:00Z"}
    assert evaluate_pr_timeout(base_pr, [handoff_entry, newer_handoff], label_events, t_121m) is None

    # Mid-swap race: old antigravity label (>2h) + fresh claude label (10s old) -> skip safely
    swap_pr = {
        **base_pr,
        "labels": [{"name": "action-required:antigravity"}, {"name": "action-required:claude"}],
    }
    swap_events = [
        {"event": "labeled", "label": {"name": "action-required:antigravity"}, "created_at": "2026-12-09T09:50:00Z"},
        {"event": "labeled", "label": {"name": "action-required:claude"}, "created_at": "2026-12-09T12:00:50Z"},
    ]
    assert evaluate_pr_timeout(swap_pr, [handoff_entry], swap_events, t_121m) is None

    # 45. Timeout idempotency, partial-failure label cleanup, and outsider spoofing defense
    bot_timeout_comment = {
        "body": act["comment_body"],
        "author_association": "NONE",
        "user": {"login": "github-actions[bot]", "type": "Bot"},
        "created_at": "2026-12-09T12:01:05Z",
        "updated_at": "2026-12-09T12:01:05Z",
    }
    act_dup = evaluate_pr_timeout(base_pr, [handoff_entry, bot_timeout_comment], label_events, t_121m)
    assert act_dup is not None and not act_dup["should_post_comment"] and act_dup["labels_to_remove"] == ["action-required:claude"], act_dup

    # Partial failure recovery: human label was added, agent label removal failed on run 1 -> run 2 cleans up agent label only
    partial_pr = {**base_pr, "labels": [{"name": "action-required:human"}, {"name": "action-required:claude"}]}
    act_cleanup = evaluate_pr_timeout(partial_pr, [handoff_entry, bot_timeout_comment], label_events, t_121m)
    assert act_cleanup is not None and not act_cleanup["should_post_comment"] and not act_cleanup["add_human_label"], act_cleanup
    assert act_cleanup["labels_to_remove"] == ["action-required:claude"], act_cleanup

    # Without prior timeout escalation, human + agent labels together do NOT trigger a false timeout alarm
    assert evaluate_pr_timeout(partial_pr, [handoff_entry], label_events, t_121m) is None

    # Outsider spoofed agent-timeout:v1 comment must NOT suppress real timeout escalation
    spoofed_timeout_comment = {
        "body": act["comment_body"],
        "author_association": "NONE",
        "user": {"login": "random-attacker", "type": "User"},
        "created_at": "2026-12-09T12:00:30Z",
        "updated_at": "2026-12-09T12:00:30Z",
    }
    act_spoof = evaluate_pr_timeout(base_pr, [handoff_entry, spoofed_timeout_comment], label_events, t_121m)
    assert act_spoof is not None and act_spoof["should_post_comment"], act_spoof

    # 46. agent-started:v1 and agent-timeout:v1 never break audit gate; --verify-seal accepts original report and hints on sealed_markdown
    ok, msg, _ = evaluate_audit_entries(
        head,
        [handoff_entry, started_comment, bot_timeout_comment, peer_entry, reveal_entry],
    )
    assert ok and "[commitment verified]" in msg, msg
    ok, msg, _ = evaluate_audit_entries(
        head,
        [light_handoff, started_comment, bot_timeout_comment, peer_entry],
        changed_files=["README.md"],
    )
    assert ok and "Light docs/tests peer review PASS" in msg, msg

    import io
    import tempfile
    from contextlib import redirect_stderr, redirect_stdout

    with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as orig_f:
        orig_f.write(author_body)
        orig_path = orig_f.name
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as wrapped_f:
        wrapped_f.write(reveal_entry["body"])
        wrapped_path = wrapped_f.name
    try:
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            rc_orig = verify_seal_cli(orig_path, "0123456789abcdef0123456789abcdef", f"sha256:{digest}")
        assert rc_orig == 0 and "OK: commitment verified" in out_buf.getvalue(), (rc_orig, out_buf.getvalue())

        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            rc_wrap = verify_seal_cli(wrapped_path, "0123456789abcdef0123456789abcdef", f"sha256:{digest}")
        assert rc_wrap == 1 and "original unsealed report" in err_buf.getvalue(), (rc_wrap, err_buf.getvalue())
    finally:
        os.unlink(orig_path)
        os.unlink(wrapped_path)

    # 47. Multi-line inline code spans cannot spoof structured comments, extraction is linear-time, and fallback uses immutable created_at
    inline_quoted_timeout = {
        "body": "Example: `<!-- agent-timeout:v1\nagent: claude\n-->` and `<!-- agent-started:v1\nagent: claude\n-->`.",
        "author_association": "OWNER",
        "user": {"login": "wmdanor", "type": "User"},
        "created_at": "2026-12-09T12:00:30Z",
        "updated_at": "2026-12-09T12:00:30Z",
    }
    act_inline = evaluate_pr_timeout(base_pr, [handoff_entry, inline_quoted_timeout], label_events, t_121m)
    assert act_inline is not None and act_inline["should_post_comment"] and "started_at: none" in act_inline["comment_body"], act_inline

    assert extract_structured_comments("`<!-- agent-handoff:v1\nto: claude\n-->`", "handoff") == []
    t_lin = time.monotonic()
    many_openers = ("`<!-- agent-timeout:v1\n` " * 3000)
    assert extract_structured_comments(many_openers, "timeout") == []
    assert (time.monotonic() - t_lin) < 1.0

    # Fallback without handoff or labeled event uses immutable created_at (ignoring outsider-bumpable updated_at)
    fallback_pr = {
        **base_pr,
        "created_at": "2026-12-09T09:50:00Z",
        "updated_at": "2026-12-09T12:00:00Z",
    }
    act_fb = evaluate_pr_timeout(fallback_pr, [], [], t_121m)
    assert act_fb is not None and "turn_started_at: 2026-12-09T09:50:00Z" in act_fb["comment_body"], act_fb

    print("PASS: check-pr-security-audit.py --self-test (47/47 test groups).")
    return 0


def parse_args(argv: List[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="KeePassWM Risk-Scaled Dual-Provider PR Security Audit Gate")
    parser.add_argument("--self-test", action="store_true", help="Run offline self-test suite")
    parser.add_argument("--seal", metavar="FILE", help="Validate & seal an audit markdown file (or '-' for stdin)")
    parser.add_argument(
        "--verify-seal",
        metavar="FILE",
        help="Verify an original unsealed audit markdown file (not sealed_markdown or JSON) against nonce and commitment",
    )
    parser.add_argument("--nonce", default="", help="Hex nonce for --verify-seal")
    parser.add_argument("--commitment", default="", help="sha256:<hex> commitment for --verify-seal")
    parser.add_argument(
        "--check-timeouts",
        action="store_true",
        help="Check open non-draft PRs for expired cross-agent handoff timeouts and escalate to action-required:human",
    )
    parser.add_argument(
        "--timeout-minutes",
        type=int,
        default=DEFAULT_TIMEOUT_MINUTES,
        help=f"Timeout threshold in minutes for --check-timeouts (default: {DEFAULT_TIMEOUT_MINUTES})",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="With --check-timeouts, print planned escalations without posting comments or changing labels",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)

    if args.self_test:
        return run_self_test()
    if args.seal:
        return seal_file_cli(args.seal)
    if args.verify_seal:
        if not args.nonce or not args.commitment:
            print("ERROR: --verify-seal requires --nonce and --commitment.", file=sys.stderr)
            return 2
        return verify_seal_cli(args.verify_seal, args.nonce, args.commitment)
    if args.check_timeouts:
        dry_run = args.dry_run or os.environ.get("DRY_RUN", "").strip().lower() == "true"
        return check_timeouts_cli(timeout_minutes=args.timeout_minutes, dry_run=dry_run)

    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    event_name = os.environ.get("GITHUB_EVENT_NAME", "").strip()
    pr_number = os.environ.get("PR_NUMBER", "").strip()
    api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    target_branch = os.environ.get("TARGET_BRANCH", "modern-ui").strip()

    if not repo or not token or not pr_number:
        print("ERROR: GITHUB_REPOSITORY, GITHUB_TOKEN, and PR_NUMBER are required.", file=sys.stderr)
        return 2
    if not is_valid_repo_name(repo):
        print(f"ERROR: GITHUB_REPOSITORY must be owner/repo format (got '{repo}').", file=sys.stderr)
        return 2
    if not (pr_number.isascii() and pr_number.isdigit()):
        print(f"ERROR: PR_NUMBER must be ASCII digits (got '{pr_number}').", file=sys.stderr)
        return 2
    parsed_api = urllib.parse.urlparse(api_url)
    if parsed_api.scheme != "https" or not parsed_api.netloc:
        print(f"ERROR: GITHUB_API_URL must be an https:// URL (got '{api_url}').", file=sys.stderr)
        return 2

    pr = github_request("GET", f"{api_url}/repos/{repo}/pulls/{pr_number}", token)
    base_ref = (pr.get("base") or {}).get("ref", "")
    head_sha = str((pr.get("head") or {}).get("sha") or "")
    pr_url = pr.get("html_url")

    if base_ref != target_branch:
        print(f"Skipping audit gate: PR #{pr_number} targets '{base_ref}' (not '{target_branch}').")
        return 0
    if not FULL_HEX_SHA_RE.match(head_sha):
        print(f"ERROR: Unexpected PR head SHA '{head_sha}'.", file=sys.stderr)
        return 2

    pr_files = fetch_paginated(f"{api_url}/repos/{repo}/pulls/{pr_number}/files", token)
    expected_files = pr.get("changed_files")
    changed_files = extract_changed_paths(pr_files, expected_count=expected_files if isinstance(expected_files, int) else None)
    comments = fetch_paginated(f"{api_url}/repos/{repo}/issues/{pr_number}/comments", token)
    reviews = fetch_paginated(f"{api_url}/repos/{repo}/pulls/{pr_number}/reviews", token)
    passed, description, target_url = evaluate_audit_entries(head_sha, comments + reviews, changed_files=changed_files)

    status_payload: Dict[str, Any] = {
        "state": "success" if passed else "failure",
        "context": CONTEXT_NAME,
        "description": description[:140],
        "target_url": target_url or pr_url,
    }
    try:
        github_request("POST", f"{api_url}/repos/{repo}/statuses/{head_sha}", token, status_payload)
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        if should_ignore_status_forbidden(event_name, exc.code):
            print(
                f"Notice: GITHUB_TOKEN lacks statuses:write on {event_name} (e.g. fork PR); "
                f"required '{CONTEXT_NAME}' status remains unset/pending (fail-closed) "
                "until authorized security audits are posted."
            )
            print(f"[{CONTEXT_NAME}] (not posted) -> {status_payload['state']}: {status_payload['description']}")
            if not passed:
                print_audit_template(head_sha)
            return 0
        print(f"ERROR posting commit status: HTTP {exc.code}: {err_body}", file=sys.stderr)
        return 2

    print(f"[{CONTEXT_NAME}] -> {status_payload['state']}: {status_payload['description']}")
    if not passed:
        print_audit_template(head_sha)
    return 0


if __name__ == "__main__":
    sys.exit(main())

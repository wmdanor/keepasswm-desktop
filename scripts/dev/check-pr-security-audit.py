#!/usr/bin/env python3
"""GitHub PR Dual-Provider Transparent Security Audit Gate & commitment helper.

Validates that PRs targeting the protected base branch have independent, public
security audit reports posted in the PR conversation or reviews by authorized
maintainers/collaborators for the exact current HEAD commit SHA from at least
two distinct providers covering both roles (`author` + `peer`), even when both
providers post through the same GitHub user account.

When an authorized `<!-- agent-handoff:v1 ... -->` issue comment pre-commits an
`author_audit_commitment: sha256:<hex>` for the current HEAD SHA, the author's
revealed report must include a matching `Audit-Commitment-Nonce` and
`<!-- sealed-audit-start -->...<!-- sealed-audit-end -->` block verified in
constant time, with all required audit fields and sections verified inside the
sealed payload and with the commitment unedited and posted before the peer audit.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

CONTEXT_NAME = "security-audit/transparent-review"
AUTHORIZED_ASSOCIATIONS = {"OWNER", "MEMBER", "COLLABORATOR"}
EPOCH_MIN = datetime.min.replace(tzinfo=timezone.utc)

REPORT_MARKER_RE = re.compile(
    r"(?:^[ ]{0,3}<!--\s*security-audit-report\s*-->[ \t]*$|^[ ]{0,3}##\s*Security Audit\b)",
    re.IGNORECASE | re.MULTILINE,
)
COMMIT_LINE_RE = re.compile(
    r"^[ ]{0,3}(?:[-*]\s*)?\*{0,2}Audited-Commit\*{0,2}\s*:\s*\*{0,2}\s*`?([0-9a-fA-F]{12,40})`?\*{0,2}[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)
STATUS_LINE_RE = re.compile(
    r"^[ ]{0,3}(?:[-*]\s*)?\*{0,2}Audit-Status\*{0,2}\s*:\s*\*{0,2}\s*`?(PASS|FAIL|BLOCKED)`?\*{0,2}[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)
PROVIDER_LINE_RE = re.compile(
    r"^[ ]{0,3}(?:[-*]\s*)?\*{0,2}Audited-By\*{0,2}\s*:\s*\*{0,2}\s*`?([a-z0-9][a-z0-9._-]{1,31})`?\*{0,2}[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)
ROLE_LINE_RE = re.compile(
    r"^[ ]{0,3}(?:[-*]\s*)?\*{0,2}Audit-Role\*{0,2}\s*:\s*\*{0,2}\s*`?(author|peer)`?\*{0,2}[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)
NONCE_LINE_RE = re.compile(
    r"^[ ]{0,3}(?:[-*]\s*)?\*{0,2}Audit-Commitment-Nonce\*{0,2}\s*:\s*\*{0,2}\s*`?([0-9a-fA-F]{16,128})`?\*{0,2}[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)
FULL_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")

EXACT_REPORT_COMMENT_RE = re.compile(r"^\s*security-audit-report\s*$", re.IGNORECASE)
HANDOFF_COMMENT_PREFIX_RE = re.compile(r"^\s*agent-handoff:v1\s*(?:\n|$)", re.IGNORECASE)

HANDOFF_BLOCK_RE = re.compile(r"<!--\s*agent-handoff:v1\s*\n(.*?)-->", re.IGNORECASE | re.DOTALL)
HANDOFF_SHA_RE = re.compile(r"^[ \t]*head_sha\s*:\s*`?([0-9a-fA-F]{12,40})`?[ \t]*$", re.IGNORECASE | re.MULTILINE)
HANDOFF_COMMITMENT_RE = re.compile(
    r"^[ \t]*author_audit_commitment\s*:\s*`?sha256:([0-9a-fA-F]{64})`?[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)

SEALED_START_RE = re.compile(r"^[ ]{0,3}<!--\s*sealed-audit-start\s*-->[ \t]*$", re.IGNORECASE)
SEALED_END_RE = re.compile(r"^[ ]{0,3}<!--\s*sealed-audit-end\s*-->[ \t]*$", re.IGNORECASE)

REQUIRED_SECTION_RES: List[Tuple[str, re.Pattern[str]]] = [
    (
        "Scope / Threat Surface",
        re.compile(r"^[ ]{0,3}#{2,4}\s+[^\n]*\b(scope|threat\s+surface|attack\s+surface)\b", re.IGNORECASE | re.MULTILINE),
    ),
    (
        "Secrets / Memory / Clipboard",
        re.compile(r"^[ ]{0,3}#{2,4}\s+[^\n]*\b(secrets?|memory|clipboard|crypto)\b", re.IGNORECASE | re.MULTILINE),
    ),
    (
        "Input / Validation / UI Safety",
        re.compile(
            r"^[ ]{0,3}#{2,4}\s+[^\n]*\b(input|validation|injection|plain\s*text|ui\s+safety)\b",
            re.IGNORECASE | re.MULTILINE,
        ),
    ),
    (
        "Regression / Verification",
        re.compile(r"^[ ]{0,3}#{2,4}\s+[^\n]*\b(regression|tests?|verification)\b", re.IGNORECASE | re.MULTILINE),
    ),
    ("Findings", re.compile(r"^[ ]{0,3}#{2,4}\s+[^\n]*\bfindings\b", re.IGNORECASE | re.MULTILINE)),
]

FENCE_OPEN_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})")
FENCE_CLOSE_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})[ \t]*$")
IGNORED_REVIEW_STATES = {"DISMISSED", "PENDING"}


def canonicalize_audit_text(text: str) -> str:
    """Normalize line endings and outer whitespace for deterministic commitment hashing."""
    return text.replace("\r\n", "\n").replace("\r", "\n").strip()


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


def strip_non_authoritative_markdown(body: str, *, preserve_handoff: bool = False) -> str:
    """Single-pass CommonMark-ordered stripper for fences, indented code, quotes, and HTML comments.

    Respects whichever construct opens first (fenced code block vs HTML comment) so
    a fence marker inside an HTML comment cannot desync fence state and vice versa.
    Unclosed `<!--` comments discard the remainder of the body (fail closed).
    """
    cleaned_lines: List[str] = []
    fence_char: Optional[str] = None
    fence_len = 0
    in_html_comment = False
    keep_html_comment = False
    html_buf: List[str] = []

    def _should_keep_comment(inner: str) -> bool:
        if EXACT_REPORT_COMMENT_RE.match(inner):
            return True
        if preserve_handoff and HANDOFF_COMMENT_PREFIX_RE.match(inner):
            return True
        return False

    for raw_line in body.splitlines():
        if fence_char is not None:
            close_match = FENCE_CLOSE_RE.match(raw_line)
            if close_match and close_match.group(1)[0] == fence_char and len(close_match.group(1)) >= fence_len:
                fence_char = None
                fence_len = 0
            continue

        if not in_html_comment:
            if raw_line.startswith("\t") or raw_line.startswith("    "):
                continue
            if raw_line.lstrip(" ").startswith(">"):
                continue
            open_match = FENCE_OPEN_RE.match(raw_line)
            if open_match:
                token = open_match.group(1)
                fence_char = token[0]
                fence_len = len(token)
                continue

        # Scan the line for HTML comment boundaries (`<!--` / `-->`)
        pos = 0
        out_parts: List[str] = []
        line_len = len(raw_line)
        while pos < line_len:
            if in_html_comment:
                end_idx = raw_line.find("-->", pos)
                if end_idx == -1:
                    if keep_html_comment:
                        html_buf.append(raw_line[pos:])
                    pos = line_len
                else:
                    if keep_html_comment:
                        html_buf.append(raw_line[pos:end_idx])
                        out_parts.append("<!--" + "\n".join(html_buf) + "-->")
                    in_html_comment = False
                    keep_html_comment = False
                    html_buf = []
                    pos = end_idx + 3
            else:
                start_idx = raw_line.find("<!--", pos)
                if start_idx == -1:
                    out_parts.append(raw_line[pos:])
                    pos = line_len
                else:
                    out_parts.append(raw_line[pos:start_idx])
                    after_open = start_idx + 4
                    end_idx = raw_line.find("-->", after_open)
                    if end_idx != -1:
                        inner = raw_line[after_open:end_idx]
                        if _should_keep_comment(inner):
                            out_parts.append(raw_line[start_idx : end_idx + 3])
                        pos = end_idx + 3
                    else:
                        in_html_comment = True
                        rest = raw_line[after_open:]
                        keep_html_comment = bool(preserve_handoff and HANDOFF_COMMENT_PREFIX_RE.match(rest))
                        html_buf = [rest] if keep_html_comment else []
                        pos = line_len

        emitted = "".join(out_parts)
        if emitted or (not in_html_comment and raw_line == ""):
            cleaned_lines.append(emitted)

    # Unclosed HTML comments are intentionally dropped (fail-closed)
    return "\n".join(cleaned_lines)


def extract_sealed_payload(raw_body: str) -> Optional[str]:
    """Extract raw verbatim lines between top-level sealed-audit markers.

    Markers inside outer fenced code blocks, indented code blocks, blockquotes,
    or outer non-marker HTML comments are ignored. Inner fenced code blocks
    inside an authentic sealed report are tracked so a literal sealed-end
    example inside a code block cannot truncate the payload early.
    """
    fence_char: Optional[str] = None
    fence_len = 0
    in_outer_html_comment = False
    capturing = False
    inner_fence_char: Optional[str] = None
    inner_fence_len = 0
    captured: List[str] = []

    for raw_line in raw_body.splitlines():
        if capturing:
            if inner_fence_char is None:
                if SEALED_END_RE.match(raw_line):
                    return "\n".join(captured)
                inner_open = FENCE_OPEN_RE.match(raw_line)
                if inner_open:
                    token = inner_open.group(1)
                    inner_fence_char = token[0]
                    inner_fence_len = len(token)
            else:
                inner_close = FENCE_CLOSE_RE.match(raw_line)
                if (
                    inner_close
                    and inner_close.group(1)[0] == inner_fence_char
                    and len(inner_close.group(1)) >= inner_fence_len
                ):
                    inner_fence_char = None
                    inner_fence_len = 0
            captured.append(raw_line)
            continue

        if fence_char is not None:
            close_match = FENCE_CLOSE_RE.match(raw_line)
            if close_match and close_match.group(1)[0] == fence_char and len(close_match.group(1)) >= fence_len:
                fence_char = None
                fence_len = 0
            continue

        if in_outer_html_comment:
            if "-->" in raw_line:
                in_outer_html_comment = False
            continue

        if raw_line.startswith("\t") or raw_line.startswith("    "):
            continue
        if raw_line.lstrip(" ").startswith(">"):
            continue
        open_match = FENCE_OPEN_RE.match(raw_line)
        if open_match:
            token = open_match.group(1)
            fence_char = token[0]
            fence_len = len(token)
            continue
        if SEALED_START_RE.match(raw_line):
            capturing = True
            inner_fence_char = None
            inner_fence_len = 0
            captured = []
            continue
        # Track unclosed outer HTML comments so markers hidden inside <!-- ... --> are ignored
        pos = 0
        while True:
            start_idx = raw_line.find("<!--", pos)
            if start_idx == -1:
                break
            end_idx = raw_line.find("-->", start_idx + 4)
            if end_idx == -1:
                in_outer_html_comment = True
                break
            pos = end_idx + 3

    return None


def _entry_timestamp_dt(item: Dict[str, Any]) -> datetime:
    raw = str(item.get("updated_at") or item.get("submitted_at") or item.get("created_at") or "")
    return parse_iso_timestamp(raw) or EPOCH_MIN


def _entry_created_timestamp(item: Dict[str, Any]) -> str:
    return str(item.get("created_at") or item.get("submitted_at") or item.get("updated_at") or "")


def _entry_created_dt(item: Dict[str, Any]) -> datetime:
    return parse_iso_timestamp(_entry_created_timestamp(item)) or EPOCH_MIN


def inspect_handoff_commitments(
    head_sha: str,
    entries: List[Dict[str, Any]],
) -> Tuple[Optional[Tuple[str, str, str]], Optional[Tuple[str, Optional[str]]]]:
    """Inspect authorized issue-comment handoffs for `head_sha`.

    Returns `(earliest_commitment, tamper_error)`.
    - PR review objects (`"state" in entry`) are skipped because GitHub's PR
      Reviews REST API omits `updated_at` and cannot detect body edits.
    - If *any* authorized `agent-handoff:v1` issue comment matching `head_sha`
      was edited after creation (`updated_dt > created_dt`), fail closed to
      block edit-to-strip commitment tampering.
    - If a commitment comment lacks a parseable `created_at` or `updated_at`,
      fail closed.
    """
    chronological = sorted(entries, key=_entry_created_dt)
    head_lower = head_sha.lower()
    short_head = head_sha[:7].lower()
    earliest_commitment: Optional[Tuple[str, str, str]] = None

    for entry in chronological:
        if "state" in entry:
            continue
        assoc = str(entry.get("author_association") or "NONE").upper()
        if assoc not in AUTHORIZED_ASSOCIATIONS:
            continue
        sanitized = strip_non_authoritative_markdown(entry.get("body") or "", preserve_handoff=True)
        matched_head_handoff = False
        commitment_hex: Optional[str] = None
        for block in HANDOFF_BLOCK_RE.findall(sanitized):
            sha_m = HANDOFF_SHA_RE.search(block)
            if not sha_m or not head_lower.startswith(sha_m.group(1).lower()):
                continue
            matched_head_handoff = True
            com_m = HANDOFF_COMMITMENT_RE.search(block)
            if com_m and commitment_hex is None:
                commitment_hex = com_m.group(1).lower()

        if not matched_head_handoff:
            continue

        created_ts = str(entry.get("created_at") or "")
        updated_ts = str(entry.get("updated_at") or "")
        created_dt = parse_iso_timestamp(created_ts)
        updated_dt = parse_iso_timestamp(updated_ts)

        if created_dt is not None and updated_dt is not None and updated_dt > created_dt:
            return None, (
                f"Handoff comment for {short_head} was edited after creation; post a fresh unedited handoff.",
                entry.get("html_url"),
            )

        if commitment_hex is not None:
            if created_dt is None or updated_dt is None:
                return None, (
                    f"Author audit commitment comment for {short_head} is missing valid created_at/updated_at timestamps.",
                    entry.get("html_url"),
                )
            if earliest_commitment is None:
                earliest_commitment = (commitment_hex, created_ts, updated_ts)

    return earliest_commitment, None


def _unique_normalized_matches(pattern: re.Pattern[str], text: str, *, upper: bool = False) -> List[str]:
    values: List[str] = []
    for raw in pattern.findall(text):
        norm = raw.upper() if upper else raw.lower()
        if norm not in values:
            values.append(norm)
    return values


def validate_single_report(
    head_sha: str,
    provider: str,
    role: str,
    entry: Dict[str, Any],
    sanitized_body: str,
    review_state: str,
    expected_commitment: Optional[Tuple[str, str, str]],
    earliest_peer_ts: Optional[str],
) -> Optional[str]:
    """Validate one provider's latest report on `head_sha`. Return error string or None if PASS."""
    short_head = head_sha[:7].lower()

    statuses = _unique_normalized_matches(STATUS_LINE_RE, sanitized_body, upper=True)
    if not statuses:
        return f"Security Audit by '{provider}' for {short_head} is missing 'Audit-Status: PASS|FAIL'."
    non_pass = [s for s in statuses if s != "PASS"]
    if non_pass:
        return f"Security Audit by '{provider}' for {short_head} reported Audit-Status: {non_pass[0]}."

    commits = _unique_normalized_matches(COMMIT_LINE_RE, sanitized_body)
    if any(not head_sha.lower().startswith(c) for c in commits):
        return f"Security Audit by '{provider}' contains conflicting 'Audited-Commit' values for {short_head}."

    providers = _unique_normalized_matches(PROVIDER_LINE_RE, sanitized_body)
    if len(providers) != 1:
        return f"Security Audit by '{provider}' contains conflicting 'Audited-By' values for {short_head}."

    roles = _unique_normalized_matches(ROLE_LINE_RE, sanitized_body)
    if len(roles) != 1:
        return f"Security Audit by '{provider}' contains conflicting 'Audit-Role' values for {short_head}."

    if review_state == "CHANGES_REQUESTED":
        return f"Security Audit by '{provider}' in CHANGES_REQUESTED review cannot grant PASS for {short_head}."

    missing_sections = [name for name, pattern in REQUIRED_SECTION_RES if not pattern.search(sanitized_body)]
    if missing_sections:
        joined = ", ".join(missing_sections)
        return f"Security Audit by '{provider}' missing required section(s): {joined}."[:138]

    if role == "author" and expected_commitment is not None:
        expected_hex, commit_created_ts, commit_updated_ts = expected_commitment

        created_dt = parse_iso_timestamp(commit_created_ts)
        updated_dt = parse_iso_timestamp(commit_updated_ts)
        if created_dt is None or updated_dt is None:
            return f"Author audit commitment comment for {short_head} is missing valid timestamps."
        if updated_dt > created_dt:
            return f"Author audit commitment comment was edited after creation for {short_head}."

        peer_dt = parse_iso_timestamp(earliest_peer_ts or "")
        if peer_dt is not None and created_dt > peer_dt:
            return f"Author audit commitment was posted after peer audit for {short_head}."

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
        sealed_sanitized = strip_non_authoritative_markdown(sealed_payload)
        sealed_commits = _unique_normalized_matches(COMMIT_LINE_RE, sealed_sanitized)
        sealed_statuses = _unique_normalized_matches(STATUS_LINE_RE, sealed_sanitized, upper=True)
        sealed_providers = _unique_normalized_matches(PROVIDER_LINE_RE, sealed_sanitized)
        sealed_roles = _unique_normalized_matches(ROLE_LINE_RE, sealed_sanitized)
        sealed_missing = [name for name, pattern in REQUIRED_SECTION_RES if not pattern.search(sealed_sanitized)]
        if (
            not REPORT_MARKER_RE.search(sealed_sanitized)
            or not sealed_commits
            or any(not head_sha.lower().startswith(c) for c in sealed_commits)
            or sealed_statuses != ["PASS"]
            or sealed_providers != [provider]
            or sealed_roles != ["author"]
            or sealed_missing
        ):
            return f"Sealed author payload for '{provider}' on {short_head} does not match full PASS audit report."

    return None


def evaluate_audit_entries(head_sha: str, entries: List[Dict[str, Any]]) -> Tuple[bool, str, Optional[str]]:
    """Evaluate PR comments/reviews and require independent author + peer PASS audits for `head_sha`."""
    if not head_sha:
        return False, "Missing PR head commit SHA.", None

    short_head = head_sha[:7].lower()
    head_lower = head_sha.lower()

    expected_commitment, handoff_tamper_error = inspect_handoff_commitments(head_sha, entries)
    if handoff_tamper_error is not None:
        return False, handoff_tamper_error[0], handoff_tamper_error[1]

    ordered = sorted(entries, key=_entry_timestamp_dt, reverse=True)

    authorized_reports: List[Tuple[Dict[str, Any], str, str]] = []
    unauthorized_found = False

    for entry in ordered:
        review_state = str(entry.get("state") or "").strip().upper()
        if review_state in IGNORED_REVIEW_STATES:
            continue
        sanitized_body = strip_non_authoritative_markdown(entry.get("body") or "")
        if not REPORT_MARKER_RE.search(sanitized_body):
            continue
        assoc = str(entry.get("author_association") or "NONE").upper()
        if assoc not in AUTHORIZED_ASSOCIATIONS:
            unauthorized_found = True
            continue
        authorized_reports.append((entry, sanitized_body, review_state))

    if not authorized_reports:
        if unauthorized_found:
            return False, f"Audit comment rejected (author must be OWNER/MEMBER/COLLABORATOR) for {short_head}.", None
        return False, f"Missing transparent Security Audit comments (author + peer) for {short_head}.", None

    # Partition authorized reports into current HEAD vs stale/missing commit SHA
    current_head_reports: List[Tuple[Dict[str, Any], str, str]] = []
    for entry, sanitized_body, review_state in authorized_reports:
        commits = _unique_normalized_matches(COMMIT_LINE_RE, sanitized_body)
        if commits and all(head_lower.startswith(c) for c in commits):
            current_head_reports.append((entry, sanitized_body, review_state))

    if not current_head_reports:
        latest, latest_body, _ = authorized_reports[0]
        latest_url = latest.get("html_url")
        commits = _unique_normalized_matches(COMMIT_LINE_RE, latest_body)
        if not commits:
            return (
                False,
                f"Latest Security Audit is missing valid 12-40 hex 'Audited-Commit' for {short_head}.",
                latest_url,
            )
        return (
            False,
            f"Stale Security Audit ({commits[0][:7]} != {short_head}); re-audit latest commit.",
            latest_url,
        )

    # Keep the newest report per distinct Audited-By provider for current HEAD.
    # Fail closed immediately if any authorized report missing Audited-By/Audit-Role blocks merge.
    latest_by_provider: Dict[str, Tuple[str, Dict[str, Any], str, str]] = {}
    earliest_peer_ts: Optional[str] = None
    metadata_error: Optional[Tuple[str, Optional[str]]] = None

    for entry, sanitized_body, review_state in current_head_reports:
        providers = _unique_normalized_matches(PROVIDER_LINE_RE, sanitized_body)
        roles = _unique_normalized_matches(ROLE_LINE_RE, sanitized_body)
        statuses = _unique_normalized_matches(STATUS_LINE_RE, sanitized_body, upper=True)
        non_pass = [s for s in statuses if s != "PASS"]

        if len(providers) != 1 or len(roles) != 1:
            if non_pass or review_state == "CHANGES_REQUESTED":
                reason = non_pass[0] if non_pass else review_state
                return (
                    False,
                    f"Blocking Security Audit ({reason}) for {short_head} blocks merge (missing/conflicting Audited-By/Audit-Role).",
                    entry.get("html_url"),
                )
            if metadata_error is None:
                if not providers:
                    metadata_error = (
                        f"Security Audit for {short_head} is missing 'Audited-By: <provider>'.",
                        entry.get("html_url"),
                    )
                elif len(providers) > 1:
                    metadata_error = (
                        f"Security Audit for {short_head} contains conflicting 'Audited-By' values.",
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
            ts = _entry_created_timestamp(entry)
            ts_dt = parse_iso_timestamp(ts)
            cur_dt = parse_iso_timestamp(earliest_peer_ts or "")
            if ts and (earliest_peer_ts is None or (ts_dt is not None and (cur_dt is None or ts_dt < cur_dt))):
                earliest_peer_ts = ts
        if provider not in latest_by_provider:
            latest_by_provider[provider] = (role, entry, sanitized_body, review_state)

    if not latest_by_provider:
        assert metadata_error is not None
        return False, metadata_error[0], metadata_error[1]

    # Validate each provider's newest audit on HEAD; any FAIL/invalid blocks merge immediately
    passing_authors: List[str] = []
    passing_peers: List[str] = []
    newest_url: Optional[str] = current_head_reports[0][0].get("html_url")

    for provider, (role, entry, sanitized_body, review_state) in latest_by_provider.items():
        err = validate_single_report(
            head_sha,
            provider,
            role,
            entry,
            sanitized_body,
            review_state,
            expected_commitment,
            earliest_peer_ts,
        )
        if err is not None:
            return False, err, entry.get("html_url")
        if role == "author":
            passing_authors.append(provider)
        else:
            passing_peers.append(provider)

    # Because latest_by_provider is keyed by distinct provider names, having >=1 author and >=1 peer
    # guarantees at least two distinct providers (even when posted via the same GitHub user account).
    if not passing_peers:
        authors_str = ", ".join(sorted(passing_authors))
        return (
            False,
            f"Waiting for independent peer Security Audit (have author: {authors_str}) for {short_head}.",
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
Required dual-provider transparent Security Audit PR comment format for commit {head_sha[:12]}
(requires BOTH `Audit-Role: peer` and `Audit-Role: author` from two distinct `Audited-By` providers):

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
- `None` (or list findings with status resolved).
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


def seal_file_cli(path: str) -> int:
    raw = _read_text_input(path)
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
    return 1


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


def run_self_test() -> int:
    head = "0123456789abcdef0123456789abcdef01234567"
    author_body = _make_report(head[:12], "antigravity", "author")
    peer_body = _make_report(head[:12], "claude", "peer")

    # 1. Missing audit comment
    ok, msg, _ = evaluate_audit_entries(head, [])
    assert not ok and "Missing transparent Security Audit" in msg, msg

    # 2. Unauthorized commenter (NONE association)
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            {"body": peer_body, "author_association": "NONE", "created_at": "2026-12-09T10:00:00Z"},
            {"body": author_body, "author_association": "NONE", "created_at": "2026-12-09T10:05:00Z"},
        ],
    )
    assert not ok and "author must be OWNER/MEMBER/COLLABORATOR" in msg, msg

    # 3. Stale SHA from previous commit
    stale_body = _make_report("deadbeef0000", "claude", "peer")
    ok, msg, _ = evaluate_audit_entries(
        head,
        [{"body": stale_body, "author_association": "OWNER", "created_at": "2026-12-09T10:00:00Z"}],
    )
    assert not ok and "Stale Security Audit" in msg, msg

    # 4. Single author audit alone waits for peer
    ok, msg, _ = evaluate_audit_entries(
        head,
        [{"body": author_body, "author_association": "OWNER", "created_at": "2026-12-09T10:00:00Z"}],
    )
    assert not ok and "Waiting for independent peer" in msg, msg

    # 5. Single peer audit alone waits for author reveal
    ok, msg, _ = evaluate_audit_entries(
        head,
        [{"body": peer_body, "author_association": "OWNER", "created_at": "2026-12-09T10:00:00Z"}],
    )
    assert not ok and "Waiting for author" in msg, msg

    # 6. Same provider posting both author and peer does NOT satisfy dual-provider requirement
    same_provider_peer = _make_report(head[:12], "antigravity", "peer")
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            {"body": author_body, "author_association": "OWNER", "created_at": "2026-12-09T10:00:00Z"},
            {"body": same_provider_peer, "author_association": "OWNER", "created_at": "2026-12-09T10:05:00Z"},
        ],
    )
    assert not ok and "Waiting for author" in msg, msg

    # 7. Two distinct providers with same role (both peer, no author) fails
    second_peer = _make_report(head[:12], "codex", "peer")
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            {"body": peer_body, "author_association": "OWNER", "created_at": "2026-12-09T10:00:00Z"},
            {"body": second_peer, "author_association": "OWNER", "created_at": "2026-12-09T10:05:00Z"},
        ],
    )
    assert not ok and "Waiting for author" in msg, msg

    # 8. Two distinct providers (author + peer) posted by the SAME GitHub OWNER account PASSES
    ok, msg, url = evaluate_audit_entries(
        head,
        [
            {
                "body": peer_body,
                "author_association": "OWNER",
                "user": {"login": "wmdanor"},
                "created_at": "2026-12-09T10:00:00Z",
                "html_url": "https://example.invalid/comment/1",
            },
            {
                "body": author_body,
                "author_association": "OWNER",
                "user": {"login": "wmdanor"},
                "created_at": "2026-12-09T10:05:00Z",
                "html_url": "https://example.invalid/comment/2",
            },
        ],
    )
    assert ok and "antigravity" in msg and "claude" in msg and url == "https://example.invalid/comment/2", (ok, msg, url)

    # 9. Audit-Status: FAIL from either provider blocks merge even if the other passed
    fail_peer = _make_report(head[:12], "claude", "peer", status="FAIL")
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            {"body": fail_peer, "author_association": "COLLABORATOR", "created_at": "2026-12-09T10:00:00Z"},
            {"body": author_body, "author_association": "OWNER", "created_at": "2026-12-09T10:05:00Z"},
        ],
    )
    assert not ok and "FAIL" in msg, msg

    # 10. Newer PASS from peer overrides older FAIL from that same peer
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            {"body": fail_peer, "author_association": "OWNER", "created_at": "2026-12-09T10:00:00Z"},
            {"body": peer_body, "state": "APPROVED", "author_association": "OWNER", "submitted_at": "2026-12-09T10:05:00Z"},
            {"body": author_body, "author_association": "OWNER", "created_at": "2026-12-09T10:06:00Z"},
        ],
    )
    assert ok, msg

    # 11. Newer FAIL from peer overrides older PASS from peer
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            {"body": peer_body, "author_association": "OWNER", "created_at": "2026-12-09T10:00:00Z"},
            {"body": author_body, "author_association": "OWNER", "created_at": "2026-12-09T10:02:00Z"},
            {"body": fail_peer, "author_association": "OWNER", "created_at": "2026-12-09T10:05:00Z"},
        ],
    )
    assert not ok and "FAIL" in msg, msg

    # 12. Duplicate Audit-Status: PASS followed by Audit-Status: FAIL fails closed
    conflicting_status_peer = peer_body + "\n- **Audit-Status:** `FAIL`\n"
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            {"body": conflicting_status_peer, "author_association": "OWNER", "created_at": "2026-12-09T10:00:00Z"},
            {"body": author_body, "author_association": "OWNER", "created_at": "2026-12-09T10:05:00Z"},
        ],
    )
    assert not ok and "FAIL" in msg, msg

    # 13. Missing required section blocks merge
    incomplete_peer = peer_body.replace("### Findings\nNone.\n", "")
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            {"body": incomplete_peer, "author_association": "MEMBER", "created_at": "2026-12-09T10:00:00Z"},
            {"body": author_body, "author_association": "OWNER", "created_at": "2026-12-09T10:05:00Z"},
        ],
    )
    assert not ok and "Findings" in msg, msg

    # 14. Missing Audited-By or Audit-Role is rejected
    no_provider = author_body.replace("- **Audited-By:** `antigravity`\n", "")
    ok, msg, _ = evaluate_audit_entries(
        head,
        [{"body": no_provider, "author_association": "OWNER", "created_at": "2026-12-09T10:00:00Z"}],
    )
    assert not ok and "Audited-By" in msg, msg

    no_role = author_body.replace("- **Audit-Role:** `author`\n", "")
    ok, msg, _ = evaluate_audit_entries(
        head,
        [{"body": no_role, "author_association": "OWNER", "created_at": "2026-12-09T10:00:00Z"}],
    )
    assert not ok and "Audit-Role" in msg, msg

    # 15. Malformed blocking FAIL report without Audited-By/Audit-Role still blocks merge after prior PASS
    maintainer_fail = (
        "<!-- security-audit-report -->\n"
        "## Security Audit\n"
        f"- **Audited-Commit:** `{head}`\n"
        "- **Audit-Status:** `FAIL`\n"
    )
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            {"body": peer_body, "author_association": "OWNER", "created_at": "2026-12-09T10:00:00Z"},
            {"body": author_body, "author_association": "OWNER", "created_at": "2026-12-09T10:05:00Z"},
            {"body": maintainer_fail, "author_association": "OWNER", "created_at": "2026-12-09T10:10:00Z"},
        ],
    )
    assert not ok and "Blocking Security Audit (FAIL)" in msg, msg

    # 16. DISMISSED and PENDING PR reviews are ignored (SEC-010)
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            {"body": peer_body, "state": "DISMISSED", "author_association": "OWNER", "submitted_at": "2026-12-09T10:10:00Z"},
            {"body": author_body, "state": "PENDING", "author_association": "OWNER", "submitted_at": "2026-12-09T10:11:00Z"},
        ],
    )
    assert not ok and "Missing transparent Security Audit" in msg, msg

    # 17. CHANGES_REQUESTED review cannot grant PASS (SEC-010)
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            {"body": peer_body, "state": "CHANGES_REQUESTED", "author_association": "OWNER", "submitted_at": "2026-12-09T10:12:00Z"},
            {"body": author_body, "author_association": "OWNER", "created_at": "2026-12-09T10:13:00Z"},
        ],
    )
    assert not ok and "CHANGES_REQUESTED" in msg, msg

    # 18. Fences, indented code, blockquotes, closed/unclosed HTML comments, and HTML+fence desyncs are all ignored
    plain_peer = peer_body.replace("<!-- security-audit-report -->\n", "")
    fenced_body = f"Example:\n```markdown\n{peer_body}\n```\n"
    tilde_body = f"Example:\n~~~\n{peer_body}\n~~~\n"
    quoted_body = "\n".join(f"> {line}" for line in peer_body.splitlines())
    indented_body = "\n".join(f"    {line}" for line in peer_body.splitlines())
    tab_body = "\n".join(f"\t{line}" for line in peer_body.splitlines())
    hidden_html_body = f"<!--\n{plain_peer}\n-->\n"
    unclosed_html_body = f"<!--\n{plain_peer}\n"
    html_with_fence_body = f"<!--\n{plain_peer}\n```\n-->\n"
    fence_desync_body = f"<!-- ``` -->\n```markdown\n{peer_body}\n```\n"
    for non_auth_body in (
        fenced_body,
        tilde_body,
        quoted_body,
        indented_body,
        tab_body,
        hidden_html_body,
        unclosed_html_body,
        html_with_fence_body,
        fence_desync_body,
    ):
        ok, msg, _ = evaluate_audit_entries(
            head,
            [{"body": non_auth_body, "author_association": "OWNER", "created_at": "2026-12-09T10:15:00Z"}],
        )
        assert not ok and "Missing transparent Security Audit" in msg, (non_auth_body[:40], msg)

    # 19. Prose without ### headings is rejected (SEC-010)
    prose_only = (
        "<!-- security-audit-report -->\n"
        f"- **Audited-Commit:** `{head}`\n"
        "- **Audited-By:** `claude`\n"
        "- **Audit-Role:** `peer`\n"
        "- **Audit-Status:** `PASS`\n"
        "Checked scope, secret memory, input validation, regression test, and findings.\n"
    )
    ok, msg, _ = evaluate_audit_entries(
        head,
        [{"body": prose_only, "author_association": "OWNER", "created_at": "2026-12-09T10:16:00Z"}],
    )
    assert not ok and "missing required section" in msg, msg

    # 20. Short <12-char commit SHA prefixes are rejected (SEC-010)
    short_sha_body = peer_body.replace(head[:12], head[:7])
    ok, msg, _ = evaluate_audit_entries(
        head,
        [{"body": short_sha_body, "author_association": "OWNER", "created_at": "2026-12-09T10:17:00Z"}],
    )
    assert not ok and "12-40 hex" in msg, msg

    # 21. Cryptographic commit-reveal verification PASSES (even with inner code block quoting sealed-audit-end)
    nonce = "0123456789abcdef0123456789abcdef"
    sealed_report_with_code = _make_report(
        head,
        "antigravity",
        "author",
        extra_sections="\n```markdown\n<!-- sealed-audit-end -->\npytest: 32 passed\n```\n",
    )
    digest = compute_commitment_digest(nonce, sealed_report_with_code)
    handoff_comment = (
        f"<!-- agent-handoff:v1\n"
        f"id: pr1-r1\n"
        f"from: antigravity\n"
        f"to: claude\n"
        f"author: antigravity\n"
        f"head_sha: {head}\n"
        f"status: waiting_for_peer\n"
        f"author_audit_commitment: sha256:{digest}\n"
        f"-->\n"
        "Ready for blind peer review and security audit."
    )
    revealed_author_comment = (
        f"- **Audit-Commitment-Nonce:** `{nonce}`\n\n"
        f"<!-- sealed-audit-start -->\n{sealed_report_with_code.strip()}\n<!-- sealed-audit-end -->\n"
    )
    valid_handoff_entry = {
        "body": handoff_comment,
        "author_association": "OWNER",
        "created_at": "2026-12-09T10:00:00Z",
        "updated_at": "2026-12-09T10:00:00Z",
    }
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            valid_handoff_entry,
            {"body": peer_body, "author_association": "OWNER", "created_at": "2026-12-09T10:05:00Z"},
            {"body": revealed_author_comment, "author_association": "OWNER", "created_at": "2026-12-09T10:10:00Z"},
        ],
    )
    assert ok and "[commitment verified]" in msg, msg

    # 22. Tampering with revealed author audit after commitment FAILS
    tampered_reveal = revealed_author_comment.replace("None.", "Fixed after reading peer.")
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            valid_handoff_entry,
            {"body": peer_body, "author_association": "OWNER", "created_at": "2026-12-09T10:05:00Z"},
            {"body": tampered_reveal, "author_association": "OWNER", "created_at": "2026-12-09T10:10:00Z"},
        ],
    )
    assert not ok and "commitment mismatch" in msg, msg

    # 23. Header-only sealed stub with 5 required sections appended outside sealed markers FAILS
    header_stub = (
        "<!-- security-audit-report -->\n"
        "## Security Audit\n"
        f"- **Audited-Commit:** `{head}`\n"
        "- **Audited-By:** `antigravity`\n"
        "- **Audit-Role:** `author`\n"
        "- **Audit-Status:** `PASS`\n"
    )
    stub_digest = compute_commitment_digest(nonce, header_stub)
    stub_handoff = {
        "body": handoff_comment.replace(digest, stub_digest),
        "author_association": "OWNER",
        "created_at": "2026-12-09T10:00:00Z",
        "updated_at": "2026-12-09T10:00:00Z",
    }
    stub_reveal = (
        f"- **Audit-Commitment-Nonce:** `{nonce}`\n"
        f"<!-- sealed-audit-start -->\n{header_stub.strip()}\n<!-- sealed-audit-end -->\n"
        "### Scope & Threat Surface\nAdded after peer.\n"
        "### Secrets, Memory & Clipboard\nAdded after peer.\n"
        "### Input Validation & UI Safety\nAdded after peer.\n"
        "### Regression Verification\nAdded after peer.\n"
        "### Findings\nNone.\n"
    )
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            stub_handoff,
            {"body": peer_body, "author_association": "OWNER", "created_at": "2026-12-09T10:05:00Z"},
            {"body": stub_reveal, "author_association": "OWNER", "created_at": "2026-12-09T10:10:00Z"},
        ],
    )
    assert not ok and "does not match full PASS audit report" in msg, msg

    # 24. Commitment comment edited after creation FAILS
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            {
                "body": handoff_comment,
                "author_association": "OWNER",
                "created_at": "2026-12-09T10:00:00Z",
                "updated_at": "2026-12-09T10:06:00Z",
            },
            {"body": peer_body, "author_association": "OWNER", "created_at": "2026-12-09T10:05:00Z"},
            {"body": revealed_author_comment, "author_association": "OWNER", "created_at": "2026-12-09T10:10:00Z"},
        ],
    )
    assert not ok and "edited after creation" in msg, msg

    # 25. Editing a handoff comment to strip author_audit_commitment FAILS closed
    stripped_handoff = handoff_comment.replace(f"author_audit_commitment: sha256:{digest}\n", "")
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            {
                "body": stripped_handoff,
                "author_association": "OWNER",
                "created_at": "2026-12-09T10:00:00Z",
                "updated_at": "2026-12-09T10:06:00Z",
            },
            {"body": peer_body, "author_association": "OWNER", "created_at": "2026-12-09T10:05:00Z"},
            {"body": author_body, "author_association": "OWNER", "created_at": "2026-12-09T10:10:00Z"},
        ],
    )
    assert not ok and "edited after creation" in msg, msg

    # 26. PR review object cannot supply a commitment (lacks updated_at); missing updated_at on issue comment fails closed
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            {
                "body": handoff_comment,
                "author_association": "OWNER",
                "created_at": "2026-12-09T10:00:00Z",
            },
            {"body": peer_body, "author_association": "OWNER", "created_at": "2026-12-09T10:05:00Z"},
            {"body": revealed_author_comment, "author_association": "OWNER", "created_at": "2026-12-09T10:10:00Z"},
        ],
    )
    assert not ok and "missing valid created_at/updated_at" in msg, msg

    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            {
                "body": handoff_comment,
                "state": "COMMENTED",
                "author_association": "OWNER",
                "submitted_at": "2026-12-09T10:00:00Z",
            },
            {"body": peer_body, "author_association": "OWNER", "created_at": "2026-12-09T10:05:00Z"},
            {"body": revealed_author_comment, "author_association": "OWNER", "created_at": "2026-12-09T10:10:00Z"},
        ],
    )
    # PR review handoff is ignored, so it does NOT claim [commitment verified]
    assert ok and "[commitment verified]" not in msg, msg

    # 27. Commitment posted AFTER peer audit FAILS
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            {"body": peer_body, "author_association": "OWNER", "created_at": "2026-12-09T10:00:00Z"},
            {
                "body": handoff_comment,
                "author_association": "OWNER",
                "created_at": "2026-12-09T10:05:00Z",
                "updated_at": "2026-12-09T10:05:00Z",
            },
            {"body": revealed_author_comment, "author_association": "OWNER", "created_at": "2026-12-09T10:10:00Z"},
        ],
    )
    assert not ok and "posted after peer audit" in msg, msg

    # 28. Sealing a dummy string while placing real audit text outside sealed markers FAILS
    dummy_digest = compute_commitment_digest(nonce, "dummy text")
    dummy_handoff = {
        "body": handoff_comment.replace(digest, dummy_digest),
        "author_association": "OWNER",
        "created_at": "2026-12-09T10:00:00Z",
        "updated_at": "2026-12-09T10:00:00Z",
    }
    dummy_reveal = (
        f"{author_body}\n"
        f"- **Audit-Commitment-Nonce:** `{nonce}`\n"
        "<!-- sealed-audit-start -->\ndummy text\n<!-- sealed-audit-end -->\n"
    )
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            dummy_handoff,
            {"body": peer_body, "author_association": "OWNER", "created_at": "2026-12-09T10:05:00Z"},
            {"body": dummy_reveal, "author_association": "OWNER", "created_at": "2026-12-09T10:10:00Z"},
        ],
    )
    assert not ok and "does not match full PASS audit report" in msg, msg

    # 29. Sealing a peer-role report while claiming author role outside sealed markers FAILS
    peer_digest = compute_commitment_digest(nonce, peer_body)
    wrong_role_handoff = {
        "body": handoff_comment.replace(digest, peer_digest),
        "author_association": "OWNER",
        "created_at": "2026-12-09T10:00:00Z",
        "updated_at": "2026-12-09T10:00:00Z",
    }
    wrong_role_reveal = (
        f"{author_body}\n"
        f"- **Audit-Commitment-Nonce:** `{nonce}`\n"
        f"<!-- sealed-audit-start -->\n{peer_body.strip()}\n<!-- sealed-audit-end -->\n"
    )
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            wrong_role_handoff,
            {"body": peer_body, "author_association": "OWNER", "created_at": "2026-12-09T10:05:00Z"},
            {"body": wrong_role_reveal, "author_association": "OWNER", "created_at": "2026-12-09T10:10:00Z"},
        ],
    )
    assert not ok and ("Waiting for author" in msg or "conflicting" in msg or "does not match full PASS audit report" in msg), msg

    # 30. Fork PRs on pull_request have a read-only GITHUB_TOKEN (HTTP 403 on statuses)
    assert should_ignore_status_forbidden("pull_request", 403)
    assert not should_ignore_status_forbidden("issue_comment", 403)
    assert not should_ignore_status_forbidden("pull_request_review", 403)
    assert not should_ignore_status_forbidden("pull_request", 500)
    assert not should_ignore_status_forbidden("", 403)

    print("PASS: check-pr-security-audit.py --self-test (30/30 cases).")
    return 0


def parse_args(argv: List[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="KeePassWM Dual-Provider PR Security Audit Gate")
    parser.add_argument("--self-test", action="store_true", help="Run offline self-test suite")
    parser.add_argument("--seal", metavar="FILE", help="Seal an audit markdown file (or '-' for stdin) and print JSON")
    parser.add_argument("--verify-seal", metavar="FILE", help="Verify an audit markdown file against nonce and commitment")
    parser.add_argument("--nonce", default="", help="Hex nonce for --verify-seal")
    parser.add_argument("--commitment", default="", help="sha256:<hex> commitment for --verify-seal")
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

    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    event_name = os.environ.get("GITHUB_EVENT_NAME", "").strip()
    pr_number = os.environ.get("PR_NUMBER", "").strip()
    api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    target_branch = os.environ.get("TARGET_BRANCH", "modern-ui").strip()

    if not repo or not token or not pr_number:
        print("ERROR: GITHUB_REPOSITORY, GITHUB_TOKEN, and PR_NUMBER are required.", file=sys.stderr)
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

    comments = fetch_paginated(f"{api_url}/repos/{repo}/issues/{pr_number}/comments", token)
    reviews = fetch_paginated(f"{api_url}/repos/{repo}/pulls/{pr_number}/reviews", token)
    passed, description, target_url = evaluate_audit_entries(head_sha, comments + reviews)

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
                "until authorized dual-provider security audits are posted."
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

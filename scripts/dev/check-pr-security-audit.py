#!/usr/bin/env python3
"""GitHub PR Transparent Security Audit Gate & offline self-test suite.

Validates that PRs targeting `modern-ui` have a transparent, public security audit
report posted in the PR conversation or reviews by an authorized maintainer for
the exact current HEAD commit SHA.
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

CONTEXT_NAME = "security-audit/transparent-review"
AUTHORIZED_ASSOCIATIONS = {"OWNER", "MEMBER", "COLLABORATOR"}

REPORT_MARKER_RE = re.compile(r"(?:<!--\s*security-audit-report\s*-->|^\s*##\s*Security Audit\b)", re.IGNORECASE | re.MULTILINE)
COMMIT_LINE_RE = re.compile(
    r"^\s*(?:[-*]\s*)?\*{0,2}Audited-Commit\*{0,2}\s*:\s*\*{0,2}\s*`?([0-9a-fA-F]{12,40})`?\*{0,2}\s*$",
    re.IGNORECASE | re.MULTILINE,
)
STATUS_LINE_RE = re.compile(
    r"^\s*(?:[-*]\s*)?\*{0,2}Audit-Status\*{0,2}\s*:\s*\*{0,2}\s*`?(PASS|FAIL|BLOCKED)`?\*{0,2}\s*$",
    re.IGNORECASE | re.MULTILINE,
)

REQUIRED_SECTION_RES: List[Tuple[str, re.Pattern[str]]] = [
    (
        "Scope / Threat Surface",
        re.compile(r"^\s*#{2,4}\s+[^\n]*\b(scope|threat\s+surface|attack\s+surface)\b", re.IGNORECASE | re.MULTILINE),
    ),
    (
        "Secrets / Memory / Clipboard",
        re.compile(r"^\s*#{2,4}\s+[^\n]*\b(secrets?|memory|clipboard|crypto)\b", re.IGNORECASE | re.MULTILINE),
    ),
    (
        "Input / Validation / UI Safety",
        re.compile(
            r"^\s*#{2,4}\s+[^\n]*\b(input|validation|injection|plain\s*text|ui\s+safety)\b",
            re.IGNORECASE | re.MULTILINE,
        ),
    ),
    (
        "Regression / Verification",
        re.compile(r"^\s*#{2,4}\s+[^\n]*\b(regression|tests?|verification)\b", re.IGNORECASE | re.MULTILINE),
    ),
    ("Findings", re.compile(r"^\s*#{2,4}\s+[^\n]*\bfindings\b", re.IGNORECASE | re.MULTILINE)),
]

FENCE_OPEN_RE = re.compile(r"^(`{3,}|~{3,})")
FENCE_CLOSE_RE = re.compile(r"^(`{3,}|~{3,})\s*$")
IGNORED_REVIEW_STATES = {"DISMISSED", "PENDING"}


def strip_non_authoritative_markdown(body: str) -> str:
    """Strip fenced code blocks (``` / ~~~) and Markdown blockquotes (>) before evaluation."""
    cleaned_lines: List[str] = []
    fence_char: Optional[str] = None
    fence_len = 0

    for raw_line in body.splitlines():
        stripped = raw_line.lstrip()
        if fence_char is None:
            if stripped.startswith(">"):
                continue
            open_match = FENCE_OPEN_RE.match(stripped)
            if open_match:
                token = open_match.group(1)
                fence_char = token[0]
                fence_len = len(token)
                continue
            cleaned_lines.append(raw_line)
        else:
            close_match = FENCE_CLOSE_RE.match(stripped)
            if close_match and close_match.group(1)[0] == fence_char and len(close_match.group(1)) >= fence_len:
                fence_char = None
                fence_len = 0
            continue

    return "\n".join(cleaned_lines)


def evaluate_audit_entries(head_sha: str, entries: List[Dict[str, Any]]) -> Tuple[bool, str, Optional[str]]:
    """Evaluate PR comments/reviews newest-first and return (passed, status_description, target_url)."""
    if not head_sha:
        return False, "Missing PR head commit SHA.", None

    short_head = head_sha[:7].lower()

    # Normalize & sort newest first by updated/submitted/created timestamp
    def entry_ts(item: Dict[str, Any]) -> str:
        return str(item.get("updated_at") or item.get("submitted_at") or item.get("created_at") or "")

    ordered = sorted(entries, key=entry_ts, reverse=True)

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
        return False, f"Missing transparent Security Audit comment for commit {short_head}.", None

    # Inspect newest authorized audit first, checking SHA match
    latest, latest_body, latest_state = authorized_reports[0]
    latest_url = latest.get("html_url")
    commit_match = COMMIT_LINE_RE.search(latest_body)
    if not commit_match:
        return False, f"Latest Security Audit is missing valid 12-40 hex 'Audited-Commit' for {short_head}.", latest_url

    audited_sha = commit_match.group(1).lower()
    if not head_sha.lower().startswith(audited_sha):
        return (
            False,
            f"Stale Security Audit ({audited_sha[:7]} != {short_head}); re-audit latest commit.",
            latest_url,
        )

    status_match = STATUS_LINE_RE.search(latest_body)
    if not status_match:
        return False, f"Latest Security Audit for {short_head} is missing 'Audit-Status: PASS|FAIL'.", latest_url

    verdict = status_match.group(1).upper()
    if verdict != "PASS":
        return False, f"Security Audit for {short_head} reported Audit-Status: {verdict}.", latest_url

    if latest_state == "CHANGES_REQUESTED":
        return (
            False,
            f"Security Audit in CHANGES_REQUESTED review cannot grant PASS for {short_head}.",
            latest_url,
        )

    missing_sections = [name for name, pattern in REQUIRED_SECTION_RES if not pattern.search(latest_body)]
    if missing_sections:
        joined = ", ".join(missing_sections)
        msg = f"Security Audit missing required section(s): {joined}."
        return False, msg[:138], latest_url

    return True, f"Transparent security audit PASS verified for {short_head}.", latest_url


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
        "User-Agent": "keepassxc-modern-security-audit-gate",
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
Required transparent Security Audit PR comment format for commit {head_sha[:12]}:

<!-- security-audit-report -->
## Security Audit
- **Audited-Commit:** `{head_sha}`
- **Audit-Status:** `PASS`

### Scope & Threat Surface
- Summary of audited diff, threat boundaries, and untrusted inputs.

### Secrets, Memory & Clipboard
- Confirmation of secret lifetime, zeroization, and lock/clipboard hygiene.

### Input Validation & UI Safety
- Confirmation of escaping (`Qt::PlainText`), scheme allowlists, path containment, and bounds checks.

### Regression Verification
- Commands run and pass counts (including added regression tests).

### Findings
- `None` (or list findings with status resolved).
"""
    )


def should_ignore_status_forbidden(event_name: str, http_code: int) -> bool:
    """Fork PRs on pull_request receive a read-only GITHUB_TOKEN (HTTP 403 on statuses)."""
    return http_code == 403 and event_name == "pull_request"


def run_self_test() -> int:
    head = "0123456789abcdef0123456789abcdef01234567"
    valid_body = (
        "<!-- security-audit-report -->\n"
        "## Security Audit\n"
        f"- **Audited-Commit:** `{head[:12]}`\n"
        "- **Audit-Status:** `PASS`\n\n"
        "### Scope & Threat Surface\nReviewed VaultSession.\n"
        "### Secrets, Memory & Clipboard\nNo secret retention on lock.\n"
        "### Input Validation & UI Safety\nPlainText labels enforced.\n"
        "### Regression Verification\nAll unit & GUI tests pass.\n"
        "### Findings\nNone.\n"
    )

    # 1. Missing audit comment
    ok, msg, _ = evaluate_audit_entries(head, [])
    assert not ok and "Missing transparent Security Audit" in msg, msg

    # 2. Unauthorized commenter (fork PR author or external commenter with NONE association)
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            {
                "body": valid_body,
                "author_association": "NONE",
                "created_at": "2026-12-09T10:00:00Z",
                "html_url": "https://example.invalid/1",
            }
        ],
    )
    assert not ok and "author must be OWNER/MEMBER/COLLABORATOR" in msg, msg

    # 3. Stale SHA from previous commit
    stale_body = valid_body.replace(head[:12], "deadbeef0000")
    ok, msg, _ = evaluate_audit_entries(
        head,
        [{"body": stale_body, "author_association": "OWNER", "created_at": "2026-12-09T10:00:00Z"}],
    )
    assert not ok and "Stale Security Audit" in msg, msg

    # 4. Audit-Status: FAIL blocks merge
    fail_body = valid_body.replace("`PASS`", "`FAIL`")
    ok, msg, _ = evaluate_audit_entries(
        head,
        [{"body": fail_body, "author_association": "COLLABORATOR", "created_at": "2026-12-09T10:00:00Z"}],
    )
    assert not ok and "FAIL" in msg, msg

    # 5. Missing required section blocks merge
    incomplete_body = valid_body.replace("### Findings\nNone.\n", "")
    ok, msg, _ = evaluate_audit_entries(
        head,
        [{"body": incomplete_body, "author_association": "MEMBER", "created_at": "2026-12-09T10:00:00Z"}],
    )
    assert not ok and "Findings" in msg, msg

    # 6. Valid OWNER issue comment passes
    ok, msg, url = evaluate_audit_entries(
        head,
        [
            {
                "body": valid_body,
                "author_association": "OWNER",
                "created_at": "2026-12-09T10:00:00Z",
                "html_url": "https://example.invalid/comment/2",
            }
        ],
    )
    assert ok and url == "https://example.invalid/comment/2", (ok, msg, url)

    # 7. Valid APPROVED PR review body passes even if an earlier FAIL comment exists
    ok, msg, url = evaluate_audit_entries(
        head,
        [
            {"body": fail_body, "author_association": "OWNER", "created_at": "2026-12-09T10:00:00Z"},
            {
                "body": valid_body,
                "state": "APPROVED",
                "author_association": "OWNER",
                "submitted_at": "2026-12-09T10:05:00Z",
                "html_url": "https://example.invalid/review/3",
            },
        ],
    )
    assert ok and url == "https://example.invalid/review/3", (ok, msg, url)

    # 8. Newer FAIL overrides older PASS on same SHA
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            {"body": valid_body, "author_association": "OWNER", "created_at": "2026-12-09T10:00:00Z"},
            {"body": fail_body, "author_association": "OWNER", "created_at": "2026-12-09T10:05:00Z"},
        ],
    )
    assert not ok and "FAIL" in msg, msg

    # 9. DISMISSED and PENDING PR reviews are ignored and never authorize merge (SEC-010)
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            {
                "body": valid_body,
                "state": "DISMISSED",
                "author_association": "OWNER",
                "submitted_at": "2026-12-09T10:10:00Z",
            },
            {
                "body": valid_body,
                "state": "PENDING",
                "author_association": "OWNER",
                "submitted_at": "2026-12-09T10:11:00Z",
            },
        ],
    )
    assert not ok and "Missing transparent Security Audit" in msg, msg

    # 10. CHANGES_REQUESTED review cannot grant PASS even if template body contains PASS (SEC-010)
    ok, msg, _ = evaluate_audit_entries(
        head,
        [
            {
                "body": valid_body,
                "state": "CHANGES_REQUESTED",
                "author_association": "OWNER",
                "submitted_at": "2026-12-09T10:12:00Z",
            }
        ],
    )
    assert not ok and "CHANGES_REQUESTED" in msg, msg

    # 11. Audit templates inside fenced code blocks (``` / ~~~) or blockquotes (>) are ignored (SEC-010)
    fenced_body = f"Example template:\n```markdown\n{valid_body}\n```\n"
    tilde_body = f"Example template:\n~~~\n{valid_body}\n~~~\n"
    quoted_body = "\n".join(f"> {line}" for line in valid_body.splitlines())
    for non_auth_body in (fenced_body, tilde_body, quoted_body):
        ok, msg, _ = evaluate_audit_entries(
            head,
            [{"body": non_auth_body, "author_association": "OWNER", "created_at": "2026-12-09T10:15:00Z"}],
        )
        assert not ok and "Missing transparent Security Audit" in msg, msg

    # 12. Prose mentioning keywords without Markdown ### headings is rejected (SEC-010)
    prose_only_body = (
        "<!-- security-audit-report -->\n"
        f"- **Audited-Commit:** `{head}`\n"
        "- **Audit-Status:** `PASS`\n"
        "We checked scope, secret memory, input validation, regression test, and findings in one sentence.\n"
    )
    ok, msg, _ = evaluate_audit_entries(
        head,
        [{"body": prose_only_body, "author_association": "OWNER", "created_at": "2026-12-09T10:16:00Z"}],
    )
    assert not ok and "missing required section" in msg, msg

    # 13. Short <12-char commit SHA prefixes are rejected (SEC-010)
    short_sha_body = valid_body.replace(head[:12], head[:7])
    ok, msg, _ = evaluate_audit_entries(
        head,
        [{"body": short_sha_body, "author_association": "OWNER", "created_at": "2026-12-09T10:17:00Z"}],
    )
    assert not ok and "12-40 hex" in msg, msg

    # 14. Fork PRs on pull_request have a read-only GITHUB_TOKEN (HTTP 403 on statuses)
    assert should_ignore_status_forbidden("pull_request", 403)

    # 15. Never ignore 403 on issue_comment/pull_request_review/unknown event or non-403 HTTP errors
    assert not should_ignore_status_forbidden("issue_comment", 403)
    assert not should_ignore_status_forbidden("pull_request_review", 403)
    assert not should_ignore_status_forbidden("pull_request", 500)
    assert not should_ignore_status_forbidden("", 403)

    print("PASS: check-pr-security-audit.py --self-test (15/15 cases).")
    return 0


def main() -> int:
    if "--self-test" in sys.argv[1:]:
        return run_self_test()

    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    event_name = os.environ.get("GITHUB_EVENT_NAME", "").strip()
    pr_number = os.environ.get("PR_NUMBER", "").strip()
    api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    target_branch = os.environ.get("TARGET_BRANCH", "modern-ui").strip()

    if not repo or not token or not pr_number:
        print("ERROR: GITHUB_REPOSITORY, GITHUB_TOKEN, and PR_NUMBER are required.", file=sys.stderr)
        return 2

    pr = github_request("GET", f"{api_url}/repos/{repo}/pulls/{pr_number}", token)
    base_ref = (pr.get("base") or {}).get("ref", "")
    head_sha = (pr.get("head") or {}).get("sha", "")
    pr_url = pr.get("html_url")

    if base_ref != target_branch:
        print(f"Skipping audit gate: PR #{pr_number} targets '{base_ref}' (not '{target_branch}').")
        return 0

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
                "until an authorized maintainer posts a transparent security audit comment or review."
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

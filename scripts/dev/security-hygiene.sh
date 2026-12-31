#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

UPSTREAM_BASE="2bc4c18"
base_ref=""

while [[ $# -gt 0 ]]; do
    case "$1" in
    --base)
        base_ref="$2"
        shift 2
        ;;
    -h | --help)
        cat <<'EOF'
Usage: ./scripts/dev/security-hygiene.sh [--base <git-ref>]

Runs deterministic static security and fork-invariant hygiene checks over the
changed C++/skill files relative to <git-ref> (defaults to origin/modern-ui if
available, else HEAD~1).
EOF
        exit 0
        ;;
    *)
        echo "Unknown argument: $1" >&2
        exit 2
        ;;
    esac
done

if [[ -z "$base_ref" ]]; then
    if git rev-parse --verify --quiet origin/modern-ui >/dev/null; then
        base_ref="origin/modern-ui"
    elif git rev-parse --verify --quiet HEAD~1 >/dev/null; then
        base_ref="HEAD~1"
    else
        base_ref="$UPSTREAM_BASE"
    fi
fi

failures=0
fail() {
    echo "FAIL [security-hygiene]: $1" >&2
    failures=$((failures + 1))
}

# 1. Upstream CHANGELOG.md must remain untouched since upstream fork base
if git rev-parse --verify --quiet "$UPSTREAM_BASE" >/dev/null; then
    changelog_diff="$(git diff "$UPSTREAM_BASE" -- CHANGELOG.md)"
    if [[ -n "$changelog_diff" ]]; then
        fail "Upstream CHANGELOG.md was modified since $UPSTREAM_BASE (use RELEASE_NOTES.md instead)."
    fi
fi

# Collect added lines (formatted as path:added_line) across committed branch delta + working tree
python3 - "$base_ref" <<'PY' || fail "Diff static hygiene checks failed."
import re
import subprocess
import sys

base_ref = sys.argv[1]
has_base = subprocess.run(["git", "rev-parse", "--verify", "--quiet", base_ref], capture_output=True).returncode == 0
diff_cmd = ["git", "diff", "--unified=0", base_ref] if has_base else ["git", "diff", "--unified=0", "HEAD"]
proc = subprocess.run(diff_cmd, capture_output=True, check=False)
diff_text = proc.stdout.decode("utf-8", errors="replace")

current_file = None
current_func = ""
new_lineno = 0
violations = []
suppressed = []
file_cache = {}

HUNK_RE = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
# Bare ::system(/popen( or std::system(; never QLocale::system(), obj.system(, or ptr->system(.
SHELL_SINK_RE = re.compile(r"(?<![\w.:>])(?:std::|::)?(?:system|popen)\s*\(")
MAINWINDOW_DEREF_RE = re.compile(r"\bgetMainWindow\s*\(\s*\)\s*->")
MAINWINDOW_GUARD_RE = re.compile(r"\bgetMainWindow\s*\(\s*\)\s*(?:\?|&&|\))")
ASSIGNED_QLABEL_RE = re.compile(r"([\w>\-.]+)\s*=\s*new\s+QLabel\s*\(")
BARE_QLABEL_RE = re.compile(r"\bnew\s+QLabel\s*\((.*)")
STATIC_TEXT_RE = re.compile(r"^\s*(?:(?:QObject::|\w+::)?tr|QStringLiteral)\s*\(\s*\"")
QLABEL_LOOKAHEAD = 40


def new_file_lines(path):
    if path not in file_cache:
        try:
            with open(path, encoding="utf-8", errors="replace", newline="\n") as fh:
                file_cache[path] = fh.read().split("\n")
        except OSError:
            file_cache[path] = []
    return file_cache[path]


def qlabel_violation(path, lineno, added):
    """Return a message when an added QLabel in src/gui2 may interpret vault/file data as rich text."""
    assigned = ASSIGNED_QLABEL_RE.search(added)
    if assigned:
        var = assigned.group(1)
        window = "\n".join(new_file_lines(path)[lineno - 1 : lineno - 1 + QLABEL_LOOKAHEAD])
        safe = re.compile(re.escape(var) + r"\s*->\s*(?:setTextFormat\s*\(\s*Qt::PlainText|setPixmap\s*\()")
        if safe.search(window):
            return None
        return f"{path}:{lineno}: QLabel '{var}' added without setTextFormat(Qt::PlainText) (or setPixmap) within {QLABEL_LOOKAHEAD} lines: {added.strip()}"
    bare = BARE_QLABEL_RE.search(added)
    if bare:
        args = bare.group(1)
        if STATIC_TEXT_RE.search(args) and ".arg(" not in args:
            return None
        return f"{path}:{lineno}: unassigned QLabel with non-literal text defaults to Qt::AutoText: {added.strip()}"
    return None


# The hunk header says how many lines follow, so an added line such as "++ x;" (shown as "+++ x;") is never mistaken
# for a file header. Split on "\n" only: splitlines() would also break a line at a form feed or a bare "\r".
old_left = 0
new_left = 0
for raw_line in diff_text.split("\n"):
    in_hunk = old_left > 0 or new_left > 0
    if in_hunk and raw_line.startswith("-"):
        old_left -= 1
        continue
    if not in_hunk and raw_line.startswith("+++ "):
        current_file = raw_line[6:] if raw_line.startswith("+++ b/") else None
        current_func = ""
        continue
    if not in_hunk and raw_line.startswith("@@ "):
        # Track hunk context for polish() checks and new-file line numbers for look-ahead checks
        idx = raw_line.find("@@", 3)
        current_func = raw_line[idx + 2:].strip() if idx != -1 else ""
        m = HUNK_RE.match(raw_line)
        old_left = int(m.group(1) or 1) if m else 0
        new_lineno = int(m.group(2)) if m else 0
        new_left = int(m.group(3) or 1) if m else 0
        continue
    if not in_hunk or not raw_line.startswith("+"):
        continue
    new_left -= 1
    if not current_file:
        continue

    lineno = new_lineno
    new_lineno += 1
    added = raw_line[1:]
    if "security-audit-ok:" in added and current_file.startswith("src/"):
        suppressed.append(f"{current_file}:{lineno}: {added.strip()}")
        continue

    if current_file.startswith("src/gui/styles/") and "polish" in current_func:
        if "setStyleSheet(" in added:
            violations.append(f"{current_file}: setStyleSheet() added inside polish() context ({current_func})")

    if current_file.startswith("src/gui2/") and current_file.endswith((".cpp", ".h")):
        if re.search(r"\b(Qt::RichText|Qt::AutoText|QTextBrowser)\b|setOpenExternalLinks\s*\(\s*true\s*\)", added):
            violations.append(f"{current_file}: unsafe rich-text / external-link sink added: {added.strip()}")
        if "QLabel" in added:
            msg = qlabel_violation(current_file, lineno, added)
            if msg:
                violations.append(msg)

    if (
        current_file.startswith("src/")
        and not current_file.startswith("src/gui/MainWindow")
        and current_file.endswith((".cpp", ".h"))
    ):
        for deref in MAINWINDOW_DEREF_RE.finditer(added):
            guarded = any(g.start() < deref.start() for g in MAINWINDOW_GUARD_RE.finditer(added))
            if not guarded:
                violations.append(f"{current_file}: unguarded getMainWindow()-> dereference added: {added.strip()}")
                break

    if (
        current_file.startswith("src/gui2/")
        or current_file in ("src/core/VaultSession.cpp", "src/core/VaultSession.h", "src/gui/GuiFrontend.cpp")
    ):
        if SHELL_SINK_RE.search(added):
            violations.append(f"{current_file}: shell process execution sink added: {added.strip()}")

    if current_file.startswith("src/gui2/Modern") and "Update" in current_file and current_file.endswith((".cpp", ".h")):
        if not added.lstrip().startswith(("*", "//", "/*")) and re.search(r"http://", added, re.IGNORECASE):
            violations.append(f"{current_file}: cleartext http:// literal added in updater code: {added.strip()}")
        if re.search(r"\b(NoLessSafeRedirectPolicy|UserVerifiedRedirectPolicy)\b", added):
            violations.append(f"{current_file}: unsafe redirect policy added in updater code: {added.strip()}")

    if current_file.startswith("src/gui2/") or current_file.startswith("src/core/VaultSession."):
        if re.search(r"\b(qDebug|qInfo|qWarning|qCritical)\b", added) and re.search(
            r"\b(password|masterKey|totpSecret|privateKey)\b", added, re.IGNORECASE
        ):
            violations.append(f"{current_file}: potential secret logging in Qt debug stream: {added.strip()}")

for s in suppressed:
    print(f"NOTE [security-hygiene]: suppressed via security-audit-ok: {s}")

if violations:
    for v in violations:
        print(f"ERROR: {v}", file=sys.stderr)
    sys.exit(1)
print(f"OK [diff hygiene]: scanned delta against {base_ref} with 0 violations ({len(suppressed)} audited suppressions).")
PY

# 2. Verify all .agents/skills/*/SKILL.md files contain valid YAML frontmatter (name + description)
python3 - <<'PY' || fail "Skill frontmatter validation failed."
import glob
import sys

skills = sorted(glob.glob(".agents/skills/*/SKILL.md"))
if not skills:
    print("ERROR: no skills found under .agents/skills/*/SKILL.md", file=sys.stderr)
    sys.exit(1)

for path in skills:
    with open(path, encoding="utf-8") as fh:
        content = fh.read()
    lines = content.splitlines()
    if len(lines) < 4 or lines[0].strip() != "---":
        print(f"ERROR: {path} missing opening YAML frontmatter '---'", file=sys.stderr)
        sys.exit(1)
    try:
        end_idx = lines[1:].index("---") + 1
    except ValueError:
        print(f"ERROR: {path} missing closing YAML frontmatter '---'", file=sys.stderr)
        sys.exit(1)
    fm = "\n".join(lines[1:end_idx])
    if "name:" not in fm or "description:" not in fm:
        print(f"ERROR: {path} frontmatter must define name and description", file=sys.stderr)
        sys.exit(1)

print(f"OK [skills]: validated frontmatter in {len(skills)} repo skills.")
PY

# 3. All workflows must pin third-party actions to immutable 40-char commit SHAs and enforce PR least privilege
YAML_PYTHON="python3"
if ! python3 -c "import yaml" >/dev/null 2>&1 && [[ -x /usr/bin/python3 ]] && /usr/bin/python3 -c "import yaml" >/dev/null 2>&1; then
  YAML_PYTHON="/usr/bin/python3"
fi
"$YAML_PYTHON" - <<'PY' || fail "Workflow action pinning & least-privilege check failed."
import glob
import re
import sys

try:
    import yaml
except ImportError:
    yaml = None

PINNED_ACTION_RE = re.compile(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}")
SENSITIVE_SCOPES = {"contents", "statuses", "pull-requests", "id-token"}
INLINE_WRITE_RE = re.compile(
    r"(?:^|[\s{,])['\"]?(?:contents|statuses|pull-requests|id-token)['\"]?\s*:\s*['\"]?write['\"]?(?:\s|[},#]|$)",
    re.MULTILINE,
)


def has_elevated_write(perms) -> bool:
    if isinstance(perms, str):
        return perms.strip().lower() == "write-all"
    if isinstance(perms, dict):
        for scope, level in perms.items():
            if str(scope).strip().lower() in SENSITIVE_SCOPES and str(level).strip().lower() == "write":
                return True
    return False


def extract_triggers(on_val) -> set:
    if isinstance(on_val, str):
        return {on_val}
    if isinstance(on_val, list):
        return {str(item) for item in on_val}
    if isinstance(on_val, dict):
        return {str(key) for key in on_val.keys()}
    return set()


errors = []
checked = 0
workflows = sorted(set(glob.glob(".github/workflows/*.yml") + glob.glob(".github/workflows/*.yaml")))
if not workflows:
    print("ERROR: no workflow files found under .github/workflows/", file=sys.stderr)
    sys.exit(1)

for path in workflows:
    with open(path, encoding="utf-8") as fh:
        text = fh.read()

    if yaml is not None:
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            errors.append(f"{path}: invalid YAML: {exc}")
            continue
        if not isinstance(doc, dict):
            errors.append(f"{path}: workflow root must be a YAML mapping")
            continue

        # YAML 1.1 safe_load parses bare `on:` as boolean True
        on_val = doc["on"] if "on" in doc else doc.get(True)
        triggers = extract_triggers(on_val)
        has_pr = "pull_request" in triggers
        has_prt = "pull_request_target" in triggers

        jobs = doc.get("jobs") or {}
        if not isinstance(jobs, dict):
            errors.append(f"{path}: jobs must be a YAML mapping")
            continue

        if has_pr and has_elevated_write(doc.get("permissions")):
            errors.append(
                f"{path}: pull_request workflow must not grant top-level write-all or contents/statuses/pull-requests/id-token write"
            )

        for job_name, job_cfg in jobs.items():
            if not isinstance(job_cfg, dict):
                continue

            job_uses = job_cfg.get("uses")
            if isinstance(job_uses, str):
                ref = job_uses.strip()
                if not (ref.startswith("./") or ref.startswith("docker://")):
                    checked += 1
                    if not PINNED_ACTION_RE.fullmatch(ref):
                        errors.append(f"{path}: job '{job_name}' reusable workflow not pinned to a 40-char commit SHA: {ref}")

            if has_pr and has_elevated_write(job_cfg.get("permissions")):
                job_if = str(job_cfg.get("if") or "")
                if (
                    "github.event_name != 'pull_request'" not in job_if
                    and 'github.event_name != "pull_request"' not in job_if
                ):
                    errors.append(
                        f"{path}: job '{job_name}' in pull_request workflow grants elevated write permission without excluding pull_request"
                    )

            steps = job_cfg.get("steps") or []
            if not isinstance(steps, list):
                continue
            for step_idx, step in enumerate(steps, 1):
                if not isinstance(step, dict):
                    continue
                step_uses = step.get("uses")
                if not isinstance(step_uses, str):
                    continue
                ref = step_uses.strip()
                if not (ref.startswith("./") or ref.startswith("docker://")):
                    checked += 1
                    if not PINNED_ACTION_RE.fullmatch(ref):
                        errors.append(
                            f"{path}: job '{job_name}' step {step_idx}: action not pinned to a 40-char commit SHA: {ref}"
                        )
                if has_prt and ref.startswith("actions/checkout@"):
                    with_cfg = step.get("with") if isinstance(step.get("with"), dict) else {}
                    if with_cfg.get("persist-credentials") is not False:
                        errors.append(
                            f"{path}: job '{job_name}' step {step_idx}: pull_request_target checkout step must set persist-credentials: false"
                        )
                    if str(with_cfg.get("ref") or "").strip() != "modern-ui":
                        errors.append(
                            f"{path}: job '{job_name}' step {step_idx}: pull_request_target checkout step must pin ref: modern-ui"
                        )
        continue

    # Zero-dependency fallback when PyYAML is not installed locally
    USES_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)")
    lines = text.splitlines()
    for lineno, line in enumerate(lines, 1):
        m = USES_RE.match(line)
        if not m:
            continue
        ref = m.group(1)
        if ref.startswith("./") or ref.startswith("docker://"):
            continue
        checked += 1
        if not PINNED_ACTION_RE.fullmatch(ref):
            errors.append(f"{path}:{lineno}: action not pinned to a 40-char commit SHA: {ref}")

    clean_lines = [re.sub(r"(?<!\S)#.*$", "", ln) for ln in lines]
    clean_text = "\n".join(clean_lines)

    has_pr = bool(
        re.search(r"(?m)^\s+(?:-\s*)?pull_request\s*(?::|$)", clean_text)
        or re.search(r"(?m)^on:\s*(?:pull_request\b|\[[^\]]*\bpull_request\b)", clean_text)
    )
    if has_pr:
        if re.search(r"(?m)^\s*permissions\s*:\s*write-all\b", clean_text):
            errors.append(f"{path}: pull_request workflow must not use permissions: write-all")
        if re.search(r"(?m)^\s*permissions\s*:\s*\{", clean_text):
            errors.append(f"{path}: pull_request workflow must use block-style permissions rather than inline flow maps")
        head_section = clean_text.split("\njobs:", 1)[0]
        if INLINE_WRITE_RE.search(head_section):
            errors.append(f"{path}: pull_request workflow must not grant top-level contents/statuses/pull-requests/id-token write")
        if "\njobs:" in clean_text:
            jobs_section = clean_text.split("\njobs:", 1)[1]
            job_blocks = re.split(r"(?m)^  ([A-Za-z0-9_-]+):\s*$", jobs_section)
            for idx in range(1, len(job_blocks), 2):
                job_name = job_blocks[idx]
                job_body = job_blocks[idx + 1]
                if INLINE_WRITE_RE.search(job_body):
                    if (
                        "github.event_name != 'pull_request'" not in job_body
                        and 'github.event_name != "pull_request"' not in job_body
                    ):
                        errors.append(
                            f"{path}: job '{job_name}' in pull_request workflow grants elevated write permission without excluding pull_request"
                        )

    has_prt = bool(
        re.search(r"(?m)^\s+(?:-\s*)?pull_request_target\s*(?::|$)", clean_text)
        or re.search(r"(?m)^on:\s*(?:pull_request_target\b|\[[^\]]*\bpull_request_target\b)", clean_text)
    )
    if has_prt:
        for idx, ln in enumerate(clean_lines):
            m = re.match(r"^(\s*)(?:-\s*)?uses:\s*actions/checkout@", ln)
            if not m:
                continue
            step_indent = len(m.group(1))
            start = idx
            if not re.match(r"^\s*-\s+", ln):
                for prev_idx in range(idx - 1, -1, -1):
                    prev_ln = clean_lines[prev_idx]
                    if not prev_ln.strip():
                        continue
                    prev_indent = len(prev_ln) - len(prev_ln.lstrip())
                    if prev_indent < step_indent and re.match(r"^\s*-\s+", prev_ln):
                        start = prev_idx
                        step_indent = prev_indent
                        break
                    if prev_indent < step_indent:
                        break
            block = clean_lines[start : idx + 1]
            for next_ln in clean_lines[idx + 1 :]:
                if next_ln.strip() and len(next_ln) - len(next_ln.lstrip()) <= step_indent and re.match(r"^\s*-\s+", next_ln):
                    break
                if next_ln.strip() and len(next_ln) - len(next_ln.lstrip()) < step_indent:
                    break
                block.append(next_ln)
            block_text = "\n".join(block)
            if not re.search(r"(?m)^\s*persist-credentials\s*:\s*false(?:\s|$)", block_text):
                errors.append(f"{path}:{idx + 1}: pull_request_target checkout step must set persist-credentials: false")
            if not re.search(r"(?m)^\s*ref\s*:\s*modern-ui(?:\s|$)", block_text):
                errors.append(f"{path}:{idx + 1}: pull_request_target checkout step must pin ref: modern-ui")

if errors:
    for e in errors:
        print(f"ERROR: {e}", file=sys.stderr)
    sys.exit(1)
parser_kind = "PyYAML" if yaml is not None else "fallback"
print(f"OK [workflows]: {len(workflows)} workflows verified via {parser_kind} ({checked} SHA-pinned actions, least-privilege PR gates).")
PY

# 4. Verify Ed25519 manifest signer self-test
if [[ -f "scripts/dev/sign-release-manifest.py" ]]; then
    python3 scripts/dev/sign-release-manifest.py --self-test || fail "Ed25519 manifest signer self-test failed."
fi

# 5. Verify AppImage update-information release invariants (stable-only, current repo, matching asset glob)
python3 - <<'PY' || fail "AppImage update-information invariant check failed."
import fnmatch
import re
import sys

EXPECTED_UPDATE_INFO = "gh-releases-zsync|wmdanor|keepasswm-desktop|latest|KeePassWM-*-x86_64.AppImage.zsync"
release_wf = ".github/workflows/modern-ui-release.yml"
preview_wf = ".github/workflows/modern-ui-preview.yml"
errors = []

with open(release_wf, encoding="utf-8") as fh:
    release_text = fh.read()

matches = re.findall(r'update_info=([^\s"\']+)', release_text)
non_empty = [m for m in matches if m]
if non_empty != [EXPECTED_UPDATE_INFO]:
    errors.append(
        f"{release_wf}: expected single non-empty update_info={EXPECTED_UPDATE_INFO!r}, found {non_empty!r}"
    )

if "gh-releases-zsync|wmdanor|keepassxc|" in release_text:
    errors.append(f"{release_wf}: stale keepassxc repository name in gh-releases-zsync update_info")

pattern = EXPECTED_UPDATE_INFO.rsplit("|", 1)[-1]
sample_stable = "KeePassWM-2.8.0-wm.1-x86_64.AppImage.zsync"
if not fnmatch.fnmatchcase(sample_stable, pattern):
    errors.append(f"{release_wf}: sample stable asset {sample_stable!r} does not match pattern {pattern!r}")

with open(preview_wf, encoding="utf-8") as fh:
    preview_text = fh.read()
for forbidden in ("update_info", "--update-info", "--updateinformation", ".zsync"):
    if forbidden in preview_text:
        errors.append(f"{preview_wf}: preview workflow must not reference {forbidden!r}")

if errors:
    for e in errors:
        print(f"ERROR: {e}", file=sys.stderr)
    sys.exit(1)
print("OK [appimage update-info]: verified stable-only wmdanor/keepasswm-desktop latest update info.")
PY

# 6. Compiled native libraries (including Rust libkeepasswm_core.*) must never be committed
python3 - <<'PY' || fail "Compiled native library check failed."
import re
import subprocess
import sys

FORBIDDEN_BIN_RE = re.compile(r"(?:^|/)libkeepasswm_core(?:\.|$)|\.(?:a|so(?:\.\d+)*|dll|dylib|lib)$", re.IGNORECASE)
tracked = subprocess.check_output(["git", "ls-files", "-z"]).split(b"\0")
offenders = [
    path.decode("utf-8", errors="replace")
    for path in tracked
    if path and FORBIDDEN_BIN_RE.search(path.decode("utf-8", errors="replace"))
]
if offenders:
    for item in offenders:
        print(f"ERROR: compiled native library must not be committed to git: {item}", file=sys.stderr)
    sys.exit(1)
print("OK [native-binaries]: 0 compiled native libraries tracked in git.")
PY

if [[ "$failures" -ne 0 ]]; then
    exit 1
fi
echo "PASS: static security hygiene checks passed."

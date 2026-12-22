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
proc = subprocess.run(diff_cmd, capture_output=True, text=True, check=False)
diff_text = proc.stdout

current_file = None
current_func = ""
violations = []

for raw_line in diff_text.splitlines():
    if raw_line.startswith("+++ b/"):
        current_file = raw_line[6:]
        current_func = ""
        continue
    if raw_line.startswith("@@ "):
        # Track hunk context for polish() checks
        idx = raw_line.find("@@", 3)
        current_func = raw_line[idx + 2:].strip() if idx != -1 else ""
        continue
    if not current_file or not raw_line.startswith("+") or raw_line.startswith("+++"):
        continue

    added = raw_line[1:]
    if "security-audit-ok:" in added:
        continue

    if current_file.startswith("src/gui/styles/") and "polish" in current_func:
        if "setStyleSheet(" in added:
            violations.append(f"{current_file}: setStyleSheet() added inside polish() context ({current_func})")

    if current_file.startswith("src/gui2/") and current_file.endswith((".cpp", ".h")):
        if re.search(r"\b(Qt::RichText|Qt::AutoText|QTextBrowser)\b|setOpenExternalLinks\s*\(\s*true\s*\)", added):
            violations.append(f"{current_file}: unsafe rich-text / external-link sink added: {added.strip()}")

    if (
        current_file.startswith("src/")
        and not current_file.startswith("src/gui/MainWindow")
        and current_file.endswith((".cpp", ".h"))
    ):
        if re.search(r"\bgetMainWindow\s*\(\s*\)\s*->", added):
            violations.append(f"{current_file}: unguarded getMainWindow()-> dereference added: {added.strip()}")

    if (
        current_file.startswith("src/gui2/")
        or current_file in ("src/core/VaultSession.cpp", "src/core/VaultSession.h", "src/gui/GuiFrontend.cpp")
    ):
        if re.search(r"(^|[^\w.])(?:std::|::)?(?:system|popen)\s*\(", added):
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

if violations:
    for v in violations:
        print(f"ERROR: {v}", file=sys.stderr)
    sys.exit(1)
print(f"OK [diff hygiene]: scanned delta against {base_ref} with 0 violations.")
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

# 3. Verify Ed25519 manifest signer self-test
if [[ -f "scripts/dev/sign-release-manifest.py" ]]; then
    python3 scripts/dev/sign-release-manifest.py --self-test || fail "Ed25519 manifest signer self-test failed."
fi

if [[ "$failures" -ne 0 ]]; then
    exit 1
fi
echo "PASS: static security hygiene checks passed."

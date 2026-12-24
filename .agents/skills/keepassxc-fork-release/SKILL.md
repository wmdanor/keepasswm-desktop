---
name: keepassxc-fork-release
description: Verify, document, and tag a release milestone of KeePassWM on the modern-ui branch (2.8.0-wm.<N>). Enforces full build, line-scoped clang-format, static security hygiene, unit/Xvfb GUI/smoke test suite, headless Light/Dark screenshot inspection, PR-merged RELEASE_NOTES.md update with transparent Security Audit, and annotated SemVer 2.0 prerelease tagging without touching upstream CHANGELOG.md.
---

# KeePassWM Fork Release Workflow

Cut a verified, cleanly documented prerelease milestone on protected **`modern-ui`** following all repository conventions in `AGENTS.md` and `RELEASE_NOTES.md`.

---

## Pre-Flight & Versioning Rules

1. **Branch & Upstream Hygiene:**
   - Ensure `modern-ui` is synced with `origin/modern-ui` and `git status --short` is clean (since `modern-ui` is PR-protected, prepare `RELEASE_NOTES.md` updates on a short-lived `chore/release-<tag>` branch and merge via PR + transparent Security Audit before tagging the merged `modern-ui` tip).
   - Verify upstream `CHANGELOG.md` has zero fork edits (`git diff 2bc4c18 -- CHANGELOG.md` is empty, or clean relative to upstream base).
   - Never rewrite shared upstream history on `develop`.
2. **Tag Naming Convention:**
   - Inspect existing tags: `git tag -l '*-wm.*' '*-modern-gui.*' --sort=-v:refname | head -n 5`.
   - Next tag uses annotated SemVer 2.0 prerelease format: `<upstream-version>-wm.<N>` (currently `2.8.0-wm.<N>`).
   - Why this format matters: KeePassXC's `CMakeLists.txt` automatically reads `git tag --points-at HEAD` when it matches `[0-9]+\.[0-9]+\.[0-9]+`, retains `KEEPASSXC_BUILD_TYPE=Snapshot` due to the `-<prerelease>` suffix, and strips `-.*$` for `KEEPASSXC_VERSION_CLEAN`.

---

## Mandatory Verification Gate

Run all checks in order before finalizing release notes or creating the tag:

1. **Configure (only if `build/` is missing or `CMakeLists.txt` changed):**
   ```bash
   ./scripts/dev/configure.sh
   ```
   *(Never flip `-DCMAKE_CXX_COMPILER_LAUNCHER=ccache` on an existing `build/`.)*

2. **Full Zero-Warning Build:**
   ```bash
   cmake --build build -j"$(nproc)"
   ```
   Confirm zero new compiler warnings.

3. **Line-Scoped Formatting & Static Security Hygiene Check:**
   ```bash
   ./scripts/dev/format.sh --check --base <previous-tag>
   ./scripts/dev/security-hygiene.sh --base <previous-tag>
   ```
   If formatting drift is reported, fix with `./scripts/dev/format.sh --base <previous-tag>`, commit cleanly, and re-verify. *(Never run raw `clang-format -i` across shared Classic files like `TagsEdit.cpp`.)*

4. **Full Automated Verification Suite (`unit` + Xvfb `gui` + `smoke`):**
   ```bash
   ./scripts/dev/test.sh all
   ```
   Confirm:
   - `unit`: all non-GUI tests pass
   - `gui`: all Xvfb GUI + CLI tests pass (expected skips: `TestCli::testYubiKeyOption` without hardware YubiKey, `TestGui::testTrayRestoreHide` under Xvfb; `testguifdosecrets` is excluded by `test.sh`)
   - `smoke`: all 4 launches (`default_classic`, `config_modern`, `env_override_classic`, `invalid_app_id_sanitized`) pass

5. **Headless Visual Regression Check (required whenever `src/gui2/`, `ModernTheme`, `BaseStyle`, or icons changed since `<previous-tag>`):**
   ```bash
   ./scripts/dev/capture-modern.sh /tmp/modern-release-verify
   ```
   *(Pass `--video` if generating walkthrough media.)*
   Visually inspect the key Light and Dark PNGs (`modern_01_unlock.png`, `modern_02_vault_light.png`, `modern_03_revealed_secrets.png`, `modern_04_in_pane_edit.png`, `modern_07_vault_dark.png`, `modern_08_edit_dark.png`, `modern_10_theme_menu_dark.png`) for clipping, horizontal scrollbars, contrast regressions, or broken theme tokens.

---

## Release Notes, PR Merge & Tagging

1. **Review changes since previous tag:**
   ```bash
   git log --oneline <previous-tag>..HEAD
   ```
2. **Update `RELEASE_NOTES.md` via PR into `modern-ui`** *(never touch `CHANGELOG.md`)*:
   - Branch `git checkout -b chore/release-<new-tag> origin/modern-ui`.
   - Prepend a new dated section `## <new-tag> (YYYY-MM-DD)` above the previous release section including upstream base SHA, `### Highlights`, `### Verification`, and `### Known Limitations`.
   - Open a PR into `modern-ui`, wait for green CI (`Format & Static Security Hygiene`, `Build & Regression Tests`), complete the cross-agent review & dual-provider security audit (`docs/CROSS_AGENT_WORKFLOW.md`), and hand off to the maintainer (`action-required:human`) for final sign-off and merge into `modern-ui` (agents never merge PRs).
3. **Create Annotated Tag at Verified `origin/modern-ui` Tip (only after maintainer merges the PR and requests tagging):**
   ```bash
   git checkout modern-ui && git pull --ff-only origin modern-ui
   git tag -a <new-tag> -m "KeePassWM <new-tag>"
   ```
4. **Sanity-Check Tag & Repo State:**
   ```bash
   git show --stat <new-tag>
   git status --short
   ```
   Confirm working tree is completely clean.
5. **Pushing Tag:**
   - Agents never cut or push releases without explicit maintainer sign-off; report the verified `modern-ui` commit SHA and exact tag/push commands for the maintainer.

---

## Release Handoff Summary
Report concisely:
- Tag name & commit SHA (plus upstream base SHA) and PR URL for release notes
- Key highlights included since `<previous-tag>`
- Verification matrix results (build warnings, format/security hygiene check, `unit`/`gui`/`smoke` counts, visual capture check)
- Push status (pushed vs local-only ready to push)

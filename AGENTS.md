# Agent Development Guide

This is the desktop app of **KeePassWM** ([`wmdanor/keepasswm-desktop`](https://github.com/wmdanor/keepasswm-desktop)), an unofficial fork of KeePassXC. It was called KeePassXC Modern, in the repository `wmdanor/keepassxc`. Its companions are [`wmdanor/keepasswm-android`](https://github.com/wmdanor/keepasswm-android) and [`wmdanor/keepasswm-extension`](https://github.com/wmdanor/keepasswm-extension).

- Use **KeePassWM** in text the user sees, and for the app ID (`io.github.wmdanor.KeePassWM`), the settings folder (`~/.config/keepasswm`), AppImages and release tags.
- Keep the original names in the source code, `keepassxc`, `keepassxc-cli`, `keepassxc-proxy`, `KEEPASSXC_*` variables, `KeePassXC.*` database fields and the browser protocol. Changing them breaks compatibility and makes upstream merges harder.
- Write **KeePassXC** only for the original project.

All fork additions live on **`modern-ui`**, branched off upstream KeePassXC `develop` (`2bc4c18`). Stability and security are the top priority: `modern-ui` is protected so every new change lands via Pull Request with passing automated regression CI and a transparent GitHub Security Audit.

## Branch Topology & Governance

```text
origin/develop                # Upstream KeePassXC history (unchanged)
  └── modern-ui (protected)   # PR-only stabilized Modern UI + VaultSession + UI switcher
        ├── fix/...           # Short-lived PR branches for bug fixes
        ├── security/...      # Short-lived PR branches for security hardening
        ├── feat/...          # Short-lived PR branches for approved features
        └── sync/...          # Short-lived PR branches for upstream KeePassXC syncs
```

*(Historical note: work previously lived on `feature/alternative-gui`, which has been moved to `modern-ui`.)*

### Stability & Security Priority — Mandatory PR & Transparent Security Audit Policy
1. **No direct pushes to `modern-ui`:** Branch protection requires a Pull Request targeting `modern-ui`, stale review dismissal on new pushes, resolved review threads, and strict up-to-date status checks.
2. **Required PR checks before merge:**
   - `Format & Static Security Hygiene` (`.github/workflows/modern-ui-ci.yml`: `./scripts/dev/format.sh --check`, `./scripts/dev/security-hygiene.sh`, `check-pr-security-audit.py --self-test`)
   - `Build & Regression Tests` (`.github/workflows/modern-ui-ci.yml`: full Ubuntu 24.04 CMake/Ninja build + `./scripts/dev/test.sh all`)
   - `security-audit/transparent-review` (`.github/workflows/security-audit-gate.yml` -> `scripts/dev/check-pr-security-audit.py`)
3. **Risk-Scaled Cross-Agent Peer Review & Transparent Security Audit policy** (full protocol in [`docs/CROSS_AGENT_WORKFLOW.md`](docs/CROSS_AGENT_WORKFLOW.md)):
   - **One active PR & update branch before sealing:** Keep at most one active (non-parked) open PR per repository. Always update the branch with the latest `modern-ui` and get CI green before sealing the author audit (`--seal`).
   - **Full-risk PRs** (anything touching production code, passwords, encryption, sync, autofill, signing, CI, scripts, build/config files including inside test folders, or workflow/agent governance files anywhere in the tree) require **both**:
     1. An independent **blind peer code review** and **blind `## Security Audit`** (`Audit-Role: peer`) posted by a **non-author** agent provider.
     2. An **author `## Security Audit`** (`Audit-Role: author`) produced by an **isolated sub-agent**, sealed unpublished via `python3 scripts/dev/check-pr-security-audit.py --seal` (stored in `wmdanor/keepasswm-agent-relay` under `sealed/<self>/`), pre-committed via `author_audit_commitment: sha256:<hex>`, and revealed verbatim **only after** the peer posts.
   - **Light PRs** (touching **only** documentation or allowlisted test source/fixture files, excluding governance and test build/config files) require **one independent `Audit-Role: peer` review/audit** from a non-author provider, paired with an authorized `<!-- agent-handoff:v1 ... -->` issue comment declaring `author: <provider>`.
   - Each audit comment (posted as an issue comment by an authorized `OWNER`, `MEMBER`, or `COLLABORATOR`, even when providers share the same GitHub account) must include the format in [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md):
     - Marker: `<!-- security-audit-report -->` (or `## Security Audit`)
     - Exact SHA: `Audited-Commit: <current PR head SHA>`
     - Provider & Role: `Audited-By: <antigravity|claude|codex|human>` and `Audit-Role: <peer|author>` (non-author peer required; two distinct providers in `full` mode)
     - Verdict: `Audit-Status: PASS`
     - All 5 required audit sections: **Scope & Threat Surface**, **Secrets, Memory & Clipboard**, **Input Validation & UI Safety**, **Regression Verification**, and **Findings**
   - **Severity, thread resolution & incremental round rules:** **Only High and Medium findings block a merge**; Low findings get a fix or short reply. Reviewers resolve the review threads they opened once verified (with a narrow reply-only Low/Informational exception after `PASS`). In Round 2+, review only new commits and earlier findings, with one full check of the final commit.
   - **Turn passing, trust boundary & limits:** Use `action-required:<claude|antigravity|human>` labels, hidden `<!-- agent-handoff:v1 ... -->` handoffs, and `<!-- agent-started:v1 ... -->` started comments. Only trust handoffs/started markers/audits from `OWNER`/`MEMBER`/`COLLABORATOR`. After **3 failed review rounds** (`Audit-Status: FAIL`; failed CI checks do not count as review rounds), continue only if every open High/Medium finding is new, undisputed, and fewer than the previous round (always stop after **5 failed review rounds**, or if a finding returns, agents disagree, or the count stops dropping; simplify code before re-patching if two review rounds in a row find problems in the same new code). `.github/workflows/cross-agent-timeout.yml` escalates to `action-required:human` after **2 hours** with no completed handoff; to retry a failed Claude run, remove and re-add `action-required:claude` (see **Recovery Steps** in [`docs/CROSS_AGENT_WORKFLOW.md`](docs/CROSS_AGENT_WORKFLOW.md)).
   - **No stale approvals:** Pushing new commits to the PR changes `HEAD` and automatically invalidates prior audit comments until fresh audits referencing the new SHA are posted.
   - **Maintainer owns final sign-off & merge:** Agents **never** merge PRs or cut releases. Once ready, hand the PR to the maintainer (`action-required:human`) with one short summary (what changed, audit results, and what to test).
4. **Regression tests are mandatory:** Every new feature, security fix, or bug fix targeting `modern-ui` must include matching regression tests in [`tests/TestVaultSession.cpp`](tests/TestVaultSession.cpp), [`tests/gui/TestModernGui.cpp`](tests/gui/TestModernGui.cpp), [`tests/TestConfig.cpp`](tests/TestConfig.cpp), or [`tests/gui/TestGui.cpp`](tests/gui/TestGui.cpp).
5. **Upstream hygiene:** Keep edits to existing upstream files minimal and isolated, never modify upstream [`CHANGELOG.md`](CHANGELOG.md), and never rewrite shared upstream history on `develop`.

---

## Use Built-In and Proven Code First

If a problem is already solved by the language's standard library, the platform, or a well-reviewed library already in this repository, **use that. Do not write your own version.** That code has been reviewed and attacked by far more people than ours ever will be. This applies to every change, including tests, scripts, and small helpers, and matters most for anything that touches untrusted input or secrets.

Choose in this order:
1. The standard library or the platform.
2. What this repository already links or contains: Qt, Botan, and existing helpers such as `UrlTools` and `Random` (`randomGen()`).
3. A new dependency, only when 1 and 2 cannot do the job and writing it by hand would be risky. It must be widely used, actively maintained, and license-compatible. Justify it in the PR description. Do not add a dependency for something a few clear lines can do.
4. Hand-written code, only when none of the above fits. Say why in the PR description and cover edge cases and malformed input with tests.

**Never hand-write these:**

| Need | Use |
| :--- | :--- |
| URLs, hosts, query strings | `QUrl`, `QUrlQuery`, and `UrlTools` for domain matching |
| Encryption, key derivation, signatures, secret comparison | Botan, through the existing code in `src/crypto/` |
| Random values for secrets, tokens, or nonces | `randomGen()` |
| Hashes, Base64, hex | `QCryptographicHash`, `QByteArray::fromBase64Encoding()`, `QByteArray::toHex()` |
| JSON, XML, HTML escaping | `QJsonDocument`, `QXmlStreamReader` / `QXmlStreamWriter`, `QString::toHtmlEscaped()` |
| Paths, temporary files, atomic saves | `QDir` / `QFileInfo`, `QTemporaryFile`, `QSaveFile` |
| Dates, versions, command-line arguments | `QDateTime`, `QVersionNumber`, `QCommandLineParser` |

- Do not take structured formats apart with `split`, `indexOf`, `substring`, or a regex when a parser exists. Reject what the parser rejects instead of falling back to string handling.
- Never build a shell command line from strings. Pass arguments to `QProcess` as a list.
- When you touch code that breaks this rule, replace the hand-written part if it is in scope. Otherwise mention it in the PR description.
- When reviewing or auditing, treat a hand-written version of any of the above as a finding.

---

## Quick Commands

| Task | Command |
| :--- | :--- |
| Configure `build/` (Ninja + safe `ccache`) | `./scripts/dev/configure.sh` |
| Build everything | `cmake --build build -j"$(nproc)"` |
| Fast inner-loop tests (`testconfig`, `testvaultsession`, `testgui`, `testguimodern`) | `./scripts/dev/test.sh quick` |
| All non-GUI unit tests (`ctest`) | `./scripts/dev/test.sh unit` |
| Xvfb GUI + CLI tests (excludes `testguifdosecrets` hang) | `./scripts/dev/test.sh gui` |
| Config, `KEEPASSXC_GUI`, & sanitized `--app-id` smoke launches | `./scripts/dev/test.sh smoke` |
| Full verification (`unit` + `gui` + `smoke`) | `./scripts/dev/test.sh all` |
| Line-scoped format check (`HEAD` or `--base <commit>`) | `./scripts/dev/format.sh --check` |
| Auto-format only your changed C++ lines | `./scripts/dev/format.sh` |
| Static security & fork-invariant diff checks | `./scripts/dev/security-hygiene.sh --base origin/modern-ui` |
| Offline PR audit-gate parser self-test | `python3 scripts/dev/check-pr-security-audit.py --self-test` |
| Capture headless Light/Dark Modern GUI screenshots (+ optional MP4/GIF) | `./scripts/dev/capture-modern.sh /tmp/modern-verify [--video]` |

---

## Code Map

`./scripts/dev/codemap.sh` looks up code in a local index, so you do not have to read whole files. It needs Node.js and npm. The index updates itself on each run.

| Need | Command |
| :--- | :--- |
| Find the right lines in a large file | `./scripts/dev/codemap.sh outline src/gui2/ModernWindow.cpp` |
| Read one function with its callers and callees | `./scripts/dev/codemap.sh node <symbol>` |
| See who calls a function, or what a change can affect | `./scripts/dev/codemap.sh callers <symbol>`, `./scripts/dev/codemap.sh impact <symbol>` |

- Use `rg` to find the right area or any plain text. Use the map once you know a file or symbol name.
- It misses some calls, such as Qt signals and slots connected by pointer. Before you rename or delete something, confirm with `rg`.

---

## Reusable Skills & Auto-Application Policy

Canonical skill definitions live in [`.agents/skills/`](.agents/skills/) (and are registered in the local agent skill library). Load a skill via `lookup_skill` when available, or read `.agents/skills/<name>/SKILL.md` directly.

| Skill | Repo Path | Policy | Trigger Condition |
| :--- | :--- | :--- | :--- |
| `quota-checkpoint-delivery` | `.agents/skills/quota-checkpoint-delivery/SKILL.md` | **Auto-apply** | Any multi-step feature, refactor, or task spanning 3+ files or >1 milestone, or when quota/session resumability helps. |
| `keepassxc-sync-upstream` | `.agents/skills/keepassxc-sync-upstream/SKILL.md` | **Auto-apply** | Any upstream KeePassXC sync, merge, or upstream drift inspection (`develop` or release tags) into a `sync/*` PR branch off `modern-ui`. |
| `keepassxc-fork-release` | `.agents/skills/keepassxc-fork-release/SKILL.md` | **Auto-apply** | Preparing a verified milestone release, updating `RELEASE_NOTES.md` via PR into `modern-ui`, or cutting an annotated `2.8.0-wm.<N>` tag. |
| `gui-visual-ux-audit` | `.agents/skills/gui-visual-ux-audit/SKILL.md` | **Auto-apply** | Any visual, layout, widget, icon, QSS, or theme-token edit in `src/gui2/` (or diagnosing wrapping, horizontal scrollbars, clipping, contrast, or focus bugs). |
| `keepassxc-local-build-install` | `.agents/skills/keepassxc-local-build-install/SKILL.md` | **Auto-apply** | When the user asks how to compile, update, or locally install the latest version of the fork (including side-by-side installation and desktop launcher setup), or asks for the latest build/install command. |
| `deep-security-audit` | `.agents/skills/deep-security-audit/SKILL.md` | **Explicit request ONLY (never auto-apply)** | Deep security audits are token-/quota-expensive. Invoke **only** when the user explicitly requests a security audit (or asks to resume an existing security audit checkpoint). |

### Auto-Application Guidelines
- **Apply the 5 auto-apply skills proactively based on judgement:** Do not wait for the user to explicitly name them when a task clearly matches their trigger condition.
- **Never auto-invoke `deep-security-audit`:** During normal feature work or upstream syncs, keep standard security hygiene (and use `keepassxc-sync-upstream`'s security sweep during syncs, plus `./scripts/dev/security-hygiene.sh`). If you notice a broader security concern warranting a full audit, mention it briefly and wait for explicit user approval before running `deep-security-audit`.
- **Keep repo and skill registry in sync:** Treat `.agents/skills/<name>/SKILL.md` as the source of truth when editing a skill, and re-sync via `save_skill` / `update_skill` when changing instructions.

---

## Architecture & Module Map

- **`src/gui/GuiFrontend.{h,cpp}`**: Pluggable `GuiFrontendRegistry` (`classicId()`, `registerFrontend()`, `hasMultipleFrontends()`, `resolveId()`, `isOverriddenByEnv()`, `persistId()`) and `GuiFrontendHost` callbacks for Desktop Services (`AutoType`, `BrowserService`, `KeeShare`, `FdoSecrets`). Hides Interface switcher UI automatically when only Classic is linked.
- **`src/main.cpp`**: Registers Classic (`MainWindow`) and Modern (`registerModernFrontend()`); sanitizes `--app-id`/`KEEPASSXC_APP_ID` and preserves `--config`, `--localconfig`, `--app-id`, and `--allow-screencapture` across `RESTART_EXITCODE`.
- **`src/gui/Application.{h,cpp}` & `src/gui/styles/base/BaseStyle.{h,cpp}`**: Tracks `activeGuiInterface()`, routes `--lock` via `lockRequested()`, applies font sizes, and applies `BaseStyle::applicationStyleSheet()` outside `QApplication::setStyle()`.
- **`src/gui/MainWindow.{ui,h,cpp}` & `src/gui/ApplicationSettingsWidget.{h,cpp}`**: Classic `View -> Theme` / dynamic `View -> Interface` menus and Settings -> General dropdowns.
- **`src/core/VaultSession.{h,cpp}` & `src/core/DatabaseSave.h`**: Frontend-agnostic vault unlock/save, search, TOTP, password/passphrase generator, templates CRUD/materialization, attachments/history, and shared DB operations (`Database::saveAs`, `EntrySearcher`).
- **`src/gui2/`**:
  - `ModernFrontend.{h,cpp}`, `ModernWindow.{h,cpp}`, `ModernTheme.{h,cpp}`: Modern 3-pane Qt Widgets shell, theme stylesheet builder, floating bottom-right sync toast, global lock/idle/screen-lock hooks.
  - `EntryEditorWidget.{h,cpp}`, `CustomFieldsEditor.{h,cpp}`, `TemplateEditorDialog.{h,cpp}`: In-pane entry editor and standalone Template Editor / Manager (`_etm_*`).
  - `AutoTypeQuickDialog.{h,cpp}`, `IconPickerDialog.{h,cpp}`, `PasswordGeneratorPanel.{h,cpp}`, `ClassicBridge.{h,cpp}`: 1Password-style quick Auto-Type picker with TTL state cleared on lock, icon/favicon picker, inline/standalone password & passphrase generator, persistent sync tracking and the per-computer approval of automatic sync (`src/gui/remote/RemoteSyncState.{h,cpp}`, `Config::GUI_RemoteSyncState`), and Classic settings/reports/import/export bridges.
- **CI, Security Gate & Tests**:
  - `.github/workflows/modern-ui-ci.yml`, `.github/workflows/security-audit-gate.yml`, `.github/workflows/cross-agent-timeout.yml`
  - `scripts/dev/security-hygiene.sh`, `scripts/dev/check-pr-security-audit.py`
  - `tests/TestConfig.{h,cpp}`, `tests/TestVaultSession.cpp`, `tests/gui/TestGui.{h,cpp}`, `tests/gui/TestModernGui.cpp`

---

## Build, Qt 6 & Headless Xvfb Gotchas

1. **Do NOT flip `-DCMAKE_CXX_COMPILER_LAUNCHER=ccache` on an existing `build/`**: Changing compiler launcher flags invalidates precompiled headers and objects across all ~589 targets. `./scripts/dev/configure.sh` inspects `build/CMakeCache.txt` first and only adds `ccache` on fresh build directories or matching caches.
2. **System packages**:
   - Ubuntu / Debian: `libbotan-2-dev` (or `libbotan-3-dev`), `qt6-base-dev`, `qt6-svg-dev`, `ninja-build`, `ccache`, `xvfb`
   - Fedora: `botan2-devel` (or `botan3-devel`), `qt6-qtbase-devel`, `qt6-qtsvg-devel`, `ninja-build`, `ccache`, `xorg-x11-server-Xvfb`
3. **Always run GUI tests under Xvfb**: `xvfb-run -a --server-args="-screen 0 1280x800x24" ...`. Set `QT_QPA_PLATFORM=offscreen` only for non-X11 tests; Xvfb is preferred for `TestGui` / `TestModernGui` focus and geometry behavior.
4. **`testguifdosecrets` exclusion**: In bare Xvfb (without a full desktop Secret Service daemon), `TestGuiFdoSecrets::testServiceSearchBlockingUnlock` hangs until CTest timeout. `./scripts/dev/test.sh gui` explicitly excludes `testguifdosecrets`.
5. **Expected environment skips**:
   - `TestCli::testYubiKeyOption()` skips when no hardware YubiKey is attached.
   - `TestGui::testTrayRestoreHide()` skips under Xvfb (`QSystemTrayIcon::isSystemTrayAvailable() == false`).
6. **Phantom style `QMenu` sections**: KeePassXC's `BaseStyle.cpp` ignores header text passed to `QMenu::addSection()`. Use disabled non-checkable `QAction` headers when adding section titles inside `QMenu`.
7. **Runtime `applyTheme()` crash hazard**: Never call `app->setStyleSheet(...)` inside `QStyle::polish(QApplication*)`. Replacing `QStyleSheetStyle` re-entrantly during `QApplication::setStyle()` leaves stale style pointers on hidden widgets (such as `ImportWizard`'s `QGroupBox`) and crashes in `QGroupBox::event()` when `applyFontSize()` runs. Keep stylesheet clearing/application outside `setStyle()` via `BaseStyle::applicationStyleSheet()`.
8. **Pre-existing `TagsEdit.cpp` formatting drift**: `src/gui/tag/TagsEdit.cpp` has pre-existing upstream style differences and is excluded in `cmake/CLangFormat.cmake`. Always use `./scripts/dev/format.sh` (line-scoped on modified tracked files) rather than running `clang-format -i` blindly across shared Classic files.
9. **Comment hygiene**: Preserve existing comments and docstrings unrelated to your changes.

---

## Versioning & Release Notes

- Document releases and fork changes in [`RELEASE_NOTES.md`](RELEASE_NOTES.md) on `modern-ui` (via PR); never modify upstream [`CHANGELOG.md`](CHANGELOG.md).
- Use annotated SemVer 2.0 prerelease tags (`2.8.0-wm.<N>`) at verified tips of `modern-ui`.
- `CMakeLists.txt` automatically reads `git tag --points-at HEAD` when a tag contains `[0-9]+\.[0-9]+\.[0-9]+`, preserves `KEEPASSXC_BUILD_TYPE=Snapshot` due to the prerelease suffix, and strips `-.*$` for `KEEPASSXC_VERSION_CLEAN`.

---

## Definition of Done

- [ ] Nothing hand-written duplicates a built-in or already-used library (see [Use Built-In and Proven Code First](#use-built-in-and-proven-code-first)); any exception or new dependency is justified in the PR description.
- [ ] Changes are on a PR branch targeting protected `modern-ui` (never direct push).
- [ ] Code compiles cleanly with `cmake --build build -j"$(nproc)"` with zero new warnings.
- [ ] `./scripts/dev/format.sh --check --base origin/modern-ui` and `./scripts/dev/security-hygiene.sh --base origin/modern-ui` pass cleanly.
- [ ] Matching regression tests exist and `./scripts/dev/test.sh all` passes (`unit`, `gui` under Xvfb, and all `smoke` launches).
- [ ] For visual or layout edits in `src/gui2/`, `./scripts/dev/capture-modern.sh /tmp/modern-verify` was run and affected Light/Dark PNGs were inspected.
- [ ] All GitHub CI checks, independent peer code review (all comments addressed or replied to), and required PR Security Audit(s) (`peer` in `light` mode, or `author` + `peer` in `full` mode, `PASS` on current `HEAD`, `security-audit/transparent-review`) are green, with the PR handed to the maintainer (`action-required:human`) for preview testing and merge.

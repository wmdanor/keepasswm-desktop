---
name: keepassxc-sync-upstream
description: Sync upstream KeePassXC (develop or release tag) into protected modern-ui via a sync/* PR branch. Performs a checkpointed, quota-interruptible deep scan of ALL upstream changes — even non-conflicting commits — to detect security hooks, core logic drift, null-MainWindow hazards, config/API changes, and Classic-to-Modern GUI integration work, producing a structured sync report and verified PR ready for transparent Security Audit.
---
# KeePassXC Upstream Sync & Alternative-Frontend Integration

Safely sync upstream `keepassxreboot/keepassxc` changes into **`modern-ui`** (on a short-lived `sync/<target-slug>` PR branch, never direct-pushing to protected `modern-ui`) while detecting **every** security, logic, API, config, or UX change that affects the alternative Modern GUI (`src/gui2/`) or `VaultSession` — **especially changes that merge cleanly with zero git conflicts**.

This workflow is **quota-interruptible**: every phase and commit batch persists state to `checkpoint.md` and `sync-report.md` so large syncs can pause and resume across sessions without rescanning.

---

## Fork Architecture & Non-Conflict Risk Map

Understand *why* a clean `git merge` is NOT sufficient on this fork:

| Layer | Key Files | Sync Risk |
| :--- | :--- | :--- |
| **Shared Core & Integrations** | `src/core/*`, `src/crypto/*`, `src/format/*`, `src/keys/*`, `src/totp/*`, `src/browser/*`, `src/autotype/*`, `src/keeshare/*`, `src/fdosecrets/*`, `src/sshagent/*` | Mostly auto-inherited, **but** check for API/behavior changes that invalidate assumptions in `VaultSession` or `src/gui2/`. |
| **Fork Session & Switcher Seam** | `src/core/VaultSession.{h,cpp}`, `src/core/DatabaseSave.h`, `src/gui/GuiFrontend.{h,cpp}`, `src/main.cpp`, `src/gui/Application.{h,cpp}`, `src/gui/styles/base/BaseStyle.{h,cpp}` | **High silent-drift risk.** `VaultSession` re-implements/wraps unlock, save, search, TOTP, generator, templates, attachments, history, and YubiKey workflows parallel to Classic `DatabaseWidget`. |
| **Parallel Modern Frontend** | `src/gui2/ModernWindow.{h,cpp}`, `ModernFrontend.{h,cpp}`, `ModernTheme.{h,cpp}`, `EntryEditorWidget.{h,cpp}`, `CustomFieldsEditor.{h,cpp}`, `PasswordGeneratorPanel.{h,cpp}`, `IconPickerDialog.{h,cpp}`, `ClassicBridge.{h,cpp}` | **Highest non-conflict risk.** Upstream security hooks, auto-lock triggers, clipboard/URL rules, settings, and features added to Classic `MainWindow` / `DatabaseWidget` / `EntryPreviewWidget` / `EditEntryWidget` / `DatabaseOpenWidget` merge with **zero conflicts** and silently bypass `src/gui2/` unless explicitly ported. |
| **Modified Upstream Files (Conflict Watchlist)** | `src/CMakeLists.txt`, `src/main.cpp`, `src/browser/BrowserService.cpp`, `src/core/Config.{h,cpp}`, `src/core/Database.cpp`, `src/core/EntrySearcher.cpp`, `src/gui/Application.{h,cpp}`, `src/gui/ApplicationSettingsWidget.{h,cpp}`, `src/gui/ApplicationSettingsWidgetGeneral.ui`, `src/gui/DatabaseWidget.cpp`, `src/gui/Icons.cpp`, `src/gui/MainWindow.{h,cpp,ui}`, `src/gui/export/ExportDialog.{h,cpp}`, `src/gui/styles/base/BaseStyle.{h,cpp}`, `src/gui/tag/TagsEdit.cpp`, `src/gui/widgets/PopupHelpWidget.cpp`, `tests/CMakeLists.txt`, `tests/TestConfig.{h,cpp}`, `tests/gui/CMakeLists.txt`, `tests/gui/TestGui.{h,cpp}` | Direct merge-conflict candidates + fork invariants that must be preserved. |

---

## Non-Negotiable Fork Guardrails

Never break these invariants during conflict resolution or integration:
1. **Single-branch & upstream hygiene:** Never edit upstream `CHANGELOG.md` (record fork notes in `RELEASE_NOTES.md` only). `README.md` describes KeePassWM, so keep the fork's version when upstream changes it. Never rewrite shared upstream history on `develop`.
2. **Runtime theme-switch crash fix:** Keep `BaseStyle::applicationStyleSheet()` clearing/application **outside** `QApplication::setStyle()` (never call `app->setStyleSheet(...)` inside `QStyle::polish(QApplication*)`, which causes `ImportWizard`/`QGroupBox` crashes on `applyFontSize()`).
3. **Null-`MainWindow` safety:** When running the Modern frontend, Classic `MainWindow` does not exist (`getMainWindow()` returns `nullptr`). Preserve all existing null-`MainWindow` guards AND audit all new upstream code for unguarded `MainWindow` dereferences.
4. **Restart flags & single-instance lock:** Preserve `--config`, `--localconfig`, and `--allow-screencapture` across `RESTART_EXITCODE` in `src/main.cpp`, and keep single-instance `--lock` routed through `Application::lockRequested`.
5. **Phantom style `QMenu` headers:** Keep disabled non-checkable `QAction` headers instead of `QMenu::addSection()` text.
6. **Build & formatting rules:** Never flip `-DCMAKE_CXX_COMPILER_LAUNCHER=ccache` on an existing `build/` — always use `./scripts/dev/configure.sh`. Always format with line-scoped `./scripts/dev/format.sh` (never raw `clang-format -i` across Classic files like `TagsEdit.cpp`).

---

## Persistent Checkpoint & Report Layout

Store checkpoints outside git (e.g., `<artifact-dir>/upstream-sync/<target-slug>/` or `/tmp/kpxc-sync-<target-slug>/`):

1. **`checkpoint.md`**
   - Metadata: `target_ref`, `old_upstream_base`, `new_upstream_target`, `pre_sync_head` (rollback SHA), `strategy` (`merge` default, or `rebase` if explicitly requested), `status`, `next_action`.
   - Phase checklist (`Phase 0` .. `Phase 6`) + commit-batch checklist (`Batch 1/N` .. `Batch N/N`) + P0/P1 integration task checklist.
2. **`sync-report.md`** (updated incrementally at every checkpoint)
   - Sync Summary (commit range, total upstream commits, conflict count, non-conflict findings by priority).
   - Commit Inventory & Risk Tags.
   - Deep Non-Conflict Audit Findings (with exact upstream commit SHAs, affected upstream files, corresponding fork files, and required action).
   - Disposition Table (`P0-SECURITY`, `P1-LOGIC-BUG`, `P2-PARITY`, `AUTO-INHERITED`, `CLASSIC-ONLY`).
   - Merge Conflict Resolution Notes.
   - Verification Evidence (build, format, unit/gui/smoke tests, screenshots if applicable).

---

## Checkpointed Execution Workflow

### Phase 0: Initialize / Resume & Git Safety Snapshot
1. Check for existing `checkpoint.md`. If present, read ONLY `checkpoint.md` (and open items in `sync-report.md`), verify `git status` and current `HEAD`, and resume at `next_action`.
2. If starting fresh:
   - Ensure working tree is clean (`git status --short`), starting from up-to-date `modern-ui` (create a dedicated PR branch `sync/<target-slug>` off `modern-ui` if protected).
   - Record `PRE_SYNC_HEAD=$(git rev-parse HEAD)`.
   - Ensure upstream target is fetched:
     - Check `git remote -v`. If no `upstream` remote exists, add read-only `git remote add upstream https://github.com/keepassxreboot/keepassxc.git` (or fetch from `origin` if user keeps `origin/develop` synced).
     - Fetch the requested upstream ref (`git fetch upstream develop` or target release tag).
   - Compute `OLD_UPSTREAM_BASE=$(git merge-base HEAD <NEW_UPSTREAM_TARGET>)`.
   - Count commits (`git rev-list --count $OLD_UPSTREAM_BASE..$NEW_UPSTREAM_TARGET`) and capture changed file stats (`git diff --stat $OLD_UPSTREAM_BASE..$NEW_UPSTREAM_TARGET`).
   - Initialize `checkpoint.md` and `sync-report.md`. **Save checkpoint.**

### Phase 1: Upstream Commit Inventory & Risk Tagging
- List `git log --reverse --oneline $OLD_UPSTREAM_BASE..$NEW_UPSTREAM_TARGET`.
- Group commits into manageable batches (15–25 commits per batch) and tag each commit with one or more risk labels:
  - `[SEC]` — Security, crypto, locking, clipboard, screen-capture, URL/HTML/rich-text, permissions, memory safety, CVE/hardening.
  - `[CORE-LOGIC]` — Changes to `Database`, `Entry`, `Group`, `EntrySearcher`, `Totp`, `PasswordGenerator`, `Config`, `DatabaseSave`, `Keys`/YubiKey, `RemoteSync`, `KeeShare`, `AutoOpen`, `Browser`, `Passkeys`.
  - `[GUI-MIRROR]` — Changes to Classic `MainWindow`, `DatabaseWidget`, `DatabaseTabWidget`, `DatabaseOpenWidget`, `EntryPreviewWidget`, `EditEntryWidget`, `ApplicationSettingsWidget`, `DatabaseSettingsDialog`, `Icons`, `Clipboard`, `BaseStyle`, `Application`, `main.cpp`.
  - `[NULL-MW]` — Any touched file adding or modifying `MainWindow` lookups/pointers.
  - `[BUILD-TEST]` — `CMakeLists.txt`, `config-keepassx.h`, Qt6/Botan compatibility, test harness changes.
  - `[NO-OP]` — Translations, docs, packaging/CI-only, purely Classic cosmetic tweaks.
- Write the inventory to `sync-report.md`. **Save checkpoint.**

### Phase 2: Deep Non-Conflict Semantic Audit *(Batch-by-Batch, Checkpointed)*
Before or alongside merging, perform these **6 mandatory deep sweeps** across `$OLD_UPSTREAM_BASE..$NEW_UPSTREAM_TARGET` (checkpointing after each sweep or commit batch):

1. **Security & Window-Hook Sweep (`[SEC]` + `MainWindow`/`DatabaseWidget`/`Application`/`Clipboard`/`Tools`):**
   - Inspect diffs for auto-lock triggers (idle, suspend, session lock, minimize), screen-capture protection flags on windows/dialogs, secret-clearing on lock/hide, clipboard timeout/clear behavior, URL launching validation, and plain-text vs HTML escaping.
   - Cross-check each finding against `src/gui2/ModernWindow.cpp`, `EntryEditorWidget.cpp`, `IconPickerDialog.cpp`, `ClassicBridge.cpp`, and `VaultSession.cpp`.
2. **`VaultSession` Logic-Drift Sweep (`[CORE-LOGIC]`):**
   - Inspect diffs in `src/core/`, `src/format/`, `src/keys/`, `src/totp/`, and Classic `DatabaseWidget.cpp` / `DatabaseOpenWidget.cpp` / `EditEntryWidget.cpp`.
   - Check whether `VaultSession.{h,cpp}` duplicates or wraps the changed logic (unlock flow, keyfiles, challenge-response/YubiKey, save/backup/atomic write, search syntax, TOTP/URI parsing, templates, history pruning, attachments, expiry, sync triggers). Flag any behavioral divergence!
3. **New Null-`MainWindow` Hazard Sweep (`[NULL-MW]`):**
   - Run `git diff $OLD_UPSTREAM_BASE..$NEW_UPSTREAM_TARGET -S 'MainWindow' -- src/` and `git diff $OLD_UPSTREAM_BASE..$NEW_UPSTREAM_TARGET -S 'getMainWindow' -- src/`.
   - Verify whether any shared code path reachable from Modern GUI (e.g., `BrowserService`, `Application`, `ApplicationSettingsWidget`, `DatabaseSettingsDialog`, `ExportDialog`, `ImportWizard`, `Icons`, `PopupHelpWidget`, `TagsEdit`, `DatabaseReportsDialog`) now dereferences `getMainWindow()` without a null check.
4. **`Config` & Settings Propagation Sweep:**
   - Run `git diff $OLD_UPSTREAM_BASE..$NEW_UPSTREAM_TARGET -- src/core/Config.* src/gui/ApplicationSettingsWidget* src/gui/DatabaseSettingsDialog*`.
   - Identify new, renamed, or changed settings/defaults and check whether `ModernWindow`, `ModernTheme`, `VaultSession`, or `ClassicBridge` must read or react to them.
5. **Startup, Theme, Style & Build Seam Sweep:**
   - Run `git diff $OLD_UPSTREAM_BASE..$NEW_UPSTREAM_TARGET -- src/main.cpp src/gui/Application.* src/gui/styles/ src/CMakeLists.txt tests/CMakeLists.txt tests/gui/CMakeLists.txt`.
   - Verify CLI flags across `RESTART_EXITCODE`, Qt6/Botan API changes, new `KPXC_FEATURE_*` guards, and `BaseStyle` stylesheet safety.
6. **Classic UX & Feature Parity Triage (`[GUI-MIRROR]`):**
   - Classify every non-conflicting upstream change into the `sync-report.md` Disposition Table:
     - **`P0-SECURITY`** — Security or privacy fix needed in `src/gui2/` or `VaultSession` (MUST integrate before finishing sync).
     - **`P1-LOGIC-BUG`** — Crash risk (e.g., null `MainWindow`), build break, API change, or `VaultSession` logic drift (MUST integrate before finishing sync).
     - **`P2-PARITY`** — New Classic UX feature or enhancement relevant to Modern GUI (port now if small & clean, or record explicitly in backlog with commit SHAs for user sign-off).
     - **`AUTO-INHERITED`** — Automatically active in Modern GUI via shared core or `ClassicBridge` (state why).
     - **`CLASSIC-ONLY`** — Irrelevant to Modern GUI (state why).

**Save checkpoint after every batch/sweep.** If quota is low after Phase 2, pausing here delivers a complete, actionable audit report before touching git history!

### Phase 3: Execute Git Merge (or Requested Rebase)
- Merge `NEW_UPSTREAM_TARGET` into your `sync/<target-slug>` PR branch off `modern-ui` (`git merge --no-ff <NEW_UPSTREAM_TARGET>` or standard `git merge <NEW_UPSTREAM_TARGET>`).
- Resolve any textual conflicts carefully while enforcing every Fork Guardrail above.
- Double-check `git diff $NEW_UPSTREAM_TARGET -- CHANGELOG.md` is empty (no fork modifications leaked into `CHANGELOG.md`).
- Document every resolved conflict and rationale in `sync-report.md`.
- **Save checkpoint.**

### Phase 4: Integrate Non-Conflicting `P0-SECURITY` & `P1-LOGIC-BUG` Changes *(Checkpointed per Item)*
- Implement each `P0-SECURITY` and `P1-LOGIC-BUG` fix (and any approved `P2-PARITY` items) in clean, focused commits referencing the upstream commit SHA(s) being mirrored.
- Add or update regression tests in `tests/TestVaultSession.cpp`, `tests/gui/TestModernGui.cpp`, `tests/TestConfig.cpp`, or `tests/gui/TestGui.cpp` for every integrated security/logic behavior.
- Mark each item `[x]` in `checkpoint.md` and `sync-report.md` immediately after committing.

### Phase 5: Full Build, Format, Test & Visual Verification
Run the full repository verification gate (per `AGENTS.md`):
1. If `CMakeLists.txt` or build options changed: `./scripts/dev/configure.sh` (respects existing `build/CMakeCache.txt` safely).
2. Build with zero new warnings: `cmake --build build -j"$(nproc)"`
3. Line-scoped formatting check: `./scripts/dev/format.sh --check --base $PRE_SYNC_HEAD` (run `./scripts/dev/format.sh --base $PRE_SYNC_HEAD` if needed).
4. Full test suite (unit + Xvfb GUI + all 3 smoke launches): `./scripts/dev/test.sh all`
5. If any theme, icon, style, or layout code in `src/gui2/` or `BaseStyle` changed: `./scripts/dev/capture-modern.sh /tmp/modern-verify` and visually inspect the generated Light and Dark PNGs.
6. Record exact pass/fail counts in `sync-report.md`. **Save checkpoint.**

### Phase 6: Finalize Documentation, PR & Audit Gate
- Update `RELEASE_NOTES.md` (never `CHANGELOG.md`) with the new upstream base SHA/version and a concise summary of integrated Modern GUI / `VaultSession` updates.
- Verify `./scripts/dev/security-hygiene.sh --base $PRE_SYNC_HEAD` and `./scripts/dev/test.sh all` pass cleanly, push your `sync/<target-slug>` branch, open a PR targeting `modern-ui`, wait for CI to go green, and complete the full-risk cross-agent workflow in `docs/CROSS_AGENT_WORKFLOW.md` (isolated sub-agent `Audit-Role: author` audit sealed via `--seal`, `<!-- agent-handoff:v1 ... -->` issue comment + `action-required:<peer>` label for blind `Audit-Role: peer` review/audit, post-peer verbatim reveal, and handoff to `action-required:human` for maintainer merge — agents never merge PRs).
- Verify `git status --short` is clean and summarize:
  - Upstream range synced (`OLD_UPSTREAM_BASE..NEW_UPSTREAM_TARGET`) & rollback SHA (`PRE_SYNC_HEAD`)
  - Conflicts resolved
  - Non-conflicting `P0-SECURITY` and `P1-LOGIC-BUG` integrations completed
  - Deferred `P2-PARITY` opportunities for future sessions
  - Verification results
- Mark `checkpoint.md` status as `COMPLETED`.

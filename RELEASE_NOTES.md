# Release Notes

All active fork additions now live on the protected **`modern-ui`** branch off upstream KeePassXC `develop` (`2bc4c18`), versioned with SemVer 2.0 prerelease tags *(moved from `feature/alternative-gui` after stabilizing the feature set)*:

- **`2.8.0-wm.<N>`** (`modern-ui`, `2.8.0-modern-gui.<N>` before the rename to KeePassWM, formerly `feature/alternative-gui`): Includes the runtime GUI frontend registry / interface & theme switcher, `VaultSession` core layer, `ClassicBridge`, the Modern Qt Widgets frontend (`src/gui2/`), regression test suites, CI / transparent PR security audit gates, and agentic development tooling.

Upstream [`CHANGELOG.md`](CHANGELOG.md) is left untouched so merges from `origin/develop` stay low-conflict.

---

## Unreleased

### Renamed to KeePassWM
- The app name, app ID (`io.github.wmdanor.KeePassWM`), settings folder (`~/.config/keepasswm`), SSH agent socket (`keepasswm-ssh-agent.sock`), AppImage file name and release tags (`2.8.0-wm.<N>`) are new. Build numbers continue from the last `modern-gui` release.
- The first start copies the settings from `~/.config/keepassxc-modern`, which stays as it was.
- **Action needed if you use the built-in SSH agent:** replace `keepassxc-modern-ssh-agent.sock` with `keepasswm-ssh-agent.sock` in `IdentityAgent` in `~/.ssh/config` and in `SSH_AUTH_SOCK` in your shell profile. With the old `IdentityAgent`, SSH and remote database sync over `scp` fail with `Permission denied (publickey)`.
- KeePassXC Modern AppImages do not offer this release in the in-app updater, because it only accepts files with the old name. Download the first KeePassWM AppImage by hand.
- Database fields, `keepassxc-cli`, `keepassxc-proxy`, the browser server socket and the names in the source code are unchanged.

### Updates
- The repository is now `wmdanor/keepasswm-desktop`, before `wmdanor/keepassxc`. The in-app updater works with both names. Versions that know only the old name find no updates and need a download by hand.
- Pull request previews can be installed from **Updates & Previews**. They are signed with their own key, which cannot sign a stable release, and the app asks for confirmation every time because the code is unreviewed. In a preview, the **Stable** tab offers the way back.
- Stable AppImages now carry the standard AppImage update information (`wmdanor/keepasswm-desktop`), and each stable release includes a `.zsync` file. AppImageUpdate, Gear Lever, AppImageLauncher and other tools that read it can find and install new versions; tools that use zsync download only the changed parts. These tools do not check the Ed25519 release signature (the built-in updater still does). Pull request previews carry no update information, and the information in a stable AppImage never points to a preview. An AppImage from before this change has no update information and needs one update via the built-in updater or by hand.

### Remote sync
- **New: direct SFTP connection.** Enter the server, user, path and an entry with an SSH key in **Database Settings > Remote Sync**. KeePassWM then connects by itself. The key is only used inside the app, so sync never asks for approval, and other programs still have to. The server is confirmed once on each computer, and sync stops if its identity changes. Existing targets keep running as custom commands. To switch, change **Connection** to **SFTP server**.
- **New: sync with one click.** The Sync button now syncs with your main target right away. The arrow next to it opens the status, the other targets and the setup. The only target is the main one by itself. If you have several, choose it in **Database Settings > Remote Sync**.
- **New: automatic sync.** Turn on **Sync automatically on this computer** for the main target, and KeePassWM syncs after unlocking, after saving, when the network comes back and every five minutes. It is off until you turn it on, separately on each computer. It never asks anything, waits while you edit, and pauses if the target changes until you check it.
- An unreachable server is shown as **Server not reachable** instead of a failed sync, and automatic sync tries again soon.
- A sync over SFTP stops when the database locks, and after ten minutes in one step, so a very slow server cannot hold it forever.
- Syncing no longer overwrites a change that another device uploads at the same time. KeePassWM checks the file on the server again right before it replaces it, and merges again if it changed.
- With a direct connection, an interrupted upload leaves the old file on the server intact. The new one is uploaded next to it and then replaces it in one step, with the same permissions.
- Nothing is uploaded when the server already has everything.
- Custom sync commands stored inside a database now require one-time local approval on each computer (and again if the command or stdin input changes), and no longer receive `SSH_AUTH_SOCK` by default. For custom `ssh`/`scp`/`rsync` targets that authenticate through an SSH agent, enable **Allow SSH agent access on this computer** in the approval prompt or in **Database Settings > Remote Sync** (stored per computer and cleared automatically if the command changes), or **Allow SSH agent access** in the Remote Import Wizard.
- Syncing now propagates master key updates between the local database and the remote copy after asking for confirmation (showing which side will be updated), while keeping each database's existing KDF and cipher.
- Database custom data (including browser pairings and sync settings) now uses per-key timestamps and explicit deletion markers so removals stay removed across syncs without dropping keys that were never deleted. Group fields, custom icons, vault metadata strings, color, and memory-protection settings also sync symmetrically across devices.
- Saving a KDBX 3.1 or 4.0 database that stores per-item metadata custom-data timestamps upgrades it to KDBX 4.1 so those timestamps are preserved across reloads.
- This applies to the Modern interface. The Classic interface syncs like KeePassXC and only offers custom commands (with the same local approval and opt-in SSH agent protection).

### Modern interface
- A new entry shows its details right after saving. Before, they could stay empty until another entry was selected, because the list was still loading when the automatic save started. Sorting, searching or selecting an entry during a save now also shows the right result.
- An added or edited entry no longer goes missing from the list. A list update that finished during a save was lost, so the list stayed out of date. An edited entry that no longer matches the search or filter now stays in the list until you change the search or filter.
- The sort order of the entry list is remembered after a restart and after locking. Moving an entry up or down still switches the list to **Group order**, but does not change the remembered order.
- Menus and buttons show `&`, for example in **Updates & Previews…** and in the names of tags, groups, templates and database files.

### Auto-Type
- The search box and buttons of the Quick Auto-Type window stay in place when nothing matches.
- When the desktop portal refuses the global Auto-Type shortcut, the message now shows its reason and the menu entry file it needs (`io.github.wmdanor.KeePassWM.desktop`), instead of saying that there is no portal. A tool that adds AppImages to the menu must keep that file name.

### Browser Integration
- The KeePassWM extension can now connect from Chrome, Chromium, Brave (including Brave Origin), Edge, Vivaldi and a custom browser. Turn the browser on in **Settings → Browser Integration**.
- Large vault lists no longer cut the browser's connection. `keepassxc-proxy` now passes on whole messages, however the data arrives from the app.

### Upstream Sync
- Synced upstream KeePassXC `develop` `2bc4c18..2413eac` (2 commits, 0 conflicts): browser extension apt install docs (#14107) and policy-managed Auto-Type delay / start delay / retype time, Browser Integration, and SSH Agent enable settings are now locked in Settings (#14288). Modern GUI inherits the enforcement through the Classic settings pages bridged by `ClassicBridge`; a `TestGui` regression test covers the settings round-trip.

---

## 2.8.0-modern-gui.3 (2026-12-08)

Branch: `feature/alternative-gui` (upstream `develop` base `2bc4c18`, 5 commits since [`2.8.0-modern-gui.2`](#280-modern-gui2-2026-12-08))

### Highlights
- **Auto-Type OS Identity & Modern Quick Picker:** Added `--app-id` / `KEEPASSXC_APP_ID` runtime application ID isolation (including Wayland GlobalShortcuts portal shortcut descriptions) so side-by-side Modern builds register distinctly in OS shortcut settings, alongside the 1Password-inspired `AutoTypeQuickDialog` featuring live search, automatic all-entry expansion, field-specific hotkeys (`Ctrl+1`/`2`/`3`), and one-key copy actions.
- **Per-Entry Advanced Config Editors & Passkey Actions:** Added collapsible Auto-Type (sequence override + window associations), Browser Integration (allow/deny/skip + `KP2A_URL*` additional URLs), and SSH Agent (`KeeAgentSettings`) editors inside `EntryEditorWidget`, plus per-entry Passkey Import/Remove actions and detail cards.
- **Group Advanced Features:** Upgraded Group Edit into a tabbed dialog (`General`, `Browser`, and bridged `KeeShare` via `EditGroupWidgetKeeShare`) supporting Search, Auto-Type, Expiry, and Browser overrides, along with `Clone Group`, `Sort Subgroups` (A–Z / Z–A), and bulk `Download All Favicons…`.
- **Linux Secret Service (`FdoSecrets`) Bridge:** Integrated `FdoSecretsPlugin` into `ModernWindow` via headless `DatabaseWidget`/`DatabaseTabWidget` bridge hooks (leaving `src/fdosecrets/` untouched) and exposed the Secret Service settings page via `ClassicBridge`.
- **Convenience & Action Parity:** Added `Save Database Backup…`, `Check for Updates…`, `Copy Password + TOTP` (`Ctrl+Shift+T`), a `Clone with options…` dialog (keeping `Ctrl+D` Duplicate instant), `Move Up`/`Move Down` with `Group order` sorting, a single/batch `Tags` submenu, live View toggles (`Always on Top`, `Allow Screen Capture`, `Compact Mode`), and a status bar clipboard auto-clear countdown bar with one-click Clear.

### Verification
- `cmake --build build -j"$(nproc)"`: **0** compiler warnings.
- `./scripts/dev/format.sh --check --base 2.8.0-modern-gui.2`: clean (exit `0`).
- `./scripts/dev/test.sh all`:
  - `unit`: **46/46** passed (including `testvaultsession` **27/27**).
  - `gui` (Xvfb, excluding `testguifdosecrets`): **6/6** passed (`testcli`, `testgui`, `testguimodern` **30/30**, `testguipixmaps`, `testguiattachments`, `testguibrowser`).
  - `smoke`: **3/3** passed (`default_classic`, `config_modern`, `env_override_classic`).
- Headless Light/Dark visual audit (`./scripts/dev/capture-modern.sh`): inspected unlock, Light/Dark 3-pane vault, revealed secrets, Light/Dark in-pane editor, and Dark theme/view menu views — zero clipping, horizontal scrollbar, or contrast issues.

### Known Limitations
- Experimental interface track: Classic remains the default when `GUI/Interface` is unset.
- Application Settings and Database Settings intentionally reuse Classic dialogs via `ClassicBridge`.
- Intentionally out of scope: multi-database tabs (single active vault per window) and biometric Quick Unlock (Touch ID / Windows Hello).

---

## 2.8.0-modern-gui.2 (2026-12-08)

Branch: `feature/alternative-gui` (upstream `develop` base `2bc4c18`, 17 commits since [`2.8.0-modern-gui.1`](#280-modern-gui1-2026-12-06))

### Highlights
- **Phase 1 — Core Vault Parity:** Group CRUD (`+ Group`, context menu, Move/Restore/Recycle) & drag-and-drop entry moves, Recycle Bin restore/empty, Entry Templates (such as Credit Card) with empty-field hiding, file attachments (preview/save/attach) & entry history snapshots/restore, native `IconPickerDialog` (standard/custom icons + favicon download), entry expiry controls & expired badges/filters, native TOTP QR dialog + `otpauth://` URI paste/parsing, YubiKey challenge-response unlock, and Recent Databases list/submenu.
- **Phase 2 — Desktop Integrations:** Frontend-agnostic `GuiFrontendHost` bridge, global Auto-Type shortcut & per-entry Auto-Type menu, full Browser Extension & Passkeys integration (including passkey detail card and `PasskeyImportDialog` without Classic `MainWindow`), System Tray support, SSH Agent lifecycle hooks, and external database auto-reload.
- **Phase 3 — Power-User UX, KeeShare & Batch Operations:** KeeShare sync/pause/badges/tooltips, window geometry & 3-pane splitter state persistence (`Config::GUI_ModernSplitterState`), copy-on-double-click & hide/minimize/drop-to-background on copy, keyboard shortcuts (`Ctrl+B`, scoped `Ctrl+C`/`Return`/`F2`, `Ctrl+T`, `Ctrl+U`, `Ctrl+Shift+U`, `F3`, `F1`), `?` search syntax help popup, multi-select batch operations (Move, Recycle, Restore, Permanent Delete with reference resolution), and per-entry SSH key detail card (`Add to agent` / `Remove from agent`).
- **Performance, Responsiveness & Unlock Fixes:** Cached password health (`summaryFast`), background async weak-password scanning, scaled/badged icon caching, lazy `PasswordGeneratorPanel`, debounced search/strength updates, QSS deduplication, non-blocking auto-save, custom word list support in the passphrase generator (#3), unlock-in-progress indicator & masked password retention (#2), and unlock card layout/word-wrapping/Dark-checkbox contrast fixes (#1).
- **Workflow & Tooling:** Consolidated fork workflow onto the single `feature/alternative-gui` branch and added reusable project skills under `.agents/skills/` (including `keepassxc-local-build-install`).

### Verification
- `cmake --build build -j"$(nproc)"`: **0** compiler warnings.
- `./scripts/dev/format.sh --check --base 2.8.0-modern-gui.1`: clean (exit `0`).
- `./scripts/dev/test.sh all`:
  - `unit`: **46/46** passed (100%).
  - `gui` (Xvfb, excluding `testguifdosecrets`): **6/6** passed (`testcli`, `testgui`, `testguimodern` 25/25, `testguipixmaps`, `testguiattachments`, `testguibrowser`).
  - `smoke`: **3/3** passed (`default_classic`, `config_modern`, `env_override_classic`).
- Headless Light/Dark visual audit (`./scripts/dev/capture-modern.sh`): inspected unlock error, Light/Dark 3-pane vault, theme menu, and dark credit card views — zero clipping, horizontal scrollbar, or contrast issues.

### Known Limitations
- Experimental interface track: Classic remains the default when `GUI/Interface` is unset.
- Application Settings and Database Settings intentionally reuse Classic dialogs via `ClassicBridge`.
- Remaining native Modern GUI gaps: multi-database tabs (single active vault per window), Linux Secret Service (`FdoSecrets`), biometric Quick Unlock (Touch ID / Windows Hello), per-entry Auto-Type/SSH/Browser config editors inside `EntryEditorWidget`, and KeeShare per-group setup editing.

---

## 2.8.0-modern-gui.1 (2026-12-06)

Branch: `feature/alternative-gui` (originally stacked on [`2.8.0-ui-switcher.1`](#280-ui-switcher1-2026-12-06), now consolidated)

### Highlights
- **Experimental Modern GUI (`src/gui2/`)**: Registered via `registerModernFrontend()` into `GuiFrontendRegistry` and built into `keepassxc_gui_2`. Provides a 3-pane Qt Widgets layout (group/filter sidebar, searchable entry list with favicons/icons, live entry preview with TOTP countdown and quick copy, and an inline entry editor with a collapsible password/passphrase generator drawer).
- **Frontend-agnostic Vault Core (`VaultSession`)**: Added `src/core/VaultSession.{h,cpp}` and `src/core/DatabaseSave.h` to decouple database unlock/save, search filtering, live TOTP updates, and password/passphrase generation from Classic widgets.
- **Classic Dialog Bridging (`ClassicBridge`)**: Reuses proven Classic KeePassXC dialogs for Application Settings, Database Settings, Database Reports, and Import/Export workflows directly from the Modern UI.
- **Theme & Interface Switcher Integration**: Modern toolbar `Theme` menu dynamically populates all registered interfaces (`GuiFrontendRegistry::frontends()`) alongside live Automatic / Light / Dark / Classic color theme switching.
- **Agentic Development Setup (`AGENTS.md`, `scripts/dev/`)**: Added `AGENTS.md` plus `configure.sh` (Ninja + non-destructive `ccache`), `format.sh` (line-scoped `clang-format`), `test.sh` (`quick`/`unit`/`gui`/`smoke`/`all` under Xvfb), and `capture-modern.sh` (headless Light/Dark screenshot and MP4/GIF harness).
- **Test Coverage**: Added `testvaultsession` (`tests/TestVaultSession.cpp`) and `testguimodern` (`tests/gui/TestModernGui.cpp`).

### How to Launch
- Temporary launch via environment variable: `KEEPASSXC_GUI=modern keepassxc`
- Persistent switch via Classic menu: **View → Interface → Modern** or **Settings → General → Interface**
- Switch back at any time via Modern **Theme → Classic (requires restart)**, **Settings → General → Interface**, or `KEEPASSXC_GUI=classic keepassxc`

### Known Limitations
- Experimental interface track: Classic remains the default when `GUI/Interface` is unset.
- Some secondary workflows (browser setup, auto-type details, YubiKey edge cases) open bridged Classic dialogs or require the Classic interface while incremental replacement continues.

---

## 2.8.0-ui-switcher.1 (2026-12-06)

Branch: `feature/ui-switcher` (upstream PR candidate off `develop`)

### Highlights
- **Pluggable Frontend Registry (`GuiFrontendRegistry`)**: Added `src/gui/GuiFrontend.{h,cpp}` and `Application::activeGuiInterface()` to decouple frontend selection (`KEEPASSXC_GUI` env override > `Config::GUI_Interface` > `"classic"` fallback) and preserve `--config`, `--localconfig`, and `--allow-screencapture` across `RESTART_EXITCODE`.
- **Settings & Classic View Menu Switchers**:
  - Added **Theme** and dynamic **Interface** controls to `ApplicationSettingsWidget` (`ApplicationSettingsWidgetGeneral.ui`) and Classic **View → Theme** / **View → Interface** menus (`MainWindow.{ui,h,cpp}`).
  - Interface selection controls hide automatically when only a single frontend (`classic`) is compiled in (`GuiFrontendRegistry::hasMultipleFrontends() == false`).
- **Null-`MainWindow` Decoupling & Guards**:
  - Guarded `getMainWindow()` calls in `Icons.cpp`, `TagsEdit.cpp`, `PopupHelpWidget.cpp`, `ExportDialog.{h,cpp}`, and `BrowserService.cpp`.
  - Routed single-instance `--lock` requests through `Application::lockRequested()` instead of dereferencing `getMainWindow()->lockAllDatabases()` in `Application::socketReadyRead()`.
- **Runtime Theme-Switch Crash Fix**: Moved `BaseStyle::applicationStyleSheet()` stylesheet retrieval out of `QStyle::polish(QApplication*)` (`BaseStyle.{h,cpp}`, `Application::applyTheme()`) and cleared active `QStyleSheetStyle` before `QApplication::setStyle()`, preventing a Qt 6 use-after-free in `QGroupBox::event()` during live Light/Dark theme switches.
- **Test Coverage**: Added `TestConfig::testGuiInterfaceConfig()` and `TestGui::testGuiFrontendRegistryAndThemeSettings()`.

---

## Versioning & Tagging Convention

- **Active fork track (`modern-ui`)**: `2.8.0-wm.<N>`, `2.8.0-modern-gui.<N>` before the rename *(moved from `feature/alternative-gui`)*
- **Historical switcher baseline**: `2.8.0-ui-switcher.1` (preserved as tag; `feature/ui-switcher` and `feature/alternative-gui` history consolidated into `modern-ui`)
- KeePassXC's `CMakeLists.txt` automatically reads `git tag --points-at HEAD` when a tag matches `[0-9]+\.[0-9]+\.[0-9]+`, retains `KEEPASSXC_BUILD_TYPE=Snapshot` when a `-<prerelease>` suffix is present, and strips `-.*$` to `KEEPASSXC_VERSION_CLEAN=2.8.0` for packaging and version comparisons.
- Do **not** edit upstream `CHANGELOG.md` for fork releases; append new sections here via Pull Request into `modern-ui`.

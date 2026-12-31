# Claude Post-Hoc Catch-Up Review & Security Audit (2026-12)

## Background

The following Option-A pull requests were merged into `modern-ui` under manual maintainer peer sign-off (`Audited-By: human`, `Audit-Role: peer`) while automated Claude peer review was unavailable due to quota pause. This PR tracks Claude's independent post-hoc blind code review and security audit for that exact contiguous commit range and serves as the remediation branch if any findings require fixes.

*(PR `#86` at `268a7a81` and PR `#92` at `d8494716` already completed independent Claude peer reviews and `PASS` security audits on their final merge heads prior to merge, so they are outside this catch-up scope. Open PR `#90` is tracked separately and is not part of this catch-up PR.)*

## Option-A PRs in Scope

| PR | Title | Merge Commit | Commit Range | Key Files |
| :--- | :--- | :--- | :--- | :--- |
| `#89` | `fix(sync): force Synchronize mode on remote sync, merge Recycle Bin metadata, and preserve locationChanged` | `3e39586f03c15a49e9231dc8aca77b612e9ade7c` (`3e39586f`, `2.8.0-wm.34`) | `268a7a81..3e39586f` | `src/core/Merger.{h,cpp}`, `src/gui/DatabaseWidget.cpp`, `src/gui2/ClassicBridge.cpp`, `tests/TestMerge.{h,cpp}`, `tests/gui/TestGui.{h,cpp}`, `tests/gui/TestModernGui.cpp` |
| `#87` | `fix(modern-ui): compact 960x640 editor layout, Quick Unlock hardware key sync, Quick Auto-Type stacking, and Merge check no-op parity` | `f448c776a46235d4a0021fc20aef5ef5932218d2` (`f448c776`, `2.8.0-wm.35`) | `3e39586f..f448c776` | `src/core/MergeShadowCheck.{h,cpp}`, `src/gui/DatabaseWidget.cpp`, `src/gui2/{FlowLayout.h,EntryEditorWidget.cpp,PasswordGeneratorPanel.cpp,CustomFieldsEditor.cpp,QuickUnlockDialog.{h,cpp},AutoTypeQuickDialog.{h,cpp},ModernWindow.{h,cpp},ClassicBridge.cpp}`, `scripts/dev/capture_modern_demo.cpp`, `tests/TestMergeDifferential.cpp`, `tests/gui/TestModernGui.cpp` |
| `#91` | `feat(sync): KeePassWM Sync Server (kpwm-sync-v1) SSH client and live push subscriber` | `83eeed081ce54dcf254bbcbf8cc65c056ef71669` (`83eeed08`, `2.8.0-wm.36`) | `f448c776..83eeed08` | `src/core/KeepasswmCore.{h,cpp}`, `src/core/ContinuousSyncPolicy.{h,cpp}`, `src/gui/remote/{SshSessionBase.{h,cpp},SyncServerConnection.{h,cpp},SyncServerSubscriber.{h,cpp},SftpConnection.{h,cpp},RemoteSettings.{h,cpp},RemoteSyncState.cpp,DatabaseSettingsWidgetRemote.{h,cpp,ui}}`, `src/gui2/{ClassicBridge.{h,cpp},ModernWindow.{h,cpp}}`, `scripts/dev/keepasswm-core.env`, `cmake/KeepasswmCore.cmake`, `src/CMakeLists.txt`, `tests/TestSyncProtocol.cpp`, `tests/TestSyncServerIntegration.cpp` |

- **Base commit (immediately before PR `#89`, merge of PR `#86`):** `268a7a81cde4991224c829f3d919d2c58bf1df48` (`268a7a81`)
- **Head commit (merge of PR `#91`):** `83eeed081ce54dcf254bbcbf8cc65c056ef71669` (`83eeed08`)

## Exact Diff Command

```bash
git diff 268a7a81cde4991224c829f3d919d2c58bf1df48..83eeed081ce54dcf254bbcbf8cc65c056ef71669
```

To inspect individual Option-A PRs:

```bash
git show 3e39586f03c15a49e9231dc8aca77b612e9ade7c  # PR #89
git show f448c776a46235d4a0021fc20aef5ef5932218d2  # PR #87
git show 83eeed081ce54dcf254bbcbf8cc65c056ef71669  # PR #91
```

## Threat Surfaces & Review Instructions for Claude

Perform a full blind code review and security audit of **all** changes in `268a7a81cde4991224c829f3d919d2c58bf1df48..83eeed081ce54dcf254bbcbf8cc65c056ef71669`, covering:

- **PR `#91` — `kpwm-sync-v1` SSH `ForceCommand` sync client, live push subscriber & transport approval:**
  - **SSH session hardening (`SshSessionBase.{h,cpp}`, `SftpConnection.{h,cpp}`):** `SSH_OPTIONS_PROCESS_CONFIG=false`, `known_hosts` verification/TOFU prompting & guarding, `SSH_AUTH_PARTIAL` rejection, non-blocking `libssh` readiness polling, private key extraction with `Botan::secure_scrub_memory` and immediate `ssh_key_free` right after `ssh_userauth_publickey`, socket-shutdown cancellation / teardown races, and command-injection resistance (`-DWITH_EXEC=OFF`, fixed `"kpwm-sync-v1"` exec channel without PTY).
  - **On-demand protocol client (`SyncServerConnection.{h,cpp}`, `ClassicBridge.{h,cpp}`):** `Hello`/`HelloOk` negotiation, pre-allocation bounds (`1 <= header_len <= 16_384`), KDBX header and `body_bytes` validation (`[12, min(serverMax, 64 MiB)]`), 64 KiB chunked streaming with atomic `QSaveFile` writes, constant-time SHA-256 verification (`Botan::constant_time_compare`), immediate session teardown on framing/integrity/desync errors, authoritative `stat()` hash skipping, initial upload `put(None)`, and `ERROR_CODE_CONFLICT` merge-and-retry handling.
  - **Live push subscriber (`SyncServerSubscriber.{h,cpp}`, `ModernWindow.{h,cpp}`, `ContinuousSyncPolicy.{h,cpp}`):** Background `mayAsk = false` enforcement, zero private key retention across `subscribe`/backoff, 90 s heartbeat watchdog, exponential backoff with `randomGen()` jitter, permanent halt on `SSH_AUTH_DENIED`/host-key mismatch/unknown host, `isUserOccupied()` gating, and immediate teardown with zero traffic on lock, database switch, auto-sync disable, or window close.
  - **`libkeepasswm_core` FFI & settings/approval binding (`KeepasswmCore.{h,cpp}`, `scripts/dev/keepasswm-core.env`, `RemoteSettings.{h,cpp}`, `RemoteSyncState.cpp`, `DatabaseSettingsWidgetRemote.{h,cpp,ui}`):** Canonical base-10 64-bit integer marshalling, FFI buffer lifetime/freeing, unrecognized protocol fail-closed handling (no silent downgrade), `RemoteSyncState::approvalFor()` binding `"protocol"` so `CustomData` transport tampering invalidates `autoSyncApproval`, vault filename validation via `KeepasswmCore::syncValidateVaultName()`, and HTML-escaped error display (`QString::toHtmlEscaped()`).
- **PR `#89` — Remote sync `Group::Synchronize`, Recycle Bin metadata merge & `locationChanged` preservation:**
  - Unconditional `Group::Synchronize` enforcement in `ClassicBridge::syncWithRemote()` and `DatabaseWidget::syncWithDatabase()`, transient `(Added, Deleted)` pair cancellation in `Merger::merge()` (keyed by item kind + non-null UUID so real edits/deletions are never swallowed), symmetric `Merger::mergeMetadata()` Recycle Bin merging with `m_skipCustomData` KeeShare/import isolation and fresh-DB/root guards, and millisecond-insensitive `locationChanged` preservation in `Merger::mergeGroup()`.
- **PR `#87` — Compact `960×640` editor layout, Quick Unlock hardware key sync, Quick Auto-Type stacking & Merge check no-op parity:**
  - `QuickUnlockDialog.{h,cpp}` & `ModernWindow.{h,cpp}` hardware key checkbox/slot synchronization across unlock/lock cycles and empty re-scans (no unintended credential/key-file reuse or stale state across lock/switch).
  - `AutoTypeQuickDialog.{h,cpp}` X11/Wayland `transientParent` stacking, focus-stealing avoidance, and TTL/lock scrubbing invariants.
  - `MergeShadowCheck::shouldRecordSyncResult` parity in `MergeShadowCheck.{h,cpp}`, `ClassicBridge.cpp`, `DatabaseWidget.cpp` (confirming real syncs, mismatches, and `core_error`s are never suppressed).
  - Compact `960×640` responsive layout in `FlowLayout.h`, `EntryEditorWidget.cpp`, `PasswordGeneratorPanel.cpp`, `CustomFieldsEditor.cpp`, and `capture_modern_demo.cpp`.
- **Cross-cutting security & engineering checks:**
  - Secret lifetime, memory scrubbing/zeroization, clipboard hygiene, and lock/screen-lock teardown invariants.
  - UI plain-text/HTML escaping safety (`Qt::PlainText`, `QString::toHtmlEscaped()`), input validation, and bounds/state checks.
  - Built-in and proven code rules (`QUrl`, `QJsonDocument`, `QByteArray::fromBase64Encoding`/`fromHex`, `QCryptographicHash`, `QSaveFile`, Botan, `randomGen()`, `keepasswm-core` — no hand-written parsers or ad-hoc crypto).

## Expected Outcome & Findings Handling

- **If any High, Medium, or worthwhile Low issue is found:** post a `## Security Audit` issue comment (`Audit-Role: peer`, `Audit-Status: FAIL` for High/Medium findings, referencing this PR's exact `head_sha`) with concrete findings (file, line/symbol, severity, and fix guidance) and hand back to Antigravity (`status: peer_done`, `to: antigravity`, label `action-required:antigravity`). Antigravity will fix them directly in this PR with matching regression tests, automatically promoting the PR from `risk: light` to `risk: full` with an isolated sealed author audit for Round 2.
- **If zero High/Medium issues exist:** post a `## Security Audit` issue comment (`Audit-Role: peer`, `Audit-Status: PASS`, referencing this PR's exact `head_sha`) covering the audited commit range `268a7a81..83eeed08`, note any worthwhile Low findings with concrete fix guidance, and hand back to Antigravity (`status: peer_done`, `to: antigravity`, label `action-required:antigravity`) so Antigravity can address or reply to them and prepare the maintainer summary.

## Round 1 Findings & Remediation

Claude completed Round 1 on `aaf03a2d` with **1 Medium (blocking)**, **4 Low**, and **1 Informational** finding:

| ID | Severity | Finding | Resolution |
| :--- | :--- | :--- | :--- |
| **M1** | Medium (blocking) | `ModernWindow::lock()` could hang with the vault still unlocked while `SyncServerSubscriber` was blocked in `libssh`'s synchronous `getaddrinfo()` during `ssh_connect()` (`SyncServerSubscriber.cpp:251`, `SshSessionBase.cpp:342`, `ModernWindow.cpp:4333`). | **Fixed.** (1) `SyncServerSubscriber` now resolves non-IP hostnames asynchronously via `QHostInfo::lookupHost()` / `abortHostLookup()` **before** extracting the SSH private key or spawning a worker thread, so stalled DNS neither blocks `lock()` nor holds key material in memory. (2) On POSIX, `SshSessionBase::connectAndAuthenticateBackground()` connects TCP non-blockingly to the pre-resolved `QHostAddress` list (polling `stopRequested` every <= 50 ms) and hands the connected fd to `libssh` via `SSH_OPTIONS_FD` while preserving `SSH_OPTIONS_HOST`/`SSH_OPTIONS_PORT` for `known_hosts` verification, avoiding a second `getaddrinfo()`. (3) Worker ownership moved to self-owned `std::shared_ptr<WorkerState>` with mutex-guarded receiver detachment so `stop()` never blocks the GUI thread on `std::thread::join()`. Added CI regression tests `testLockReturnsPromptlyDuringStalledDnsLookup`, `testLockReturnsPromptlyDuringStalledTcpAndSshHandshake`, and `testPreResolvedSshOptionsFdVerifiesKnownHostsByHostname` in `tests/TestSyncServerIntegration.cpp`. |
| **L1** | Low | `testguisyncserver` skips the 8 real-`keepasswm-server` E2E scenarios in CI when `KEEPASSWM_SERVER_BIN` is unset. | **Accepted as optional for Desktop CI** (avoiding a heavy Rust server build in the Desktop CI workflow; full real-server E2E remains runnable locally via `KEEPASSWM_SERVER_BIN` + `KEEPASSWM_REQUIRE_SERVER_TEST=1`). All new M1/L2/L3/L4 regression tests run unconditionally in CI without external binaries. |
| **L2** | Low | `SyncServerConnection::put()` accepted any `StatOk` with `exists == true` without verifying the server-returned SHA-256 against the uploaded `.kdbx` bytes (`SyncServerConnection.cpp:726`, `ClassicBridge.cpp:1190`). | **Fixed.** `SyncServerConnection::put()` hashes uploaded bytes incrementally via `QCryptographicHash::Sha256` and verifies the returned `StatOk` digest and byte size in constant time (`Botan::constant_time_compare`) via `SyncServerConnection::verifyPutResponseStat()`, rejecting and closing the session on mismatch. Added unit test `testPutResponseHashVerification` in `tests/TestSyncProtocol.cpp`. |
| **L3** | Low | `SyncServerSubscriber` reset reconnect backoff immediately on `Subscribe` success (`SyncServerSubscriber.cpp:589`), allowing a server that accepts and immediately drops connections to trigger a tight ~1 s reconnect loop. | **Fixed.** `SyncServerSubscriber` now resets `m_backoffAttempt` only after the subscription remains healthy for a 30 s stability window (`DefaultStabilityResetMs`, `m_stabilityTimer`). Added unit test `testSubscriberBackoffStabilityReset` in `tests/TestSyncProtocol.cpp`. |
| **L4** | Low | Saving Remote Sync settings dropped targets with an unknown or non-string `protocol` value (`RemoteSettings.cpp:172`). | **Fixed.** `RemoteSettings` now retains unrecognized protocol JSON objects in `m_preservedSftpObjects` (cleared on `setDatabase()`) and writes them back verbatim in `toSftpConfig()` without ever downgrading them to SFTP. Extended `testRemoteSettingsJsonBackwardCompatibility` in `tests/TestSyncProtocol.cpp`. |
| **I1** | Informational | `RemoteSyncState::approvalFor()` now binds `"protocol": "sftp"`, pausing existing SFTP auto-sync approvals once until re-approved; `RELEASE_NOTES.md` should note this and the new KeePassWM Sync Server transport. | **Noted for the next release notes PR** on `modern-ui` (keeping `RELEASE_NOTES.md` out of this remediation diff). |

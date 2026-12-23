---
name: keepassxc-local-build-install
description: Inspect the current KeePassWM modern-ui state and CMakeLists.txt, then print up-to-date, copy-pasteable commands to build the latest version locally and install it side-by-side with standard KeePassXC (including a searchable desktop launcher entry and quick update/uninstall commands).
---

# KeePassWM — Local Build & Side-by-Side Install Command Printer

Generate fresh, verified, copy-pasteable local build, side-by-side install, update, and uninstall commands grounded in the current repository state.

---

## Purpose & Guardrails

1. **Always inspect live repo state first** — never rely on memorized commit SHAs, branch URLs, or stale CMake flags.
2. **Do NOT execute the local install on the remote dev VM** unless the user explicitly asks you to test `cmake --install` locally. This skill outputs ready-to-run commands for the user's own workstation.
3. **Preserve side-by-side isolation by default:**
   - Install into `~/.local/opt/keepasswm` (never `/usr` or `/usr/local`), so system KeePassXC stays untouched.
   - Launch via a wrapper in `~/.local/bin/keepasswm` passing `--config` and `--localconfig` under `~/.config/keepasswm` (`GUI/Interface=modern` seeded only on first install so the runtime Interface switcher still works).
   - Expand absolute paths (no unexpanded `$HOME` or `~`) in `~/.local/share/applications/io.github.wmdanor.KeePassWM.desktop` so desktop application launchers find it immediately.

---

## Pre-Print Live Repo Check (Required)

Run a single quick read-only shell/file verification before printing commands:

1. **Current branch, latest commit, tag, and remote URL:**
   ```bash
   git rev-parse --abbrev-ref HEAD
   git log -1 --format='%h %s'
   git tag -l '*-wm.*' --sort=-v:refname | head -n 1
   git remote get-url origin
   ```
   *(If `origin` is SSH/authenticated or unreachable locally, normalize public HTTPS URL `https://github.com/wmdanor/keepasswm-desktop.git`.)*

2. **Verify current build/feature flags & CLI options in source:**
   - Confirm active `KEEPASSXC_VERSION_*`, `KPXC_FEATURE_*` (`KPXC_FEATURE_BROWSER`, `KPXC_FEATURE_SSHAGENT`, `KPXC_FEATURE_FDOSECRETS`, `KPXC_FEATURE_DOCS`, `KPXC_FEATURE_UPDATES`), `WITH_TESTS`, and `WITH_GUI_TESTS` in `CMakeLists.txt`.
   - Confirm CLI flags (`--config`, `--localconfig`, `KEEPASSXC_GUI`) in `src/main.cpp` and `GUI/Interface` in `src/core/Config.cpp`.
   - Confirm installed desktop icon path in `share/CMakeLists.txt` (`${CMAKE_INSTALL_DATADIR}/icons/hicolor/...` -> `$PREFIX/share/icons/hicolor/scalable/apps/keepassxc.svg`).

---

## Output Template to Print

Present the following sections cleanly in your response:

### Target Build Banner
- **Repository & Branch:** `https://github.com/wmdanor/keepasswm-desktop.git` (`modern-ui`)
- **Latest Verified Commit:** `<short-sha> — <commit-subject>`
- **Latest Tag (if any):** `<latest-tag>` *(note if `HEAD` includes newer commits past that tag)*

### 1. Build & Side-by-Side Install (Idempotent)

Print this complete, self-contained bash block (using current verified flags and branch):

````bash
REPO_URL="https://github.com/wmdanor/keepasswm-desktop.git"
BRANCH="modern-ui"
SRC_DIR="${SRC_DIR:-$HOME/src/keepasswm-desktop}"
# Keep using a clone from before the rename
[ -d "$SRC_DIR/.git" ] || [ ! -d "$HOME/src/keepassxc-modern/.git" ] || SRC_DIR="$HOME/src/keepassxc-modern"
BUILD_DIR="$SRC_DIR/build-install"
PREFIX="$HOME/.local/opt/keepasswm"
CFG_DIR="$HOME/.config/keepasswm"

# 1. Clone or fast-forward update
if [ -d "$SRC_DIR/.git" ]; then
    git -C "$SRC_DIR" fetch origin
    git -C "$SRC_DIR" checkout "$BRANCH"
    git -C "$SRC_DIR" pull --ff-only origin "$BRANCH"
else
    mkdir -p "$(dirname "$SRC_DIR")"
    git clone --branch "$BRANCH" "$REPO_URL" "$SRC_DIR"
fi

# 2. Configure Release build (separate build-install dir; safe ccache handling)
CMAKE_ARGS=(
    -S "$SRC_DIR"
    -B "$BUILD_DIR"
    -DCMAKE_BUILD_TYPE=Release
    -DCMAKE_INSTALL_PREFIX="$PREFIX"
    -DWITH_TESTS=OFF
    -DWITH_GUI_TESTS=OFF
    -DKPXC_FEATURE_DOCS=OFF
    -DKPXC_FEATURE_UPDATES=OFF
    -DKPXC_FEATURE_BROWSER=ON
    -DKPXC_FEATURE_SSHAGENT=ON
    -DKPXC_FEATURE_FDOSECRETS=ON
)
if command -v ninja >/dev/null 2>&1; then
    if [ ! -f "$BUILD_DIR/CMakeCache.txt" ] || grep -q '^CMAKE_GENERATOR:INTERNAL=Ninja$' "$BUILD_DIR/CMakeCache.txt"; then
        CMAKE_ARGS+=(-G Ninja)
    fi
fi
if command -v ccache >/dev/null 2>&1; then
    if [ ! -f "$BUILD_DIR/CMakeCache.txt" ] || grep -q '^CMAKE_CXX_COMPILER_LAUNCHER:.*ccache' "$BUILD_DIR/CMakeCache.txt"; then
        CMAKE_ARGS+=(-DCMAKE_CXX_COMPILER_LAUNCHER=ccache)
    fi
fi

cmake "${CMAKE_ARGS[@]}"

# 3. Compile and install locally
cmake --build "$BUILD_DIR" -j"$(nproc)"
cmake --install "$BUILD_DIR"

# 4. Isolated config defaulting to Modern UI (only seeded on first install)
if [ ! -e "$CFG_DIR" ] && [ -d "$HOME/.config/keepassxc-modern" ]; then
    # Take over the settings from before the app was renamed
    cp -a "$HOME/.config/keepassxc-modern" "$CFG_DIR"
fi
mkdir -p "$CFG_DIR" "$HOME/.local/bin" "$HOME/.local/share/applications"
if [ ! -f "$CFG_DIR/keepassxc.ini" ]; then
    printf '[GUI]\nInterface=modern\n' > "$CFG_DIR/keepassxc.ini"
fi

# 5. CLI / desktop wrapper script (isolated app ID, systemd app scope, and OS shortcuts identity)
cat > "$HOME/.local/bin/keepasswm" <<EOF
#!/usr/bin/env bash
export KEEPASSXC_APP_ID="io.github.wmdanor.KeePassWM"
export KEEPASSXC_APP_NAME="KeePassWM"
CMD=(
  "$PREFIX/bin/keepassxc"
  --app-id "\$KEEPASSXC_APP_ID"
  --config "$CFG_DIR/keepassxc.ini"
  --localconfig "$CFG_DIR/keepassxc-local.ini"
  "\$@"
)
if command -v systemd-run >/dev/null 2>&1 \
   && [ -n "\${DBUS_SESSION_BUS_ADDRESS:-}" ] \
   && ! grep -q "app-io.github.wmdanor.KeePassWM" /proc/self/cgroup 2>/dev/null; then
  exec systemd-run --user --scope --quiet --unit="app-io.github.wmdanor.KeePassWM-\$\$" -- "\${CMD[@]}"
fi
exec "\${CMD[@]}"
EOF
chmod +x "$HOME/.local/bin/keepasswm"

# 6. Searchable desktop entry matching KEEPASSXC_APP_ID (clean up legacy filename if present)
rm -f "$HOME/.local/share/applications/keepassxc-modern.desktop"
cat > "$HOME/.local/share/applications/io.github.wmdanor.KeePassWM.desktop" <<EOF
[Desktop Entry]
Name=KeePassWM
GenericName=Password Manager
Comment=KeePassXC with Modern Qt Widgets frontend (side-by-side local build)
Exec=$HOME/.local/bin/keepasswm %f
TryExec=$HOME/.local/bin/keepasswm
Icon=$PREFIX/share/icons/hicolor/scalable/apps/keepassxc.svg
StartupWMClass=io.github.wmdanor.KeePassWM
StartupNotify=true
Terminal=false
Type=Application
Categories=Utility;Security;Qt;
MimeType=application/x-keepass2;
Keywords=keepass;keepassxc;modern;password;vault;passkey;totp;
EOF

update-desktop-database "$HOME/.local/share/applications" 2>/dev/null || true
kbuildsycoca6 --noincremental 2>/dev/null || kbuildsycoca5 --noincremental 2>/dev/null || true
echo "Installed KeePassWM ($(git -C "$SRC_DIR" rev-parse --short HEAD)) -> $HOME/.local/bin/keepasswm"
````

### 2. Fast Subsequent Update One-Liner

When `$SRC_DIR/build-install` is already configured and your wrapper/`.desktop` files are up to date (re-run steps 5–6 above too whenever wrapper or `.desktop` setup changes):

````bash
SRC_DIR="$HOME/src/keepasswm-desktop"  # or $HOME/src/keepassxc-modern for a clone from before the rename
git -C "$SRC_DIR" pull --ff-only origin modern-ui \
  && cmake --build "$SRC_DIR/build-install" -j"$(nproc)" \
  && cmake --install "$SRC_DIR/build-install"
````

### 3. One-Time Build Dependencies (if CMake fails on missing packages)

- **Ubuntu / Debian:**
  ```bash
  sudo apt-get update && sudo apt-get install -y \
    build-essential cmake ninja-build ccache git \
    qt6-base-dev qt6-svg-dev qt6-tools-dev libbotan-2-dev \
    libargon2-dev libminizip-dev zlib1g-dev libqrencode-dev \
    libxi-dev libxtst-dev libpcsclite-dev libusb-1.0-0-dev libkeyutils-dev
  ```
- **Fedora:**
  ```bash
  sudo dnf install -y \
    gcc-c++ cmake ninja-build ccache git \
    qt6-qtbase-devel qt6-qtsvg-devel qt6-qttools-devel botan2-devel \
    libargon2-devel minizip-ng-compat-devel zlib-devel qrencode-devel \
    libXi-devel libXtst-devel pcsc-lite-devel libusb1-devel keyutils-libs-devel
  ```
- **Arch Linux:**
  ```bash
  sudo pacman -S --needed \
    base-devel cmake ninja ccache git \
    qt6-base qt6-svg qt6-tools botan2 argon2 minizip zlib qrencode \
    libxi libxtst pcsclite libusb keyutils
  ```

### 4. Side-by-Side Usage Notes & Clean Uninstall

- **Desktop launcher & PATH:** Launch **KeePassWM** from your app launcher/search immediately; for terminal usage (`keepasswm`), ensure `~/.local/bin` is on `$PATH`.
- **Single-instance & OS shortcut identity:** `keepasswm` sets `KEEPASSXC_APP_ID=io.github.wmdanor.KeePassWM`, so it runs side-by-side with stock KeePassXC (`org.keepassxc.KeePassXC`) and appears as its own **KeePassWM** entry in desktop OS shortcut settings.
- **Sharing existing settings (optional):** To launch with your regular `~/.config/keepassxc` instead of the isolated Modern profile:
  ```bash
  KEEPASSXC_GUI=modern KEEPASSXC_APP_ID=io.github.wmdanor.KeePassWM "$HOME/.local/opt/keepasswm/bin/keepassxc"
  ```
- **Browser extension note:** Only one KeePassXC binary path should own the browser native messaging manifest (`keepassxc-proxy`) at a time—toggle Browser Integration in whichever build you want extensions to talk to.
- **Clean uninstall (leaves system KeePassXC untouched):**
  ```bash
  rm -rf "$HOME/.local/opt/keepasswm" \
         "$HOME/.local/bin/keepasswm" \
         "$HOME/.local/share/applications/io.github.wmdanor.KeePassWM.desktop"
  update-desktop-database "$HOME/.local/share/applications" 2>/dev/null || true
  # Optional: also remove isolated Modern config dir:
  # rm -rf "$HOME/.config/keepasswm"
  ```

#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
BUILD_DIR="$REPO_ROOT/build"
OUTPUT=""
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/keepasswm/appimage-cache"
UPDATE_INFO=""
SKIP_GUI_SMOKE=0

APPIMAGETOOL_URL="https://github.com/AppImage/appimagetool/releases/download/1.9.1/appimagetool-x86_64.AppImage"
APPIMAGETOOL_SHA256="ed4ce84f0d9caff66f50bcca6ff6f35aae54ce8135408b3fa33abfc3cb384eb0"
RUNTIME_URL="https://github.com/AppImage/type2-runtime/releases/download/20251108/runtime-x86_64"
RUNTIME_SHA256="2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d"

while [[ $# -gt 0 ]]; do
    case "$1" in
    --build-dir)
        BUILD_DIR="$2"
        shift 2
        ;;
    --output)
        OUTPUT="$2"
        shift 2
        ;;
    --cache-dir)
        CACHE_DIR="$2"
        shift 2
        ;;
    --update-info)
        UPDATE_INFO="$2"
        shift 2
        ;;
    --skip-gui-smoke)
        SKIP_GUI_SMOKE=1
        shift
        ;;
    -h | --help)
        cat <<'EOF'
Usage: ./scripts/dev/build-appimage.sh [--build-dir <dir>] [--output <path>] [--cache-dir <dir>] [--update-info <string>] [--skip-gui-smoke]

Packages a built KeePassWM tree into a self-contained single-file x86_64
Type-2 AppImage with isolated io.github.wmdanor.KeePassWM desktop metadata,
Qt6 Wayland + XCB plugins, and pinned SHA-256-verified appimagetool/runtime.

--update-info embeds AppImage update information, which tells AppImage managers
where to find new versions, and writes the <output>.zsync file they need. Use it
only for stable releases. Without it, AppImage managers do not update the file.
EOF
        exit 0
        ;;
    *)
        echo "Unknown argument: $1" >&2
        exit 2
        ;;
    esac
done

if [[ -z "$OUTPUT" ]]; then
    OUTPUT="$REPO_ROOT/KeePassWM-local-x86_64.AppImage"
fi
OUTPUT="$(realpath -m "$OUTPUT")"
BUILD_DIR="$(realpath "$BUILD_DIR")"
if [[ -L "$CACHE_DIR" ]]; then
    echo "ERROR: cache directory must not be a symlink: $CACHE_DIR" >&2
    exit 1
fi
CACHE_DIR="$(realpath -m "$CACHE_DIR")"

for tool in cmake patchelf curl sha256sum python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "ERROR: required tool '$tool' not found." >&2
        exit 1
    fi
done

verify_sha256() {
    local expected_sha="$1"
    local file="$2"
    [[ -f "$file" && ! -L "$file" ]] || return 1
    local digest
    digest="$(sha256sum -- "$file")" || return 1
    digest="${digest#\\}"
    [[ "${digest%% *}" == "$expected_sha" ]]
}

download_verified() {
    local url="$1"
    local expected_sha="$2"
    local dest="$3"
    if [[ -f "$dest" && ! -L "$dest" ]]; then
        if verify_sha256 "$expected_sha" "$dest"; then
            return 0
        fi
        rm -f "$dest"
    fi
    mkdir -p -m 0700 "$(dirname "$dest")"
    local tmp
    tmp="$(mktemp "${dest}.tmp.XXXXXX")"
    if ! curl --fail --location --silent --show-error --proto '=https' --tlsv1.2 -o "$tmp" "$url" \
        || ! verify_sha256 "$expected_sha" "$tmp"; then
        rm -f "$tmp"
        echo "ERROR: failed to download or verify $url" >&2
        return 1
    fi
    mv -f "$tmp" "$dest"
}

mkdir -p -m 0700 "$CACHE_DIR"
chmod 0700 "$CACHE_DIR"
WORK_DIR="$(mktemp -d)"
chmod 0700 "$WORK_DIR"
trap 'rm -rf "$WORK_DIR"' EXIT

CACHED_APPIMAGETOOL="$CACHE_DIR/appimagetool-1.9.1-x86_64.AppImage"
CACHED_RUNTIME="$CACHE_DIR/runtime-20251108-x86_64"
download_verified "$APPIMAGETOOL_URL" "$APPIMAGETOOL_SHA256" "$CACHED_APPIMAGETOOL"
download_verified "$RUNTIME_URL" "$RUNTIME_SHA256" "$CACHED_RUNTIME"

TOOLS_DIR="$WORK_DIR/tools"
mkdir -p -m 0700 "$TOOLS_DIR"
APPIMAGETOOL="$TOOLS_DIR/appimagetool-1.9.1-x86_64.AppImage"
RUNTIME="$TOOLS_DIR/runtime-20251108-x86_64"
cp -- "$CACHED_APPIMAGETOOL" "$APPIMAGETOOL"
cp -- "$CACHED_RUNTIME" "$RUNTIME"
if ! verify_sha256 "$APPIMAGETOOL_SHA256" "$APPIMAGETOOL"; then
    echo "ERROR: SHA-256 verification failed for copied appimagetool." >&2
    exit 1
fi
if ! verify_sha256 "$RUNTIME_SHA256" "$RUNTIME"; then
    echo "ERROR: SHA-256 verification failed for copied runtime." >&2
    exit 1
fi
chmod 0755 "$APPIMAGETOOL"

APPDIR="$WORK_DIR/AppDir"
mkdir -p "$APPDIR/usr"

echo "Installing $BUILD_DIR into $APPDIR/usr..."
cmake --install "$BUILD_DIR" --prefix "$APPDIR/usr"

# Remove stock KeePassXC desktop metadata so AppImage subscribers isolate Modern side-by-side.
rm -f "$APPDIR/usr/share/applications/org.keepassxc.KeePassXC.desktop"
mkdir -p "$APPDIR/usr/share/applications" "$APPDIR/usr/share/icons/hicolor/scalable/apps"

cat >"$APPDIR/io.github.wmdanor.KeePassWM.desktop" <<'EOF'
[Desktop Entry]
Name=KeePassWM
GenericName=Password Manager
Comment=KeePassWM password manager (isolated side-by-side AppImage)
Exec=AppRun %f
TryExec=AppRun
Icon=keepasswm
StartupWMClass=io.github.wmdanor.KeePassWM
StartupNotify=true
Terminal=false
Type=Application
Version=1.5
Categories=Utility;Security;Qt;
MimeType=application/x-keepass2;
SingleMainWindow=true
X-GNOME-SingleWindow=true
Keywords=security;privacy;password-manager;yubikey;password;keepass;modern;
EOF

cp "$APPDIR/io.github.wmdanor.KeePassWM.desktop" "$APPDIR/usr/share/applications/io.github.wmdanor.KeePassWM.desktop"
if command -v desktop-file-validate >/dev/null 2>&1; then
    desktop-file-validate "$APPDIR/io.github.wmdanor.KeePassWM.desktop"
fi

ICON_SVG="$REPO_ROOT/share/icons/application/scalable/apps/keepassxc.svg"
cp "$ICON_SVG" "$APPDIR/keepasswm.svg"
cp "$ICON_SVG" "$APPDIR/.DirIcon"
cp "$ICON_SVG" "$APPDIR/usr/share/icons/hicolor/scalable/apps/keepasswm.svg"
if [[ -f "$APPDIR/usr/share/icons/hicolor/256x256/apps/keepassxc.png" ]]; then
    mkdir -p "$APPDIR/usr/share/icons/hicolor/256x256/apps"
    cp "$APPDIR/usr/share/icons/hicolor/256x256/apps/keepassxc.png" \
        "$APPDIR/usr/share/icons/hicolor/256x256/apps/keepasswm.png"
fi

install -m 0755 "$SCRIPT_DIR/appimage-modern-apprun.sh" "$APPDIR/AppRun"

# Bundle Qt6 plugins + qt.conf (no LD_LIBRARY_PATH exported at runtime).
QT_PLUGINS_DIR=""
if command -v qtpaths6 >/dev/null 2>&1; then
    QT_PLUGINS_DIR="$(qtpaths6 --query QT_INSTALL_PLUGINS 2>/dev/null || true)"
fi
if [[ -z "$QT_PLUGINS_DIR" || ! -d "$QT_PLUGINS_DIR" ]]; then
    for cand in /usr/lib/x86_64-linux-gnu/qt6/plugins /usr/lib64/qt6/plugins; do
        if [[ -d "$cand" ]]; then
            QT_PLUGINS_DIR="$cand"
            break
        fi
    done
fi
if [[ -z "$QT_PLUGINS_DIR" || ! -d "$QT_PLUGINS_DIR" ]]; then
    echo "ERROR: could not locate Qt6 plugins directory." >&2
    exit 1
fi

DEST_PLUGINS="$APPDIR/usr/lib/qt6/plugins"
copy_plugin_file() {
    local rel="$1"
    if [[ -f "$QT_PLUGINS_DIR/$rel" ]]; then
        mkdir -p "$DEST_PLUGINS/$(dirname "$rel")"
        cp -L "$QT_PLUGINS_DIR/$rel" "$DEST_PLUGINS/$rel"
    fi
}
copy_plugin_dir() {
    local rel="$1"
    if [[ -d "$QT_PLUGINS_DIR/$rel" ]]; then
        mkdir -p "$DEST_PLUGINS/$rel"
        find "$QT_PLUGINS_DIR/$rel" -maxdepth 1 -type f -name '*.so' -exec cp -L {} "$DEST_PLUGINS/$rel/" \;
    fi
}

for p in \
    platforms/libqxcb.so \
    platforms/libqwayland-generic.so \
    platforms/libqwayland-egl.so \
    platforms/libqoffscreen.so \
    platforms/libqminimal.so \
    platformthemes/libqxdgdesktopportal.so \
    iconengines/libqsvgicon.so \
    tls/libqopensslbackend.so; do
    copy_plugin_file "$p"
done
for d in \
    wayland-shell-integration \
    wayland-decoration-client \
    wayland-graphics-integration-client \
    platforminputcontexts \
    imageformats \
    xcbglintegrations; do
    copy_plugin_dir "$d"
done

cat >"$APPDIR/usr/bin/qt.conf" <<'EOF'
[Paths]
Prefix = ..
Plugins = lib/qt6/plugins
EOF

# Recursively copy non-excluded shared libraries into usr/lib/ and patch RUNPATH.
mkdir -p "$APPDIR/usr/lib"
python3 - "$APPDIR" <<'PY'
import os
import re
import shutil
import subprocess
import sys

appdir = sys.argv[1]
usr_lib = os.path.join(appdir, "usr", "lib")

# Host system libraries excluded per AppImage best practices so host GPU/Wayland/glibc always match.
EXCLUDED_RE = re.compile(
    r"^(?:"
    r"ld-linux.*|"
    r"libc\.so\..*|"
    r"libm\.so\..*|"
    r"libdl\.so\..*|"
    r"librt\.so\..*|"
    r"libpthread\.so\..*|"
    r"libresolv\.so\..*|"
    r"libnss_.*\.so\..*|"
    r"libstdc\+\+\.so\..*|"
    r"libgcc_s\.so\..*|"
    r"libGL.*\.so\..*|"
    r"libEGL.*\.so\..*|"
    r"libOpenGL.*\.so\..*|"
    r"libdrm.*\.so\..*|"
    r"libgbm\.so\..*|"
    r"libvulkan.*\.so\..*|"
    r"libwayland-.*\.so\..*|"
    r"libX11.*\.so\..*|"
    r"libxcb\.so\..*|"
    r"libXext\.so\..*|"
    r"libXfixes\.so\..*|"
    r"libXi\.so\..*|"
    r"libXtst\.so\..*|"
    r"libXrender\.so\..*|"
    r"libXrandr\.so\..*|"
    r"libXcursor\.so\..*|"
    r"libXinerama\.so\..*|"
    r"libXdamage\.so\..*|"
    r"libXcomposite\.so\..*|"
    r"libfontconfig\.so\..*|"
    r"libfreetype\.so\..*|"
    r"libexpat\.so\..*|"
    r"libdbus-1\.so\..*|"
    r"libuuid\.so\..*|"
    r"libz\.so\..*|"
    r"libgpg-error\.so\..*|"
    r"libgcrypt\.so\..*|"
    r"libsystemd\.so\..*|"
    r"libudev\.so\..*|"
    r"libgmp\.so\..*|"
    r"libcom_err\.so\..*|"
    r"libk5crypto\.so\..*|"
    r"libkrb5\.so\..*|"
    r"libkrb5support\.so\..*|"
    r"libgssapi_krb5\.so\..*|"
    r"libpcsclite\.so\..*|"
    r"libusb-1\.0\.so\..*|"
    r"libasound\.so\..*|"
    r"libpipewire-.*\.so\..*|"
    r"libthai\.so\..*|"
    r"libharfbuzz\.so\..*"
    r")$"
)

def parse_ldd(path: str) -> list[tuple[str, str]]:
    proc = subprocess.run(["ldd", path], capture_output=True, text=True, check=False)
    out = []
    for line in proc.stdout.splitlines():
        m = re.match(r"^\s*(\S+)\s*=>\s*(\S+)\s+\(", line)
        if m:
            soname, resolved = m.group(1), m.group(2)
            if resolved.startswith("/") and os.path.isfile(resolved):
                out.append((soname, resolved))
    return out

queue = []
bin_dir = os.path.join(appdir, "usr", "bin")
for name in sorted(os.listdir(bin_dir)):
    p = os.path.join(bin_dir, name)
    if os.path.isfile(p) and os.access(p, os.X_OK) and name != "qt.conf":
        queue.append(p)

for root, _, files in os.walk(usr_lib):
    for f in sorted(files):
        if ".so" in f:
            p = os.path.join(root, f)
            if os.path.isfile(p):
                queue.append(p)

seen_scanned = set()
copied = set(os.listdir(usr_lib))
while queue:
    item = queue.pop(0)
    if item in seen_scanned:
        continue
    seen_scanned.add(item)
    for soname, resolved in parse_ldd(item):
        if EXCLUDED_RE.match(soname):
            continue
        dest = os.path.join(usr_lib, soname)
        if soname not in copied and not os.path.exists(dest):
            shutil.copy2(resolved, dest)
            os.chmod(dest, 0o755)
            copied.add(soname)
            queue.append(dest)

# Patch RUNPATH cleanly so AppRun never exports LD_LIBRARY_PATH to host subprocesses.
for name in sorted(os.listdir(bin_dir)):
    p = os.path.join(bin_dir, name)
    if os.path.isfile(p) and os.access(p, os.X_OK) and name != "qt.conf":
        subprocess.run(["patchelf", "--force-rpath", "--set-rpath", "$ORIGIN/../lib", p], check=True)

for name in sorted(os.listdir(usr_lib)):
    p = os.path.join(usr_lib, name)
    if os.path.isfile(p) and ".so" in name:
        subprocess.run(["patchelf", "--force-rpath", "--set-rpath", "$ORIGIN", p], check=True)

plugins_root = os.path.join(usr_lib, "qt6", "plugins")
if os.path.isdir(plugins_root):
    for root, _, files in os.walk(plugins_root):
        for f in sorted(files):
            if f.endswith(".so"):
                p = os.path.join(root, f)
                subprocess.run(["patchelf", "--force-rpath", "--set-rpath", "$ORIGIN/../../..", p], check=True)

kpxc_plugin_dir = os.path.join(usr_lib, "keepassxc")
if os.path.isdir(kpxc_plugin_dir):
    for f in sorted(os.listdir(kpxc_plugin_dir)):
        if ".so" in f:
            p = os.path.join(kpxc_plugin_dir, f)
            if os.path.isfile(p):
                subprocess.run(["patchelf", "--force-rpath", "--set-rpath", "$ORIGIN/..", p], check=True)

# Kerberos libraries share a private, versioned ABI. Mixing bundled and host copies breaks startup on other distros.
mixed = sorted(n for n in os.listdir(usr_lib) if re.match(r"lib(krb5|k5crypto|gssapi_krb5|com_err)", n))
if mixed:
    sys.exit(f"ERROR: Kerberos libraries must come from the host, but these were bundled: {', '.join(mixed)}")

# keepasswm_core must be statically linked into the binaries (zero extra shared-library files in the AppImage).
core_sos = sorted(n for n in os.listdir(usr_lib) if "keepasswm_core" in n)
if core_sos:
    sys.exit(f"ERROR: keepasswm_core must be statically linked, but shared libraries were bundled: {', '.join(core_sos)}")

print(f"Bundled {len([n for n in os.listdir(usr_lib) if '.so' in n])} shared libraries into usr/lib/.")
PY

# Firefox starts the AppImage with <manifest path> <extension ID> and Chromium with <extension origin>, which must reach the proxy and not the GUI.
STUB_DIR="$WORK_DIR/launcher-test"
mkdir -p "$STUB_DIR/usr/bin"
printf '#!/bin/sh\necho proxy\n' >"$STUB_DIR/usr/bin/keepassxc-proxy"
printf '#!/bin/sh\necho gui\n' >"$STUB_DIR/usr/bin/keepassxc"
chmod 0755 "$STUB_DIR/usr/bin/keepassxc-proxy" "$STUB_DIR/usr/bin/keepassxc"
for browser_args in \
    "/path/to/native-host.json keepassxc-browser@keepassxc.org" \
    "/path/to/native-host.json keepasswm@wmdanor.dev" \
    "/path/to/native-host.json keepassxc-modern@wmdanor.dev" \
    "chrome-extension://mmcienfgemainnfncakgjkfbjjnihbnh/"; do
    read -ra launch_args <<<"$browser_args"
    target="$(env -u CHROME_WRAPPER -u MOZ_LAUNCHED_CHILD -u ARGV0 -u XDG_RUNTIME_DIR \
        HOME="$STUB_DIR" XDG_CONFIG_HOME="$STUB_DIR" APPDIR="$STUB_DIR" \
        "$APPDIR/AppRun" "${launch_args[@]}")"
    if [[ "$target" != "proxy" ]]; then
        echo "ERROR: AppRun sent '$browser_args' to '$target' instead of the proxy." >&2
        exit 1
    fi
done
echo "OK [launcher]: browser extensions reach the proxy."

# The first start copies the settings from before the app was renamed. Later starts must not copy them again.
run_launcher_stub() {
    env -u CHROME_WRAPPER -u MOZ_LAUNCHED_CHILD -u ARGV0 -u XDG_RUNTIME_DIR \
        HOME="$STUB_DIR" XDG_CONFIG_HOME="$STUB_DIR/config" APPDIR="$STUB_DIR" "$APPDIR/AppRun" >/dev/null
}
mkdir -p "$STUB_DIR/config/keepassxc-modern/wordlists"
echo "old settings" >"$STUB_DIR/config/keepassxc-modern/keepassxc.ini"
echo "words" >"$STUB_DIR/config/keepassxc-modern/wordlists/custom.txt"
run_launcher_stub
if ! diff -r "$STUB_DIR/config/keepassxc-modern" "$STUB_DIR/config/keepasswm"; then
    echo "ERROR: AppRun did not copy the settings from before the rename." >&2
    exit 1
fi
echo "new settings" >"$STUB_DIR/config/keepasswm/keepassxc.ini"
run_launcher_stub
if [[ "$(cat "$STUB_DIR/config/keepasswm/keepassxc.ini")" != "new settings" ]] \
    || [[ "$(cat "$STUB_DIR/config/keepassxc-modern/keepassxc.ini")" != "old settings" ]]; then
    echo "ERROR: AppRun changed settings that were already in use." >&2
    exit 1
fi
echo "OK [launcher]: settings from before the rename are copied once."

mkdir -p "$(dirname "$OUTPUT")"
rm -f "$OUTPUT" "$OUTPUT.zsync"
update_info_args=()
if [[ -n "$UPDATE_INFO" ]]; then
    update_info_args+=(--updateinformation "$UPDATE_INFO")
fi
# appimagetool writes the .zsync file to the current directory.
(
    cd "$(dirname "$OUTPUT")"
    APPIMAGE_EXTRACT_AND_RUN=1 ARCH=x86_64 "$APPIMAGETOOL" --no-appstream --runtime-file "$RUNTIME" \
        "${update_info_args[@]}" "$APPDIR" "$OUTPUT"
)
chmod 0755 "$OUTPUT"

# Verify ELF + AppImage Type-2 magic bytes.
python3 - "$OUTPUT" <<'PY'
import sys
with open(sys.argv[1], "rb") as fh:
    hdr = fh.read(16)
assert len(hdr) >= 11 and hdr[:4] == b"\x7fELF" and hdr[8:11] == b"AI\x02", f"Invalid AppImage header: {hdr!r}"
print("OK [header]: ELF + AppImage Type-2 magic verified.")
PY

# AppImage managers read the embedded update information and then the .zsync file, so both must describe this build.
embedded_update_info="$("$OUTPUT" --appimage-updateinformation)"
if [[ "$embedded_update_info" != "$UPDATE_INFO" ]]; then
    echo "ERROR: embedded update information is '$embedded_update_info' instead of '$UPDATE_INFO'." >&2
    exit 1
fi
if [[ -z "$UPDATE_INFO" ]]; then
    if [[ -e "$OUTPUT.zsync" ]]; then
        echo "ERROR: a .zsync file was written for a build without update information." >&2
        exit 1
    fi
    echo "OK [update info]: none embedded, so AppImage managers leave this build alone."
else
    python3 - "$OUTPUT" "$UPDATE_INFO" <<'PY'
import fnmatch
import hashlib
import os
import sys

appimage, update_info = sys.argv[1:]
name = os.path.basename(appimage)
zsync_path = appimage + ".zsync"
with open(zsync_path, "rb") as fh:
    raw = fh.read()
if b"\n\n" not in raw:
    sys.exit(f"ERROR: {zsync_path} is missing the .zsync header terminator")
header = {}
for line in raw.split(b"\n\n", 1)[0].decode("utf-8").splitlines():
    if ": " not in line:
        sys.exit(f"ERROR: malformed .zsync header line in {zsync_path}: {line!r}")
    key, value = line.split(": ", 1)
    header[key] = value
with open(appimage, "rb") as fh:
    sha1 = hashlib.file_digest(fh, "sha1").hexdigest()

expected = {"Filename": name, "URL": name, "Length": str(os.path.getsize(appimage)), "SHA-1": sha1}
wrong = {key: header.get(key) for key, value in expected.items() if header.get(key) != value}
if wrong:
    sys.exit(f"ERROR: the .zsync file does not describe {name}: {wrong}")
parts = update_info.split("|")
if len(parts) < 2 or any(not p for p in parts):
    sys.exit(f"ERROR: malformed update information string: {update_info!r}")
if parts[0] == "gh-releases-zsync" and len(parts) != 5:
    sys.exit(f"ERROR: gh-releases-zsync requires 5 pipe-delimited fields: {update_info!r}")
pattern = parts[-1]
if not fnmatch.fnmatchcase(name + ".zsync", pattern):
    sys.exit(f"ERROR: {name}.zsync does not match the update information pattern {pattern}")
print(f"OK [update info]: {update_info}")
PY
fi

echo "Smoke testing CLI & Rust core FFI via APPIMAGE_EXTRACT_AND_RUN=1..."
APPIMAGE_EXTRACT_AND_RUN=1 "$OUTPUT" cli --version
cli_debug_info="$(APPIMAGE_EXTRACT_AND_RUN=1 "$OUTPUT" cli --debug-info)"
if ! grep -Fq "Core: 0.1.0 (abi 1, ping ok)" <<<"$cli_debug_info"; then
    echo "ERROR: AppImage CLI --debug-info did not report live Rust keepasswm_core self-check:" >&2
    printf '%s\n' "$cli_debug_info" >&2
    exit 1
fi
echo "OK [cli rust core]: AppImage CLI executed kpwm_core_version + core.ping."

echo "Smoke testing GUI binary Rust core FFI (--debug-info) via APPIMAGE_EXTRACT_AND_RUN=1..."
CORE_SMOKE_DIR="$WORK_DIR/core-smoke"
mkdir -p "$CORE_SMOKE_DIR/home" "$CORE_SMOKE_DIR/cfg" "$CORE_SMOKE_DIR/run" "$CORE_SMOKE_DIR/tmp"
chmod 700 "$CORE_SMOKE_DIR/run"
gui_debug_info="$(
    APPIMAGE_EXTRACT_AND_RUN=1 \
        QT_QPA_PLATFORM=offscreen \
        HOME="$CORE_SMOKE_DIR/home" \
        XDG_CONFIG_HOME="$CORE_SMOKE_DIR/cfg" \
        XDG_RUNTIME_DIR="$CORE_SMOKE_DIR/run" \
        TMPDIR="$CORE_SMOKE_DIR/tmp" \
        "$OUTPUT" --debug-info
)"
if ! grep -Fq "Core: 0.1.0 (abi 1, ping ok)" <<<"$gui_debug_info"; then
    echo "ERROR: AppImage GUI --debug-info did not report live Rust keepasswm_core self-check:" >&2
    printf '%s\n' "$gui_debug_info" >&2
    exit 1
fi
echo "OK [gui rust core]: AppImage GUI executed kpwm_core_version + core.ping."

if [[ "$SKIP_GUI_SMOKE" -eq 0 ]] && command -v xvfb-run >/dev/null 2>&1; then
    echo "Smoke testing Modern GUI launch under Xvfb..."
    SMOKE_DIR="$(mktemp -d)"
    mkdir -p "$SMOKE_DIR/home" "$SMOKE_DIR/cfg" "$SMOKE_DIR/run" "$SMOKE_DIR/tmp"
    chmod 700 "$SMOKE_DIR/run"
    set +e
    APPIMAGE_EXTRACT_AND_RUN=1 \
        HOME="$SMOKE_DIR/home" \
        XDG_CONFIG_HOME="$SMOKE_DIR/cfg" \
        XDG_RUNTIME_DIR="$SMOKE_DIR/run" \
        TMPDIR="$SMOKE_DIR/tmp" \
        timeout -s TERM 4s \
        xvfb-run -a --server-args="-screen 0 1280x800x24" "$OUTPUT" >"$SMOKE_DIR/out.log" 2>"$SMOKE_DIR/err.log"
    rc=$?
    set -e
    if [[ "$rc" -ne 124 && "$rc" -ne 143 && "$rc" -ne 0 ]]; then
        echo "ERROR: AppImage GUI smoke test failed with exit code $rc" >&2
        cat "$SMOKE_DIR/err.log" >&2
        rm -rf "$SMOKE_DIR"
        exit 1
    fi
    # timeout only waits for xvfb-run. The app can still be saving its settings, which makes rm fail.
    for _ in {1..10}; do
        rm -rf "$SMOKE_DIR" 2>/dev/null && break
        sleep 1
    done
    echo "OK [gui smoke]: AppImage launched cleanly under Xvfb."
fi

echo "Built verified AppImage: $OUTPUT"

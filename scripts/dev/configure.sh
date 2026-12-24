#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-$REPO_ROOT/build}"

extra_args=()
while [[ $# -gt 0 ]]; do
    case "$1" in
    --build-dir)
        BUILD_DIR="$2"
        shift 2
        ;;
    -h | --help)
        cat <<'EOF'
Usage: ./scripts/dev/configure.sh [--build-dir <dir>] [extra cmake args...]

Configures CMake with Ninja (if available), unit & GUI tests enabled,
compile_commands.json exported, and safe ccache handling (only enabling ccache
on fresh build dirs or existing ccache-enabled caches so existing object files
are never invalidated).
EOF
        exit 0
        ;;
    *)
        extra_args+=("$1")
        shift
        ;;
    esac
done

cmake_args=(
    -S "$REPO_ROOT"
    -B "$BUILD_DIR"
    -DWITH_TESTS=ON
    -DWITH_GUI_TESTS=ON
    -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
)

if command -v ninja >/dev/null 2>&1; then
    if [[ ! -f "$BUILD_DIR/CMakeCache.txt" ]] || grep -q '^CMAKE_GENERATOR:INTERNAL=Ninja$' "$BUILD_DIR/CMakeCache.txt"; then
        cmake_args+=(-G Ninja)
    fi
fi

if command -v ccache >/dev/null 2>&1; then
    cache_file="$BUILD_DIR/CMakeCache.txt"
    if [[ ! -f "$cache_file" ]]; then
        cmake_args+=(-DCMAKE_CXX_COMPILER_LAUNCHER=ccache)
    elif grep -q '^CMAKE_CXX_COMPILER_LAUNCHER:.*ccache' "$cache_file"; then
        cmake_args+=(-DCMAKE_CXX_COMPILER_LAUNCHER=ccache)
    else
        echo "Note: preserving existing CMAKE_CXX_COMPILER_LAUNCHER in $cache_file to avoid full rebuild." >&2
    fi
fi

if ! cmake "${cmake_args[@]}" "${extra_args[@]}"; then
    cat >&2 <<'EOF'

CMake configuration failed. Common missing dependencies:
  Ubuntu/Debian: sudo apt-get install build-essential cmake ninja-build ccache \
    libbotan-2-dev qt6-base-dev qt6-svg-dev qt6-tools-dev libminizip-dev \
    libqrencode-dev libxi-dev libxtst-dev libpcsclite-dev libusb-1.0-0-dev \
    libkeyutils-dev libssl-dev libargon2-dev xvfb
  Fedora:        sudo dnf install gcc-c++ cmake ninja-build ccache \
    botan2-devel qt6-qtbase-devel qt6-qtsvg-devel minizip-ng-compat-devel \
    qrencode-devel libXi-devel libXtst-devel pcsc-lite-devel libusb1-devel openssl-devel \
    keyutils-libs-devel libargon2-devel xorg-x11-server-Xvfb
EOF
    exit 1
fi

echo "Configured $BUILD_DIR successfully. Build with: cmake --build \"$BUILD_DIR\" -j\"\$(nproc)\""

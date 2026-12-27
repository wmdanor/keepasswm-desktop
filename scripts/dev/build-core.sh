#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

# shellcheck source=keepasswm-core.env
source "$SCRIPT_DIR/keepasswm-core.env"

CORE_BUILD_ROOT="${KEEPASSWM_CORE_ROOT:-$REPO_ROOT/build/keepasswm-core}"
LIB_NAME=""

usage() {
    cat <<'EOF'
Usage: scripts/dev/build-core.sh <command> [--root <dir>] [--lib-name <name>]

Fetches, cryptographically verifies, and compiles the pinned wmdanor/keepasswm-core
Rust FFI crate as a static library from source (never committing compiled binaries).

Commands:
  fetch      Fetch and cryptographically verify the pinned keepasswm-core commit
  toolchain  Fetch source and ensure the rust-toolchain.toml Rust version is installed
  static     Fetch, verify, and build the static library (libkeepasswm_core.a / keepasswm_core.lib)
EOF
}

if [[ $# -lt 1 ]]; then
    usage >&2
    exit 2
fi

COMMAND="$1"
shift

if [[ "$COMMAND" == "-h" || "$COMMAND" == "--help" ]]; then
    usage
    exit 0
fi

while [[ $# -gt 0 ]]; do
    case "$1" in
    --root)
        CORE_BUILD_ROOT="$2"
        shift 2
        ;;
    --lib-name)
        LIB_NAME="$2"
        shift 2
        ;;
    -h | --help)
        usage
        exit 0
        ;;
    *)
        echo "Error: unknown argument '$1'." >&2
        usage >&2
        exit 2
        ;;
    esac
done

CORE_SRC_DIR="$CORE_BUILD_ROOT/src"
CORE_TARGET_DIR="$CORE_BUILD_ROOT/target"
CORE_LIB_DIR="$CORE_BUILD_ROOT/lib"

default_lib_name() {
    case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*)
        if [[ "${MSVC:-}" != "" ]]; then
            echo "keepasswm_core.lib"
        else
            echo "libkeepasswm_core.a"
        fi
        ;;
    *)
        echo "libkeepasswm_core.a"
        ;;
    esac
}

if [[ -z "$LIB_NAME" ]]; then
    LIB_NAME="$(default_lib_name)"
fi

sha256_file() {
    python3 - "$1" <<'PY'
import hashlib, sys
h = hashlib.sha256()
with open(sys.argv[1], "rb") as fh:
    for chunk in iter(lambda: fh.read(65536), b""):
        h.update(chunk)
print(h.hexdigest())
PY
}

verify_source_tree() {
    local src_dir="$1"
    if [[ ! -d "$src_dir/.git" ]]; then
        return 1
    fi

    local head_sha tree_sha dirty actual_sha256
    head_sha="$(git -C "$src_dir" rev-parse HEAD 2>/dev/null || true)"
    if [[ "$head_sha" != "$KEEPASSWM_CORE_COMMIT" ]]; then
        return 1
    fi

    tree_sha="$(git -C "$src_dir" rev-parse 'HEAD^{tree}' 2>/dev/null || true)"
    if [[ "$tree_sha" != "$KEEPASSWM_CORE_TREE" ]]; then
        return 1
    fi

    dirty="$(git -C "$src_dir" status --porcelain 2>/dev/null || echo dirty)"
    if [[ -n "$dirty" ]]; then
        return 1
    fi

    actual_sha256="$(python3 - "$src_dir" <<'PY'
import hashlib, os, subprocess, sys
root = sys.argv[1]
files = subprocess.check_output(["git", "-C", root, "ls-files", "-z"]).split(b"\0")
files = sorted(f for f in files if f)
h = hashlib.sha256()
for rel in files:
    full = os.path.join(root, rel.decode("utf-8"))
    with open(full, "rb") as fh:
        file_hash = hashlib.sha256(fh.read()).hexdigest().encode("ascii")
    h.update(rel + b"\0" + file_hash + b"\n")
print(h.hexdigest())
PY
)"
    if [[ "$actual_sha256" != "$KEEPASSWM_CORE_SOURCE_SHA256" ]]; then
        echo "Error: keepasswm-core source SHA-256 mismatch (expected $KEEPASSWM_CORE_SOURCE_SHA256, got $actual_sha256)." >&2
        return 1
    fi
    return 0
}

fetch_core() {
    if verify_source_tree "$CORE_SRC_DIR"; then
        echo "==> keepasswm-core source verified at ${KEEPASSWM_CORE_COMMIT:0:12} (SHA-256 OK)."
        return 0
    fi

    echo "==> Fetching pinned keepasswm-core (${KEEPASSWM_CORE_COMMIT:0:12})..."
    rm -rf "$CORE_SRC_DIR"
    mkdir -p "$CORE_SRC_DIR"
    git init -q "$CORE_SRC_DIR"

    local fetched="false"
    local local_candidate="${KEEPASSWM_CORE_LOCAL_REPO:-$REPO_ROOT/../keepasswm-core}"
    if [[ -d "$local_candidate/.git" ]] && git -C "$local_candidate" cat-file -e "${KEEPASSWM_CORE_COMMIT}^{commit}" 2>/dev/null; then
        echo "    Fetching exact commit from local repository: $local_candidate"
        git -C "$CORE_SRC_DIR" fetch -q --depth 1 "$local_candidate" "$KEEPASSWM_CORE_COMMIT"
        fetched="true"
    fi

    if [[ "$fetched" != "true" ]]; then
        echo "    Fetching exact commit from $KEEPASSWM_CORE_REPO"
        git -C "$CORE_SRC_DIR" fetch -q --depth 1 "$KEEPASSWM_CORE_REPO" "$KEEPASSWM_CORE_COMMIT"
    fi

    git -C "$CORE_SRC_DIR" checkout -q --detach FETCH_HEAD

    if ! verify_source_tree "$CORE_SRC_DIR"; then
        echo "Error: fetched keepasswm-core failed cryptographic verification!" >&2
        rm -rf "$CORE_SRC_DIR"
        exit 1
    fi
    echo "==> keepasswm-core source verified at ${KEEPASSWM_CORE_COMMIT} (tree ${KEEPASSWM_CORE_TREE:0:12}, SHA-256 OK)."
}

read_toolchain_channel() {
    python3 - "$CORE_SRC_DIR/rust-toolchain.toml" <<'PY'
import sys, tomllib
with open(sys.argv[1], "rb") as fh:
    data = tomllib.load(fh)
channel = data.get("toolchain", {}).get("channel", "")
if not channel:
    sys.exit("Missing toolchain.channel in rust-toolchain.toml")
print(channel)
PY
}

ensure_rust_toolchain() {
    if ! command -v cargo >/dev/null 2>&1; then
        echo "Error: cargo is not installed or not on PATH." >&2
        exit 1
    fi

    CORE_TOOLCHAIN="$(read_toolchain_channel)"
    if command -v rustup >/dev/null 2>&1; then
        if ! rustup toolchain list | awk '{print $1}' | grep -q "^${CORE_TOOLCHAIN}\b"; then
            echo "==> Installing pinned Rust toolchain ${CORE_TOOLCHAIN}..."
            rustup toolchain install "$CORE_TOOLCHAIN" --profile minimal --no-self-update
        fi
        export RUSTUP_TOOLCHAIN="$CORE_TOOLCHAIN"
    fi
}

build_static() {
    fetch_core
    ensure_rust_toolchain

    mkdir -p "$CORE_LIB_DIR"
    local lib_out="$CORE_LIB_DIR/$LIB_NAME"
    local stamp_file="$CORE_LIB_DIR/.build-stamp"
    local expected_prefix="commit=${KEEPASSWM_CORE_COMMIT} sha256=${KEEPASSWM_CORE_SOURCE_SHA256} toolchain=${CORE_TOOLCHAIN} host=$(uname -sm) lib=${LIB_NAME}"

    if [[ -f "$lib_out" && -s "$lib_out" && -f "$stamp_file" ]]; then
        local actual_lib_sha expected_stamp
        actual_lib_sha="$(sha256_file "$lib_out")"
        expected_stamp="${expected_prefix} lib_sha256=${actual_lib_sha}"
        if [[ "$(cat "$stamp_file")" == "$expected_stamp" ]]; then
            # Refresh mtime only when restored from a CI cache with an older timestamp than the pin/script.
            if [[ "$lib_out" -ot "$SCRIPT_DIR/keepasswm-core.env" || "$lib_out" -ot "$SCRIPT_DIR/build-core.sh" ]]; then
                touch "$lib_out"
            fi
            echo "==> keepasswm_core static library is up to date ($lib_out)."
            return 0
        fi
    fi

    echo "==> Building static keepasswm_core (Rust ${CORE_TOOLCHAIN}, --locked --release)..."
    cargo build \
        --manifest-path "$CORE_SRC_DIR/Cargo.toml" \
        --target-dir "$CORE_TARGET_DIR" \
        --locked \
        --release \
        -p keepasswm-core-ffi

    local built_lib="$CORE_TARGET_DIR/release/$LIB_NAME"
    if [[ ! -f "$built_lib" ]]; then
        echo "Error: expected static library not found at $built_lib" >&2
        exit 1
    fi

    local tmp_out="${lib_out}.tmp.$$"
    cp "$built_lib" "$tmp_out"
    mv -f "$tmp_out" "$lib_out"

    local lib_sha
    lib_sha="$(sha256_file "$lib_out")"
    printf '%s lib_sha256=%s\n' "$expected_prefix" "$lib_sha" >"$stamp_file"
    echo "==> Built static keepasswm_core: $lib_out (sha256 ${lib_sha:0:12})"
}

case "$COMMAND" in
fetch)
    fetch_core
    ;;
toolchain)
    fetch_core
    ensure_rust_toolchain
    echo "==> Rust toolchain ready: ${CORE_TOOLCHAIN}"
    ;;
static)
    build_static
    ;;
*)
    echo "Error: unknown command '$COMMAND'." >&2
    usage >&2
    exit 2
    ;;
esac

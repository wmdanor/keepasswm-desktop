#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-$REPO_ROOT/build}"

OUT_DIR=""
VIDEO=0
CHECK_LAYOUT=0

while [[ $# -gt 0 ]]; do
    case "$1" in
    --video)
        VIDEO=1
        shift
        ;;
    --check-layout)
        CHECK_LAYOUT=1
        shift
        ;;
    --build-dir)
        BUILD_DIR="$2"
        shift 2
        ;;
    -h | --help)
        cat <<'EOF'
Usage: ./scripts/dev/capture-modern.sh <output-dir> [--video] [--check-layout] [--build-dir <dir>]

Compiles and runs scripts/dev/capture_modern_demo.cpp against the existing
Modern GUI build, writing modern_01_unlock.png .. modern_10_theme_menu_dark.png
under <output-dir>. Pass --check-layout to fail on horizontal overflow,
crushed splitter panes, or clipped controls across Light/Dark standard & compact
viewports. Pass --video to also encode modern_walkthrough.{mp4,gif} when ffmpeg
is installed.
EOF
        exit 0
        ;;
    *)
        if [[ -z "$OUT_DIR" ]]; then
            OUT_DIR="$1"
            shift
        else
            echo "Unexpected argument: $1" >&2
            exit 2
        fi
        ;;
    esac
done

if [[ -z "$OUT_DIR" ]]; then
    echo "Error: <output-dir> is required." >&2
    exit 2
fi

if [[ ! -d "$BUILD_DIR" ]]; then
    echo "Build directory $BUILD_DIR not found. Run ./scripts/dev/configure.sh first." >&2
    exit 1
fi

cmake --build "$BUILD_DIR" --target testguimodern -j"$(nproc)"

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT
mkdir -p "$WORK_DIR/bin" "$WORK_DIR/frames" "$WORK_DIR/home" "$WORK_DIR/cfg" "$WORK_DIR/run" "$WORK_DIR/tmp"
chmod 700 "$WORK_DIR/run"
ln -s "$REPO_ROOT/share" "$WORK_DIR/share"

python3 - "$REPO_ROOT" "$BUILD_DIR" "$SCRIPT_DIR/capture_modern_demo.cpp" "$WORK_DIR" <<'PY'
import json
import os
import re
import shlex
import subprocess
import sys

repo_root, build_dir, src_cpp, work_dir = sys.argv[1:5]
compdb_path = os.path.join(build_dir, "compile_commands.json")
if not os.path.exists(compdb_path):
    sys.exit(f"Missing {compdb_path}; re-run ./scripts/dev/configure.sh")

with open(compdb_path, encoding="utf-8") as fh:
    entries = json.load(fh)

compile_tokens = None
for entry in entries:
    if entry.get("file", "").endswith("TestModernGui.cpp"):
        raw = entry.get("command") or " ".join(entry.get("arguments", []))
        compile_tokens = shlex.split(raw)
        break
if not compile_tokens:
    sys.exit("Could not find TestModernGui.cpp compile entry in compile_commands.json")

compiler = compile_tokens[0]
c_flags = []
skip_next = False
for tok in compile_tokens[1:]:
    if skip_next:
        skip_next = False
        continue
    if tok in ("-o", "-c"):
        skip_next = True
        continue
    if tok.startswith("-DQT_TESTCASE_"):
        continue
    c_flags.append(tok)
c_flags.append("-fPIC")

obj_file = os.path.join(work_dir, "capture_modern_demo.o")
cmd_compile = [compiler, *c_flags, "-o", obj_file, "-c", src_cpp]
subprocess.check_call(cmd_compile, cwd=build_dir)

link_flags = []
link_libs = []
ninja_path = os.path.join(build_dir, "build.ninja")
link_txt = os.path.join(build_dir, "tests/gui/CMakeFiles/testguimodern.dir/link.txt")
if os.path.exists(ninja_path):
    with open(ninja_path, encoding="utf-8") as fh:
        lines = fh.readlines()
    in_block = False
    for line in lines:
        if line.startswith("build tests/gui/testguimodern:"):
            in_block = True
            continue
        if in_block:
            if not line.startswith("  "):
                break
            stripped = line.strip()
            if stripped.startswith("LINK_FLAGS = "):
                link_flags = shlex.split(stripped.split("=", 1)[1])
            elif stripped.startswith("LINK_LIBRARIES = "):
                link_libs = shlex.split(stripped.split("=", 1)[1])
elif os.path.exists(link_txt):
    with open(link_txt, encoding="utf-8") as fh:
        toks = shlex.split(fh.read())
    for tok in toks[1:]:
        if tok == "-o" or tok.endswith(".o") or tok.endswith("testguimodern"):
            continue
        link_libs.append(tok)
else:
    sys.exit("Neither build.ninja nor testguimodern link.txt found")

resolved_libs = []
for tok in link_libs:
    if not tok.startswith("-") and not os.path.isabs(tok):
        resolved_libs.append(os.path.join(build_dir, tok))
    else:
        resolved_libs.append(tok)

bin_path = os.path.join(work_dir, "bin", "capture_modern_demo")
cmd_link = [compiler, *link_flags, obj_file, "-o", bin_path, *resolved_libs]
if "-pie" not in cmd_link:
    cmd_link.insert(1, "-pie")
subprocess.check_call(cmd_link, cwd=build_dir)
PY

run_demo() {
    local args=("$@")
    (
        cd "$WORK_DIR/bin"
        HOME="$WORK_DIR/home" \
        XDG_CONFIG_HOME="$WORK_DIR/cfg" \
        XDG_RUNTIME_DIR="$WORK_DIR/run" \
        TMPDIR="$WORK_DIR/tmp" \
        xvfb-run -a --server-args="-screen 0 1280x800x24" \
            "$WORK_DIR/bin/capture_modern_demo" "${args[@]}"
    )
}

light_args=(--theme light --out "$OUT_DIR")
dark_args=(--theme dark --out "$OUT_DIR")
if [[ "$VIDEO" -eq 1 ]]; then
    light_args+=(--frames "$WORK_DIR/frames")
fi
if [[ "$CHECK_LAYOUT" -eq 1 ]]; then
    light_args+=(--check-layout)
    dark_args+=(--check-layout)
fi
status=0
run_demo "${light_args[@]}" || status=1
run_demo "${dark_args[@]}" || status=1

if [[ "$VIDEO" -eq 1 ]]; then
    if command -v ffmpeg >/dev/null 2>&1; then
        ffmpeg -y -loglevel error -framerate 5 -i "$WORK_DIR/frames/frame_%04d.png" \
            -c:v libx264 -pix_fmt yuv420p -movflags +faststart \
            "$OUT_DIR/modern_walkthrough.mp4"
        ffmpeg -y -loglevel error -framerate 5 -i "$WORK_DIR/frames/frame_%04d.png" \
            -vf "fps=5,scale=960:-1:flags=lanczos,split[s0][s1];[s0]palettegen[p];[s1][p]paletteuse" \
            "$OUT_DIR/modern_walkthrough.gif"
    else
        echo "Warning: --video requested but ffmpeg is not installed." >&2
    fi
fi

echo "Captured Modern GUI screenshots in $OUT_DIR:"
ls -1 "$OUT_DIR"/modern_*.png
exit "$status"

#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-$REPO_ROOT/build}"

mode="quick"
while [[ $# -gt 0 ]]; do
    case "$1" in
    quick | unit | gui | smoke | e2e | all)
        mode="$1"
        shift
        ;;
    --build-dir)
        BUILD_DIR="$2"
        shift 2
        ;;
    -h | --help)
        cat <<'EOF'
Usage: ./scripts/dev/test.sh [quick|unit|gui|smoke|e2e|all] [--build-dir <dir>]

Modes:
  quick  Build & run fast switcher/session tests (testconfig, testvaultsession if built,
         plus testgui and testguimodern if built under Xvfb). Default.
  unit   Run all non-GUI/CLI CTests.
  gui    Run Xvfb GUI/CLI CTests (excludes testguifdosecrets, which hangs in bare Xvfb).
  smoke  Launch KeePassXC cleanly under Xvfb across default_classic, config_modern,
         and env_override_classic configs and verify clean SIGTERM shutdown.
  e2e    Run black-box real-app E2E tests (testguimodernrealapp) against the compiled
         keepassxc, keepassxc-cli, and keepassxc-proxy binaries under Xvfb.
  all    Run unit + gui + smoke + e2e.
EOF
        exit 0
        ;;
    *)
        echo "Unknown argument: $1" >&2
        exit 2
        ;;
    esac
done

if [[ ! -d "$BUILD_DIR" ]]; then
    echo "Build directory $BUILD_DIR not found. Run ./scripts/dev/configure.sh first." >&2
    exit 1
fi

run_xvfb() {
    if command -v xvfb-run >/dev/null 2>&1; then
        xvfb-run -a --server-args="-screen 0 1280x800x24" "$@"
    elif [[ -n "${DISPLAY:-}" ]]; then
        "$@"
    else
        echo "Error: xvfb-run is required for headless GUI tests." >&2
        exit 1
    fi
}

target_exists() {
    local t="$1"
    if [[ -f "$BUILD_DIR/build.ninja" ]]; then
        grep -qE "(^|/)tests(/gui)?/$t:" "$BUILD_DIR/build.ninja" || grep -q "^build $t:" "$BUILD_DIR/build.ninja"
    else
        ctest --test-dir "$BUILD_DIR" -N -R "^${t}$" | grep -q "Test #[0-9]"
    fi
}

run_quick() {
    local targets=(testconfig testgui)
    if target_exists testvaultsession; then
        targets+=(testvaultsession)
    fi
    if target_exists testguimodern; then
        targets+=(testguimodern)
    fi
    cmake --build "$BUILD_DIR" --target "${targets[@]}" -j"$(nproc)"
    "$BUILD_DIR/tests/testconfig"
    if [[ -x "$BUILD_DIR/tests/testvaultsession" ]]; then
        "$BUILD_DIR/tests/testvaultsession"
    fi
    if [[ -x "$BUILD_DIR/tests/gui/testguimodern" ]]; then
        run_xvfb "$BUILD_DIR/tests/gui/testguimodern"
    fi
    run_xvfb "$BUILD_DIR/tests/gui/testgui"
}

run_unit() {
    ctest --test-dir "$BUILD_DIR" --output-on-failure -E "test(cli|gui)"
}

run_gui() {
    echo "Note: excluding testguifdosecrets in bare Xvfb (TestGuiFdoSecrets::testServiceSearchBlockingUnlock hangs without a secret service daemon)."
    run_xvfb ctest --test-dir "$BUILD_DIR" --output-on-failure \
        -R "^(testcli|testgui|testguimodern|testguisyncserver|testguipixmaps|testguiattachments|testguibrowser)$"
}

run_smoke() {
    local bin="$BUILD_DIR/src/keepassxc"
    if [[ ! -x "$bin" ]]; then
        cmake --build "$BUILD_DIR" --target keepassxc -j"$(nproc)"
    fi

    run_xvfb python3 - "$bin" <<'PY'
import os
import shutil
import subprocess
import sys
import tempfile
import time

bin_path = sys.argv[1]
cases = [
    ("default_classic", None, [], "", False),
    ("config_modern", None, [], "[GUI]\nInterface=modern\n", False),
    ("env_override_classic", "classic", [], "[GUI]\nInterface=modern\n", False),
    ("invalid_app_id_sanitized", "modern", ["--app-id", "bad/id;rm -rf"], "[GUI]\nInterface=modern\n", True),
    ("oversized_app_id_sanitized", "modern", ["--app-id", "org.keepassxc." + ("a" * 90)], "[GUI]\nInterface=modern\n", True),
    ("dotdot_app_id_sanitized", "modern", ["--app-id", ".."], "[GUI]\nInterface=modern\n", True),
    ("valid_custom_app_id_ipc", "modern", ["--app-id", "io.github.wmdanor.KeePassWM"], "[GUI]\nInterface=modern\n", True),
]

for name, env_override, extra_args, ini_content, verify_lock_ipc in cases:
    root = tempfile.mkdtemp(prefix=f"kpxc_smoke_{name}_")
    try:
        for sub in ("home", "cfg", "run", "tmp"):
            path = os.path.join(root, sub)
            os.makedirs(path, exist_ok=True)
            if sub == "run":
                os.chmod(path, 0o700)

        cfg_file = os.path.join(root, "keepassxc.ini")
        local_cfg = os.path.join(root, "keepassxc-local.ini")
        with open(cfg_file, "w", encoding="utf-8") as fh:
            fh.write(ini_content)
        with open(local_cfg, "w", encoding="utf-8") as fh:
            fh.write("")

        env = os.environ.copy()
        env.pop("KEEPASSXC_GUI", None)
        env.pop("KEEPASSXC_APP_ID", None)
        if env_override is not None:
            env["KEEPASSXC_GUI"] = env_override
        if name == "invalid_app_id_sanitized":
            env["KEEPASSXC_APP_ID"] = "invalid/app;id"
        env["HOME"] = os.path.join(root, "home")
        env["XDG_CONFIG_HOME"] = os.path.join(root, "cfg")
        env["XDG_RUNTIME_DIR"] = os.path.join(root, "run")
        env["TMPDIR"] = os.path.join(root, "tmp")

        proc = subprocess.Popen(
            [bin_path, "--config", cfg_file, "--localconfig", local_cfg, *extra_args],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        time.sleep(2.0)
        early = proc.poll()
        if early is not None:
            out, err = proc.communicate(timeout=2)
            print(f"FAIL [{name}]: exited early with code {early}\nstdout:\n{out}\nstderr:\n{err}", file=sys.stderr)
            sys.exit(1)

        if verify_lock_ipc:
            lock_res = subprocess.run(
                [bin_path, "--config", cfg_file, "--localconfig", local_cfg, *extra_args, "--lock"],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=10,
            )
            combined = f"{lock_res.stdout}\n{lock_res.stderr}"
            if lock_res.returncode != 0 or "Databases have been locked." not in combined:
                proc.kill()
                proc.wait()
                print(
                    f"FAIL [{name}]: --lock IPC failed (rc={lock_res.returncode})\noutput:\n{combined}",
                    file=sys.stderr,
                )
                sys.exit(1)

        proc.terminate()
        try:
            rc = proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            print(f"FAIL [{name}]: timed out waiting for clean SIGTERM exit", file=sys.stderr)
            sys.exit(1)

        _, err = proc.communicate()
        if rc != 0:
            print(f"FAIL [{name}]: exited on SIGTERM with rc={rc}\nstderr:\n{err}", file=sys.stderr)
            sys.exit(1)
        print(f"PASS smoke [{name}]: alive >2.0s{', --lock IPC ok' if verify_lock_ipc else ''}, clean SIGTERM rc=0")
    finally:
        shutil.rmtree(root, ignore_errors=True)
PY
}

run_e2e() {
    local targets=(keepassxc keepassxc-cli testguimodernrealapp)
    if target_exists keepassxc-proxy; then
        targets+=(keepassxc-proxy)
    fi
    cmake --build "$BUILD_DIR" --target "${targets[@]}" -j"$(nproc)"
    run_xvfb "$BUILD_DIR/tests/gui/testguimodernrealapp"
}

case "$mode" in
quick)
    run_quick
    ;;
unit)
    run_unit
    ;;
gui)
    run_gui
    ;;
smoke)
    run_smoke
    ;;
e2e)
    run_e2e
    ;;
all)
    run_unit
    run_gui
    run_smoke
    run_e2e
    ;;
esac

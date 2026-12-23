#!/usr/bin/env bash
set -euo pipefail

APPDIR="${APPDIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
export PATH="${APPDIR}/usr/bin:${PATH}"

# Clear host Qt plugin overrides so bundled Qt6 plugins always match bundled libQt6*.
unset QT_PLUGIN_PATH QT_QPA_PLATFORM_PLUGIN_PATH QML2_IMPORT_PATH

if [[ -z "${SSL_CERT_FILE:-}" ]]; then
    for ca in \
        /etc/ssl/certs/ca-certificates.crt \
        /etc/pki/tls/certs/ca-bundle.crt \
        /etc/ssl/ca-bundle.pem \
        /etc/ssl/certs/ca-bundle.crt; do
        if [[ -f "$ca" ]]; then
            export SSL_CERT_FILE="$ca"
            break
        fi
    done
fi

base_argv0="$(basename "${ARGV0:-$0}")"
if [[ "${1:-}" == "cli" ]] || [[ "$base_argv0" == "keepassxc-cli" ]] || [[ "$base_argv0" == "keepassxc-cli.AppImage" ]]; then
    [[ "${1:-}" == "cli" ]] && shift
    exec "${APPDIR}/usr/bin/keepassxc-cli" "$@"
elif [[ "${1:-}" == "proxy" ]] || [[ "$base_argv0" == "keepassxc-proxy" ]] || [[ "$base_argv0" == "keepassxc-proxy.AppImage" ]]; then
    [[ "${1:-}" == "proxy" ]] && shift
    exec "${APPDIR}/usr/bin/keepassxc-proxy" "$@"
elif [[ -v CHROME_WRAPPER ]] || [[ -v MOZ_LAUNCHED_CHILD ]] || [[ "${1:-}" == chrome-extension://* ]] || [[ "${2:-}" == "keepassxc-browser@keepassxc.org" ]] || [[ "${2:-}" == "keepasswm@wmdanor.dev" ]] || [[ "${2:-}" == "keepassxc-modern@wmdanor.dev" ]]; then
    exec "${APPDIR}/usr/bin/keepassxc-proxy" "$@"
fi

export QT_QPA_PLATFORMTHEME="${KEEPASSXC_QT_PLATFORMTHEME:-xdgdesktopportal}"
export KEEPASSXC_APP_ID="${KEEPASSXC_APP_ID:-io.github.wmdanor.KeePassWM}"
export KEEPASSXC_APP_NAME="${KEEPASSXC_APP_NAME:-KeePassWM}"

cfg_dir="${XDG_CONFIG_HOME:-$HOME/.config}/keepasswm"
old_cfg_dir="${XDG_CONFIG_HOME:-$HOME/.config}/keepassxc-modern"
cfg_file="${cfg_dir}/keepassxc.ini"
local_cfg_file="${cfg_dir}/keepassxc-local.ini"

has_app_id=0
has_config=0
has_localconfig=0
for arg in "$@"; do
    case "$arg" in
    --app-id | --app-id=*) has_app_id=1 ;;
    --config | --config=*) has_config=1 ;;
    --localconfig | --localconfig=*) has_localconfig=1 ;;
    esac
done

# On the first start, take over the settings from before the app was renamed. The old folder stays as it was.
if [[ "$has_config" -eq 0 && ! -e "$cfg_dir" && -f "${old_cfg_dir}/keepassxc.ini" ]]; then
    tmp_cfg_dir="$(mktemp -d "${cfg_dir}.XXXXXX")"
    cp -a "${old_cfg_dir}/." "$tmp_cfg_dir"
    mv -T "$tmp_cfg_dir" "$cfg_dir"
fi

extra_args=()
if [[ "$has_app_id" -eq 0 ]]; then
    extra_args+=(--app-id "$KEEPASSXC_APP_ID")
fi
if [[ "$has_config" -eq 0 ]]; then
    mkdir -p "$cfg_dir"
    if [[ ! -f "$cfg_file" ]]; then
        printf '[GUI]\nInterface=modern\n' >"$cfg_file"
    fi
    extra_args+=(--config "$cfg_file")
fi
if [[ "$has_localconfig" -eq 0 ]]; then
    mkdir -p "$cfg_dir"
    extra_args+=(--localconfig "$local_cfg_file")
fi

# Never write to ~/.local/share/applications/ so watched AppImage folders own desktop registration.
if command -v systemd-run >/dev/null 2>&1 \
    && [[ -n "${XDG_RUNTIME_DIR:-}" && -d "${XDG_RUNTIME_DIR}/systemd" ]] \
    && [[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ]]; then
    unit_suffix="$(tr -d '-' </proc/sys/kernel/random/uuid 2>/dev/null || printf '%s' "$$")"
    exec systemd-run --user --scope --slice=app.slice \
        --unit="app-${KEEPASSXC_APP_ID}-${unit_suffix}.scope" \
        "${APPDIR}/usr/bin/keepassxc" "${extra_args[@]}" "$@"
fi

exec "${APPDIR}/usr/bin/keepassxc" "${extra_args[@]}" "$@"

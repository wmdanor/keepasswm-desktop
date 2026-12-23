#!/usr/bin/env bash
set -euo pipefail
umask 077

SET_SECRET=0
OUT_KEY_FILE=""
REPO="wmdanor/keepasswm-desktop"
BRANCH="modern-ui"
ENVIRONMENT="release"
SECRET="MODERN_RELEASE_ED25519_PRIVATE_KEY_B64"
PIN="KEEPASSXC_MODERN_UPDATE_PUBKEY"
PREVIEW_ARG=""

while [[ $# -gt 0 ]]; do
    case "$1" in
    --preview)
        ENVIRONMENT="preview"
        SECRET="MODERN_PREVIEW_ED25519_PRIVATE_KEY_B64"
        PIN="KEEPASSXC_MODERN_PREVIEW_PUBKEY"
        PREVIEW_ARG="--preview "
        shift
        ;;
    --set-secret)
        SET_SECRET=1
        shift
        ;;
    --out-key)
        OUT_KEY_FILE="$2"
        shift 2
        ;;
    --repo)
        REPO="$2"
        shift 2
        ;;
    -h | --help)
        cat <<'EOF'
Usage: ./scripts/dev/generate-release-signing-key.sh [--preview] [--set-secret] [--out-key <path>] [--repo owner/name]

Generates a new Ed25519 release-signing keypair using OpenSSL and prints the
64-char hex public key + SHA-256 fingerprint to pin in CMakeLists.txt
(KEEPASSXC_MODERN_UPDATE_PUBKEY, or KEEPASSXC_MODERN_PREVIEW_PUBKEY with
--preview).

Options:
  --preview         Make the key that signs pull request previews instead of the
                    release key. The two must be different keys.
  --set-secret      Upload the base64 raw 32-byte Ed25519 seed directly to
                    GitHub without printing the private key: to the secret
                    MODERN_RELEASE_ED25519_PRIVATE_KEY_B64 of the environment
                    "release", or with --preview to the secret
                    MODERN_PREVIEW_ED25519_PRIVATE_KEY_B64 of "preview".
                    Creates the environment if it does not exist, and refuses
                    to upload unless only the modern-ui branch can use it. A
                    repository secret would be readable by every branch.
  --out-key <path>  Save the base64 raw 32-byte seed to a chmod 0600 file
                    outside this repository for offline backup. Never replaces
                    an existing file.
  --repo <o/r>      Target GitHub repository (default: wmdanor/keepasswm-desktop).
EOF
        exit 0
        ;;
    *)
        echo "Unknown argument: $1" >&2
        exit 2
        ;;
    esac
done

# Check everything that can fail before making a key, so that no key is lost or half set up.
ABS_OUT=""
if [[ -n "$OUT_KEY_FILE" ]]; then
    ABS_OUT="$(realpath -m "$OUT_KEY_FILE")"
    # The script may also run on its own, outside a clone.
    REPO_ROOT="$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel 2>/dev/null || true)"
    if [[ -n "$REPO_ROOT" && "$ABS_OUT" == "$REPO_ROOT"/* ]]; then
        echo "ERROR: refusing to write private signing key inside repository ($ABS_OUT)." >&2
        exit 1
    fi
    if [[ -e "$ABS_OUT" ]]; then
        echo "ERROR: $ABS_OUT already exists and may be the only copy of a key. Move it away first." >&2
        exit 1
    fi
fi

if [[ "$SET_SECRET" -eq 1 ]]; then
    ENV_API="repos/$REPO/environments/$ENVIRONMENT"
    # A repeated run must not change the settings of an environment that exists.
    if ! gh api "$ENV_API" >/dev/null 2>&1; then
        echo "Creating the GitHub environment $ENVIRONMENT, limited to the branch $BRANCH."
        gh api -X PUT "$ENV_API" --input - >/dev/null \
            <<<'{"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}'
        gh api -X POST "$ENV_API/deployment-branch-policies" -f name="$BRANCH" -f type=branch >/dev/null
    fi
    ALLOWED=""
    if [[ "$(gh api "$ENV_API" --jq '.deployment_branch_policy.custom_branch_policies')" == "true" ]]; then
        ALLOWED="$(gh api "$ENV_API/deployment-branch-policies" --jq '[.branch_policies[] | "\(.type) \(.name)"] | join(", ")')"
    fi
    if [[ "$ALLOWED" != "branch $BRANCH" ]]; then
        echo "ERROR: the GitHub environment $ENVIRONMENT must allow only the branch $BRANCH, but allows: ${ALLOWED:-everything}." >&2
        echo "Change it at https://github.com/$REPO/settings/environments and run this again. No key was made." >&2
        exit 1
    fi
fi

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT
chmod 700 "$TMPDIR_WORK"

openssl genpkey -algorithm ED25519 -outform DER -out "$TMPDIR_WORK/priv.der" 2>/dev/null
openssl pkey -in "$TMPDIR_WORK/priv.der" -inform DER -pubout -outform DER -out "$TMPDIR_WORK/pub.der" 2>/dev/null

python3 - "$TMPDIR_WORK/priv.der" "$TMPDIR_WORK/pub.der" "$TMPDIR_WORK/seed.b64" <<'PY'
import base64
import hashlib
import sys

priv_der = open(sys.argv[1], "rb").read()
pub_der = open(sys.argv[2], "rb").read()
seed_b64_path = sys.argv[3]

pkcs8_prefix = bytes.fromhex("302e020100300506032b657004220420")
spki_prefix = bytes.fromhex("302a300506032b6570032100")

if len(priv_der) != 48 or not priv_der.startswith(pkcs8_prefix):
    raise SystemExit("Unexpected Ed25519 PKCS#8 DER layout from OpenSSL")
if len(pub_der) != 44 or not pub_der.startswith(spki_prefix):
    raise SystemExit("Unexpected Ed25519 SPKI DER layout from OpenSSL")

seed_raw = priv_der[16:]
pub_raw = pub_der[12:]

with open(seed_b64_path, "w", encoding="ascii") as fh:
    fh.write(base64.b64encode(seed_raw).decode("ascii") + "\n")

pub_hex = pub_raw.hex()
fp_hex = hashlib.sha256(pub_raw).hexdigest().upper()
fp_short = ":".join(fp_hex[i:i + 4] for i in range(0, 16, 4))

print(f"Ed25519 Public Key (64 hex): {pub_hex}")
print(f"Short Fingerprint (SHA-256): {fp_short}")
print(f"Full Fingerprint  (SHA-256): {fp_hex}")
PY

if [[ -n "$ABS_OUT" ]]; then
    mkdir -p "$(dirname "$ABS_OUT")"
    install -m 600 "$TMPDIR_WORK/seed.b64" "$ABS_OUT"
    echo "Saved private Ed25519 seed (mode 0600) to: $ABS_OUT"
fi

if [[ "$SET_SECRET" -eq 1 ]]; then
    gh secret set "$SECRET" --env "$ENVIRONMENT" --repo "$REPO" <"$TMPDIR_WORK/seed.b64"
    echo "Uploaded secret $SECRET to the $ENVIRONMENT environment of $REPO."
elif [[ -n "$ABS_OUT" ]]; then
    echo ""
    echo "To upload this key to GitHub Actions, limit the environment $ENVIRONMENT to the branch $BRANCH, then run:"
    echo "  gh secret set $SECRET --env $ENVIRONMENT --repo $REPO < \"$ABS_OUT\""
else
    echo ""
    echo "This key was not saved anywhere. To make one, save it and upload it to GitHub Actions, run:"
    echo "  ./scripts/dev/generate-release-signing-key.sh ${PREVIEW_ARG}--set-secret --out-key \"\$HOME/.config/keepasswm-signing/$ENVIRONMENT-ed25519.seed.b64\""
fi

echo ""
echo "Pin the 64-hex public key above in CMakeLists.txt ($PIN)"
echo "so every build verifies signatures against your pinned key."

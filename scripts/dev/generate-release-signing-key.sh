#!/usr/bin/env bash
set -euo pipefail
umask 077

SET_SECRET=0
OUT_KEY_FILE=""
REPO="wmdanor/keepasswm-desktop"

while [[ $# -gt 0 ]]; do
    case "$1" in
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
Usage: ./scripts/dev/generate-release-signing-key.sh [--set-secret] [--out-key <path>] [--repo owner/name]

Generates a new Ed25519 release-signing keypair using OpenSSL and prints the
64-char hex public key + SHA-256 fingerprint to pin in CMakeLists.txt
(KEEPASSXC_MODERN_UPDATE_PUBKEY).

Options:
  --set-secret      Upload the base64 raw 32-byte Ed25519 seed directly to the
                    secret MODERN_RELEASE_ED25519_PRIVATE_KEY_B64 of the GitHub
                    environment "release" without printing the private key.
                    Create that environment first and limit it to the modern-ui
                    branch. A repository secret would be readable by every branch.
  --out-key <path>  Save the base64 raw 32-byte seed to a chmod 0600 file
                    outside this repository for offline backup.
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

if [[ -n "$OUT_KEY_FILE" ]]; then
    REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
    ABS_OUT="$(realpath -m "$OUT_KEY_FILE")"
    if [[ "$ABS_OUT" == "$REPO_ROOT"* ]]; then
        echo "ERROR: refusing to write private signing key inside repository ($ABS_OUT)." >&2
        exit 1
    fi
    mkdir -p "$(dirname "$ABS_OUT")"
    install -m 600 "$TMPDIR_WORK/seed.b64" "$ABS_OUT"
    echo "Saved private Ed25519 seed (mode 0600) to: $ABS_OUT"
fi

if [[ "$SET_SECRET" -eq 1 ]]; then
    gh secret set MODERN_RELEASE_ED25519_PRIVATE_KEY_B64 --env release --repo "$REPO" <"$TMPDIR_WORK/seed.b64"
    echo "Uploaded secret MODERN_RELEASE_ED25519_PRIVATE_KEY_B64 to the release environment of $REPO."
else
    echo ""
    echo "To upload the private key to GitHub Actions WITHOUT printing it, re-run:"
    echo "  ./scripts/dev/generate-release-signing-key.sh --set-secret --out-key \"\$HOME/.config/keepassxc-modern-signing/release-ed25519.seed.b64\""
    echo "Or upload an existing saved seed file:"
    echo "  gh secret set MODERN_RELEASE_ED25519_PRIVATE_KEY_B64 --env release --repo $REPO < \"\$HOME/.config/keepassxc-modern-signing/release-ed25519.seed.b64\""
fi

echo ""
echo "Pin the 64-hex public key above in CMakeLists.txt (KEEPASSXC_MODERN_UPDATE_PUBKEY)"
echo "so every release build verifies signatures against your pinned key."

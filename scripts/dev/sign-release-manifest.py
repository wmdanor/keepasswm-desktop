#!/usr/bin/env python3
"""Sign and verify KeePassWM AppImage release manifests using Ed25519 (OpenSSL CLI)."""

import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile

MANIFEST_SCHEMA = "keepassxc-modern-release-v1"
# The repository's name after and before its rename; the app accepts both
REPO_SLUGS = ("wmdanor/keepasswm-desktop", "wmdanor/keepassxc")
# Each channel has its own key and tag format. Previews contain unreviewed code, so the release key must never sign one,
# and the preview key must never sign anything that looks like a stable release.
KEY_ENV_VARS = {
    "stable": "MODERN_RELEASE_ED25519_PRIVATE_KEY_B64",
    "preview": "MODERN_PREVIEW_ED25519_PRIVATE_KEY_B64",
}
TAG_PATTERNS = {
    "stable": r"[0-9]+\.[0-9]+\.[0-9]+-wm\.[0-9]+",
    "preview": r"pr-[1-9][0-9]*",
}
PKCS8_ED25519_PREFIX = bytes.fromhex("302e020100300506032b657004220420")
SPKI_ED25519_PREFIX = bytes.fromhex("302a300506032b6570032100")


def _load_priv_der_from_env(env_var: str) -> bytes:
    raw_env = os.environ.get(env_var, "").strip()
    if not raw_env:
        raise ValueError(f"Environment variable {env_var} is empty or unset.")
    raw = base64.b64decode(raw_env, validate=True)
    if len(raw) == 32:
        return PKCS8_ED25519_PREFIX + raw
    if len(raw) == 48 and raw.startswith(PKCS8_ED25519_PREFIX):
        return raw
    if b"BEGIN PRIVATE KEY" in raw:
        proc = subprocess.run(
            ["openssl", "pkey", "-inform", "PEM", "-outform", "DER"],
            input=raw,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0 or len(proc.stdout) != 48 or not proc.stdout.startswith(PKCS8_ED25519_PREFIX):
            raise ValueError("Failed to decode Ed25519 PKCS#8 PEM private key.")
        return proc.stdout
    raise ValueError("Unsupported Ed25519 private key format (expected base64 32-byte seed or PKCS#8 DER/PEM).")


def _derive_pub_raw(priv_der_path: str, pub_der_path: str) -> bytes:
    proc = subprocess.run(
        ["openssl", "pkey", "-in", priv_der_path, "-inform", "DER", "-pubout", "-outform", "DER", "-out", pub_der_path],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"openssl pubkey derivation failed: {proc.stderr.decode(errors='replace')}")
    pub_der = open(pub_der_path, "rb").read()
    if len(pub_der) != 44 or not pub_der.startswith(SPKI_ED25519_PREFIX):
        raise RuntimeError("Unexpected Ed25519 SPKI DER output from OpenSSL.")
    return pub_der[12:]


def _format_fingerprint(pub_raw: bytes) -> str:
    fp = hashlib.sha256(pub_raw).hexdigest().upper()
    return ":".join(fp[i:i + 4] for i in range(0, 16, 4))


def _sha256_file(path: str) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest().lower(), total


def _sign_and_verify(
    priv_der: bytes,
    appimage_path: str,
    channel: str,
    tag: str,
    version: str,
    build_number: int,
    commit_sha: str,
    arch: str,
    expected_pubkey: str = "",
) -> tuple[str, str, str]:
    if channel not in TAG_PATTERNS:
        raise ValueError(f"Refusing to sign channel: {channel}")
    if not re.fullmatch(TAG_PATTERNS[channel], tag):
        raise ValueError(f"Refusing to sign tag {tag} for channel {channel}")
    if not re.fullmatch(r"[0-9a-fA-F]{7,40}", commit_sha):
        raise ValueError(f"Invalid commit SHA: {commit_sha}")
    repo = os.environ.get("GITHUB_REPOSITORY") or REPO_SLUGS[-1]
    if repo not in REPO_SLUGS:
        raise ValueError(f"Refusing to sign for repository: {repo}")
    if build_number < 0:
        raise ValueError("build_number must be non-negative")

    asset_sha256, asset_size = _sha256_file(appimage_path)
    asset_name = os.path.basename(appimage_path)
    published_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    manifest = {
        "arch": arch,
        "asset_name": asset_name,
        "asset_sha256": asset_sha256,
        "asset_size": asset_size,
        "build_number": build_number,
        "channel": channel,
        "commit_sha": commit_sha.lower(),
        "published_at": published_at,
        "repo": repo,
        "schema": MANIFEST_SCHEMA,
        "tag": tag,
        "version": version,
    }
    manifest_bytes = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode("utf-8")

    manifest_path = appimage_path + ".manifest.json"
    sig_path = manifest_path + ".sig"

    with tempfile.TemporaryDirectory(prefix="kpxc_sign_") as tmpdir:
        os.chmod(tmpdir, 0o700)
        priv_path = os.path.join(tmpdir, "priv.der")
        pub_path = os.path.join(tmpdir, "pub.der")
        sig_bin = os.path.join(tmpdir, "sig.bin")
        with open(priv_path, "wb") as fh:
            fh.write(priv_der)
        os.chmod(priv_path, 0o600)

        pub_raw = _derive_pub_raw(priv_path, pub_path)
        pub_hex = pub_raw.hex().lower()
        exp = expected_pubkey.strip().lower()
        if exp:
            if not re.fullmatch(r"[0-9a-f]{64}", exp):
                raise ValueError("expected_pubkey must be 64 hex chars.")
            if pub_hex != exp:
                raise RuntimeError(
                    f"Derived public key {pub_hex} does not match pinned key {exp}. Refusing to sign."
                )

        with open(manifest_path, "wb") as fh:
            fh.write(manifest_bytes)

        sign_proc = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-inkey",
                priv_path,
                "-keyform",
                "DER",
                "-rawin",
                "-in",
                manifest_path,
                "-out",
                sig_bin,
            ],
            capture_output=True,
            check=False,
        )
        if sign_proc.returncode != 0:
            raise RuntimeError(f"openssl sign failed: {sign_proc.stderr.decode(errors='replace')}")

        sig_raw = open(sig_bin, "rb").read()
        if len(sig_raw) != 64:
            raise RuntimeError(f"Unexpected Ed25519 signature length: {len(sig_raw)}")

        verify_proc = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                pub_path,
                "-keyform",
                "DER",
                "-rawin",
                "-in",
                manifest_path,
                "-sigfile",
                sig_bin,
            ],
            capture_output=True,
            check=False,
        )
        if verify_proc.returncode != 0:
            raise RuntimeError("Self-verification of generated Ed25519 signature failed!")

        with open(sig_path, "w", encoding="ascii") as fh:
            fh.write(base64.b64encode(sig_raw).decode("ascii") + "\n")

    return manifest_path, sig_path, asset_sha256


def _run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="kpxc_sign_selftest_") as tmpdir:
        os.chmod(tmpdir, 0o700)
        priv_path = os.path.join(tmpdir, "priv.der")
        pub_path = os.path.join(tmpdir, "pub.der")
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "ED25519", "-outform", "DER", "-out", priv_path],
            check=True,
            capture_output=True,
        )
        priv_der = open(priv_path, "rb").read()
        pub_raw = _derive_pub_raw(priv_path, pub_path)
        pub_hex = pub_raw.hex().lower()

        app_path = os.path.join(tmpdir, "KeePassWM-2.8.0-wm.4-x86_64.AppImage")
        with open(app_path, "wb") as fh:
            fh.write(b"\x7fELF\x02\x01\x01\x00AI\x02" + b"\x00" * 64)

        manifest_path, sig_path, digest = _sign_and_verify(
            priv_der=priv_der,
            appimage_path=app_path,
            channel="stable",
            tag="2.8.0-wm.4",
            version="2.8.0-wm.4",
            build_number=4,
            commit_sha="0123456789abcdef0123456789abcdef01234567",
            arch="x86_64",
            expected_pubkey=pub_hex,
        )
        assert os.path.isfile(manifest_path) and os.path.isfile(sig_path)
        assert len(digest) == 64

        # Tampered manifest must fail verification
        sig_bin = os.path.join(tmpdir, "sig.bin")
        with open(sig_bin, "wb") as fh:
            fh.write(base64.b64decode(open(sig_path, "rb").read().strip()))
        tampered = os.path.join(tmpdir, "tampered.json")
        data = open(manifest_path, "rb").read().replace(b'"build_number": 4', b'"build_number": 5')
        with open(tampered, "wb") as fh:
            fh.write(data)
        bad_verify = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                pub_path,
                "-keyform",
                "DER",
                "-rawin",
                "-in",
                tampered,
                "-sigfile",
                sig_bin,
            ],
            capture_output=True,
            check=False,
        )
        assert bad_verify.returncode != 0, "Tampered manifest unexpectedly verified!"

        # Wrong expected_pubkey must fail closed
        failed_mismatch = False
        try:
            _sign_and_verify(
                priv_der=priv_der,
                appimage_path=app_path,
                channel="stable",
                tag="2.8.0-wm.4",
                version="2.8.0-wm.4",
                build_number=4,
                commit_sha="0123456789abcdef0123456789abcdef01234567",
                arch="x86_64",
                expected_pubkey="0" * 64,
            )
        except RuntimeError:
            failed_mismatch = True
        assert failed_mismatch, "Mismatched expected_pubkey did not fail closed!"

        # A preview is signed under its own tag format, and neither channel accepts the other's tags
        _sign_and_verify(
            priv_der=priv_der,
            appimage_path=app_path,
            channel="preview",
            tag="pr-12",
            version="2.8.0-wm.0-pr.12.34",
            build_number=34,
            commit_sha="0123456789abcdef0123456789abcdef01234567",
            arch="x86_64",
            expected_pubkey=pub_hex,
        )
        with open(app_path + ".manifest.json", encoding="utf-8") as fh:
            assert json.load(fh)["channel"] == "preview"
        for channel, tag in (("preview", "2.8.0-wm.4"), ("stable", "pr-12"), ("local", "pr-12")):
            refused = False
            try:
                _sign_and_verify(
                    priv_der=priv_der,
                    appimage_path=app_path,
                    channel=channel,
                    tag=tag,
                    version=tag,
                    build_number=4,
                    commit_sha="0123456789abcdef0123456789abcdef01234567",
                    arch="x86_64",
                    expected_pubkey=pub_hex,
                )
            except ValueError:
                refused = True
            assert refused, f"Signed tag {tag} for channel {channel}!"

        # Raw 32-byte seed env loader check
        os.environ["_KPXC_TEST_SEED_B64"] = base64.b64encode(priv_der[16:]).decode("ascii")
        try:
            loaded = _load_priv_der_from_env("_KPXC_TEST_SEED_B64")
            assert loaded == priv_der
        finally:
            os.environ.pop("_KPXC_TEST_SEED_B64", None)

    print("OK [sign-release-manifest self-test]: Ed25519 sign, verify, tamper reject, and pin check passed.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Sign KeePassWM AppImage release manifest with Ed25519.")
    parser.add_argument("--self-test", action="store_true", help="Run offline Ed25519 sign/verify self-test.")
    parser.add_argument("--print-pubkey-only", action="store_true", help="Print derived 64-hex public key and exit.")
    parser.add_argument("--appimage", help="Path to AppImage file.")
    parser.add_argument("--channel", choices=tuple(KEY_ENV_VARS), help="Selects the signing key.")
    parser.add_argument("--tag")
    parser.add_argument("--version")
    parser.add_argument("--build-number", type=int)
    parser.add_argument("--commit-sha")
    parser.add_argument("--arch", default="x86_64")
    parser.add_argument("--expected-pubkey", default="")
    args = parser.parse_args()

    if args.self_test:
        return _run_self_test()

    if args.channel is None:
        parser.error("Missing required argument: --channel")
    priv_der = _load_priv_der_from_env(KEY_ENV_VARS[args.channel])
    if args.print_pubkey_only:
        with tempfile.TemporaryDirectory(prefix="kpxc_pub_") as tmpdir:
            os.chmod(tmpdir, 0o700)
            priv_path = os.path.join(tmpdir, "priv.der")
            pub_path = os.path.join(tmpdir, "pub.der")
            with open(priv_path, "wb") as fh:
                fh.write(priv_der)
            os.chmod(priv_path, 0o600)
            pub_raw = _derive_pub_raw(priv_path, pub_path)
            print(pub_raw.hex().lower())
            print(f"Fingerprint: {_format_fingerprint(pub_raw)}", file=sys.stderr)
        return 0

    required = ("appimage", "channel", "tag", "version", "build_number", "commit_sha")
    missing = [name for name in required if getattr(args, name) is None]
    if missing:
        parser.error("Missing required arguments: " + ", ".join(f"--{m.replace('_', '-')}" for m in missing))

    manifest_path, sig_path, digest = _sign_and_verify(
        priv_der=priv_der,
        appimage_path=args.appimage,
        channel=args.channel,
        tag=args.tag,
        version=args.version,
        build_number=args.build_number,
        commit_sha=args.commit_sha,
        arch=args.arch,
        expected_pubkey=args.expected_pubkey,
    )
    print(f"Signed manifest: {manifest_path}")
    print(f"Signature file : {sig_path}")
    print(f"AppImage SHA256: {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

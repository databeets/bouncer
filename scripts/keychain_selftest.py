#!/usr/bin/env python3
"""Manual macOS Keychain self-test against the real `/usr/bin/security` binary (F6 / T14).

SAFETY:
- Creates an isolated throwaway keychain inside a `tempfile.TemporaryDirectory()`.
- Uses test service name `databeets.bouncer.selftest`.
- NEVER touches `login.keychain-db` or `databeets.bouncer`.
- Unconditionally deletes the throwaway keychain in `finally`.

Usage (run manually by the owner):
    uv run python scripts/keychain_selftest.py
"""

from __future__ import annotations

import base64
import contextlib
import re
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

# Allow running directly via `python3 scripts/keychain_selftest.py` without editable install.
_SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from bouncer.oauth import (  # noqa: E402
    MAX_KEYCHAIN_CHUNKS,
    MacOSKeychainStore,
    OAuthStoreError,
    OAuthTokenRecord,
)

SECURITY_BIN = "/usr/bin/security"
TEST_SERVICE = "databeets.bouncer.selftest"
_DUMP_ATTR_RE = re.compile(r'^\s*"(acct|svce)"<blob>="([^"]*)"\s*$')
_DUMP_CLASS_RE = re.compile(r'^\s*class:\s*"([^"]*)"\s*$')


def _run_security(argv: list[str], *, stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        input=stdin_text,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


def _list_service_accounts(keychain_path: Path, service: str) -> list[str]:
    proc = _run_security([SECURITY_BIN, "dump-keychain", str(keychain_path)])
    if proc.returncode != 0:
        raise RuntimeError(f"dump-keychain failed (exit {proc.returncode}): {proc.stderr.strip()}")
    accounts: list[str] = []
    cur_class: str | None = None
    cur_svce: str | None = None
    cur_acct: str | None = None

    def _flush() -> None:
        if cur_class == "genp" and cur_svce == service and cur_acct is not None:
            accounts.append(cur_acct)

    for line in proc.stdout.splitlines():
        if line.startswith("keychain:"):
            _flush()
            cur_class = None
            cur_svce = None
            cur_acct = None
            continue
        cm = _DUMP_CLASS_RE.match(line)
        if cm is not None:
            cur_class = cm.group(1)
            continue
        am = _DUMP_ATTR_RE.match(line)
        if am is not None:
            if am.group(1) == "svce":
                cur_svce = am.group(2)
            elif am.group(1) == "acct":
                cur_acct = am.group(2)
    _flush()
    return sorted(accounts)


def _find_raw(keychain_path: Path, service: str, account: str) -> str:
    proc = _run_security(
        [SECURITY_BIN, "find-generic-password", "-s", service, "-a", account, "-w", str(keychain_path)]
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"find-generic-password failed for {account!r} (exit {proc.returncode}): {proc.stderr.strip()}"
        )
    return proc.stdout.strip()


def _write_raw(keychain_path: Path, service: str, account: str, value: str) -> None:
    line = f"add-generic-password -U -a {account} -s {service} -w {value} {keychain_path}\n"
    proc = _run_security([SECURITY_BIN, "-i"], stdin_text=line)
    if proc.returncode != 0:
        raise RuntimeError(
            f"security -i write failed for {account!r} (exit {proc.returncode}): {proc.stderr.strip()}"
        )


def _make_record(access_token: str, *, tag: str = "rt") -> OAuthTokenRecord:
    now = round(time.time(), 3)
    return OAuthTokenRecord(
        mcp_url="https://mcp.example.com/mcp",
        access_token=access_token,
        refresh_token=f"{tag}_{secrets.token_urlsafe(24)}",
        client_id="bouncer-selftest-client",
        client_secret=f"cs_{secrets.token_urlsafe(24)}",
        token_endpoint="https://auth.example.com/oauth/token",
        token_endpoint_auth_method="client_secret_post",
        revocation_endpoint="https://auth.example.com/oauth/revoke",
        issuer="https://auth.example.com",
        resource="https://mcp.example.com/mcp",
        expires_at=now + 3600.0,
        obtained_at=now,
        updated_at=now,
        generation=1,
    )


def main() -> int:
    if sys.platform != "darwin":
        print("Skipping: macOS Keychain self-test requires macOS (darwin).", file=sys.stderr)
        return 1
    if not Path(SECURITY_BIN).is_file():
        print(f"Missing {SECURITY_BIN}.", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="bouncer-kc-selftest-") as tmpdir:
        tmp_kc = Path(tmpdir) / "selftest.keychain-db"
        kc_password = secrets.token_hex(24)

        try:
            # Create and unlock throwaway keychain via stdin (`security -i`) so password never hits argv.
            setup_script = (
                f"create-keychain -p {kc_password} {tmp_kc}\n"
                f"set-keychain-settings -t 300 {tmp_kc}\n"
                f"unlock-keychain -p {kc_password} {tmp_kc}\n"
            )
            setup_proc = _run_security([SECURITY_BIN, "-i"], stdin_text=setup_script)
            if setup_proc.returncode != 0:
                raise RuntimeError(
                    f"failed to create/unlock throwaway keychain (exit {setup_proc.returncode}): "
                    f"{setup_proc.stderr.strip()}"
                )

            store = MacOSKeychainStore(
                service=TEST_SERVICE,
                security_bin=SECURITY_BIN,
                keychain=tmp_kc,
            )

            # 1. Normal small save / load round trip.
            small_rec = _make_record("tok_small_selftest_value_123456")
            store.save("selftest", small_rec)
            loaded_small = store.load("selftest")
            assert loaded_small == small_rec, "small record round-trip mismatch"
            print("[PASS] 1. Normal small save/load round-trip")

            # 2. 8 KB -> 10 KB chunked v2 growth + old chunk cleanup.
            rec_8k = _make_record("A" * 8192)
            store.save("selftest", rec_8k)
            manifest_8k = _find_raw(tmp_kc, TEST_SERVICE, "selftest")
            assert manifest_8k.startswith("chunked:v2:"), f"expected v2 manifest, got {manifest_8k!r}"
            ver_8k = manifest_8k.split(":")[2]
            assert store.load("selftest") == rec_8k, "8 KB chunked record round-trip mismatch"

            rec_10k = _make_record("B" * 10240)
            store.save("selftest", rec_10k)
            manifest_10k = _find_raw(tmp_kc, TEST_SERVICE, "selftest")
            assert manifest_10k.startswith("chunked:v2:"), f"expected v2 manifest, got {manifest_10k!r}"
            ver_10k = manifest_10k.split(":")[2]
            assert ver_10k != ver_8k, "expected new version tag on chunked growth"
            assert store.load("selftest") == rec_10k, "10 KB chunked record round-trip mismatch"
            accts_after_10k = _list_service_accounts(tmp_kc, TEST_SERVICE)
            assert not any(f"#v{ver_8k}#" in a for a in accts_after_10k), (
                f"stale 8 KB chunks left behind: {accts_after_10k}"
            )
            print("[PASS] 2. 8 KB -> 10 KB chunked v2 growth & old chunk cleanup")

            # 3. Dash-containing / dash-leading raw secret & record (b64: protects `-w`).
            dash_raw = "-dash-leading-secret-" + ("~" * 4096)
            store.save_raw_secret("dash_secret", dash_raw)
            assert store.load_raw_secret("dash_secret") == dash_raw, "dash raw secret mismatch"
            assert store.delete_raw_secret("dash_secret") is True

            # Verify a chunked record containing heavy urlsafe-b64 '-' chars ('~' at 2 mod 3 -> '-').
            dash_rec = _make_record("~~~" * 2048)
            store.save("selftest", dash_rec)
            assert store.load("selftest") == dash_rec, "dash-heavy chunked record mismatch"
            print("[PASS] 3. Dash-leading & '-' base64 chunk safety")

            # 4. Effective SHA-256 tamper check (valid base64 & valid JSON, only SHA-256 catches it!).
            tamper_rec = _make_record("T" * 10240)
            store.save("selftest", tamper_rec)
            tamper_manifest = _find_raw(tmp_kc, TEST_SERVICE, "selftest")
            _, _, t_ver, t_count_str, _ = tamper_manifest.split(":")
            t_count = int(t_count_str)
            orig_chunks = [
                _find_raw(tmp_kc, TEST_SERVICE, f"selftest#v{t_ver}#c{i}") for i in range(t_count)
            ]
            combined_b64 = "".join(c[4:] if c.startswith("b64:") else c for c in orig_chunks)
            padded = combined_b64 + ("=" * (-len(combined_b64) % 4))
            decoded_json = base64.urlsafe_b64decode(padded.encode("ascii"))
            # Flip a single 'T' to 'X' inside the access_token string so base64 and JSON remain 100% valid.
            mutated_json = decoded_json.replace(b"TTTTTT", b"XTTTTT", 1)
            assert mutated_json != decoded_json
            mutated_b64 = base64.urlsafe_b64encode(mutated_json).decode("ascii")
            mutated_c0 = mutated_b64[:2048]
            c0_acct = f"selftest#v{t_ver}#c0"
            _write_raw(tmp_kc, TEST_SERVICE, c0_acct, f"b64:{mutated_c0}")
            try:
                store.load("selftest")
                raise AssertionError("expected OAuthStoreError on SHA-256 tamper")
            except OAuthStoreError as exc:
                assert "SHA-256 mismatch" in str(exc), f"expected SHA-256 mismatch error, got: {exc}"
            # Restore original chunk 0 and confirm clean reload.
            _write_raw(tmp_kc, TEST_SERVICE, c0_acct, orig_chunks[0])
            assert store.load("selftest") == tamper_rec, "restored record mismatch"
            print("[PASS] 4. Effective SHA-256 tamper detection (valid base64/JSON rejected on digest)")

            # 5. Shrink from chunked record back to single item -> zero leftover chunks.
            shrunk_rec = _make_record("tok_shrunk_small_789")
            store.save("selftest", shrunk_rec)
            assert store.load("selftest") == shrunk_rec, "shrunk record mismatch"
            accts_after_shrink = _list_service_accounts(tmp_kc, TEST_SERVICE)
            chunk_leftovers = [a for a in accts_after_shrink if "#" in a]
            assert not chunk_leftovers, f"chunk leftovers after shrink: {chunk_leftovers}"
            print("[PASS] 5. Shrink to single item leaves zero chunk items")

            # 6. MAX_KEYCHAIN_CHUNKS guard rejects oversized record BEFORE touching keychain.
            oversized_rec = _make_record("Z" * (MAX_KEYCHAIN_CHUNKS * 2048 + 4096))
            try:
                store.save("selftest", oversized_rec)
                raise AssertionError("expected OAuthStoreError on MAX_KEYCHAIN_CHUNKS overflow")
            except OAuthStoreError as exc:
                assert "exceeding limit" in str(exc), f"unexpected overflow error: {exc}"
            assert store.load("selftest") == shrunk_rec, "oversized save modified existing record"
            print("[PASS] 6. MAX_KEYCHAIN_CHUNKS guard rejects before writing")

            # 7. Delete removes manifest and all chunks cleanly.
            store.save("selftest", rec_8k)
            assert store.delete("selftest") is True
            assert store.load("selftest") is None
            assert store.delete("selftest") is False
            remaining_accts = _list_service_accounts(tmp_kc, TEST_SERVICE)
            assert not remaining_accts, f"items remained after delete: {remaining_accts}"
            print("[PASS] 7. Delete removes manifest and all chunks cleanly")

            print("ALL MACOS KEYCHAIN SELF-TESTS PASSED.")
            return 0
        finally:
            if tmp_kc.exists():
                with contextlib.suppress(Exception):
                    _run_security([SECURITY_BIN, "delete-keychain", str(tmp_kc)])


if __name__ == "__main__":
    raise SystemExit(main())

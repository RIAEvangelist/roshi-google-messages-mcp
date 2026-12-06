"""Unit tests for OS-native secret encryption (`crypto.py`) and encrypted cookie storage."""

from __future__ import annotations

import base64
import json
import secrets
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from gmessages_mcp import crypto
from gmessages_mcp.auth import AccountProfile, AccountStore


class TestCrossOSCrypto(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_encrypt_decrypt_round_trip_and_no_plaintext_leak(self) -> None:
        secret_payload = {
            "cookies": [
                {"name": "SAPISID", "value": "TOP_SECRET_SAPISID_999", "domain": ".google.com", "path": "/"},
                {"name": "OSID", "value": "TOP_SECRET_OSID_888", "domain": "messages.google.com", "path": "/web"},
            ]
        }
        enc_file = self.state_dir / "cookies.enc"
        scheme = crypto.write_encrypted_file(enc_file, secret_payload, state_dir=self.state_dir)
        if sys.platform == "win32":
            self.assertEqual(scheme, "win32-dpapi-v1")
        raw_disk = enc_file.read_text(encoding="utf-8")
        self.assertNotIn("TOP_SECRET_SAPISID_999", raw_disk)
        self.assertNotIn("TOP_SECRET_OSID_888", raw_disk)

        restored = crypto.read_encrypted_file(enc_file, state_dir=self.state_dir)
        self.assertEqual(restored, secret_payload)

    def test_portable_hmac_ctr_and_tamper_detection(self) -> None:
        key = secrets.token_bytes(32)
        env = crypto._hmac_stream_encrypt(b'{"secret":"temple-lantern"}', key, scheme="hmac-ctr-sha256-v1")
        self.assertEqual(crypto._hmac_stream_decrypt(env, key), b'{"secret":"temple-lantern"}')

        # Flip a byte in ciphertext -> MAC verification MUST reject it
        tampered = dict(env)
        ct_bytes = bytearray(base64.b64decode(tampered["ct"]))
        ct_bytes[0] ^= 0xFF
        tampered["ct"] = base64.b64encode(bytes(ct_bytes)).decode("ascii")
        with self.assertRaises(crypto.SecretCryptoError):
            crypto._hmac_stream_decrypt(tampered, key)

    def test_darwin_keychain_and_linux_secretservice_dispatch(self) -> None:
        fake_key = secrets.token_bytes(32)
        payload = {"cookies": [{"name": "SID", "value": "MAC_LINUX_SECRET", "domain": ".google.com", "path": "/"}]}

        with (
            mock.patch.object(crypto.sys, "platform", "darwin"),
            mock.patch.object(crypto, "_darwin_keychain_get_or_create_key", return_value=fake_key),
            mock.patch.object(crypto, "_darwin_keychain_get_key", return_value=fake_key),
        ):
            env = crypto.encrypt_json_secret(payload, state_dir=self.state_dir)
            self.assertEqual(env["scheme"], "darwin-keychain-hmac-v1")
            self.assertEqual(crypto.decrypt_json_secret(env, state_dir=self.state_dir), payload)

        with (
            mock.patch.object(crypto.sys, "platform", "linux"),
            mock.patch.object(crypto, "_linux_secret_service_get_or_create_key", return_value=fake_key),
            mock.patch.object(crypto, "_linux_secret_service_get_key", return_value=fake_key),
        ):
            env = crypto.encrypt_json_secret(payload, state_dir=self.state_dir)
            self.assertEqual(env["scheme"], "linux-secretservice-hmac-v1")
            self.assertEqual(crypto.decrypt_json_secret(env, state_dir=self.state_dir), payload)

        # Fallback when Linux keyring is unavailable (headless server / CI)
        with (
            mock.patch.object(crypto.sys, "platform", "linux"),
            mock.patch.object(crypto, "_linux_secret_service_get_or_create_key", return_value=None),
        ):
            env = crypto.encrypt_json_secret(payload, state_dir=self.state_dir)
            self.assertEqual(env["scheme"], "hmac-ctr-sha256-v1")
            self.assertTrue((self.state_dir / ".vault_key").exists())
            self.assertEqual(crypto.decrypt_json_secret(env, state_dir=self.state_dir), payload)

    def test_account_store_encrypted_cookies_and_legacy_json_migration(self) -> None:
        store = AccountStore(self.state_dir)
        prof = store.upsert_account(AccountProfile(alias="personal", mode="web"), make_default=True)
        self.assertTrue(prof.cookies_file.endswith("cookies.enc"))

        cookies = [
            {"name": "SAPISID", "value": "S1", "domain": ".google.com", "path": "/"},
            {"name": "OSID", "value": "O1", "domain": "messages.google.com", "path": "/web"},
        ]
        saved_path = store.save_cookies(prof, cookies)
        self.assertEqual(saved_path.name, "cookies.enc")
        self.assertTrue(saved_path.exists())
        self.assertNotIn("S1", saved_path.read_text(encoding="utf-8"))
        self.assertEqual(store.load_cookies(prof), cookies)
        safe = prof.safe_dict()
        self.assertTrue(safe["has_cookies"])
        self.assertTrue(safe["cookies_encrypted"])
        self.assertNotIn("cookies_file", safe)

        # Legacy plaintext cookies.json auto-migrates to encrypted cookies.enc and deletes plaintext
        legacy_dir = self.state_dir / "accounts" / "legacy_phone"
        legacy_dir.mkdir(parents=True, exist_ok=True)
        legacy_json = legacy_dir / "cookies.json"
        legacy_json.write_text(json.dumps(cookies), encoding="utf-8")
        legacy_prof = store.upsert_account(
            AccountProfile(alias="legacy_phone", mode="web", cookies_file=str(legacy_json))
        )
        loaded = store.load_cookies(legacy_prof)
        self.assertEqual(loaded, cookies)
        self.assertFalse(legacy_json.exists())
        self.assertTrue((legacy_dir / "cookies.enc").exists())
        self.assertTrue(store.get_account("legacy_phone").cookies_file.endswith("cookies.enc"))


if __name__ == "__main__":
    unittest.main()

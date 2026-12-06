"""OS-native local secret encryption for Roshi's Google Messages MCP session artifacts.

Uses native OS secret protection on every major platform with zero third-party dependencies:
- Windows (`win32-dpapi-v1`): Native Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`
  via stdlib `ctypes`), cryptographically bound to the current Windows OS user profile.
- macOS (`darwin-keychain-hmac-v1`): Native macOS Login Keychain (`security` CLI) storing a
  256-bit master key for PBKDF2-HMAC-SHA256 + HMAC-SHA256 authenticated encryption.
- Linux (`linux-secretservice-hmac-v1`): Native Secret Service (GNOME Keyring / KWallet via
  `secret-tool` when available and unlocked) storing a 256-bit master key for authenticated encryption.
- Portable fallback (`hmac-ctr-sha256-v1`): Headless/CI/SSH environments without an unlocked
  OS keyring fall back to PBKDF2-HMAC-SHA256 + HMAC-SHA256 authenticated encryption backed by
  an owner-only (`0600`) keyfile in `~/.roshi-google-messages-mcp/.vault_key`.

SECURITY CONTRACT:
- Never log, print, or include decrypted secrets in exception messages or return dicts.
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import os
import secrets
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from .policy import DEFAULT_STATE_DIR

_SERVICE_NAME = "roshi-google-messages-mcp"
_KEYCHAIN_ACCOUNT = "vault-master-key"
_DPAPI_ENTROPY = b"roshi-google-messages-mcp-v1"
_MAC_DOMAIN = b"rgm-v1"


class SecretCryptoError(RuntimeError):
    """Raised when encrypting or decrypting local vault secrets fails."""


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass


def _tighten_file_permissions(path: Path) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


# ----------------------------------------------------------------------
# 1. Windows DPAPI (`win32-dpapi-v1`) via stdlib ctypes
# ----------------------------------------------------------------------

if sys.platform == "win32":

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", ctypes.c_uint32),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    _crypt32 = ctypes.windll.crypt32
    _kernel32 = ctypes.windll.kernel32
    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_wchar_p,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptProtectData.restype = ctypes.c_bool
    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.POINTER(ctypes.c_wchar_p),
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptUnprotectData.restype = ctypes.c_bool
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p


def _dpapi_protect(plaintext: bytes, entropy: bytes = _DPAPI_ENTROPY) -> bytes:
    if sys.platform != "win32":
        raise SecretCryptoError("Windows DPAPI is only available on Windows.")
    in_buf = ctypes.create_string_buffer(plaintext, len(plaintext))
    ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
    in_blob = _DATA_BLOB(len(plaintext), in_buf)
    ent_blob = _DATA_BLOB(len(entropy), ent_buf)
    out_blob = _DATA_BLOB()
    ok = _crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        _SERVICE_NAME,
        ctypes.byref(ent_blob),
        None,
        None,
        0x01,  # CRYPTPROTECT_UI_FORBIDDEN
        ctypes.byref(out_blob),
    )
    if not ok:
        raise SecretCryptoError("Windows DPAPI CryptProtectData failed.")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(ciphertext: bytes, entropy: bytes = _DPAPI_ENTROPY) -> bytes:
    if sys.platform != "win32":
        raise SecretCryptoError("Windows DPAPI is only available on Windows.")
    in_buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
    ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
    in_blob = _DATA_BLOB(len(ciphertext), in_buf)
    ent_blob = _DATA_BLOB(len(entropy), ent_buf)
    out_blob = _DATA_BLOB()
    ok = _crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(ent_blob),
        None,
        None,
        0x01,  # CRYPTPROTECT_UI_FORBIDDEN
        ctypes.byref(out_blob),
    )
    if not ok:
        raise SecretCryptoError("Windows DPAPI CryptUnprotectData failed.")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _kernel32.LocalFree(out_blob.pbData)


# ----------------------------------------------------------------------
# 2. macOS Keychain & Linux Secret Service Master Key Providers
# ----------------------------------------------------------------------


def _darwin_keychain_get_key() -> bytes | None:
    if sys.platform != "darwin" or not shutil.which("security"):
        return None
    try:
        proc = subprocess.run(
            ["security", "find-generic-password", "-s", _SERVICE_NAME, "-a", _KEYCHAIN_ACCOUNT, "-w"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            key = base64.urlsafe_b64decode(proc.stdout.strip().encode("ascii"))
            if len(key) == 32:
                return key
    except Exception:
        return None
    return None


def _darwin_keychain_get_or_create_key() -> bytes | None:
    existing = _darwin_keychain_get_key()
    if existing is not None:
        return existing
    if sys.platform != "darwin" or not shutil.which("security"):
        return None
    key = secrets.token_bytes(32)
    b64 = base64.urlsafe_b64encode(key).decode("ascii")
    try:
        proc = subprocess.run(
            [
                "security",
                "add-generic-password",
                "-U",
                "-s",
                _SERVICE_NAME,
                "-a",
                _KEYCHAIN_ACCOUNT,
                "-w",
                b64,
            ],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode == 0:
            return key
    except Exception:
        return None
    return None


def _linux_secret_service_get_key() -> bytes | None:
    if not sys.platform.startswith("linux") or not shutil.which("secret-tool"):
        return None
    try:
        proc = subprocess.run(
            ["secret-tool", "lookup", "service", _SERVICE_NAME, "account", _KEYCHAIN_ACCOUNT],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            key = base64.urlsafe_b64decode(proc.stdout.strip().encode("ascii"))
            if len(key) == 32:
                return key
    except Exception:
        return None
    return None


def _linux_secret_service_get_or_create_key() -> bytes | None:
    existing = _linux_secret_service_get_key()
    if existing is not None:
        return existing
    if not sys.platform.startswith("linux") or not shutil.which("secret-tool"):
        return None
    key = secrets.token_bytes(32)
    b64 = base64.urlsafe_b64encode(key).decode("ascii")
    try:
        proc = subprocess.run(
            [
                "secret-tool",
                "store",
                "--label",
                "Roshi Google Messages MCP Vault Key",
                "service",
                _SERVICE_NAME,
                "account",
                _KEYCHAIN_ACCOUNT,
            ],
            input=b64,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode == 0:
            return key
    except Exception:
        return None
    return None


# ----------------------------------------------------------------------
# 3. Portable Authenticated Stream Cipher + Keyfile Fallback
# ----------------------------------------------------------------------


def _load_or_create_keyfile(state_dir: Path) -> bytes:
    _ensure_private_dir(state_dir)
    key_path = state_dir / ".vault_key"
    if key_path.exists():
        raw = key_path.read_text(encoding="utf-8").strip()
        try:
            key = base64.urlsafe_b64decode(raw.encode("ascii"))
            if len(key) == 32:
                return key
        except Exception as exc:
            raise SecretCryptoError("Corrupt local vault key file.") from exc
    key = secrets.token_bytes(32)
    tmp = key_path.with_suffix(".tmp")
    tmp.write_text(base64.urlsafe_b64encode(key).decode("ascii") + "\n", encoding="utf-8")
    _tighten_file_permissions(tmp)
    os.replace(tmp, key_path)
    _tighten_file_permissions(key_path)
    return key


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(
            enc_key,
            nonce + counter.to_bytes(8, "big"),
            hashlib.sha256,
        ).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def _hmac_stream_encrypt(plaintext: bytes, master_key: bytes, *, scheme: str) -> dict[str, str]:
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac("sha256", master_key, salt, 120_000, dklen=64)
    enc_key, mac_key = derived[:32], derived[32:]
    stream = _keystream(enc_key, nonce, len(plaintext))
    ct = bytes(a ^ b for a, b in zip(plaintext, stream))
    tag = hmac.new(mac_key, _MAC_DOMAIN + scheme.encode("ascii") + salt + nonce + ct, hashlib.sha256).digest()
    return {
        "scheme": scheme,
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ct": base64.b64encode(ct).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
    }


def _hmac_stream_decrypt(envelope: dict[str, str], master_key: bytes) -> bytes:
    scheme = str(envelope.get("scheme") or "")
    salt = base64.b64decode(envelope["salt"])
    nonce = base64.b64decode(envelope["nonce"])
    ct = base64.b64decode(envelope["ct"])
    tag = base64.b64decode(envelope["tag"])
    derived = hashlib.pbkdf2_hmac("sha256", master_key, salt, 120_000, dklen=64)
    enc_key, mac_key = derived[:32], derived[32:]
    expected = hmac.new(
        mac_key, _MAC_DOMAIN + scheme.encode("ascii") + salt + nonce + ct, hashlib.sha256
    ).digest()
    if not hmac.compare_digest(tag, expected):
        raise SecretCryptoError("Secret vault integrity check failed (invalid MAC).")
    stream = _keystream(enc_key, nonce, len(ct))
    return bytes(a ^ b for a, b in zip(ct, stream))


# ----------------------------------------------------------------------
# 4. Unified Public API
# ----------------------------------------------------------------------


def encrypt_json_secret(payload: dict[str, Any], state_dir: Path = DEFAULT_STATE_DIR) -> dict[str, Any]:
    """Encrypt a JSON-serializable secret dict using OS-native protection (DPAPI / Keychain / Secret Service)."""
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")

    if sys.platform == "win32":
        try:
            blob = _dpapi_protect(raw)
            return {
                "scheme": "win32-dpapi-v1",
                "blob": base64.b64encode(blob).decode("ascii"),
            }
        except SecretCryptoError:
            pass

    if sys.platform == "darwin":
        key = _darwin_keychain_get_or_create_key()
        if key is not None:
            return _hmac_stream_encrypt(raw, key, scheme="darwin-keychain-hmac-v1")

    if sys.platform.startswith("linux"):
        key = _linux_secret_service_get_or_create_key()
        if key is not None:
            return _hmac_stream_encrypt(raw, key, scheme="linux-secretservice-hmac-v1")

    master_key = _load_or_create_keyfile(state_dir)
    return _hmac_stream_encrypt(raw, master_key, scheme="hmac-ctr-sha256-v1")


def decrypt_json_secret(envelope: dict[str, Any], state_dir: Path = DEFAULT_STATE_DIR) -> dict[str, Any]:
    """Decrypt a secret envelope created by `encrypt_json_secret`."""
    scheme = str(envelope.get("scheme") or "")
    if scheme == "win32-dpapi-v1":
        raw = _dpapi_unprotect(base64.b64decode(envelope["blob"]))
    elif scheme == "darwin-keychain-hmac-v1":
        key = _darwin_keychain_get_key()
        if key is None:
            raise SecretCryptoError("macOS Keychain master key not found or Keychain is locked.")
        raw = _hmac_stream_decrypt(envelope, key)
    elif scheme == "linux-secretservice-hmac-v1":
        key = _linux_secret_service_get_key()
        if key is None:
            raise SecretCryptoError("Linux Secret Service master key not found or keyring is locked.")
        raw = _hmac_stream_decrypt(envelope, key)
    elif scheme == "hmac-ctr-sha256-v1":
        master_key = _load_or_create_keyfile(state_dir)
        raw = _hmac_stream_decrypt(envelope, master_key)
    else:
        raise SecretCryptoError(f"Unsupported secret vault scheme: {scheme!r}")

    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise SecretCryptoError("Decrypted secret payload is not a JSON object.")
    return data


def write_encrypted_file(
    path: Path, payload: dict[str, Any], state_dir: Path = DEFAULT_STATE_DIR
) -> str:
    """Encrypt and atomically write a secret dict to disk. Returns the encryption scheme used."""
    _ensure_private_dir(path.parent)
    envelope = encrypt_json_secret(payload, state_dir=state_dir)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8")
    _tighten_file_permissions(tmp)
    os.replace(tmp, path)
    _tighten_file_permissions(path)
    return str(envelope["scheme"])


def read_encrypted_file(path: Path, state_dir: Path = DEFAULT_STATE_DIR) -> dict[str, Any]:
    """Read and decrypt a secret dict written by `write_encrypted_file`."""
    envelope = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(envelope, dict):
        raise SecretCryptoError("Encrypted secret file is not a valid envelope.")
    return decrypt_json_secret(envelope, state_dir=state_dir)


def active_crypto_backend() -> str:
    """Describe the active OS-native local secret encryption backend."""
    if sys.platform == "win32":
        return "win32-dpapi-v1 (Windows DPAPI user-bound encryption)"
    if sys.platform == "darwin" and shutil.which("security"):
        return "darwin-keychain-hmac-v1 (macOS Login Keychain + PBKDF2-HMAC-SHA256)"
    if sys.platform.startswith("linux") and shutil.which("secret-tool"):
        return "linux-secretservice-hmac-v1 (Linux Secret Service Keyring + PBKDF2-HMAC-SHA256)"
    return "hmac-ctr-sha256-v1 (PBKDF2-HMAC-SHA256 + owner-only 0600 keyfile)"

"""Multi-account pairing and session management for Roshi's Google Messages MCP.

Supports three modes under one unified local store (`~/.roshi-google-messages-mcp/`):
1. `web`   — Google Messages for Web (`messages.google.com/web`) via isolated persistent Chrome/Edge profile.
             Works with BOTH Google Account pairing (emoji match on phone) AND QR Code device pairing.
2. `fi`    — Google Fi Sync on `messages.google.com/web` (syncs SMS/MMS even when phone is offline).
3. `local` — Archive-only account for SMS Backup & Restore XML and Google Takeout imports (zero browser needed).

SECURITY CONTRACT:
- Never return Google session cookies (`SAPISID`, `SID`, `HSID`, `SSID`, `OSID`) or pairing tokens in tool outputs.
- All browser profiles and session artifacts live privately inside `~/.roshi-google-messages-mcp/` (0600 on POSIX).
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .crypto import active_crypto_backend, read_encrypted_file, write_encrypted_file
from .policy import DEFAULT_STATE_DIR

MESSAGES_WEB_ORIGIN = "https://messages.google.com"
MESSAGES_WEB_AUTH_URL = "https://messages.google.com/web/authentication"
MESSAGES_WEB_CONVERSATIONS_URL = "https://messages.google.com/web/conversations"


def slugify_account(name: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", (name or "").strip().lower()).strip("_.")
    return slug or "default"


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def detect_system_browser_channel() -> tuple[str | None, str | None]:
    """Detect installed Chrome or Edge so Playwright doesn't require a large download."""
    candidates: list[tuple[str, list[str]]] = [
        (
            "chrome",
            [
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
                str(Path.home() / r"AppData\Local\Google\Chrome\Application\chrome.exe"),
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                "/usr/bin/google-chrome",
                "/usr/bin/google-chrome-stable",
            ],
        ),
        (
            "msedge",
            [
                r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                "/usr/bin/microsoft-edge",
            ],
        ),
    ]
    for channel, paths in candidates:
        for p in paths:
            if Path(p).exists():
                return channel, p
    for cmd, channel in (("google-chrome", "chrome"), ("chrome", "chrome"), ("msedge", "msedge")):
        found = shutil.which(cmd)
        if found:
            return channel, found
    return None, None


def detect_adb_binary() -> str | None:
    """Detect Android Debug Bridge (`adb`) if installed for optional local USB read-only fallback."""
    found = shutil.which("adb")
    if found:
        return found
    win_default = Path.home() / "AppData" / "Local" / "Android" / "Sdk" / "platform-tools" / "adb.exe"
    if win_default.exists():
        return str(win_default)
    return None


def _normalize_labels(labels: list[str] | None) -> list[str]:
    """Trim, drop empty values, and deduplicate account labels case-insensitively."""
    out: list[str] = []
    seen: set[str] = set()
    for raw in labels or []:
        clean = str(raw).strip()
        if not clean:
            continue
        low = clean.lower()
        if low in seen:
            continue
        seen.add(low)
        out.append(clean)
    return out


@dataclass
class AccountProfile:
    alias: str
    mode: str = "web"  # 'web' | 'fi' | 'local'
    pairing_method: str = "google_account"  # 'google_account' | 'qr' | 'fi' | 'local'
    email: str = ""
    phone_label: str = ""
    labels: list[str] = field(default_factory=list)
    is_default: bool = False
    authuser: int = 0
    profile_dir: str = ""
    cookies_file: str = ""
    last_verified_at: str = ""
    last_sync_at: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def safe_dict(self, *, is_default: bool | None = None) -> dict[str, Any]:
        """Return safe account metadata (zero cookies, zero pairing secrets)."""
        default_flag = self.is_default if is_default is None else bool(is_default)
        cf_path = Path(self.cookies_file) if self.cookies_file else None
        enc_path = cf_path.with_suffix(".enc") if cf_path and cf_path.suffix == ".json" else cf_path
        has_enc = bool(enc_path and enc_path.exists())
        has_legacy = bool(cf_path and cf_path != enc_path and cf_path.exists())
        return {
            "alias": self.alias,
            "mode": self.mode,
            "pairing_method": self.pairing_method,
            "email": self.email,
            "phone_label": self.phone_label,
            "labels": list(self.labels),
            "is_default": default_flag,
            "authuser": self.authuser,
            "has_cookies": has_enc or has_legacy,
            "cookies_encrypted": has_enc,
            "has_browser_profile": bool(self.profile_dir and Path(self.profile_dir).exists()),
            "last_verified_at": self.last_verified_at,
            "last_sync_at": self.last_sync_at,
        }


class AccountStore:
    """Manages multi-account / multi-phone Google Messages profiles."""

    def __init__(self, state_dir: Path | str | None = None) -> None:
        env_dir = os.environ.get("ROSHI_GMESSAGES_STATE_DIR")
        self.state_dir = (
            Path(state_dir) if state_dir else (Path(env_dir) if env_dir else DEFAULT_STATE_DIR)
        )
        self.accounts_file = self.state_dir / "accounts.json"
        self.accounts_dir = self.state_dir / "accounts"

    def _load_raw(self) -> dict[str, Any]:
        if self.accounts_file.exists():
            try:
                data = json.loads(self.accounts_file.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
            except Exception:
                pass
        return {"default_account": None, "accounts": {}}

    def _save_raw(self, data: dict[str, Any]) -> None:
        _atomic_write_json(self.accounts_file, data)

    @staticmethod
    def _resolve_default_alias(raw: dict[str, Any]) -> str | None:
        accounts = raw.get("accounts", {})
        default = raw.get("default_account")
        if default and default in accounts:
            return str(default)
        keys = list(accounts.keys())
        return keys[0] if keys else None

    def list_accounts(self) -> list[AccountProfile]:
        raw = self._load_raw()
        default_alias = self._resolve_default_alias(raw)
        out: list[AccountProfile] = []
        for alias, info in raw.get("accounts", {}).items():
            if isinstance(info, dict):
                out.append(self._from_dict(alias, info, default_alias=default_alias))
        return out

    def get_default_alias(self) -> str | None:
        return self._resolve_default_alias(self._load_raw())

    def set_default_account(self, account: str) -> AccountProfile:
        prof = self.get_account(account)
        raw = self._load_raw()
        raw["default_account"] = prof.alias
        self._save_raw(raw)
        prof.is_default = True
        return prof

    def add_label(self, account: str, label: str) -> AccountProfile:
        clean = (label or "").strip()
        if not clean:
            raise ValueError("Provide a non-empty `label` to add.")
        prof = self.get_account(account)
        raw = self._load_raw()
        info = raw.get("accounts", {}).get(prof.alias)
        if not isinstance(info, dict):
            raise LookupError(f"Unknown account {account!r}.")
        labels = _normalize_labels(list(info.get("labels") or []) + [clean])
        info["labels"] = labels
        self._save_raw(raw)
        return self._from_dict(prof.alias, info, default_alias=self._resolve_default_alias(raw))

    def remove_label(self, account: str, label: str) -> AccountProfile:
        clean = (label or "").strip()
        if not clean:
            raise ValueError("Provide a non-empty `label` to remove.")
        prof = self.get_account(account)
        raw = self._load_raw()
        info = raw.get("accounts", {}).get(prof.alias)
        if not isinstance(info, dict):
            raise LookupError(f"Unknown account {account!r}.")
        low = clean.lower()
        labels = [lbl for lbl in _normalize_labels(info.get("labels")) if lbl.lower() != low]
        info["labels"] = labels
        self._save_raw(raw)
        return self._from_dict(prof.alias, info, default_alias=self._resolve_default_alias(raw))

    def get_account(self, account: str | None = None) -> AccountProfile:
        raw = self._load_raw()
        accounts = raw.get("accounts", {})
        if not accounts:
            raise LookupError(
                "No Google Messages accounts are paired yet. Call `connect_account(alias='personal', mode='web')` "
                "to pair with messages.google.com/web (via Google Account or QR code), or `import_sms_backup(...)` "
                "to load an Android SMS Backup & Restore XML archive."
            )
        default_alias = self._resolve_default_alias(raw)
        if account is not None and account.strip():
            target = account.strip()
        else:
            env_account = (os.environ.get("ROSHI_ACCOUNT") or "").strip() or (
                os.environ.get("AGY_ACCOUNT") or ""
            ).strip()
            target = env_account or default_alias
        if not target:
            raise LookupError("No default Google Messages account configured.")
        low = target.lower()
        for alias, info in accounts.items():
            if not isinstance(info, dict):
                continue
            if (
                alias.lower() == low
                or str(info.get("email", "")).lower() == low
                or str(info.get("phone_label", "")).lower() == low
            ):
                return self._from_dict(alias, info, default_alias=default_alias)
        for alias, info in accounts.items():
            if not isinstance(info, dict):
                continue
            if any(lbl.lower() == low for lbl in _normalize_labels(info.get("labels"))):
                return self._from_dict(alias, info, default_alias=default_alias)
        slug = slugify_account(target)
        if slug in accounts and isinstance(accounts[slug], dict):
            return self._from_dict(slug, accounts[slug], default_alias=default_alias)
        available = [
            f"{a} ({i.get('mode')}: {i.get('email') or i.get('phone_label') or 'paired'}"
            + (f", labels={i.get('labels')}" if i.get("labels") else "")
            + ")"
            for a, i in accounts.items()
            if isinstance(i, dict)
        ]
        raise LookupError(f"Unknown account {target!r}. Connected accounts: {available}")

    def upsert_account(self, profile: AccountProfile, *, make_default: bool = False) -> AccountProfile:
        raw = self._load_raw()
        accounts = raw.setdefault("accounts", {})
        slug = slugify_account(profile.alias)
        acct_dir = self.accounts_dir / slug
        acct_dir.mkdir(parents=True, exist_ok=True)
        if not profile.profile_dir:
            profile.profile_dir = str(acct_dir / "browser_profile")
        if not profile.cookies_file:
            profile.cookies_file = str(acct_dir / "cookies.enc")
        existing = accounts.get(slug) if isinstance(accounts.get(slug), dict) else {}
        merged_labels = (
            _normalize_labels(profile.labels)
            if profile.labels
            else _normalize_labels(existing.get("labels"))
        )
        accounts[slug] = {
            "alias": slug,
            "mode": profile.mode,
            "pairing_method": profile.pairing_method,
            "email": profile.email,
            "phone_label": profile.phone_label,
            "labels": merged_labels,
            "authuser": int(profile.authuser),
            "profile_dir": profile.profile_dir,
            "cookies_file": profile.cookies_file,
            "last_verified_at": profile.last_verified_at,
            "last_sync_at": profile.last_sync_at,
            "extra": profile.extra,
        }
        if make_default or not raw.get("default_account"):
            raw["default_account"] = slug
        self._save_raw(raw)
        profile.alias = slug
        profile.labels = merged_labels
        profile.is_default = raw.get("default_account") == slug
        return profile

    def remove_account(self, account: str) -> dict[str, Any]:
        prof = self.get_account(account)
        raw = self._load_raw()
        raw.get("accounts", {}).pop(prof.alias, None)
        if raw.get("default_account") == prof.alias:
            remaining = list(raw.get("accounts", {}).keys())
            raw["default_account"] = remaining[0] if remaining else None
        self._save_raw(raw)
        return {
            "removed": prof.alias,
            "default_account": raw.get("default_account"),
            "remaining_accounts": list(raw.get("accounts", {}).keys()),
        }

    def _encrypted_cookies_path(self, profile: AccountProfile) -> Path:
        raw_path = Path(profile.cookies_file) if profile.cookies_file else (
            self.accounts_dir / slugify_account(profile.alias) / "cookies.enc"
        )
        if raw_path.suffix.lower() == ".json":
            return raw_path.with_suffix(".enc")
        return raw_path

    def save_cookies(self, profile: AccountProfile, cookies: list[dict[str, Any]]) -> Path:
        """Encrypt and save Playwright cookies (preserving domain & path scoping) using OS-native crypto."""
        enc_path = self._encrypted_cookies_path(profile)
        write_encrypted_file(enc_path, {"cookies": list(cookies)}, state_dir=self.state_dir)
        legacy_json = enc_path.with_suffix(".json")
        if legacy_json != enc_path and legacy_json.exists():
            try:
                legacy_json.unlink()
            except OSError:
                pass
        if profile.cookies_file != str(enc_path):
            profile.cookies_file = str(enc_path)
            raw = self._load_raw()
            entry = raw.get("accounts", {}).get(profile.alias)
            if isinstance(entry, dict):
                entry["cookies_file"] = str(enc_path)
                self._save_raw(raw)
        return enc_path

    def load_cookies(self, profile: AccountProfile) -> list[dict[str, Any]]:
        """Load and decrypt stored session cookies, auto-migrating any legacy plaintext `cookies.json`."""
        enc_path = self._encrypted_cookies_path(profile)
        if enc_path.exists():
            data = read_encrypted_file(enc_path, state_dir=self.state_dir)
            items = data.get("cookies")
            return list(items) if isinstance(items, list) else []

        legacy_json = enc_path.with_suffix(".json")
        if legacy_json.exists():
            try:
                loaded = json.loads(legacy_json.read_text(encoding="utf-8"))
                cookies = list(loaded) if isinstance(loaded, list) else []
            except Exception:
                return []
            if cookies:
                self.save_cookies(profile, cookies)
            else:
                try:
                    legacy_json.unlink()
                except OSError:
                    pass
            return cookies
        return []

    def _from_dict(
        self,
        alias: str,
        info: dict[str, Any],
        *,
        default_alias: str | None = None,
    ) -> AccountProfile:
        return AccountProfile(
            alias=alias,
            mode=str(info.get("mode", "web") or "web"),
            pairing_method=str(info.get("pairing_method", "google_account") or "google_account"),
            email=str(info.get("email", "")),
            phone_label=str(info.get("phone_label", "")),
            labels=_normalize_labels(info.get("labels")),
            is_default=(alias == default_alias) if default_alias is not None else False,
            authuser=int(info.get("authuser", 0) or 0),
            profile_dir=str(info.get("profile_dir", "")),
            cookies_file=str(info.get("cookies_file", "")),
            last_verified_at=str(info.get("last_verified_at", "")),
            last_sync_at=str(info.get("last_sync_at", "")),
            extra=dict(info.get("extra", {})) if isinstance(info.get("extra"), dict) else {},
        )


def register_local_account(
    store: AccountStore,
    *,
    alias: str = "archive",
    phone_label: str = "",
    email: str = "",
    labels: list[str] | None = None,
    make_default: bool = False,
) -> dict[str, Any]:
    """Register a local-only account (for SMS Backup & Restore XML / Takeout archives)."""
    profile = AccountProfile(
        alias=slugify_account(alias),
        mode="local",
        pairing_method="local",
        email=email.strip(),
        phone_label=phone_label.strip(),
        labels=_normalize_labels(labels),
        last_verified_at=_now_iso(),
    )
    profile = store.upsert_account(profile, make_default=make_default)
    return {"status": "connected", "mode": "local", "account": profile.safe_dict()}


def browser_login_google_messages(
    store: AccountStore,
    *,
    alias: str | None = None,
    mode: str = "web",
    pairing_method: str = "google_account",
    phone_label: str = "",
    labels: list[str] | None = None,
    authuser: int = 0,
    headless: bool = False,
    timeout_seconds: int = 240,
    make_default: bool = False,
) -> dict[str, Any]:
    """Launch an isolated Chrome/Edge profile to pair with messages.google.com/web.

    Supports:
    - Google Account pairing (sign in + match emoji prompt on Android Google Messages)
    - QR Code device pairing (scan QR code in Google Messages app -> Device pairing)
    - Google Fi sync (`mode='fi'`)
    """
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise RuntimeError(
            "Playwright is not installed. Run `setup.ps1` or `pip install playwright`."
        ) from exc

    channel, browser_path = detect_system_browser_channel()
    slug = slugify_account(alias or ("fi" if mode == "fi" else f"phone_{authuser}"))
    acct_dir = store.accounts_dir / slug
    profile_dir = acct_dir / "browser_profile"
    profile_dir.mkdir(parents=True, exist_ok=True)

    target_url = (
        f"{MESSAGES_WEB_CONVERSATIONS_URL}?authuser={int(authuser)}"
        if authuser
        else MESSAGES_WEB_CONVERSATIONS_URL
    )
    captured_cookies: list[dict[str, Any]] = []
    detected_email = ""
    paired = False

    with sync_playwright() as p:
        launch_kwargs: dict[str, Any] = {
            "user_data_dir": str(profile_dir),
            "headless": headless,
            "args": ["--disable-blink-features=AutomationControlled"],
        }
        if channel:
            launch_kwargs["channel"] = channel
        try:
            context = p.chromium.launch_persistent_context(**launch_kwargs)
        except Exception:
            launch_kwargs.pop("channel", None)
            context = p.chromium.launch_persistent_context(**launch_kwargs)

        try:
            page = context.pages[0] if context.pages else context.new_page()
            page.goto(target_url, wait_until="domcontentloaded", timeout=40_000)

            deadline = time.time() + max(15, int(timeout_seconds))
            while time.time() < deadline:
                cur_url = (page.url or "").lower()

                # If another browser tab owns the active session, gently claim it here
                try:
                    use_here = page.locator("button:has-text('Use here'), button:has-text('USE HERE')")
                    if use_here.count() > 0 and use_here.first.is_visible():
                        use_here.first.click()
                        page.wait_for_timeout(1200)
                except Exception:
                    pass

                # Check if we are in the live conversations view (not authentication/sign-in)
                in_conversations = (
                    "messages.google.com/web/conversations" in cur_url
                    and "/authentication" not in cur_url
                    and "accounts.google.com" not in cur_url
                )
                has_conv_dom = False
                if in_conversations:
                    try:
                        has_conv_dom = bool(
                            page.evaluate(
                                """() => Boolean(
                                    document.querySelector('mws-conversation-list-item, mw-conversation-list-item, [data-e2e-conversation], mws-conversations-list, a[href*="/web/conversations/"]')
                                )"""
                            )
                        )
                    except Exception:
                        has_conv_dom = False

                if in_conversations and has_conv_dom:
                    try:
                        email_guess = page.evaluate(
                            """() => {
                                const els = document.querySelectorAll('a[aria-label*="@"], button[aria-label*="@"], img[alt*="@"]');
                                for (const el of els) {
                                    const txt = (el.getAttribute('aria-label') || el.getAttribute('alt') || '');
                                    const m = txt.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}/);
                                    if (m) return m[0];
                                }
                                return '';
                            }"""
                        )
                        if isinstance(email_guess, str) and email_guess:
                            detected_email = email_guess
                    except Exception:
                        pass
                    captured_cookies = context.cookies(["https://messages.google.com", "https://google.com"])
                    paired = True
                    break

                page.wait_for_timeout(1500)
                if headless and (deadline - time.time()) > 15:
                    deadline = time.time() + 12
        finally:
            context.close()

    if not paired:
        mode_note = "headless session check" if headless else "interactive pairing"
        raise TimeoutError(
            f"Google Messages for Web {mode_note} did not reach the conversations view within {timeout_seconds}s. "
            f"Call `connect_account(alias={slug!r}, mode={mode!r}, headless=False)` and complete either "
            "Google Account emoji pairing or QR code pairing in the opened browser window."
        )

    final_alias = slugify_account(alias or detected_email or slug)
    profile = AccountProfile(
        alias=final_alias,
        mode=mode,
        pairing_method="fi" if mode == "fi" else pairing_method,
        email=detected_email,
        phone_label=phone_label.strip(),
        labels=_normalize_labels(labels),
        authuser=int(authuser),
        profile_dir=str(profile_dir),
        cookies_file=str(store.accounts_dir / final_alias / "cookies.enc"),
        last_verified_at=_now_iso(),
    )
    profile = store.upsert_account(profile, make_default=make_default)
    if captured_cookies:
        store.save_cookies(profile, captured_cookies)

    return {
        "status": "connected",
        "mode": mode,
        "pairing_method": profile.pairing_method,
        "browser_channel": channel or "playwright-chromium",
        "browser_path": browser_path or "",
        "account": profile.safe_dict(),
    }

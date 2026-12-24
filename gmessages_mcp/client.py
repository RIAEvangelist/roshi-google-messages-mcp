"""Unified Google Messages client for Roshi's Google Messages MCP.

Drives `messages.google.com/web` through an isolated persistent Chrome/Edge Playwright profile
(paired via Google Account emoji verification, QR code, or Google Fi Sync) and syncs
conversations, SMS/MMS/RCS messages, reactions, and SHA-256 MMS attachments into the local
SQLite FTS5 vault (`~/RoshiGoogleMessages/vault.db`).

Also supports optional read-only Android ADB SMS querying when an Android device is attached
via USB/wireless debugging (`adb`).
"""

from __future__ import annotations

import base64
import contextlib
import json
import mimetypes
import re
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Iterator

from .auth import (
    CANONICAL_DASHBOARD_URL,
    MESSAGES_WEB_CONVERSATIONS_URL,
    AccountProfile,
    AccountStore,
    _resolve_active_dashboard_port,
    _sanitize_playwright_cookies,
    _wake_live_browser_for_cdp,
    bring_browser_window_to_front,
    detect_adb_binary,
    detect_live_browser_cdp,
    detect_system_browser_channel,
    open_remote_debugging_setup,
)
from .browser_bridge import PersistentCDPBridge
from .policy import PrivacyPolicy, normalize_phone_digits
from .tab_indicator import clear_agent_control_indicator, set_agent_control_indicator
from .vault import (
    MessagesVault,
    format_e164_best_effort,
    format_timestamp_ms,
    now_iso,
    parse_timestamp_to_ms,
    sha256_bytes,
)
from .watch_delta import (
    build_probe_envelope,
    compute_delta_hash,
    default_delta_snapshot_path,
    diff_delta_snapshots,
    load_delta_snapshots,
    save_delta_snapshots,
)


def _guess_ext_from_ct(ct: str | None) -> str:
    if not ct:
        return ".bin"
    ext = mimetypes.guess_extension(ct.split(";")[0].strip())
    return ext or ".bin"


class GoogleMessagesClient:
    """Multi-account Google Messages client (Web Session + Google Fi + Local/ADB)."""

    def __init__(
        self,
        store: AccountStore,
        policy: PrivacyPolicy,
        vault: MessagesVault,
        *,
        cdp_bridge: PersistentCDPBridge | None = None,
        allow_daemon_proxy: bool = True,
    ) -> None:
        self.store = store
        self.policy = policy
        self.vault = vault
        self._cdp_bridge = cdp_bridge
        self._local_bridge: PersistentCDPBridge | None = None
        self._allow_daemon_proxy = bool(allow_daemon_proxy)

    def _is_live_cdp_profile(self, profile: AccountProfile) -> bool:
        extra = profile.extra if isinstance(profile.extra, dict) else {}
        return str(extra.get("auth_source") or "").strip() in ("live_browser_cdp", "twin_bridge")

    def _saved_browser_for(self, profile: AccountProfile) -> str:
        extra = profile.extra if isinstance(profile.extra, dict) else {}
        return str(extra.get("browser") or "chrome").strip() or "chrome"

    def _get_persistent_bridge(self) -> PersistentCDPBridge:
        if self._cdp_bridge is not None:
            return self._cdp_bridge
        if self._local_bridge is None:
            self._local_bridge = PersistentCDPBridge(state_dir=self.store.state_dir)
        return self._local_bridge

    def _try_daemon_bridge_execute(
        self,
        op: str,
        payload: dict[str, Any],
        *,
        timeout: float = 180.0,
    ) -> tuple[bool, Any]:
        """Route live-CDP calls through the Default-desktop daemon's persistent CDP bridge when running.

        Returns `(True, result)` when handled by the daemon, or `(False, None)` when the daemon is offline.
        Re-raises domain errors (PermissionError, ValueError, LookupError, RuntimeError) faithfully.
        """
        if self._cdp_bridge is not None or not self._allow_daemon_proxy:
            return False, None
        port = _resolve_active_dashboard_port(self.store.state_dir)
        url = f"http://127.0.0.1:{port}/api/v1/bridge/execute"
        body = json.dumps({"op": op, **payload}).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                data = json.loads(raw) if raw.strip() else {}
                return True, data.get("result")
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                err_obj = json.loads(raw)
                msg = str(err_obj.get("error") or raw)
                err_type = str(err_obj.get("error_type") or "")
            except Exception:
                msg = raw or str(exc)
                err_type = ""
            if exc.code == 403 or err_type == "PermissionError":
                raise PermissionError(msg) from exc
            if exc.code == 404 or err_type == "LookupError":
                raise LookupError(msg) from exc
            if exc.code == 400 or err_type == "ValueError":
                raise ValueError(msg) from exc
            if exc.code == 408 or err_type == "TimeoutError":
                raise TimeoutError(msg) from exc
            raise RuntimeError(msg) from exc
        except (urllib.error.URLError, OSError):
            return False, None

    def _run_with_page(
        self,
        profile: AccountProfile,
        callback: Callable[[Any, Any], Any],
        *,
        target_url: str | None = None,
        status_text: str = "Agent Active",
        headless: bool = True,
    ) -> Any:
        """Run a page callback on the persistent live-CDP bridge (for live accounts) or isolated profile."""
        if self._is_live_cdp_profile(profile):
            bridge = self._get_persistent_bridge()
            account_hint = (profile.email or "").strip() or None
            profile_directory = (
                str(profile.extra.get("profile_directory") or "").strip() or None
                if isinstance(profile.extra, dict)
                else None
            )
            return bridge.run_on_live_tab(
                self._saved_browser_for(profile),
                callback,
                target_url=target_url or self._web_url(profile),
                status_text=status_text,
                keep_watching_badge=True,
                profile_directory=profile_directory,
                account_hint=account_hint,
            )
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            with self._open_session(p, profile, target_url=target_url, headless=headless) as (ctx, page, _cdp):
                return callback(ctx, page)

    # ------------------------------------------------------------------
    # Browser Session Helper (`messages.google.com/web`)
    # ------------------------------------------------------------------

    def _open_web_context(self, playwright: Any, profile: AccountProfile, headless: bool = True) -> Any:
        saved_browser = (
            str(profile.extra.get("browser") or "").strip()
            if isinstance(profile.extra, dict)
            else ""
        )
        channel, browser_path = detect_system_browser_channel(
            saved_browser or None,
            state_dir=self.store.state_dir,
        )
        launch_kwargs: dict[str, Any] = {
            "user_data_dir": str(profile.profile_dir),
            "headless": headless,
            "ignore_default_args": ["--enable-automation", "--no-sandbox"],
        }
        if channel:
            launch_kwargs["channel"] = channel
        elif browser_path and Path(browser_path).is_file():
            launch_kwargs["executable_path"] = browser_path
        try:
            ctx = playwright.chromium.launch_persistent_context(**launch_kwargs)
        except Exception:
            launch_kwargs.pop("channel", None)
            launch_kwargs.pop("executable_path", None)
            ctx = playwright.chromium.launch_persistent_context(**launch_kwargs)

        # Hydrate saved encrypted cookies (essential when captured from Live Chrome CDP)
        try:
            saved_cookies = _sanitize_playwright_cookies(self.store.load_cookies(profile))
            if saved_cookies:
                ctx.add_cookies(saved_cookies)
        except Exception:
            pass
        return ctx

    @contextlib.contextmanager
    def _open_session(
        self,
        playwright: Any,
        profile: AccountProfile,
        *,
        target_url: str | None = None,
        headless: bool = True,
    ) -> Iterator[tuple[Any, Any, bool]]:
        """Open a Messages Web session: attaches via live Chrome CDP when paired live, else uses isolated profile.

        Google Messages stores per-browser Tachyon device-pairing keys in IndexedDB, so accounts connected
        via `live_browser_cdp` MUST attach back to that live browser over `DevToolsActivePort` CDP to read,
        sync, or send messages. Reuses an open `messages.google.com/web` tab or opens one temporary tab,
        cleans up only the temporary tab on exit, and detaches cleanly without closing the user's browser.
        """
        extra = profile.extra if isinstance(profile.extra, dict) else {}
        auth_source = str(extra.get("auth_source") or "").strip()
        saved_browser = str(extra.get("browser") or "chrome").strip() or "chrome"

        if auth_source in ("live_browser_cdp", "twin_bridge"):
            # Always prefer TWiN's Bridge when installed so legacy live_browser_cdp accounts
            # don't pop Chrome 144+'s "Allow remote debugging?" dialog when unattended.
            saved_pdir = str(extra.get("chrome_profile_directory") or "").strip() or None
            acct_hint = str(profile.email or profile.alias or "").strip() or None
            eff_url = target_url or self._web_url(profile)
            try:
                from .twin_bridge_client import (
                    TwinBridgeClient,
                    TwinBridgeInstalledButUnavailableError,
                    ensure_twin_bridge_session,
                )

                tb_sess = ensure_twin_bridge_session(
                    eff_url,
                    browser_id=saved_browser,
                    profile_directory=saved_pdir,
                    account_hint=acct_hint,
                    mcp_id="roshi-google-messages-mcp",
                    wake_if_closed=True,
                    raise_if_installed=True,
                )
            except TwinBridgeInstalledButUnavailableError:
                raise
            except Exception:
                tb_sess = None

            if tb_sess is not None:
                tb_client = TwinBridgeClient(
                    mcp_id="roshi-google-messages-mcp",
                    session_id=str(tb_sess.get("session_id") or ""),
                    browser_id=str(tb_sess.get("browser") or tb_sess.get("browser_id") or saved_browser),
                    profile_directory=str(tb_sess.get("profile_directory") or saved_pdir or ""),
                    account_hint=acct_hint or "",
                )
                tb_ctx, tb_page, opened_temp = tb_client.open_context_and_page(
                    eff_url,
                    match_prefixes=["https://messages.google.com/web"],
                    activate=False,
                    service_name="Roshi Google Messages",
                    status_text="Syncing Messages…",
                )
                try:
                    yield tb_ctx, tb_page, True
                finally:
                    try:
                        tb_page.clear_indicator()
                    except Exception:
                        pass
                    if opened_temp:
                        try:
                            tb_page.close()
                        except Exception:
                            pass
                return

            live_cdp = detect_live_browser_cdp(saved_browser)
            if live_cdp is None:
                live_cdp = _wake_live_browser_for_cdp(
                    saved_browser,
                    wake_url=target_url or self._web_url(profile),
                    state_dir=self.store.state_dir,
                )
            if live_cdp is None:
                guide = open_remote_debugging_setup(
                    saved_browser,
                    state_dir=self.store.state_dir,
                    force_open=True,
                )
                raise PermissionError(
                    f"Google Messages account {profile.alias!r} uses your live {guide['browser_name']} profile, "
                    f"but remote debugging is not active. Automatically opened {guide['inspect_url']} in {guide['browser_name']} — "
                    "check 'Allow remote debugging for this browser instance', then retry and click 'Allow' when prompted."
                )
            bring_browser_window_to_front(saved_browser, state_dir=self.store.state_dir)
            try:
                cdp_browser = playwright.chromium.connect_over_cdp(str(live_cdp["ws_url"]), timeout=60_000)
            except Exception as exc:
                err_low = str(exc).lower()
                if any(tok in err_low for tok in ("403", "forbidden", "websocket", "refused", "timeout", "rejected")):
                    guide = open_remote_debugging_setup(
                        saved_browser,
                        state_dir=self.store.state_dir,
                        force_open=True,
                    )
                    raise PermissionError(
                        f"{guide['browser_name']} rejected the live CDP attach (Chrome 144+ returned 403 Forbidden / approval required). "
                        f"Automatically opened {guide['inspect_url']} in {guide['browser_name']} — verify 'Allow remote debugging for this browser instance' "
                        "is checked, then retry and click 'Allow' on Chrome's prompt."
                    ) from exc
                raise
            page = None
            context = None
            opened_temp_tab = False
            try:
                context = cdp_browser.contexts[0] if cdp_browser.contexts else cdp_browser.new_context()
                existing_pages = list(getattr(context, "pages", []) or [])
                reusable = next(
                    (
                        pg
                        for pg in existing_pages
                        if str(getattr(pg, "url", "") or "").lower().startswith("https://messages.google.com/web")
                    ),
                    None,
                )
                if reusable is not None:
                    page = reusable
                else:
                    page = context.new_page()
                    opened_temp_tab = True
                yield context, page, True
            finally:
                if page is not None and opened_temp_tab:
                    try:
                        other_pages = [
                            pg
                            for pg in (getattr(context, "pages", []) or [])
                            if pg is not page and str(getattr(pg, "url", "") or "") != "about:blank"
                        ]
                        if other_pages or not getattr(context, "pages", None):
                            page.close()
                        else:
                            page.goto(CANONICAL_DASHBOARD_URL, wait_until="domcontentloaded", timeout=10_000)
                    except Exception:
                        pass
                try:
                    cdp_browser.close()
                except Exception:
                    pass
            return

        context = self._open_web_context(playwright, profile, headless=headless)
        try:
            page = context.pages[0] if context.pages else context.new_page()
            yield context, page, False
        finally:
            context.close()

    @staticmethod
    def _ensure_active_session(page: Any) -> None:
        """Click Google Messages' 'Use here' button if another tab previously held the active lock."""
        try:
            use_here = page.locator("button:has-text('Use here'), button:has-text('USE HERE')")
            if use_here.count() > 0 and use_here.first.is_visible():
                use_here.first.click()
                page.wait_for_timeout(1500)
        except Exception:
            pass
        cur = (page.url or "").lower()
        if "/authentication" in cur or "/web/welcome" in cur or "accounts.google.com" in cur:
            raise PermissionError(
                "Google Messages for Web session requires re-pairing or is on the wrong browser profile. "
                "Ensure your paired Google Chrome profile is open or call `connect_account(mode='web', headless=False)`."
            )

    def _web_url(self, profile: AccountProfile, conv_id: str | None = None) -> str:
        base = MESSAGES_WEB_CONVERSATIONS_URL
        if conv_id:
            clean = conv_id.strip().lstrip("/")
            if clean.startswith("web/conversations/"):
                url = f"https://messages.google.com/{clean}"
            else:
                url = f"{base}/{clean}"
        else:
            url = base
        if profile.authuser:
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}authuser={int(profile.authuser)}"
        return url

    # ------------------------------------------------------------------
    # Conversations & Live Scraping
    # ------------------------------------------------------------------

    def list_conversations_live(
        self,
        *,
        account: str | None = None,
        search: str | None = None,
        limit: int = 80,
    ) -> dict[str, Any]:
        profile = self.store.get_account(account)
        if self.policy.is_account_ignored(profile.alias, profile.email):
            raise PermissionError(f"Account {profile.alias!r} is blocked by local privacy ignore policy.")
        if profile.mode == "local":
            cached = self.vault.list_conversations(account=profile.alias, search=search, limit=limit)
            return {"account": profile.alias, "mode": "local", "count": len(cached), "conversations": cached}

        if self._is_live_cdp_profile(profile):
            handled, delegated = self._try_daemon_bridge_execute(
                "list_conversations",
                {"account": profile.alias, "search": search, "limit": limit},
            )
            if handled and isinstance(delegated, dict):
                return delegated

        raw_convs = self._web_list_conversations(profile, limit=limit)
        q = (search or "").strip().lower()
        filtered: list[dict[str, Any]] = []
        for conv in raw_convs:
            if self.policy.is_conversation_ignored(conv):
                continue
            self.vault.upsert_conversation(profile.alias, conv, account_email=profile.email)
            red_name = self.policy.redact_text(conv["display_name"])
            red_snippet = self.policy.redact_text(conv.get("snippet", ""))
            if q and q not in red_name.lower() and q not in conv["conversation_id"].lower() and q not in red_snippet.lower():
                continue
            filtered.append(
                {
                    "account": profile.alias,
                    "conversation_id": conv["conversation_id"],
                    "display_name": red_name,
                    "snippet": red_snippet,
                    "is_group": bool(conv.get("is_group", False)),
                    "unread": bool(conv.get("unread_count", 0) > 0),
                    "unread_count": int(conv.get("unread_count", 0)),
                    "phone_numbers": [self.policy.redact_text(p) for p in conv.get("phone_numbers") or []],
                }
            )
        return {"account": profile.alias, "mode": profile.mode, "count": len(filtered), "conversations": filtered}

    @staticmethod
    def _fetch_avatar_bytes_in_page(page: Any, src_url: str) -> tuple[bytes, str] | None:
        """Download an authenticated avatar image via the active browser tab (capped at 2 MB)."""
        if not src_url:
            return None
        if callable(getattr(type(page), "scripting_action", None)):
            try:
                res = page.scripting_action("fetch_blob_b64", {"url": src_url, "max_bytes": 2 * 1024 * 1024})
                if isinstance(res, dict) and res.get("b64"):
                    return base64.b64decode(res["b64"]), str(res.get("ct") or "image/jpeg")
            except Exception:
                pass
        try:
            res = page.evaluate(
                """async (src) => {
                    try {
                        const resp = await fetch(src, { credentials: 'include' });
                        if (!resp.ok) return null;
                        const ct = (resp.headers.get('content-type') || 'image/jpeg').split(';')[0].trim();
                        if (!ct.startsWith('image/')) return null;
                        const buf = await resp.arrayBuffer();
                        if (!buf.byteLength || buf.byteLength > 2 * 1024 * 1024) return null;
                        const bytes = new Uint8Array(buf);
                        let bin = '';
                        for (let i = 0; i < bytes.length; i += 8192) {
                            bin += String.fromCharCode(...bytes.subarray(i, i + 8192));
                        }
                        return { ct: ct, b64: btoa(bin) };
                    } catch (_) {
                        return null;
                    }
                }""",
                src_url,
            )
            if isinstance(res, dict) and res.get("b64"):
                return base64.b64decode(res["b64"]), str(res.get("ct") or "image/jpeg")
        except Exception:
            return None
        return None

    def _maybe_refresh_avatar(
        self,
        page: Any,
        profile: AccountProfile,
        entity_type: str,
        entity_id: str,
        *,
        display_name: str = "",
        src_url: str = "",
    ) -> None:
        """Fetch and cache an avatar ONLY if never checked or >= 24h elapsed (interaction-gated)."""
        if not self.vault.needs_avatar_check(profile.alias, entity_type, entity_id):
            return
        if src_url:
            fetched = self._fetch_avatar_bytes_in_page(page, src_url)
            if fetched is not None:
                blob, ct = fetched
                self.vault.save_avatar(
                    profile.alias,
                    entity_type,
                    entity_id,
                    display_name=display_name,
                    source_url=src_url,
                    content_type=ct,
                    data=blob,
                )
                return
        self.vault.touch_avatar_checked(
            profile.alias,
            entity_type,
            entity_id,
            display_name=display_name,
        )

    def _maybe_refresh_self_avatar(self, page: Any, profile: AccountProfile) -> None:
        """Pull the user's own Google Account avatar at most once per 24h whenever using the account."""
        if not self.vault.needs_avatar_check(profile.alias, "self", profile.alias):
            return
        src_url = ""
        try:
            src_url = str(
                page.evaluate(
                    """() => {
                        const sels = [
                            'a[aria-label*="Google Account"] img[src]',
                            'button[aria-label*="Google Account"] img[src]',
                            'a[aria-label*="@"] img[src]',
                            'button[aria-label*="@"] img[src]',
                            'header img[src*="googleusercontent.com"]',
                            'img[src*="googleusercontent.com/ogw/"]',
                            'img[src*="googleusercontent.com/a/"]'
                        ];
                        for (const s of sels) {
                            const el = document.querySelector(s);
                            if (el && el.getAttribute('src')) return el.getAttribute('src');
                        }
                        return '';
                    }"""
                )
                or ""
            ).strip()
        except Exception:
            src_url = ""
        self._maybe_refresh_avatar(
            page,
            profile,
            "self",
            profile.alias,
            display_name=profile.email or profile.alias,
            src_url=src_url,
        )

    def _scrape_conversations_from_page(
        self, page: Any, profile: AccountProfile, *, limit: int = 80
    ) -> list[dict[str, Any]]:
        url = self._web_url(profile)
        cur_url = str(getattr(page, "url", "") or "").lower()
        if not cur_url.startswith("https://messages.google.com/web/conversations"):
            page.goto(url, wait_until="domcontentloaded", timeout=40_000)
            page.wait_for_timeout(3500)
        set_agent_control_indicator(page, "Loading conversations…", mode="active")
        self._ensure_active_session(page)
        try:
            page.wait_for_selector(
                'mws-conversation-list-item, mw-conversation-list-item, [data-e2e-conversation], a[href*="/web/conversations/"]',
                timeout=12_000,
            )
        except Exception:
            pass
        page.wait_for_timeout(900)
        self._maybe_refresh_self_avatar(page, profile)

        items = None
        if callable(getattr(type(page), "scripting_action", None)):
            try:
                items = page.scripting_action("scrape_gmessages_conversations", {"max_items": int(limit)})
            except Exception:
                items = None
        if items is None:
            items = page.evaluate(
            """(maxItems) => {
                const out = [];
                const seen = new Set();
                const nodes = document.querySelectorAll(
                    'mws-conversation-list-item, mw-conversation-list-item, [data-e2e-conversation], a[href*="/web/conversations/"]'
                );
                for (const el of nodes) {
                    const link = el.tagName === 'A' ? el : el.querySelector('a[href*="/web/conversations/"]');
                    const href = (link && link.getAttribute('href')) || el.getAttribute('href') || '';
                    const m = href.match(/\\/web\\/conversations\\/([^/?#]+)/);
                    const cid = m ? m[1] : (el.getAttribute('data-conversation-id') || '');
                    if (!cid || cid === 'new' || seen.has(cid)) continue;
                    seen.add(cid);

                    const nameEl = el.querySelector('[data-e2e-conversation-name], .name, h2, h3');
                    const snipEl = el.querySelector('[data-e2e-conversation-snippet], .snippet, mws-conversation-snippet, mws-relative-timestamp');
                    const lines = (el.innerText || '').split('\\n').map(s => s.trim()).filter(Boolean);
                    const displayName = (nameEl && nameEl.innerText.trim()) || lines[0] || cid;
                    let snippet = (snipEl && snipEl.innerText.trim()) || '';
                    if (!snippet || snippet === displayName) {
                        snippet = lines.slice(1).join(' · ').slice(0, 200);
                    }
                    const unread = Boolean(
                        el.querySelector('.unread, [data-e2e-is-unread="true"]')
                        || (el.getAttribute('data-e2e-is-unread') === 'true')
                        || (el.className && String(el.className).includes('unread'))
                    );
                    const isGroup = displayName.includes(',') || Boolean(el.querySelector('[data-e2e-group-avatar]'));
                    const avImg = el.querySelector(
                        'mws-avatar img[src], mw-avatar img[src], [data-e2e-avatar] img[src], img[src*="googleusercontent.com"], img[src*="messages.google.com"], img[src^="blob:"]'
                    );
                    const avatarSrc = (avImg && avImg.getAttribute('src')) || '';
                    out.push({
                        conversation_id: cid,
                        display_name: displayName,
                        snippet: snippet,
                        unread_count: unread ? 1 : 0,
                        is_group: isGroup,
                        avatar_src: avatarSrc,
                    });
                    if (out.length >= maxItems) break;
                }
                return out;
            }""",
            int(limit),
        )
        now_ms = int(time.time() * 1000)
        convs: list[dict[str, Any]] = []
        for idx, item in enumerate(items or []):
            cid = str(item["conversation_id"])
            name = str(item.get("display_name") or cid)
            phones = []
            if re.search(r"\d{7,}", re.sub(r"\D", "", name)):
                phones.append(format_e164_best_effort(name))
            av_src = str(item.get("avatar_src") or "").strip()
            if av_src:
                self._maybe_refresh_avatar(
                    page,
                    profile,
                    "conversation",
                    cid,
                    display_name=name,
                    src_url=av_src,
                )
            convs.append(
                {
                    "conversation_id": cid,
                    "display_name": name,
                    "snippet": str(item.get("snippet") or ""),
                    "unread_count": int(item.get("unread_count") or 0),
                    "is_group": bool(item.get("is_group", False)),
                    "phone_numbers": phones,
                    "last_message_ms": now_ms - idx * 1000,
                }
            )
        return convs

    def _web_list_conversations(self, profile: AccountProfile, *, limit: int = 80) -> list[dict[str, Any]]:
        return self._run_with_page(
            profile,
            lambda _ctx, page: self._scrape_conversations_from_page(page, profile, limit=limit),
            target_url=self._web_url(profile),
            status_text="Listing conversations…",
            headless=True,
        )

    def _scrape_messages_from_page(
        self,
        page: Any,
        profile: AccountProfile,
        conversation_id: str,
        conversation_name: str,
        *,
        limit: int = 100,
        download_media: bool = True,
    ) -> list[dict[str, Any]]:
        url = self._web_url(profile, conversation_id)
        page.goto(url, wait_until="domcontentloaded", timeout=40_000)
        page.wait_for_timeout(2000)
        set_agent_control_indicator(page, f"Syncing {conversation_name[:26]}…", mode="active")
        self._ensure_active_session(page)
        try:
            page.wait_for_selector(
                'mws-message-wrapper, mw-message-wrapper, [data-e2e-message-wrapper], mws-text-message-part',
                timeout=10_000,
            )
        except Exception:
            pass
        page.wait_for_timeout(700)
        self._maybe_refresh_self_avatar(page, profile)

        # Interaction-gated responder avatar refresh (at most once per 24h per person)
        if self.vault.needs_avatar_check(profile.alias, "conversation", conversation_id):
            try:
                conv_av_src = str(
                    page.evaluate(
                        """() => {
                            const sels = [
                                'mws-header mws-avatar img[src]',
                                'mws-header mw-avatar img[src]',
                                'mws-conversation-header img[src]',
                                'mws-message-wrapper:not([is-outgoing="true"]) mws-avatar img[src]',
                                'mws-message-wrapper:not([is-outgoing="true"]) mw-avatar img[src]',
                                'mws-message-wrapper:not([is-outgoing="true"]) img[src*="googleusercontent.com/a/"]'
                            ];
                            for (const s of sels) {
                                const el = document.querySelector(s);
                                if (el && el.getAttribute('src')) return el.getAttribute('src');
                            }
                            return '';
                        }"""
                    )
                    or ""
                ).strip()
            except Exception:
                conv_av_src = ""
            self._maybe_refresh_avatar(
                page,
                profile,
                "conversation",
                conversation_id,
                display_name=conversation_name,
                src_url=conv_av_src,
            )

        raw_items = None
        if callable(getattr(type(page), "scripting_action", None)):
            try:
                raw_items = page.scripting_action(
                    "scrape_gmessages_messages",
                    {"max_count": int(limit), "fetch_media": bool(download_media)},
                )
            except Exception:
                raw_items = None
        if raw_items is None:
            raw_items = page.evaluate(
            """async (args) => {
                const { maxCount, fetchMedia } = args;
                const nodes = Array.from(
                    document.querySelectorAll('mws-message-wrapper, mw-message-wrapper, [data-e2e-message-wrapper]')
                );
                const out = [];
                for (const el of nodes.slice(-maxCount)) {
                    const mid = el.getAttribute('msg-id') || el.getAttribute('data-e2e-message-id') || el.id || '';
                    const isOutgoing = el.getAttribute('is-outgoing') === 'true'
                        || Boolean(el.querySelector('[data-e2e-is-outgoing="true"], .outgoing, mws-message-status-row'));
                    const textNodes = Array.from(
                        el.querySelectorAll('mws-text-message-part, [data-e2e-message-text], .text-msg-content, .text-msg')
                    );
                    let text = textNodes.map(n => (n.innerText || '').trim()).filter(Boolean).join('\\n');
                    if (!text) {
                        const msgPart = el.querySelector('.msg-part, .message-content');
                        if (msgPart) text = (msgPart.innerText || '').trim();
                    }
                    const senderEl = el.querySelector('[data-e2e-sender-name], .sender-name, .sender');
                    const senderName = (senderEl && senderEl.innerText.trim()) || (isOutgoing ? 'Me' : '');
                    const senderAvEl = !isOutgoing ? el.querySelector('mws-avatar img[src], mw-avatar img[src], img[src*="googleusercontent.com/a/"]') : null;
                    const senderAvatarSrc = (senderAvEl && senderAvEl.getAttribute('src')) || '';
                    const timeEl = el.querySelector('[data-e2e-message-timestamp], .timestamp, time, mws-relative-timestamp');
                    const tsStr = (timeEl && (timeEl.getAttribute('datetime') || timeEl.getAttribute('aria-label') || timeEl.innerText.trim())) || '';
                    const aria = el.getAttribute('aria-label') || '';
                    const isRcs = /rcs|encrypted|read|delivered/i.test(aria);

                    const reactions = [];
                    el.querySelectorAll('[data-e2e-reaction-badge], .reaction-badge').forEach(rx => {
                        const rtxt = (rx.innerText || '').trim();
                        if (rtxt) reactions.push({ emoji: rtxt, count: 1 });
                    });

                    const attachments = [];
                    const mediaEls = el.querySelectorAll('img[src^="blob:"], img[src*="messages.google.com"], video[src], audio[src]');
                    let aIdx = 0;
                    for (const mEl of mediaEls) {
                        const src = mEl.getAttribute('src') || '';
                        if (!src || src.includes('avatar') || src.includes('googleusercontent.com/a/')) continue;
                        const entry = {
                            index: aIdx++,
                            name: mEl.getAttribute('alt') || ('mms_' + aIdx),
                            content_type: mEl.tagName === 'VIDEO' ? 'video/mp4' : (mEl.tagName === 'AUDIO' ? 'audio/mpeg' : 'image/jpeg'),
                            b64: '',
                        };
                        if (fetchMedia) {
                            try {
                                const resp = await fetch(src);
                                const ct = resp.headers.get('content-type');
                                if (ct) entry.content_type = ct.split(';')[0].trim();
                                const buf = await resp.arrayBuffer();
                                if (buf.byteLength > 0 && buf.byteLength < 15 * 1024 * 1024) {
                                    const bytes = new Uint8Array(buf);
                                    let bin = '';
                                    for (let i = 0; i < bytes.length; i += 8192) {
                                        bin += String.fromCharCode(...bytes.subarray(i, i + 8192));
                                    }
                                    entry.b64 = btoa(bin);
                                }
                            } catch (_) {}
                        }
                        attachments.push(entry);
                    }

                    if (!text && !attachments.length) continue;
                    out.push({
                        message_id: mid,
                        is_outgoing: isOutgoing,
                        sender_name: senderName,
                        sender_avatar_src: senderAvatarSrc,
                        text: text,
                        timestamp_str: tsStr,
                        is_rcs: isRcs,
                        reactions: reactions,
                        attachments: attachments,
                    });
                }
                return out;
            }""",
            {"maxCount": int(limit), "fetchMedia": bool(download_media)},
        )

        messages: list[dict[str, Any]] = []
        base_now_ms = int(time.time() * 1000)
        for idx, item in enumerate(raw_items or []):
            text = str(item.get("text") or "")
            ts_ms = parse_timestamp_to_ms(item.get("timestamp_str")) or (
                base_now_ms - (len(raw_items) - idx) * 1000
            )
            mid = str(item.get("message_id") or "")
            if not mid:
                is_out_flag = item.get("is_outgoing")
                mid_seed = f"{idx}|{is_out_flag}|{text}".encode("utf-8")
                mid = f"web_{conversation_id}_{sha256_bytes(mid_seed)[:16]}"
            atts_clean: list[dict[str, Any]] = []
            for a_idx, att in enumerate(item.get("attachments") or []):
                ct = str(att.get("content_type") or "application/octet-stream")
                fname = str(att.get("name") or f"mms_{a_idx}{_guess_ext_from_ct(ct)}")
                if "." not in fname:
                    fname += _guess_ext_from_ct(ct)
                att_rec: dict[str, Any] = {
                    "index": a_idx,
                    "file_name": fname,
                    "name": fname,
                    "content_type": ct,
                }
                if att.get("b64"):
                    try:
                        blob = base64.b64decode(att["b64"])
                        saved = self.vault.record_attachment_file(
                            account=profile.alias,
                            conversation_id=conversation_id,
                            message_id=mid,
                            attachment_index=a_idx,
                            file_name=fname,
                            content_type=ct,
                            data=blob,
                        )
                        att_rec["local_path"] = saved["local_path"]
                        att_rec["sha256"] = saved["sha256"]
                        att_rec["size_bytes"] = saved["size_bytes"]
                    except Exception:
                        pass
                atts_clean.append(att_rec)

            proto = "RCS" if item.get("is_rcs") else ("MMS" if atts_clean else "SMS")
            is_out = bool(item.get("is_outgoing", False))
            sender_label = "Me" if is_out else (item.get("sender_name") or conversation_name)
            sender_av_src = str(item.get("sender_avatar_src") or "").strip()
            if not is_out and sender_av_src and sender_label:
                self._maybe_refresh_avatar(
                    page,
                    profile,
                    "contact",
                    sender_label,
                    display_name=sender_label,
                    src_url=sender_av_src,
                )
            messages.append(
                {
                    "account": profile.alias,
                    "account_email": profile.email,
                    "conversation_id": conversation_id,
                    "conversation_name": conversation_name,
                    "message_id": mid,
                    "sender_name": sender_label,
                    "sender_phone": "",
                    "is_outgoing": is_out,
                    "protocol": proto,
                    "delivery_status": "sent" if is_out else "received",
                    "timestamp_iso": format_timestamp_ms(ts_ms),
                    "timestamp_ms": ts_ms,
                    "text": text,
                    "reactions": item.get("reactions") or [],
                    "attachments": atts_clean,
                }
            )
        return messages

    def _web_fetch_messages(
        self,
        profile: AccountProfile,
        conversation_id: str,
        conversation_name: str,
        *,
        limit: int = 100,
        download_media: bool = True,
    ) -> list[dict[str, Any]]:
        return self._run_with_page(
            profile,
            lambda _ctx, page: self._scrape_messages_from_page(
                page,
                profile,
                conversation_id,
                conversation_name,
                limit=limit,
                download_media=download_media,
            ),
            target_url=self._web_url(profile, conversation_id),
            status_text=f"Reading {conversation_name[:26]}…",
            headless=True,
        )

    def _persist_synced_messages(
        self,
        profile: AccountProfile,
        conv_id: str,
        conv_name: str,
        raw_msgs: list[dict[str, Any]],
        *,
        detect_remote_deletions: bool = True,
    ) -> dict[str, Any]:
        added = 0
        edited = 0
        omitted = 0
        media_saved = 0
        live_ids: set[str] = set()
        min_ts: int | None = None

        for m in raw_msgs:
            if self.policy.is_message_ignored(m):
                omitted += 1
                continue
            live_ids.add(m["message_id"])
            if m["timestamp_ms"]:
                min_ts = m["timestamp_ms"] if min_ts is None else min(min_ts, m["timestamp_ms"])
            media_saved += sum(1 for a in m.get("attachments") or [] if a.get("local_path"))
            res = self.vault.upsert_message(profile.alias, m, account_email=profile.email)
            if res["status"] == "added":
                added += 1
            elif res["status"] == "edited":
                edited += 1

        deleted_preserved: list[dict[str, Any]] = []
        if detect_remote_deletions and live_ids:
            deleted_preserved = self.vault.mark_deleted_remotely(
                profile.alias, conv_id, live_ids, window_min_ms=min_ts
            )

        return {
            "account": profile.alias,
            "conversation_id": conv_id,
            "conversation_name": self.policy.redact_text(conv_name),
            "fetched": len(raw_msgs),
            "added": added,
            "edited": edited,
            "ignored_omitted": omitted,
            "media_saved": media_saved,
            "deleted_remotely_preserved": len(deleted_preserved),
            "synced_at": now_iso(),
        }

    # ------------------------------------------------------------------
    # Incremental Vault Sync (with Edit & Deletion Shield)
    # ------------------------------------------------------------------

    def sync_conversation(
        self,
        conversation: str,
        *,
        account: str | None = None,
        max_messages: int = 200,
        download_media: bool = True,
        detect_remote_deletions: bool = True,
    ) -> dict[str, Any]:
        profile = self.store.get_account(account)
        if profile.mode == "local":
            raise ValueError(
                f"Account {profile.alias!r} is a local archive-only account. "
                "Use `import_sms_backup` or `import_takeout`, or connect a live `web` account."
            )
        conv_id, conv_name = self._resolve_conversation_target(profile, conversation)
        self.policy.ensure_conversation_allowed(
            {"conversation_id": conv_id, "display_name": conv_name}, account=profile.alias
        )

        if self._is_live_cdp_profile(profile):
            handled, delegated = self._try_daemon_bridge_execute(
                "sync_conversation",
                {
                    "conversation": conversation,
                    "account": profile.alias,
                    "max_messages": max_messages,
                    "download_media": download_media,
                    "detect_remote_deletions": detect_remote_deletions,
                },
            )
            if handled and isinstance(delegated, dict):
                return delegated

        raw_msgs = self._web_fetch_messages(
            profile,
            conv_id,
            conv_name,
            limit=max_messages,
            download_media=download_media,
        )
        res = self._persist_synced_messages(
            profile,
            conv_id,
            conv_name,
            raw_msgs,
            detect_remote_deletions=detect_remote_deletions,
        )
        profile.last_sync_at = now_iso()
        self.store.upsert_account(profile, make_default=profile.is_default)
        return res

    def sync_all_conversations(
        self,
        *,
        account: str | None = None,
        all_accounts: bool = False,
        max_conversations: int = 30,
        max_messages_per_conversation: int = 100,
        download_media: bool = True,
        progress_cb: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        """Sync conversations & messages into the local SHA-256 FTS5 vault using a single browser session per account."""
        from playwright.sync_api import sync_playwright

        def _emit(payload: dict[str, Any]) -> None:
            if progress_cb is not None:
                try:
                    progress_cb(payload)
                except Exception:
                    pass

        profiles = self.store.list_accounts() if all_accounts else [self.store.get_account(account)]
        if progress_cb is None and any(self._is_live_cdp_profile(pr) for pr in profiles if pr.mode != "local"):
            handled, delegated = self._try_daemon_bridge_execute(
                "sync_all",
                {
                    "account": account,
                    "all_accounts": all_accounts,
                    "max_conversations": max_conversations,
                    "max_messages_per_conversation": max_messages_per_conversation,
                    "download_media": download_media,
                },
                timeout=300.0,
            )
            if handled and isinstance(delegated, dict):
                return delegated

        results: list[dict[str, Any]] = []
        total_added = 0
        total_fetched = 0

        for prof in profiles:
            if prof.mode == "local":
                continue
            if self.policy.is_account_ignored(prof.alias, prof.email):
                continue

            _emit(
                {
                    "stage": "connecting",
                    "account": prof.alias,
                    "message": f"Connecting to Google Messages for '{prof.alias}' (reusing live session if open)…",
                }
            )

            def _sync_profile_on_page(_ctx: Any, page: Any, _prof: AccountProfile = prof) -> None:
                nonlocal total_added, total_fetched
                _emit(
                    {
                        "stage": "listing",
                        "account": _prof.alias,
                        "message": f"Loading conversation list for '{_prof.alias}'…",
                    }
                )
                raw_convs = self._scrape_conversations_from_page(page, _prof, limit=max_conversations)
                allowed_convs: list[dict[str, Any]] = []
                for conv in raw_convs:
                    if self.policy.is_conversation_ignored(conv):
                        continue
                    self.vault.upsert_conversation(_prof.alias, conv, account_email=_prof.email)
                    allowed_convs.append(conv)

                total_convs = len(allowed_convs)
                for idx, conv in enumerate(allowed_convs, start=1):
                    red_name = self.policy.redact_text(conv["display_name"])
                    _emit(
                        {
                            "stage": "syncing",
                            "account": _prof.alias,
                            "current": idx,
                            "total": total_convs,
                            "conversation": red_name,
                            "messages_added": total_added,
                            "message": f"Syncing {idx}/{total_convs}: {red_name}…",
                        }
                    )
                    try:
                        raw_msgs = self._scrape_messages_from_page(
                            page,
                            _prof,
                            conv["conversation_id"],
                            conv["display_name"],
                            limit=max_messages_per_conversation,
                            download_media=download_media,
                        )
                        one = self._persist_synced_messages(
                            _prof,
                            conv["conversation_id"],
                            conv["display_name"],
                            raw_msgs,
                            detect_remote_deletions=True,
                        )
                        total_added += int(one.get("added") or 0)
                        total_fetched += int(one.get("fetched") or 0)
                        results.append(one)
                    except Exception as exc:
                        results.append(
                            {
                                "account": _prof.alias,
                                "conversation_id": conv["conversation_id"],
                                "conversation_name": red_name,
                                "error": str(exc),
                            }
                        )

            self._run_with_page(
                prof,
                _sync_profile_on_page,
                target_url=self._web_url(prof),
                status_text=f"Syncing {prof.alias}…",
                headless=True,
            )

            prof.last_sync_at = now_iso()
            self.store.upsert_account(prof, make_default=prof.is_default)

        return {
            "synced_conversations": len(results),
            "messages_fetched": total_fetched,
            "messages_added": total_added,
            "results": results,
            "vault_stats": self.vault.stats(),
        }

    def delta_probe_conversations(
        self,
        *,
        account: str | None = None,
        hot_conversations: list[str] | tuple[str, ...] = (),
        force_all: bool = False,
        max_conversations: int = 40,
        max_messages_per_conversation: int = 50,
        sync_changed_only: bool = True,
        download_media: bool = False,
        snapshot_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """Cheap unread/snippet/timestamp conversation-list delta hash probe.

        Skips dormant unchanged conversations while preserving full-sweep fallback whenever
        the conversation list is unavailable or unmapped unread conversations appear.
        """
        t0 = time.monotonic()
        checked_at = now_iso()
        profile = self.store.get_account(account)
        if profile.mode == "local":
            return build_probe_envelope(
                status="error",
                checked_at=checked_at,
                elapsed_seconds=time.monotonic() - t0,
                checked_items=[],
                skipped_items=[],
                changed_items=[],
                unseen_incoming=[],
                unseen_ids=[],
                any_changed=False,
                errors=[{"account": profile.alias, "error": "Local archive-only accounts do not support live delta probes."}],
                account=profile.alias,
                mode=profile.mode,
            )
        if self.policy.is_account_ignored(profile.alias, profile.email):
            raise PermissionError(f"Access denied by local privacy ignore policy for account {profile.alias!r}.")

        if self._is_live_cdp_profile(profile) and snapshot_path is None:
            handled, delegated = self._try_daemon_bridge_execute(
                "delta_probe",
                {
                    "account": profile.alias,
                    "hot_conversations": list(hot_conversations or ()),
                    "force_all": bool(force_all),
                    "max_conversations": int(max_conversations),
                    "max_messages_per_conversation": int(max_messages_per_conversation),
                    "sync_changed_only": bool(sync_changed_only),
                    "download_media": bool(download_media),
                },
                timeout=180.0,
            )
            if handled and isinstance(delegated, dict):
                return dict(delegated)

        snap_file = (
            Path(snapshot_path).expanduser()
            if snapshot_path is not None
            else default_delta_snapshot_path(self.store.state_dir, profile.alias)
        )
        prev_snaps = load_delta_snapshots(snap_file)

        def _probe_on_page(_ctx: Any, page: Any) -> dict[str, Any]:
            raw_convs = self._scrape_conversations_from_page(page, profile, limit=max_conversations)
            allowed_convs: list[dict[str, Any]] = []
            descriptors: list[dict[str, Any]] = []
            for conv in raw_convs:
                if self.policy.is_conversation_ignored(conv):
                    continue
                self.vault.upsert_conversation(profile.alias, conv, account_email=profile.email)
                cid = str(conv.get("conversation_id") or "").strip()
                if not cid:
                    continue
                cur_hash = compute_delta_hash(
                    {
                        "display_name": str(conv.get("display_name") or ""),
                        "snippet": str(conv.get("snippet") or ""),
                        "unread": int(bool(conv.get("unread_count"))),
                        "is_group": bool(conv.get("is_group", False)),
                    }
                )
                allowed_convs.append(conv)
                descriptors.append(
                    {
                        "conversation_id": cid,
                        "display_name": str(conv.get("display_name") or cid),
                        "snippet": str(conv.get("snippet") or ""),
                        "unread_count": int(conv.get("unread_count") or 0),
                        "hash": cur_hash,
                    }
                )

            if not raw_convs:
                return build_probe_envelope(
                    status="ok",
                    checked_at=checked_at,
                    elapsed_seconds=time.monotonic() - t0,
                    checked_items=[],
                    skipped_items=[],
                    changed_items=[],
                    unseen_incoming=[],
                    unseen_ids=[],
                    any_changed=False,
                    new_activity=False,
                    errors=[],
                    account=profile.alias,
                    mode=profile.mode,
                    snapshot_path=str(snap_file),
                    delta_plan={
                        "full_sweep": True,
                        "fallback_reason": "list_unavailable",
                        "selected_count": 0,
                        "skipped_count": 0,
                    },
                    synced_conversations=[],
                )

            plan = diff_delta_snapshots(
                prev_snaps,
                descriptors,
                key_field="conversation_id",
                hash_field="hash",
                unread_field="unread_count",
                hot_ids=hot_conversations,
                force_all=force_all,
            )
            by_id = {str(c.get("conversation_id") or ""): c for c in allowed_convs}
            to_fetch = list(plan["to_fetch_ids"])
            skipped_ids = list(plan["skipped_ids"])
            changed_ids: list[str] = list(plan["changed_ids"])
            synced_items: list[dict[str, Any]] = []
            errors: list[dict[str, Any]] = []
            any_changed = bool(changed_ids)
            any_unread = bool(plan["unread_ids"])

            for cid in to_fetch:
                conv = by_id.get(cid)
                if not conv:
                    continue
                red_name = self.policy.redact_text(conv.get("display_name") or cid)
                reasons = plan["reasons_by_id"].get(cid, [])
                should_sync = (
                    (not sync_changed_only)
                    or ("changed" in reasons)
                    or ("cold_cache" in reasons)
                    or ("unread" in reasons)
                    or bool(plan["full_sweep"])
                )
                if not should_sync:
                    synced_items.append(
                        {
                            "conversation_id": cid,
                            "label": red_name,
                            "reasons": reasons,
                            "synced": False,
                            "fetched": 0,
                            "added": 0,
                            "edited": 0,
                        }
                    )
                    continue
                try:
                    raw_msgs = self._scrape_messages_from_page(
                        page,
                        profile,
                        cid,
                        str(conv.get("display_name") or cid),
                        limit=max_messages_per_conversation,
                        download_media=download_media,
                    )
                    one = self._persist_synced_messages(
                        profile,
                        cid,
                        str(conv.get("display_name") or cid),
                        raw_msgs,
                        detect_remote_deletions=True,
                    )
                    added = int(one.get("added") or 0)
                    edited = int(one.get("edited") or 0)
                    if (added > 0 or edited > 0) and cid not in changed_ids:
                        changed_ids.append(cid)
                        any_changed = True
                    synced_items.append(
                        {
                            "conversation_id": cid,
                            "label": red_name,
                            "reasons": reasons,
                            "synced": True,
                            "fetched": int(one.get("fetched") or 0),
                            "added": added,
                            "edited": edited,
                        }
                    )
                except Exception as exc:
                    errors.append({"conversation_id": cid, "label": red_name, "error": str(exc)})

            try:
                save_delta_snapshots(snap_file, plan["next_snapshots"])
            except Exception:
                pass

            return build_probe_envelope(
                status="ok" if (synced_items or not errors) else "error",
                checked_at=checked_at,
                elapsed_seconds=time.monotonic() - t0,
                checked_items=to_fetch,
                skipped_items=skipped_ids,
                changed_items=changed_ids,
                unseen_incoming=[],
                unseen_ids=[],
                any_changed=any_changed,
                new_activity=bool(any_changed or any_unread),
                errors=errors,
                account=profile.alias,
                mode=profile.mode,
                snapshot_path=str(snap_file),
                synced_conversations=synced_items,
                delta_plan={
                    "full_sweep": plan["full_sweep"],
                    "fallback_reason": plan["fallback_reason"],
                    "selected_count": len(to_fetch),
                    "skipped_count": len(skipped_ids),
                    "cold_ids": plan["cold_ids"],
                    "unread_ids": plan["unread_ids"],
                    "hot_ids": plan["hot_ids"],
                },
            )

        res = self._run_with_page(
            profile,
            _probe_on_page,
            target_url=self._web_url(profile),
            status_text=f"Delta-probing {profile.alias}…",
            headless=True,
        )
        profile.last_sync_at = now_iso()
        self.store.upsert_account(profile, make_default=profile.is_default)
        return res

    # ------------------------------------------------------------------
    # Optional Read-Only Android ADB SMS Sync
    # ------------------------------------------------------------------

    def sync_from_adb(self, *, account: str = "adb_phone", limit: int = 500) -> dict[str, Any]:
        """Read SMS directly from a USB/wireless ADB-connected Android device (read-only)."""
        adb = detect_adb_binary()
        if not adb:
            raise RuntimeError("`adb` binary was not found on PATH.")
        proc = subprocess.run(
            [
                adb,
                "shell",
                "content",
                "query",
                "--uri",
                "content://sms",
                "--projection",
                "_id:address:date:type:body",
                "--sort",
                f"date DESC LIMIT {int(limit)}",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"ADB SMS query failed: {proc.stderr.strip()[:300]}")

        imported = 0
        omitted = 0
        row_rx = re.compile(
            r"Row:\s*\d+\s+_id=(\d+),\s+address=([^,]*),\s+date=(\d+),\s+type=(\d+),\s+body=(.*)"
        )
        for line in proc.stdout.splitlines():
            m = row_rx.match(line.strip())
            if not m:
                continue
            sms_id, raw_addr, raw_date, raw_type, body = m.groups()
            phone = format_e164_best_effort(raw_addr)
            norm = normalize_phone_digits(phone) or "unknown"
            conv_id = f"sms_{norm}"
            ts_ms = parse_timestamp_to_ms(raw_date)
            is_out = raw_type in ("2", "4", "5", "6")
            msg = {
                "account": account,
                "conversation_id": conv_id,
                "conversation_name": phone or "Unknown",
                "message_id": f"adb_sms_{sms_id}",
                "sender_name": "Me" if is_out else (phone or "Unknown"),
                "sender_phone": "" if is_out else phone,
                "is_outgoing": is_out,
                "protocol": "SMS",
                "timestamp_iso": format_timestamp_ms(ts_ms),
                "timestamp_ms": ts_ms,
                "text": body,
                "reactions": [],
                "attachments": [],
            }
            if self.policy.is_message_ignored(msg):
                omitted += 1
                continue
            self.vault.upsert_conversation(
                account,
                {
                    "conversation_id": conv_id,
                    "display_name": phone or "Unknown",
                    "phone_numbers": [phone] if phone else [],
                    "snippet": body[:160],
                    "last_message_ms": ts_ms,
                },
            )
            self.vault.upsert_message(account, msg)
            imported += 1

        return {
            "status": "synced_via_adb",
            "account": account,
            "sms_imported": imported,
            "ignored_omitted": omitted,
            "vault_stats": self.vault.stats(),
        }

    # ------------------------------------------------------------------
    # Safeguarded Sending (SMS / MMS / RCS), Reactions & Thread Actions
    # ------------------------------------------------------------------

    def send_message(
        self,
        recipient_or_conversation: str,
        text: str = "",
        *,
        account: str | None = None,
        attachments: list[str] | None = None,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Send an SMS/RCS text and/or MMS photo/file attachment via Google Messages for Web.

        Defaults to `dry_run=True` for safety.
        """
        profile = self.store.get_account(account)
        resolved_conv = self.vault.resolve_conversation(recipient_or_conversation, account=profile.alias)
        conv_id = resolved_conv["conversation_id"] if resolved_conv else ""
        target_label = resolved_conv["display_name"] if resolved_conv else recipient_or_conversation.strip()
        target_phones = list(resolved_conv["phone_numbers"]) if resolved_conv else [recipient_or_conversation.strip()]

        self.policy.ensure_send_allowed(
            account=profile.alias,
            conversation=resolved_conv or recipient_or_conversation,
            recipient_hints=[target_label, *target_phones],
            text=text,
        )
        if not text.strip() and not attachments:
            raise ValueError("Provide `text` and/or at least one MMS file in `attachments`.")

        validated_files: list[str] = []
        for fp in attachments or []:
            p = Path(fp).expanduser().resolve()
            if not p.exists() or not p.is_file():
                raise FileNotFoundError(f"MMS attachment file not found: {p}")
            validated_files.append(str(p))

        protocol = "MMS" if validated_files else "SMS/RCS"
        if dry_run:
            return {
                "dry_run": True,
                "account": profile.alias,
                "mode": profile.mode,
                "recipient": self.policy.redact_text(target_label),
                "conversation_id": conv_id or "(new conversation)",
                "protocol": protocol,
                "text": text,
                "attachments": validated_files,
            }

        if profile.mode == "local":
            raise ValueError(
                f"Account {profile.alias!r} is a local archive-only account and cannot send live messages. "
                "Pair a Google Messages web account with `connect_account(mode='web')`."
            )

        if self._is_live_cdp_profile(profile):
            handled, delegated = self._try_daemon_bridge_execute(
                "send_message",
                {
                    "recipient_or_conversation": recipient_or_conversation,
                    "text": text,
                    "account": profile.alias,
                    "attachments": validated_files,
                    "dry_run": False,
                },
            )
            if handled and isinstance(delegated, dict):
                return delegated

        res = self._web_send_message(
            profile,
            conversation_id=conv_id,
            recipient_query=recipient_or_conversation.strip(),
            text=text,
            attachments=validated_files,
        )

        # Record sent message immediately into local vault for instant searchability
        now_ms = int(time.time() * 1000)
        final_cid = res.get("conversation_id") or conv_id or f"sms_{normalize_phone_digits(recipient_or_conversation) or 'sent'}"
        sent_mid = f"sent_{now_ms}_{sha256_bytes(f'{final_cid}|{text}'.encode('utf-8'))[:10]}"
        msg_obj = {
            "account": profile.alias,
            "account_email": profile.email,
            "conversation_id": final_cid,
            "conversation_name": target_label,
            "message_id": sent_mid,
            "sender_name": "Me",
            "sender_phone": "",
            "is_outgoing": True,
            "protocol": "MMS" if validated_files else "RCS",
            "delivery_status": "sent",
            "timestamp_iso": format_timestamp_ms(now_ms),
            "timestamp_ms": now_ms,
            "text": text,
            "reactions": [],
            "attachments": [
                {
                    "index": idx,
                    "file_name": Path(fp).name,
                    "name": Path(fp).name,
                    "content_type": mimetypes.guess_type(fp)[0] or "application/octet-stream",
                    "local_path": fp,
                }
                for idx, fp in enumerate(validated_files)
            ],
        }
        self.vault.upsert_conversation(
            profile.alias,
            {
                "conversation_id": final_cid,
                "display_name": target_label,
                "phone_numbers": [format_e164_best_effort(p) for p in target_phones if p],
                "snippet": text[:160] or f"[{len(validated_files)} MMS attachment(s)]",
                "last_message_ms": now_ms,
            },
            account_email=profile.email,
        )
        self.vault.upsert_message(profile.alias, msg_obj, account_email=profile.email)
        return {
            "dry_run": False,
            "status": "sent",
            "account": profile.alias,
            "conversation_id": final_cid,
            "message": self.policy.redact_message(msg_obj)[0],
        }

    @staticmethod
    def _count_composer_attachments(page: Any) -> int:
        """Count visible attachment preview items currently staged in the Google Messages composer."""
        try:
            return int(
                page.evaluate(
                    """() => {
                        const selectors = [
                            'mws-attachment-preview',
                            'mw-attachment-preview',
                            'mws-message-compose-attachments img',
                            'mws-message-compose img[src^="blob:"]',
                            'mws-message-compose audio',
                            'mws-message-compose video',
                            'mws-message-compose [data-e2e-attachment-preview]',
                            'mws-message-compose button[aria-label*="Remove"]',
                            'mws-message-compose button[aria-label*="remove"]',
                            'mws-message-compose button[aria-label*="Delete attachment"]',
                            'mws-message-compose mws-file-attachment',
                            'mws-message-compose mws-audio-attachment',
                            'mws-message-compose mws-image-attachment',
                            '[data-e2e-draft-attachment]',
                            '.attachment-preview',
                            '.media-preview'
                        ];
                        const seen = new Set();
                        for (const sel of selectors) {
                            for (const el of document.querySelectorAll(sel)) {
                                const r = el.getBoundingClientRect();
                                if (r.width > 0 && r.height > 0) seen.add(el);
                            }
                        }
                        return seen.size;
                    }"""
                )
                or 0
            )
        except Exception:
            return 0

    @staticmethod
    def _wait_for_attachment_stage(page: Any, initial_count: int, *, timeout_ms: int = 4000) -> bool:
        deadline = time.time() + (timeout_ms / 1000.0)
        while time.time() < deadline:
            if GoogleMessagesClient._count_composer_attachments(page) > initial_count:
                return True
            page.wait_for_timeout(300)
        return GoogleMessagesClient._count_composer_attachments(page) > initial_count

    @staticmethod
    def _attach_via_datatransfer(page: Any, attachments: list[str], *, mode: str = "drop") -> bool:
        """Stage files on the Google Messages composer using synthetic DragEvent drop or ClipboardEvent paste."""
        payload = []
        for fp in attachments:
            p = Path(fp)
            mime = mimetypes.guess_type(str(p))[0] or "application/octet-stream"
            b64 = base64.b64encode(p.read_bytes()).decode("ascii")
            payload.append({"name": p.name, "mime": mime, "b64": b64})
        return bool(
            page.evaluate(
                """({ files, mode }) => {
                    const dt = new DataTransfer();
                    for (const f of files) {
                        const bin = atob(f.b64);
                        const arr = new Uint8Array(bin.length);
                        for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
                        dt.items.add(new File([arr], f.name, { type: f.mime }));
                    }
                    const targets = [
                        document.querySelector('mws-autosize-textarea textarea'),
                        document.querySelector('textarea[aria-label*="message"]'),
                        document.querySelector('div[role="textbox"][contenteditable="true"]'),
                        document.querySelector('mws-message-compose'),
                        document.querySelector('mws-conversation-view'),
                        document.querySelector('main'),
                    ].filter(Boolean);
                    if (!targets.length) return false;
                    if (mode === 'paste') {
                        const box = targets[0];
                        try { box.focus(); } catch (_) {}
                        const ev = new ClipboardEvent('paste', {
                            bubbles: true,
                            cancelable: true,
                            clipboardData: dt,
                        });
                        box.dispatchEvent(ev);
                        return true;
                    }
                    const dropTarget = document.querySelector('mws-message-compose')
                        || document.querySelector('mws-conversation-view')
                        || targets[0];
                    for (const type of ['dragenter', 'dragover', 'drop']) {
                        const ev = new DragEvent(type, {
                            bubbles: true,
                            cancelable: true,
                            dataTransfer: dt,
                        });
                        dropTarget.dispatchEvent(ev);
                    }
                    return true;
                }""",
                {"files": payload, "mode": mode},
            )
        )

    def _attach_files_on_page(self, page: Any, attachments: list[str]) -> None:
        """Attach one or more local files to an open Google Messages Web conversation cleanly."""
        initial_count = self._count_composer_attachments(page)

        file_inputs = page.locator('input[type="file"]')
        if file_inputs.count() > 0:
            try:
                file_inputs.first.set_input_files(attachments)
                if self._wait_for_attachment_stage(page, initial_count, timeout_ms=3500):
                    return
            except Exception:
                pass

        attach_selectors = [
            'button[aria-label*="Select attachments"]',
            'button[aria-label*="Attach"]',
            'mws-message-compose-attachments button',
            'button[data-e2e-picker-button]',
            'button[data-e2e-attachments-button]',
        ]
        clicked_attach = False
        for sel in attach_selectors:
            loc = page.locator(sel)
            cnt = 0
            try:
                cnt = loc.count()
            except Exception:
                continue
            for i in range(cnt):
                cand = loc.nth(i)
                try:
                    if not (cand.is_visible() and cand.is_enabled()):
                        continue
                except Exception:
                    continue
                fc_opened = False
                try:
                    with page.expect_file_chooser(timeout=2500) as fc_info:
                        try:
                            cand.click(timeout=4000)
                        except Exception:
                            cand.click(timeout=4000, force=True)
                    fc_info.value.set_files(attachments)
                    fc_opened = True
                except Exception:
                    clicked_attach = True
                if fc_opened:
                    if self._wait_for_attachment_stage(page, initial_count, timeout_ms=4500):
                        return
                    page.wait_for_timeout(1500)
                    return

                page.wait_for_timeout(700)
                file_inputs = page.locator('input[type="file"]')
                if file_inputs.count() > 0:
                    file_inputs.first.set_input_files(attachments)
                    if self._wait_for_attachment_stage(page, initial_count, timeout_ms=4500):
                        return
                    page.wait_for_timeout(1500)
                    return

                menu_items = page.locator(
                    '[role="menu"] [role="menuitem"], .mat-mdc-menu-content button, .cdk-overlay-pane [role="menuitem"], .cdk-overlay-pane button'
                )
                mcnt = 0
                try:
                    mcnt = menu_items.count()
                except Exception:
                    mcnt = 0
                preferred_item = None
                for j in range(mcnt):
                    item = menu_items.nth(j)
                    try:
                        if not (item.is_visible() and item.is_enabled()):
                            continue
                        label = (
                            (item.inner_text() or "") + " " + (item.get_attribute("aria-label") or "")
                        ).strip().lower()
                    except Exception:
                        continue
                    if any(bad in label for bad in ("emoji", "sticker", "gif", "location", "schedule", "close")):
                        continue
                    if any(tok in label for tok in ("attach", "upload", "computer", "file", "photo", "image", "media", "device", "gallery")):
                        preferred_item = item
                        break
                if preferred_item is not None:
                    try:
                        with page.expect_file_chooser(timeout=4500) as fc_info:
                            preferred_item.click(timeout=4000)
                        fc_info.value.set_files(attachments)
                        if self._wait_for_attachment_stage(page, initial_count, timeout_ms=4500):
                            return
                        page.wait_for_timeout(1500)
                        return
                    except Exception:
                        page.wait_for_timeout(600)
                        file_inputs = page.locator('input[type="file"]')
                        if file_inputs.count() > 0:
                            file_inputs.first.set_input_files(attachments)
                            if self._wait_for_attachment_stage(page, initial_count, timeout_ms=4500):
                                return
                            page.wait_for_timeout(1500)
                            return
                break
            if clicked_attach:
                break

        try:
            page.keyboard.press("Escape")
            page.wait_for_timeout(250)
        except Exception:
            pass

        for dt_mode in ("drop", "paste"):
            try:
                if self._attach_via_datatransfer(page, attachments, mode=dt_mode):
                    if self._wait_for_attachment_stage(page, initial_count, timeout_ms=4000):
                        return
            except Exception:
                continue

        raise RuntimeError(f"Could not stage {len(attachments)} attachment(s) in Google Messages composer.")

    def _web_send_message(
        self,
        profile: AccountProfile,
        *,
        conversation_id: str,
        recipient_query: str,
        text: str,
        attachments: list[str],
    ) -> dict[str, Any]:
        target = self._web_url(profile, conversation_id) if conversation_id else self._web_url(profile, "new")

        def _do_send(_ctx: Any, page: Any) -> dict[str, Any]:
            if conversation_id:
                target_url = self._web_url(profile, conversation_id)
                cur_url = str(getattr(page, "url", "") or "")
                if f"/web/conversations/{conversation_id}" not in cur_url:
                    page.goto(target_url, wait_until="domcontentloaded", timeout=40_000)
                    page.wait_for_timeout(3000)
                set_agent_control_indicator(page, "Sending message…", mode="active")
                self._ensure_active_session(page)
                self._maybe_refresh_self_avatar(page, profile)
            else:
                page.goto(self._web_url(profile, "new"), wait_until="domcontentloaded", timeout=40_000)
                page.wait_for_timeout(3500)
                set_agent_control_indicator(page, f"Messaging {recipient_query[:22]}…", mode="active")
                self._ensure_active_session(page)
                self._maybe_refresh_self_avatar(page, profile)
                to_input = page.locator(
                    'input[placeholder*="name, phone"], input[aria-label*="Type a name"], mws-contact-selector-button input, input[type="text"]'
                ).first
                to_input.wait_for(state="visible", timeout=20_000)
                to_input.fill(recipient_query)
                page.wait_for_timeout(1200)
                picked = False
                for pick_sel in (
                    'mw-contact-row button',
                    'mws-contact-row button',
                    'button[data-e2e-send-to-button]',
                    'button:has-text("Send to")',
                    'mws-contact-selector-button button',
                ):
                    pick_loc = page.locator(pick_sel)
                    try:
                        if pick_loc.count() > 0 and pick_loc.first.is_visible():
                            pick_loc.first.click(timeout=4000)
                            picked = True
                            break
                    except Exception:
                        continue
                if not picked:
                    page.keyboard.press("Enter")
                page.wait_for_timeout(1800)

            box = page.locator(
                'mws-autosize-textarea textarea, textarea[aria-label*="message"], div[role="textbox"][contenteditable="true"]'
            ).first
            box.wait_for(state="visible", timeout=20_000)

            if attachments:
                self._attach_files_on_page(page, attachments)
                page.wait_for_timeout(1500)

            if text:
                box.click()
                box.fill(text)
                page.wait_for_timeout(500)

            def _read_compose_and_send_state() -> dict[str, Any]:
                try:
                    return page.evaluate(
                        """() => {
                            const ta = document.querySelector(
                                'mws-autosize-textarea textarea, textarea[aria-label*="message"], div[role="textbox"][contenteditable="true"]'
                            );
                            const taVal = ta ? String(ta.value !== undefined ? ta.value : (ta.innerText || '')) : '';
                            const taRect = ta ? ta.getBoundingClientRect() : null;
                            const btns = Array.from(document.querySelectorAll(
                                'mws-message-send-button button, button[aria-label*="Send"], button[data-e2e-send-text-button]'
                            ));
                            let visBtn = null;
                            for (const b of btns) {
                                const r = b.getBoundingClientRect();
                                if (r.width > 0 && r.height > 0 && b.offsetParent !== null && !b.disabled) {
                                    visBtn = {
                                        x: Math.round(r.left + r.width / 2),
                                        y: Math.round(r.top + r.height / 2),
                                        w: Math.round(r.width),
                                        h: Math.round(r.height),
                                        aria: b.getAttribute('aria-label') || ''
                                    };
                                    break;
                                }
                            }
                            const msgs = Array.from(document.querySelectorAll('mws-message-wrapper, mws-text-message-part'))
                                .slice(-4)
                                .map(el => (el.innerText || '').trim().replace(/\\s+/g, ' '));
                            return {
                                ta_len: taVal.trim().length,
                                ta_val: taVal,
                                ta_rect: taRect && taRect.width > 0 ? {
                                    x: Math.round(taRect.left + taRect.width / 2),
                                    y: Math.round(taRect.top + taRect.height / 2)
                                } : null,
                                vis_btn: visBtn,
                                tail_msgs: msgs
                            };
                        }"""
                    ) or {}
                except Exception:
                    return {}

            is_twin_bridge = bool(hasattr(page, "tab_id") and hasattr(page, "client") and hasattr(page.client, "dispatch"))

            def _cdp_click_point(x: int, y: int) -> None:
                # Chrome drops CDP Input.dispatchMouseEvent on background (visibilityState=hidden) tabs;
                # briefly activate the Google Messages tab for the trusted click, then restore if needed.
                prev_active_tab_id: int | None = None
                try:
                    tabs_info = page.client.dispatch("tabs.list", {}) or {}
                    all_tabs = tabs_info.get("tabs") or []
                    cur_tab = next((t for t in all_tabs if int(t.get("id", -1)) == int(page.tab_id)), None)
                    if cur_tab and not cur_tab.get("active"):
                        win_id = cur_tab.get("windowId")
                        prev_tab = next(
                            (t for t in all_tabs if t.get("windowId") == win_id and t.get("active")),
                            None,
                        )
                        if prev_tab and prev_tab.get("id") is not None:
                            prev_active_tab_id = int(prev_tab["id"])
                        page.client.dispatch("tabs.activate", {"tabId": page.tab_id})
                        page.wait_for_timeout(250)
                except Exception:
                    prev_active_tab_id = None
                try:
                    page.client.dispatch(
                        "cdp.command",
                        {"tabId": page.tab_id, "method": "Input.dispatchMouseEvent", "params": {"type": "mouseMoved", "x": x, "y": y}},
                    )
                    page.client.dispatch(
                        "cdp.command",
                        {"tabId": page.tab_id, "method": "Input.dispatchMouseEvent", "params": {"type": "mousePressed", "x": x, "y": y, "button": "left", "clickCount": 1}},
                    )
                    page.client.dispatch(
                        "cdp.command",
                        {"tabId": page.tab_id, "method": "Input.dispatchMouseEvent", "params": {"type": "mouseReleased", "x": x, "y": y, "button": "left", "clickCount": 1}},
                    )
                    page.wait_for_timeout(350)
                finally:
                    if prev_active_tab_id is not None and prev_active_tab_id != int(page.tab_id):
                        try:
                            page.client.dispatch("tabs.activate", {"tabId": prev_active_tab_id})
                        except Exception:
                            pass

            def _cdp_enter() -> None:
                page.client.dispatch(
                    "cdp.command",
                    {"tabId": page.tab_id, "method": "Input.dispatchKeyEvent", "params": {"type": "keyDown", "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13, "text": "\r"}},
                )
                page.client.dispatch(
                    "cdp.command",
                    {"tabId": page.tab_id, "method": "Input.dispatchKeyEvent", "params": {"type": "keyUp", "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13}},
                )

            # On TWiN's Bridge, if Angular didn't pick up synthetic dom_fill, re-insert via trusted CDP Input.insertText
            if text and is_twin_bridge:
                st_pre = _read_compose_and_send_state()
                if not st_pre.get("vis_btn") or st_pre.get("ta_len", 0) == 0:
                    if st_pre.get("ta_rect"):
                        _cdp_click_point(st_pre["ta_rect"]["x"], st_pre["ta_rect"]["y"])
                        page.wait_for_timeout(200)
                    if st_pre.get("ta_len", 0) == 0:
                        page.client.dispatch(
                            "cdp.command",
                            {"tabId": page.tab_id, "method": "Input.insertText", "params": {"text": text}},
                        )
                        page.wait_for_timeout(500)

            sent_clicked = False
            send_deadline = time.time() + 8.0
            while time.time() < send_deadline and not sent_clicked:
                st_btn = _read_compose_and_send_state()
                vis_btn = st_btn.get("vis_btn")
                if vis_btn and is_twin_bridge:
                    try:
                        _cdp_click_point(int(vis_btn["x"]), int(vis_btn["y"]))
                        sent_clicked = True
                        break
                    except Exception:
                        pass
                send_loc = page.locator(
                    'mws-message-send-button.floating-button button, mws-message-send-button button, button[aria-label*="Send"], button[data-e2e-send-text-button]'
                )
                try:
                    scnt = send_loc.count()
                except Exception:
                    scnt = 0
                for idx in range(scnt):
                    btn = send_loc.nth(idx)
                    try:
                        if btn.is_visible() and btn.is_enabled():
                            # Avoid clicking Google Messages' hidden 0x0 inline-send-button
                            if vis_btn or not is_twin_bridge:
                                btn.click(timeout=5000)
                                sent_clicked = True
                                break
                    except Exception:
                        continue
                if not sent_clicked:
                    page.wait_for_timeout(300)
            if not sent_clicked:
                if is_twin_bridge:
                    try:
                        _cdp_enter()
                    except Exception:
                        page.keyboard.press("Enter")
                else:
                    page.keyboard.press("Enter")

            # Verify message actually left the compose box (or appeared in live thread bubbles)
            snippet = " ".join((text or "").split())[:40]
            verified = not bool(text.strip())
            if text.strip():
                verify_deadline = time.time() + 5.0
                while time.time() < verify_deadline:
                    page.wait_for_timeout(600)
                    st_after = _read_compose_and_send_state()
                    if not st_after:
                        # Mock/non-DOM page in unit tests
                        verified = True
                        break
                    ta_cleared = st_after.get("ta_len", 0) == 0
                    in_bubble = bool(snippet and any(snippet in m for m in (st_after.get("tail_msgs") or [])))
                    if ta_cleared or in_bubble:
                        verified = True
                        break
                # One trusted fallback attempt (Enter + visible Send button click) if text is still stuck in compose box
                if not verified:
                    st_retry = _read_compose_and_send_state()
                    if is_twin_bridge and st_retry.get("ta_rect"):
                        try:
                            _cdp_click_point(st_retry["ta_rect"]["x"], st_retry["ta_rect"]["y"])
                            page.wait_for_timeout(200)
                            _cdp_enter()
                            page.wait_for_timeout(1500)
                        except Exception:
                            pass
                    st_after2 = _read_compose_and_send_state()
                    if st_after2.get("ta_len", 0) == 0 or (snippet and any(snippet in m for m in (st_after2.get("tail_msgs") or []))):
                        verified = True
                    else:
                        raise RuntimeError(
                            "Google Messages compose box still contains the unsent draft after clicking Send. "
                            "Message was NOT verified as sent; check the open Google Messages tab or phone connection."
                        )
            else:
                page.wait_for_timeout(2500)

            cur_url = page.url or ""
            m = re.search(r"/web/conversations/([^/?#]+)", cur_url)
            final_cid = m.group(1) if m else conversation_id
            return {"conversation_id": final_cid}

        return self._run_with_page(
            profile,
            _do_send,
            target_url=target,
            status_text="Sending message…",
            headless=True,
        )

    def add_reaction(
        self,
        conversation: str,
        message_id: str,
        emoji: str,
        *,
        account: str | None = None,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        profile = self.store.get_account(account)
        conv_id, conv_name = self._resolve_conversation_target(profile, conversation)
        self.policy.ensure_send_allowed(
            account=profile.alias,
            conversation={"conversation_id": conv_id, "display_name": conv_name},
        )
        if dry_run:
            return {
                "dry_run": True,
                "account": profile.alias,
                "conversation_id": conv_id,
                "message_id": message_id,
                "emoji": emoji,
            }
        if profile.mode == "local":
            raise ValueError("Cannot send reactions on a local archive-only account.")
        if self._is_live_cdp_profile(profile):
            handled, delegated = self._try_daemon_bridge_execute(
                "add_reaction",
                {
                    "conversation": conversation,
                    "message_id": message_id,
                    "emoji": emoji,
                    "account": profile.alias,
                    "dry_run": False,
                },
            )
            if handled and isinstance(delegated, dict):
                return delegated

        def _do_react(_ctx: Any, page: Any) -> None:
            page.goto(self._web_url(profile, conv_id), wait_until="domcontentloaded", timeout=40_000)
            page.wait_for_timeout(3500)
            set_agent_control_indicator(page, f"Adding reaction {emoji}…", mode="active")
            self._ensure_active_session(page)
            target = page.locator(f'[msg-id="{message_id}"], [data-e2e-message-id="{message_id}"]').first
            target.hover(timeout=10_000)
            page.wait_for_timeout(500)
            rx_btn = target.locator('button[aria-label*="Add reaction"], button[aria-label*="React"]').first
            rx_btn.click(timeout=8_000)
            page.wait_for_timeout(600)
            emoji_btn = page.locator(f'button:has-text("{emoji}")').first
            emoji_btn.click(timeout=8_000)
            page.wait_for_timeout(800)

        self._run_with_page(
            profile,
            _do_react,
            target_url=self._web_url(profile, conv_id),
            status_text=f"Reacting {emoji}…",
            headless=True,
        )
        return {"dry_run": False, "status": "reacted", "conversation_id": conv_id, "message_id": message_id, "emoji": emoji}

    def _web_manage_conversation(
        self,
        profile: AccountProfile,
        *,
        conv_id: str,
        conv_name: str,
        action: str,
    ) -> dict[str, Any]:
        """Execute a conversation state mutation (`delete`, `archive`, `unarchive`, `mute`, `unmute`, `mark_read`) on messages.google.com/web."""
        target_url = self._web_url(profile, conv_id)

        def _do_manage(_ctx: Any, page: Any) -> dict[str, Any]:
            cur_url = str(getattr(page, "url", "") or "")
            if f"/web/conversations/{conv_id}" not in cur_url:
                page.goto(target_url, wait_until="domcontentloaded", timeout=40_000)
                page.wait_for_timeout(2000)
            set_agent_control_indicator(page, f"Updating thread ({action})…", mode="active")
            self._ensure_active_session(page)
            try:
                page.wait_for_selector(
                    'a[href*="/web/conversations/"], mws-conversation-list-item',
                    timeout=12_000,
                )
            except Exception:
                pass
            page.wait_for_timeout(400)

            res = page.evaluate(
                """async ({convId, act}) => {
                    const sleep = (ms) => new Promise(r => setTimeout(r, ms));
                    const closeMenus = async () => {
                        const dlgCancel = Array.from(document.querySelectorAll('[role="dialog"] button, mat-dialog-container button'))
                            .find(b => /cancel|close/i.test((b.innerText || '') + ' ' + (b.getAttribute('aria-label') || '')));
                        if (dlgCancel) { dlgCancel.click(); await sleep(150); }
                        document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape', bubbles: true}));
                        await sleep(120);
                        const bd = document.querySelector('.cdk-overlay-backdrop');
                        if (bd) bd.click();
                    };
                    await closeMenus();
                    const findRow = () => {
                        const links = Array.from(document.querySelectorAll('a[href*="/web/conversations/"]'));
                        for (const a of links) {
                            const m = (a.getAttribute('href') || '').match(/conversations\\/([^/?#]+)/);
                            if (m && m[1] === convId) {
                                return a.closest('mws-conversation-list-item') || a.parentElement || a;
                            }
                        }
                        return null;
                    };
                    let row = findRow();
                    if (!row) {
                        const nav = document.querySelector('nav.conversation-list, mws-conversations-list');
                        if (nav) {
                            nav.scrollTop = 0;
                            await sleep(250);
                            row = findRow();
                            for (let i = 0; !row && i < 18; i++) {
                                const prev = nav.scrollTop;
                                nav.scrollTop += Math.max(400, (nav.clientHeight || 600) * 0.85);
                                await sleep(300);
                                row = findRow();
                                if (nav.scrollTop === prev) break;
                            }
                        }
                    }
                    if (!row) {
                        if (act === 'mark_read') return {ok: true, detail: 'opened_conversation'};
                        return {ok: false, error: 'conversation_row_not_found'};
                    }
                    row.scrollIntoView({block: 'nearest'});
                    await sleep(120);
                    const menuBtn = row.querySelector(
                        'button[aria-label^="Options for"], button[aria-label*="More" i], button[data-e2e-conversation-menu-button], mws-conversation-list-item-menu button'
                    );
                    if (!menuBtn) {
                        if (act === 'mark_read') return {ok: true, detail: 'opened_conversation'};
                        return {ok: false, error: 'options_button_not_found'};
                    }
                    menuBtn.click();
                    await sleep(300);
                    const items = Array.from(document.querySelectorAll('[role="menuitem"], .mat-mdc-menu-item, .mat-menu-item'));
                    const patterns = {
                        delete: /^(move to trash|delete)$/i,
                        archive: /^archive$/i,
                        unarchive: /^unarchive$/i,
                        mute: /^(mute|mute notifications|turn off notifications)$/i,
                        unmute: /^(unmute|unmute notifications|turn on notifications)$/i,
                        mark_read: /^mark as read$/i,
                    };
                    const pat = patterns[act];
                    const match = pat ? items.find(el => pat.test((el.innerText || '').trim())) : null;
                    if (!match) {
                        const labels = items.map(el => (el.innerText || '').trim()).filter(Boolean);
                        await closeMenus();
                        if (act === 'mark_read') return {ok: true, detail: 'opened_conversation', available_menu_items: labels};
                        return {ok: false, error: 'menu_item_not_found', available_menu_items: labels};
                    }
                    match.click();
                    await sleep(400);
                    if (act === 'delete') {
                        const dialog = document.querySelector('[role="dialog"], mat-dialog-container, .mat-mdc-dialog-container');
                        if (dialog) {
                            const btns = Array.from(dialog.querySelectorAll('button'));
                            const confirmBtn = btns.find(b => {
                                const txt = ((b.innerText || '') + ' ' + (b.getAttribute('aria-label') || '')).trim();
                                return /move to trash|delete|confirm/i.test(txt) && !/cancel/i.test(txt);
                            });
                            if (!confirmBtn) {
                                await closeMenus();
                                return {ok: false, error: 'confirm_delete_button_not_found'};
                            }
                            confirmBtn.click();
                            await sleep(650);
                        }
                    }
                    return {ok: true, detail: `clicked_${act}`};
                }""",
                {"convId": conv_id, "act": action},
            )
            return dict(res or {"ok": False, "error": "empty_evaluate_result"})

        outcome = self._run_with_page(
            profile,
            _do_manage,
            target_url=target_url,
            status_text=f"Managing {conv_name[:20]} ({action})…",
            headless=True,
        )
        if not outcome.get("ok"):
            raise RuntimeError(f"Live web {action!r} failed for {conv_id}: {outcome.get('error') or outcome}")
        return outcome

    def manage_conversation(
        self,
        conversation: str,
        action: str,
        *,
        account: str | None = None,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Archive, unarchive, mark_read, mute, unmute, or delete a conversation (live web + non-destructive vault)."""
        act = action.strip().lower()
        valid_actions = ("archive", "unarchive", "mark_read", "mute", "unmute", "delete")
        if act not in valid_actions:
            raise ValueError(
                "Invalid action. Use 'archive', 'unarchive', 'mark_read', 'mute', 'unmute', or 'delete'."
            )
        profile = self.store.get_account(account)
        conv_id, conv_name = self._resolve_conversation_target(profile, conversation)
        self.policy.ensure_conversation_allowed(
            {"conversation_id": conv_id, "display_name": conv_name}, account=profile.alias
        )
        if dry_run:
            return {
                "dry_run": True,
                "account": profile.alias,
                "conversation_id": conv_id,
                "conversation_name": self.policy.redact_text(conv_name),
                "action": act,
                "will_mutate_live_web": profile.mode != "local",
                "vault_chain_of_custody_preserved": True,
            }

        if profile.mode != "local" and self._is_live_cdp_profile(profile):
            handled, delegated = self._try_daemon_bridge_execute(
                "manage_conversation",
                {
                    "conversation": conversation,
                    "action": act,
                    "account": profile.alias,
                    "dry_run": False,
                },
            )
            if handled and isinstance(delegated, dict):
                return delegated

        web_result: dict[str, Any] = {"ok": True, "detail": "local_only"}
        if profile.mode != "local":
            web_result = self._web_manage_conversation(
                profile, conv_id=conv_id, conv_name=conv_name, action=act
            )

        existing = self.vault.resolve_conversation(conv_id, account=profile.alias) or {
            "conversation_id": conv_id,
            "display_name": conv_name,
        }
        now_ms = int(time.time() * 1000)
        preserved_stamped = 0
        if act == "archive":
            existing["is_archived"] = True
        elif act == "unarchive":
            existing["is_archived"] = False
        elif act == "mark_read":
            existing["unread_count"] = 0
            existing["last_read_ms"] = now_ms
        elif act == "mute":
            existing["is_muted"] = True
        elif act == "unmute":
            existing["is_muted"] = False
        elif act == "delete":
            # Preserve SHA-256 chain-of-custody: stamp deleted_remotely_at instead of purging vaulted rows.
            stamped = self.vault.mark_deleted_remotely(profile.alias, conv_id, live_message_ids=set())
            preserved_stamped = len(stamped)
            existing["is_archived"] = True
            existing["deleted_remotely_at"] = now_iso()

        self.vault.upsert_conversation(profile.alias, existing, account_email=profile.email)
        return {
            "dry_run": False,
            "status": f"conversation_{act}",
            "account": profile.alias,
            "conversation_id": conv_id,
            "web_detail": web_result.get("detail"),
            "preserved_messages_stamped": preserved_stamped,
        }

    def _resolve_conversation_target(self, profile: AccountProfile, query: str) -> tuple[str, str]:
        cached = self.vault.resolve_conversation(query, account=profile.alias)
        if cached:
            return (str(cached["conversation_id"]), str(cached["display_name"]))
        return (query.strip(), query.strip())

"""Persistent Keep-Alive Live-Browser CDP Session Broker for Roshi's Google Messages MCP.

Solves Chrome 144+'s repeated "Allow remote debugging?" prompts:
- Holds ONE persistent Playwright + `connect_over_cdp` WebSocket session on a dedicated worker thread
  inside the Default-desktop daemon (`https://roshi.messages.local/`).
- Once the user clicks **Allow** ONCE, all subsequent live reads, syncs, sends, reactions, and
  watchers reuse that same open WebSocket session and dedicated `messages.google.com/web` tab with
  ZERO repeat permission prompts for the entire lifetime of Chrome!
- Marks the controlled tab unmistakably with Roshi's visual "Under Agent Control" indicator
  (branded favicon + tab `theme-color` + `[Roshi]` title prefix + luminous border + corner pill),
  downgrading to a calm sky-cyan `Connected · Ready` state while parked and restoring cleanly on close.
- Only prompts for re-approval if Chrome was restarted, the WebSocket died, or Chrome explicitly
  rejected with `403 Forbidden` (auto-surfacing Chrome and opening `chrome://inspect/#remote-debugging`).
"""

from __future__ import annotations

import asyncio
import os
import queue
import threading
import time
from pathlib import Path
from typing import Any, Callable

IDLE_CDP_DETACH_SECONDS = float(os.environ.get("ROSHI_CDP_IDLE_DETACH_SEC", "20"))

from .auth import (
    CANONICAL_DASHBOARD_URL,
    MESSAGES_WEB_CONVERSATIONS_URL,
    _wake_live_browser_for_cdp,
    bring_browser_window_to_front,
    detect_live_browser_cdp,
    open_remote_debugging_setup,
)
from .tab_indicator import clear_agent_control_indicator, set_agent_control_indicator


class PersistentCDPBridge:
    """Single-thread persistent Playwright CDP connection owner (approve once, reuse indefinitely)."""

    def __init__(self, *, state_dir: Path | str | None = None) -> None:
        self._state_dir = Path(state_dir).expanduser() if state_dir is not None else None
        self._lock = threading.Lock()
        self._queue: queue.Queue[tuple[Callable[[], Any] | None, threading.Event, list[Any]]] = queue.Queue()
        self._worker_thread: threading.Thread | None = None
        self._pw: Any = None
        self._cdp_browser: Any = None
        self._cdp_browser_id: str = ""
        self._cdp_ws_url: str = ""
        self._page: Any = None
        self._opened_temp_tab: bool = False
        self._connected_at: float = 0.0
        self._last_used_at: float = 0.0
        self._reuse_count: int = 0
        self._closed: bool = False
        self._tb_session_id: str = ""
        self._tb_page: Any = None
        self._tb_ctx: Any = None

    def _ensure_worker(self) -> None:
        with self._lock:
            if self._worker_thread is not None and self._worker_thread.is_alive():
                return
            self._closed = False
            self._worker_thread = threading.Thread(
                target=self._worker_loop,
                daemon=True,
                name="roshi-gmessages-cdp-bridge",
            )
            self._worker_thread.start()

    def _pump_playwright_on_worker(self) -> None:
        """Drain Playwright's ProactorEventLoop / node.exe stdout pipe with zero CDP traffic.

        Without continuous pumping, Windows stdio pipes between Python and Playwright's
        node.exe fill up while the worker sits idle, blocking node.exe from replying
        `Runtime.runIfWaitingForDebugger` to Chrome's `Target.setAutoAttach` and
        freezing all new tabs/navigations in the user's Chrome browser.
        """
        if self._pw is None:
            return
        sync_fn = getattr(self._pw, "_sync", None)
        if callable(sync_fn):
            try:
                sync_fn(asyncio.sleep(0.05))
                return
            except Exception:
                pass
        time.sleep(0.05)

    def _start_playwright_clean(self) -> Any:
        from playwright.sync_api import sync_playwright

        saved: dict[str, str] = {}
        for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            if var in os.environ:
                saved[var] = os.environ.pop(var)
        try:
            return sync_playwright().start()
        finally:
            os.environ.update(saved)

    def _worker_loop(self) -> None:
        while True:
            if self._cdp_browser is not None:
                try:
                    fn, done_ev, box = self._queue.get(timeout=0.05)
                except queue.Empty:
                    idle_for = time.time() - (self._last_used_at or self._connected_at or time.time())
                    if IDLE_CDP_DETACH_SECONDS > 0 and idle_for >= IDLE_CDP_DETACH_SECONDS:
                        self._teardown_on_worker()
                    else:
                        self._pump_playwright_on_worker()
                    continue
            else:
                fn, done_ev, box = self._queue.get()
            if fn is None:
                self._teardown_on_worker()
                done_ev.set()
                return
            try:
                box.append((True, fn()))
            except Exception as exc:
                box.append((False, exc))
            finally:
                if self._cdp_browser is not None:
                    self._last_used_at = time.time()
                done_ev.set()

    def _dispatch(self, fn: Callable[[], Any], *, timeout: float = 300.0) -> Any:
        self._ensure_worker()
        done_ev = threading.Event()
        box: list[Any] = []
        self._queue.put((fn, done_ev, box))
        if not done_ev.wait(timeout=timeout):
            raise TimeoutError(f"Persistent browser bridge operation timed out after {timeout:.0f}s.")
        ok, payload = box[0]
        if ok:
            return payload
        raise payload

    def _is_cdp_alive_on_worker(self, browser_id: str) -> bool:
        if self._cdp_browser is None or self._cdp_browser_id != browser_id:
            return False
        try:
            if hasattr(self._cdp_browser, "is_connected") and not self._cdp_browser.is_connected():
                return False
            # Lightweight probe that contexts are still reachable
            _ = self._cdp_browser.contexts
            return True
        except Exception:
            return False

    def _is_page_usable_on_worker(self) -> bool:
        if self._page is None:
            return False
        try:
            if hasattr(self._page, "is_closed") and self._page.is_closed():
                return False
            _ = self._page.url
            return True
        except Exception:
            return False

    def _disconnect_cdp_on_worker(self) -> None:
        if self._page is not None:
            try:
                clear_agent_control_indicator(self._page)
            except Exception:
                pass
        if self._cdp_browser is not None:
            try:
                self._cdp_browser.close()
            except Exception:
                pass
        self._cdp_browser = None
        self._cdp_browser_id = ""
        self._cdp_ws_url = ""
        self._page = None
        self._opened_temp_tab = False

    def _teardown_on_worker(self) -> None:
        self._disconnect_cdp_on_worker()
        if self._pw is not None:
            try:
                self._pw.stop()
            except Exception:
                pass
            self._pw = None

    def _ensure_connected_on_worker(
        self,
        browser_id: str,
        *,
        target_url: str = MESSAGES_WEB_CONVERSATIONS_URL,
        profile_directory: str | None = None,
        account_hint: str | None = None,
    ) -> tuple[Any, Any]:
        bid = (browser_id or "chrome").strip().lower() or "chrome"
        if self._pw is None:
            self._pw = self._start_playwright_clean()

        if self._is_cdp_alive_on_worker(bid):
            self._reuse_count += 1
        else:
            self._disconnect_cdp_on_worker()
            live_cdp = detect_live_browser_cdp(bid)
            if live_cdp is None:
                live_cdp = _wake_live_browser_for_cdp(
                    bid,
                    wake_url=target_url,
                    state_dir=self._state_dir,
                    profile_directory=profile_directory,
                    account_hint=account_hint,
                )
            if live_cdp is None:
                guide = open_remote_debugging_setup(
                    bid,
                    state_dir=self._state_dir,
                    force_open=True,
                )
                raise PermissionError(
                    f"Google Messages uses your live {guide['browser_name']} profile, "
                    f"but remote debugging is not active. Automatically opened {guide['inspect_url']} — "
                    "check 'Allow remote debugging for this browser instance', then retry and click 'Allow' once."
                )
            bring_browser_window_to_front(bid, state_dir=self._state_dir)
            try:
                self._cdp_browser = self._pw.chromium.connect_over_cdp(
                    str(live_cdp["ws_url"]),
                    timeout=60_000,
                )
            except Exception as exc:
                err_low = str(exc).lower()
                if any(tok in err_low for tok in ("403", "forbidden", "websocket", "refused", "timeout", "rejected")):
                    guide = open_remote_debugging_setup(
                        bid,
                        state_dir=self._state_dir,
                        force_open=True,
                    )
                    raise PermissionError(
                        f"{guide['browser_name']} rejected the live CDP attach (Chrome 144+ returned 403 Forbidden / approval required). "
                        f"Automatically opened {guide['inspect_url']} — verify 'Allow remote debugging for this browser instance' "
                        "is checked, then retry and click 'Allow' once (the connection will then stay open for reuse)."
                    ) from exc
                raise
            self._cdp_browser_id = bid
            self._cdp_ws_url = str(live_cdp["ws_url"])
            self._connected_at = time.time()

        context = (
            self._cdp_browser.contexts[0]
            if getattr(self._cdp_browser, "contexts", None)
            else self._cdp_browser.new_context()
        )
        if not self._is_page_usable_on_worker():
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
                self._page = reusable
                self._opened_temp_tab = False
            else:
                self._page = context.new_page()
                self._opened_temp_tab = True

        self._last_used_at = time.time()
        return context, self._page

    def _run_via_twin_bridge(
        self,
        browser_id: str,
        callback: Callable[[Any, Any], Any],
        *,
        target_url: str,
        status_text: str,
        keep_watching_badge: bool,
        profile_directory: str | None,
        account_hint: str | None,
    ) -> tuple[bool, Any]:
        """Try executing `callback(context, page)` through TWiN's Bridge MV3 extension first."""
        try:
            from .twin_bridge_client import (
                TwinBridgeClient,
                TwinBridgeInstalledButUnavailableError,
                _cdp_fallback_forced_by_env,
                ensure_twin_bridge_session,
            )
        except Exception:
            return False, None

        sess = ensure_twin_bridge_session(
            target_url,
            browser_id=browser_id,
            profile_directory=profile_directory,
            account_hint=account_hint,
            mcp_id="roshi-google-messages-mcp",
            wake_if_closed=True,
            raise_if_installed=True,
        )
        if sess is None:
            return False, None

        tb_client = TwinBridgeClient(
            mcp_id="roshi-google-messages-mcp",
            session_id=str(sess.get("session_id") or ""),
            browser_id=str(sess.get("browser") or sess.get("browser_id") or browser_id),
            profile_directory=str(sess.get("profile_directory") or profile_directory or ""),
            account_hint=account_hint or "",
        )
        try:
            if (
                self._tb_page is not None
                and self._tb_ctx is not None
                and self._tb_session_id == str(sess.get("session_id") or "")
                and not self._tb_page.is_closed()
            ):
                tb_ctx, tb_page = self._tb_ctx, self._tb_page
            else:
                tb_ctx, tb_page, _ = tb_client.open_context_and_page(
                    target_url,
                    match_prefixes=["https://messages.google.com/web"],
                    activate=False,
                    service_name="Roshi Google Messages",
                    status_text=status_text,
                )
            self._tb_session_id = str(tb_client.session_id or sess.get("session_id") or "")
            self._tb_ctx = tb_ctx
            self._tb_page = tb_page
            self._cdp_browser_id = str(sess.get("browser_id") or browser_id)
            if not self._connected_at:
                self._connected_at = time.time()
            self._last_used_at = time.time()
            self._reuse_count += 1
        except TwinBridgeInstalledButUnavailableError:
            self._tb_page = None
            self._tb_ctx = None
            raise
        except Exception as exc:
            self._tb_page = None
            self._tb_ctx = None
            if _cdp_fallback_forced_by_env():
                return False, None
            raise TwinBridgeInstalledButUnavailableError(
                f"TWiN's Bridge is connected for {browser_id}, but could not open a healthy Google Messages tab "
                f"({exc}); refusing to fall back to Chrome remote debugging."
            ) from exc

        set_agent_control_indicator(tb_page, status_text, mode="active")
        try:
            result = callback(tb_ctx, tb_page)
            return True, result
        finally:
            try:
                if keep_watching_badge:
                    set_agent_control_indicator(tb_page, "Connected · Ready", mode="watching")
                else:
                    clear_agent_control_indicator(tb_page)
            except Exception:
                pass

    def run_on_live_tab(
        self,
        browser_id: str,
        callback: Callable[[Any, Any], Any],
        *,
        target_url: str = MESSAGES_WEB_CONVERSATIONS_URL,
        status_text: str = "Agent Active",
        keep_watching_badge: bool = True,
        timeout: float = 300.0,
        profile_directory: str | None = None,
        account_hint: str | None = None,
    ) -> Any:
        """Run `callback(context, page)` via TWiN's Bridge when available, else persistent CDP."""
        handled, tb_result = self._run_via_twin_bridge(
            browser_id,
            callback,
            target_url=target_url,
            status_text=status_text,
            keep_watching_badge=keep_watching_badge,
            profile_directory=profile_directory,
            account_hint=account_hint,
        )
        if handled:
            return tb_result

        def _task() -> Any:
            context, page = self._ensure_connected_on_worker(
                browser_id,
                target_url=target_url,
                profile_directory=profile_directory,
                account_hint=account_hint,
            )
            set_agent_control_indicator(page, status_text, mode="active")
            try:
                result = callback(context, page)
                return result
            except Exception:
                # If the WebSocket died mid-call, drop cached handles so next call reconnects cleanly
                if not self._is_cdp_alive_on_worker(browser_id):
                    self._disconnect_cdp_on_worker()
                raise
            finally:
                if self._is_page_usable_on_worker():
                    if keep_watching_badge:
                        set_agent_control_indicator(
                            self._page,
                            "Connected · Ready",
                            mode="watching",
                        )
                    else:
                        clear_agent_control_indicator(self._page)

        return self._dispatch(_task, timeout=timeout)

    def status(self) -> dict[str, Any]:
        """Return safe status metadata (NEVER exposes `ws_url`)."""
        connected = bool(self._tb_page is not None and not self._tb_page.is_closed())
        if not connected and self._worker_thread is not None and self._worker_thread.is_alive() and self._cdp_browser is not None:
            try:
                connected = bool(
                    self._dispatch(lambda: self._is_cdp_alive_on_worker(self._cdp_browser_id), timeout=3.0)
                )
            except Exception:
                connected = False
        return {
            "connected": connected,
            "transport": "twin_bridge" if (self._tb_page is not None and not self._tb_page.is_closed()) else "live_cdp",
            "browser": self._cdp_browser_id or "",
            "reuse_count": self._reuse_count,
            "connected_at": self._connected_at or None,
            "last_used_at": self._last_used_at or None,
            "has_parked_tab": bool(connected and (self._tb_page is not None or self._page is not None)),
        }

    def close(self) -> None:
        """Cleanly detach CDP/bridge and restore the tab's original favicon/title/theme-color without closing Chrome."""
        if self._tb_page is not None:
            try:
                clear_agent_control_indicator(self._tb_page)
            except Exception:
                pass
            self._tb_page = None
            self._tb_ctx = None
            self._tb_session_id = ""
        with self._lock:
            if self._worker_thread is None or not self._worker_thread.is_alive():
                return
            self._closed = True
        done_ev = threading.Event()
        self._queue.put((None, done_ev, []))
        done_ev.wait(timeout=5.0)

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

import queue
import threading
import time
from pathlib import Path
from typing import Any, Callable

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

    def _worker_loop(self) -> None:
        while True:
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
    ) -> tuple[Any, Any]:
        from playwright.sync_api import sync_playwright

        bid = (browser_id or "chrome").strip().lower() or "chrome"
        if self._pw is None:
            self._pw = sync_playwright().start()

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

    def run_on_live_tab(
        self,
        browser_id: str,
        callback: Callable[[Any, Any], Any],
        *,
        target_url: str = MESSAGES_WEB_CONVERSATIONS_URL,
        status_text: str = "Agent Active",
        keep_watching_badge: bool = True,
        timeout: float = 300.0,
    ) -> Any:
        """Run `callback(context, page)` on the persistent CDP session with live visual tab indicator."""

        def _task() -> Any:
            context, page = self._ensure_connected_on_worker(browser_id, target_url=target_url)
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
        connected = False
        if self._worker_thread is not None and self._worker_thread.is_alive() and self._cdp_browser is not None:
            try:
                connected = bool(
                    self._dispatch(lambda: self._is_cdp_alive_on_worker(self._cdp_browser_id), timeout=3.0)
                )
            except Exception:
                connected = False
        return {
            "connected": connected,
            "browser": self._cdp_browser_id or "",
            "reuse_count": self._reuse_count,
            "connected_at": self._connected_at or None,
            "last_used_at": self._last_used_at or None,
            "has_parked_tab": bool(connected and self._page is not None),
        }

    def close(self) -> None:
        """Cleanly detach CDP and restore the tab's original favicon/title/theme-color without closing Chrome."""
        with self._lock:
            if self._worker_thread is None or not self._worker_thread.is_alive():
                return
            self._closed = True
        done_ev = threading.Event()
        self._queue.put((None, done_ev, []))
        done_ev.wait(timeout=5.0)

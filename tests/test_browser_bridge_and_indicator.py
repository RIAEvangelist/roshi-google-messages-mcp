"""Regression tests for Persistent Keep-Alive CDP Bridge and Visual 'Under Agent Control' Tab Indicator."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from gmessages_mcp import auth, browser_bridge, client, hosting, policy, tab_indicator, vault


def _http_call(
    port: int,
    path: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, str, dict[str, str]]:
    url = f"http://127.0.0.1:{port}{path}"
    req_headers = dict(headers or {})
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=4.0) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace"), dict(resp.headers.items())
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace"), dict(exc.headers.items())


def test_persistent_cdp_bridge_connects_once_reuses_and_reconnects_on_drop(tmp_path: Path) -> None:
    """PersistentCDPBridge approves/connects ONCE across multiple calls and reconnects only after disconnect."""
    bridge = browser_bridge.PersistentCDPBridge(state_dir=tmp_path / "state")

    connected_flag = {"alive": True}
    fake_page = mock.MagicMock()
    fake_page.url = "https://messages.google.com/web/conversations"
    fake_page.is_closed.return_value = False
    fake_page.evaluate.return_value = {"ok": True}

    fake_ctx = mock.MagicMock()
    fake_ctx.pages = [fake_page]

    fake_browser = mock.MagicMock()
    fake_browser.contexts = [fake_ctx]
    fake_browser.is_connected.side_effect = lambda: connected_flag["alive"]

    fake_pw = mock.MagicMock()
    fake_pw.chromium.connect_over_cdp.return_value = fake_browser
    fake_sync_pw_obj = mock.MagicMock()
    fake_sync_pw_obj.start.return_value = fake_pw

    fake_live_cdp = {
        "browser_id": "chrome",
        "port": 9222,
        "ws_url": "ws://127.0.0.1:9222/devtools/browser/persist-123",
        "source": "devtools_active_port",
    }

    try:
        from gmessages_mcp import twin_bridge_client as _tbc

        with (
            mock.patch.object(_tbc, "ensure_twin_bridge_session", return_value=None),
            mock.patch.dict("sys.modules", {"playwright.sync_api": mock.MagicMock(sync_playwright=lambda: fake_sync_pw_obj)}),
            mock.patch.object(browser_bridge, "detect_live_browser_cdp", return_value=fake_live_cdp),
            mock.patch.object(browser_bridge, "bring_browser_window_to_front", return_value={"focused": True}) as mock_focus,
        ):
            r1 = bridge.run_on_live_tab("chrome", lambda _c, p: ("op1", p.url), status_text="Syncing…")
            r2 = bridge.run_on_live_tab("chrome", lambda _c, p: ("op2", p.url), status_text="Reading…")
            r3 = bridge.run_on_live_tab("chrome", lambda _c, p: ("op3", p.url), status_text="Sending…")

            assert r1[0] == "op1"
            assert r2[0] == "op2"
            assert r3[0] == "op3"
            # Crucial: connect_over_cdp called ONLY ONCE across all 3 operations!
            assert fake_pw.chromium.connect_over_cdp.call_count == 1
            assert mock_focus.call_count == 1
            st = bridge.status()
            assert st["connected"] is True
            assert st["reuse_count"] == 2
            assert "ws_url" not in json.dumps(st)

            # Simulate Chrome restarting / WebSocket dropping -> reconnects cleanly once
            connected_flag["alive"] = False
            connected_flag["alive"] = True  # after disconnect probe
            fake_browser.is_connected.side_effect = [False, True, True, True]
            r4 = bridge.run_on_live_tab("chrome", lambda _c, p: ("op4", p.url), status_text="Reconnected…")
            assert r4[0] == "op4"
            assert fake_pw.chromium.connect_over_cdp.call_count == 2
    finally:
        bridge.close()


def test_tab_indicator_injects_favicon_theme_color_title_and_clears() -> None:
    """tab_indicator passes Roshi logo data URI, favicon/theme-color/title/Shadow DOM JS, and cleans up."""
    fake_page = mock.MagicMock()
    fake_page.evaluate.return_value = {"ok": True}

    assert tab_indicator.set_agent_control_indicator(fake_page, "Syncing Aaron…", mode="active") is True
    js_src, cfg = fake_page.evaluate.call_args[0]
    assert "roshi-agent-favicon" in js_src
    assert 'meta[name="theme-color"]' in js_src
    assert "roshi-agent-control-host" in js_src
    assert cfg["statusText"] == "Syncing Aaron…"
    assert cfg["mode"] == "active"
    assert cfg["titlePrefix"] == "[Roshi] "
    assert cfg["logoDataUri"].startswith("data:image/png;base64,")

    assert tab_indicator.set_agent_control_indicator(fake_page, "Connected · Ready", mode="watching") is True
    assert fake_page.evaluate.call_args[0][1]["mode"] == "watching"

    assert tab_indicator.clear_agent_control_indicator(fake_page) is True
    clear_js = fake_page.evaluate.call_args[0][0]
    assert "__roshiOrigFavicons" in clear_js
    assert "__roshiOrigThemeColor" in clear_js
    assert "__roshiOrigTitle" in clear_js


def test_daemon_bridge_endpoint_loopback_guard_and_stdio_client_proxy(tmp_path: Path) -> None:
    """Stdio GoogleMessagesClient routes live-CDP ops through daemon /api/v1/bridge/execute; LAN clients get 403."""
    state_dir = tmp_path / "state"
    vault_dir = tmp_path / "vault"
    store = auth.AccountStore(state_dir=state_dir)
    store.upsert_account(
        auth.AccountProfile(
            alias="roshi",
            mode="web",
            pairing_method="google_account",
            email="roshi@example.com",
            extra={"browser": "chrome", "auth_source": "live_browser_cdp"},
        ),
        make_default=True,
    )
    pol = policy.PrivacyPolicy(path=state_dir / "privacy_policy.json")
    vlt = vault.MessagesVault(vault_dir=vault_dir, policy=pol)

    mgr = hosting.HostingManager(state_dir=state_dir, vault_dir=vault_dir)
    with mock.patch.object(hosting, "register_async"):
        mgr.start(port=0, bind_host="127.0.0.1")
        try:
            port = mgr.bound_port
            assert port and port > 0
            # Persist active ephemeral port into hosting.json so stdio client discovers it
            cfg = mgr.load_config()
            cfg.port = port
            mgr.save_config(cfg)

            # Bridge status endpoint is safe (zero ws_url)
            code, body, _ = _http_call(port, "/api/v1/bridge/status")
            assert code == 200
            assert "ws_url" not in body

            # Non-loopback clients get strict 403 on /api/v1/bridge/execute
            mgr.enable_intranet(require_auth=False, rebind=False, sync_server_manager=False)
            code, _, _ = _http_call(
                port,
                "/api/v1/bridge/execute",
                method="POST",
                payload={"op": "list_conversations", "account": "roshi"},
                headers={"X-Forwarded-For": "192.168.1.77"},
            )
            assert code == 403

            # Stdio client delegates list_conversations_live to daemon's persistent bridge!
            fake_daemon_cli = mock.MagicMock()
            fake_daemon_cli.list_conversations_live.return_value = {
                "account": "roshi",
                "mode": "web",
                "count": 1,
                "conversations": [{"conversation_id": "c1", "display_name": "Aaron", "snippet": "Hi!"}],
            }
            stdio_cli = client.GoogleMessagesClient(store=store, policy=pol, vault=vlt)
            with mock.patch.object(mgr, "_client", return_value=fake_daemon_cli):
                res = stdio_cli.list_conversations_live(account="roshi", limit=10)
            assert res["count"] == 1
            assert res["conversations"][0]["display_name"] == "Aaron"
            fake_daemon_cli.list_conversations_live.assert_called_once()
        finally:
            mgr.stop()


def test_twin_bridge_persistent_bridge_indicator_and_fallback(tmp_path: Path) -> None:
    import gmessages_mcp.twin_bridge_client as tb_mod

    state_dir = tmp_path / "state"
    calls: list[tuple[str, str]] = []

    class _FakePage:
        def __init__(self) -> None:
            self.url = "https://messages.google.com/web/conversations"
            self._closed = False

        def is_closed(self) -> bool:
            return self._closed

        def set_indicator(self, status: str, *, mode: str = "active", service_name: str = "") -> bool:
            calls.append((mode, status))
            return True

        def clear_indicator(self) -> bool:
            calls.append(("clear", ""))
            return True

        def scripting_action(self, action: str, args: dict | None = None) -> list[dict]:
            assert action == "scrape_gmessages_conversations"
            return [
                {
                    "conversation_id": "conv-1",
                    "display_name": "Alex Rivera",
                    "snippet": "See you soon",
                    "unread_count": 1,
                    "is_group": False,
                    "avatar_src": "",
                }
            ]

    fake_page = _FakePage()
    fake_ctx = object()

    class _FakeClient:
        def __init__(self, **kw: object) -> None:
            self.session_id = str(kw.get("session_id") or "tb-1")

        def open_context_and_page(self, *args: object, **kwargs: object):
            return fake_ctx, fake_page, False

    bridge = browser_bridge.PersistentCDPBridge(state_dir=state_dir)
    with (
        mock.patch.object(
            tb_mod,
            "ensure_twin_bridge_session",
            return_value={"session_id": "tb-1", "browser_id": "chrome", "profile_directory": "Default"},
        ),
        mock.patch.object(tb_mod, "TwinBridgeClient", _FakeClient),
    ):
        out = bridge.run_on_live_tab(
            "chrome",
            lambda _ctx, pg: pg.scripting_action("scrape_gmessages_conversations", {"max_items": 10}),
            status_text="Syncing SMS…",
            keep_watching_badge=True,
        )
        assert out and out[0]["conversation_id"] == "conv-1"
        st = bridge.status()
        assert st["connected"] is True
        assert st["transport"] == "twin_bridge"
        assert calls[0] == ("active", "Syncing SMS…")
        assert calls[-1] == ("watching", "Connected · Ready")
        bridge.close()
        assert calls[-1] == ("clear", "")


def test_run_with_page_forwards_account_hint_and_profile_directory(tmp_path: Path) -> None:
    """Live bridge calls must pass account_hint so multi-profile Chrome picks the right account."""
    from gmessages_mcp.auth import AccountProfile, AccountStore
    from gmessages_mcp.client import GoogleMessagesClient
    from gmessages_mcp.policy import PrivacyPolicy
    from gmessages_mcp.vault import MessagesVault

    store = AccountStore(state_dir=tmp_path / "state")
    policy = PrivacyPolicy(tmp_path / "state" / "privacy_policy.json")
    vault = MessagesVault(vault_dir=tmp_path / "vault")
    client = GoogleMessagesClient(store, policy, vault)

    profile = AccountProfile(
        alias="roshi",
        mode="web",
        email="person@example.com",
        extra={"auth_source": "live_browser_cdp", "browser": "chrome", "profile_directory": "Profile 2"},
    )
    captured: dict[str, object] = {}

    class _FakeBridge:
        def run_on_live_tab(self, browser_id: str, callback, **kwargs):
            captured["browser_id"] = browser_id
            captured.update(kwargs)
            return "ok"

    with mock.patch.object(client, "_get_persistent_bridge", return_value=_FakeBridge()):
        assert client._run_with_page(profile, lambda _c, _p: None) == "ok"

    assert captured["account_hint"] == "person@example.com"
    assert captured["profile_directory"] == "Profile 2"


def test_ensure_active_session_rejects_web_welcome_redirect() -> None:
    """Redirecting to /web/welcome on an unpaired Chrome profile must raise PermissionError."""
    from gmessages_mcp.client import GoogleMessagesClient

    class _EmptyLoc:
        def count(self) -> int:
            return 0

    class _WelcomePage:
        url = "https://messages.google.com/web/welcome?redirectUrl=%2Fconversations%2Fabc"

        def locator(self, _sel: str):
            return _EmptyLoc()

    with pytest.raises(PermissionError, match="wrong browser profile|re-pairing"):
        GoogleMessagesClient._ensure_active_session(_WelcomePage())


def test_web_send_message_uses_visible_send_button_and_verifies_clear(tmp_path: Path) -> None:
    """On TWiN's Bridge, _web_send_message must click the visible Send button via CDP and verify compose clear."""
    from gmessages_mcp.auth import AccountProfile, AccountStore
    from gmessages_mcp.client import GoogleMessagesClient
    from gmessages_mcp.policy import PrivacyPolicy
    from gmessages_mcp.vault import MessagesVault

    store = AccountStore(state_dir=tmp_path / "state")
    policy = PrivacyPolicy(tmp_path / "state" / "privacy_policy.json")
    vault = MessagesVault(vault_dir=tmp_path / "vault")
    client = GoogleMessagesClient(store, policy, vault)
    profile = AccountProfile(alias="roshi", mode="web", email="person@example.com")

    dispatched: list[tuple[str, dict]] = []
    sent_state = {"cleared": False}

    class _FakeLoc:
        def __init__(self) -> None:
            self.first = self

        def wait_for(self, **_kw) -> None:
            pass

        def click(self, **_kw) -> None:
            pass

        def fill(self, _val: str) -> None:
            pass

        def count(self) -> int:
            return 0

    class _FakeBridgeClient:
        def dispatch(self, method: str, params: dict):
            dispatched.append((method, params))
            if method == "cdp.command" and params.get("method") == "Input.dispatchMouseEvent":
                if (params.get("params") or {}).get("type") == "mouseReleased":
                    sent_state["cleared"] = True
            return {"ok": True}

    class _FakeTwinPage:
        tab_id = 42
        url = "https://messages.google.com/web/conversations/conv123"
        client = _FakeBridgeClient()

        def locator(self, _sel: str):
            return _FakeLoc()

        def wait_for_timeout(self, _ms: int) -> None:
            pass

        def evaluate(self, _expr: str, *_args):
            if sent_state["cleared"]:
                return {"ta_len": 0, "ta_val": "", "ta_rect": None, "vis_btn": None, "tail_msgs": ["Hello friend"]}
            return {
                "ta_len": 12,
                "ta_val": "Hello friend",
                "ta_rect": {"x": 500, "y": 900},
                "vis_btn": {"x": 1144, "y": 1203, "w": 52, "h": 52, "aria": "Send RCS message"},
                "tail_msgs": [],
            }

    fake_page = _FakeTwinPage()
    with mock.patch.object(client, "_run_with_page", side_effect=lambda _p, cb, **_kw: cb(None, fake_page)):
        out = client._web_send_message(
            profile,
            conversation_id="conv123",
            recipient_query="Friend",
            text="Hello friend",
            attachments=[],
        )

    assert out["conversation_id"] == "conv123"
    mouse_clicks = [
        p["params"]
        for m, p in dispatched
        if m == "cdp.command" and p.get("method") == "Input.dispatchMouseEvent"
    ]
    assert any(c.get("x") == 1144 and c.get("y") == 1203 and c.get("type") == "mousePressed" for c in mouse_clicks)


def test_web_send_message_raises_if_text_remains_unsent(tmp_path: Path) -> None:
    """Never falsely report sent when the compose box still holds the unsent draft."""
    from gmessages_mcp.auth import AccountProfile, AccountStore
    from gmessages_mcp.client import GoogleMessagesClient
    from gmessages_mcp.policy import PrivacyPolicy
    from gmessages_mcp.vault import MessagesVault

    store = AccountStore(state_dir=tmp_path / "state")
    policy = PrivacyPolicy(tmp_path / "state" / "privacy_policy.json")
    vault = MessagesVault(vault_dir=tmp_path / "vault")
    client = GoogleMessagesClient(store, policy, vault)
    profile = AccountProfile(alias="roshi", mode="web", email="person@example.com")

    class _FakeLoc:
        def __init__(self) -> None:
            self.first = self

        def wait_for(self, **_kw) -> None:
            pass

        def click(self, **_kw) -> None:
            pass

        def fill(self, _val: str) -> None:
            pass

        def count(self) -> int:
            return 0

    class _FakeBridgeClient:
        def dispatch(self, _method: str, _params: dict):
            return {"ok": True}

    class _StuckTwinPage:
        tab_id = 42
        url = "https://messages.google.com/web/conversations/conv123"
        client = _FakeBridgeClient()

        def locator(self, _sel: str):
            return _FakeLoc()

        def wait_for_timeout(self, _ms: int) -> None:
            pass

        def evaluate(self, _expr: str, *_args):
            return {
                "ta_len": 12,
                "ta_val": "Still stuck!",
                "ta_rect": {"x": 500, "y": 900},
                "vis_btn": {"x": 1144, "y": 1203, "w": 52, "h": 52, "aria": "Send RCS message"},
                "tail_msgs": ["Previous unrelated message"],
            }

    import itertools

    fake_page = _StuckTwinPage()
    with (
        mock.patch.object(client, "_run_with_page", side_effect=lambda _p, cb, **_kw: cb(None, fake_page)),
        mock.patch("gmessages_mcp.client.time.time", side_effect=itertools.count(0.0, 2.0)),
    ):
        with pytest.raises(RuntimeError, match="unsent draft"):
            client._web_send_message(
                profile,
                conversation_id="conv123",
                recipient_query="Friend",
                text="Still stuck!",
                attachments=[],
            )

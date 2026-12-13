"""Regression tests for Roshi Live-Browser Google Web-Mode Sign-In Standard & Desktop App PWA matching."""

from __future__ import annotations

import json
import socket
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from gmessages_mcp import auth, client, desktop_app, hosting, policy, vault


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
        with opener.open(req, timeout=3.0) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace"), dict(resp.headers.items())
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace"), dict(exc.headers.items())


def test_detect_live_browser_cdp_liveness_and_stale_ignore(tmp_path: Path) -> None:
    """DevToolsActivePort is only detected when its loopback TCP port is actively listening."""
    udir = tmp_path / "ChromeUserData"
    udir.mkdir(parents=True, exist_ok=True)
    port_file = udir / "DevToolsActivePort"

    # Bind an ephemeral listening loopback TCP socket
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        live_port = srv.getsockname()[1]
        port_file.write_text(f"{live_port}\n/devtools/browser/secret-guid-123\n", encoding="utf-8")

        with mock.patch.object(auth, "_browser_user_data_dirs", return_value=[udir]):
            info = auth.detect_live_browser_cdp("chrome")
            assert info is not None
            assert info["port"] == live_port
            assert info["ws_url"] == f"ws://127.0.0.1:{live_port}/devtools/browser/secret-guid-123"

    # Once socket closes, the stale DevToolsActivePort must be ignored
    with mock.patch.object(auth, "_browser_user_data_dirs", return_value=[udir]):
        assert auth.detect_live_browser_cdp("chrome") is None


def test_remote_debugging_url_is_browser_accurate() -> None:
    assert auth.get_remote_debugging_url("msedge") == "edge://inspect/#remote-debugging"
    assert auth.get_remote_debugging_url("chrome") == "chrome://inspect/#remote-debugging"
    assert auth.get_remote_debugging_url("brave") == "chrome://inspect/#remote-debugging"


def test_auth_browsers_endpoints_never_leak_ws_url_and_enforce_loopback(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    mgr = hosting.HostingManager(state_dir=state_dir, status_provider=lambda: {"accounts_count": 0})
    fake_browsers = [
        {
            "id": "chrome",
            "name": "Google Chrome",
            "executable_path": r"C:\fake\chrome.exe",
            "playwright_channel": "chrome",
            "is_chromium": True,
            "supports_web_session": True,
            "supports_app_window": True,
            "live_attach_ready": True,
            "remote_debugging_url": "chrome://inspect/#remote-debugging",
            "source": "known_path",
        },
        {
            "id": "msedge",
            "name": "Microsoft Edge",
            "executable_path": r"C:\fake\msedge.exe",
            "playwright_channel": "msedge",
            "is_chromium": True,
            "supports_web_session": True,
            "supports_app_window": True,
            "live_attach_ready": False,
            "remote_debugging_url": "edge://inspect/#remote-debugging",
            "source": "known_path",
        },
    ]

    with (
        mock.patch.object(hosting, "register_async"),
        mock.patch.object(auth, "detect_installed_browsers", return_value=fake_browsers),
        mock.patch.object(hosting, "detect_installed_browsers", return_value=fake_browsers),
    ):
        mgr.start(port=0, bind_host="127.0.0.1")
        try:
            port = mgr.bound_port
            assert port and port > 0

            # GET /api/v1/auth/browsers returns safe info with zero ws_url/ws_path
            code, body, _ = _http_call(port, "/api/v1/auth/browsers")
            assert code == 200
            assert "ws_url" not in body
            assert "ws_path" not in body
            assert "/devtools/browser/" not in body
            data = json.loads(body)
            assert len(data["browsers"]) == 2
            assert data["browsers"][0]["id"] == "chrome"
            assert data["browsers"][0]["live_attach_ready"] is True
            assert data["browsers"][1]["remote_debugging_url"] == "edge://inspect/#remote-debugging"

            # POST /api/v1/auth/browser persists preferred browser
            code, body, _ = _http_call(port, "/api/v1/auth/browser", method="POST", payload={"browser": "msedge"})
            assert code == 200
            saved = json.loads(body)
            assert saved["preferred_browser"] == "msedge"
            assert auth.get_preferred_browser(state_dir) == "msedge"

            # POST /api/v1/auth/open-remote-debugging uses browser-accurate URL
            with mock.patch.object(auth, "open_url_in_browser", return_value={"opened": True}) as mock_open:
                with mock.patch.object(auth, "detect_live_browser_cdp", return_value=None):
                    code, body, _ = _http_call(
                        port,
                        "/api/v1/auth/open-remote-debugging",
                        method="POST",
                        payload={"browser": "msedge"},
                    )
                    assert code == 200
                    rd = json.loads(body)
                    assert rd["inspect_url"] == "edge://inspect/#remote-debugging"
                    assert rd["opened_in_browser"] is True
                    mock_open.assert_called_once()
                    assert mock_open.call_args[0][0] == "edge://inspect/#remote-debugging"

            # Non-loopback clients get strict 403 on browser auth mutation endpoints
            mgr.enable_intranet(require_auth=False, rebind=False, sync_server_manager=False)
            for ep in ("/api/v1/auth/browser", "/api/v1/auth/open-remote-debugging"):
                code, _, _ = _http_call(
                    port,
                    ep,
                    method="POST",
                    payload={"browser": "chrome"},
                    headers={"X-Forwarded-For": "192.168.1.99"},
                )
                assert code == 403
        finally:
            mgr.stop()


def test_live_cdp_attach_cleans_up_temp_tab_and_detaches_without_closing_browser(tmp_path: Path) -> None:
    """Live CDP attach opens one temp tab, captures encrypted cookies, closes temp tab, and calls cdp_browser.close()."""
    store = auth.AccountStore(state_dir=tmp_path / "state")

    existing_page = mock.MagicMock()
    existing_page.url = "https://roshi.messages.local/"

    temp_page = mock.MagicMock()
    temp_page.url = "https://messages.google.com/web/conversations"
    temp_page.locator.return_value.count.return_value = 0
    temp_page.evaluate.side_effect = [{"ok": True}, {"hasDom": True, "count": 4}, "roshi@example.com", None, {"ok": True}]

    fake_ctx = mock.MagicMock()
    fake_ctx.pages = [existing_page]

    def _new_page() -> Any:
        fake_ctx.pages.append(temp_page)
        return temp_page

    fake_ctx.new_page.side_effect = _new_page
    fake_ctx.cookies.return_value = [
        {"name": "SAPISID", "value": "secret-val", "domain": ".google.com", "path": "/"}
    ]

    fake_cdp_browser = mock.MagicMock()
    fake_cdp_browser.contexts = [fake_ctx]

    fake_pw = mock.MagicMock()
    fake_pw.chromium.connect_over_cdp.return_value = fake_cdp_browser
    fake_sync_pw = mock.MagicMock()
    fake_sync_pw.__enter__.return_value = fake_pw
    fake_sync_pw.__exit__.return_value = None

    fake_browser_desc = {
        "id": "chrome",
        "name": "Google Chrome",
        "executable_path": r"C:\fake\chrome.exe",
        "playwright_channel": "chrome",
        "is_chromium": True,
        "supports_web_session": True,
    }
    fake_live_cdp = {
        "browser_id": "chrome",
        "port": 9222,
        "ws_url": "ws://127.0.0.1:9222/devtools/browser/test-id",
        "source": "devtools_active_port",
    }

    with (
        mock.patch("gmessages_mcp.twin_bridge_client.ensure_twin_bridge_session", return_value=None),
        mock.patch.dict("sys.modules", {"playwright.sync_api": mock.MagicMock(sync_playwright=lambda: fake_sync_pw)}),
        mock.patch.object(auth, "resolve_browser_choice", return_value=fake_browser_desc),
        mock.patch.object(auth, "detect_live_browser_cdp", return_value=fake_live_cdp),
    ):
        res = auth.browser_login_google_messages(
            store,
            alias="personal",
            mode="web",
            pairing_method="qr",
            use_live_browser=True,
            headless=False,
        )

    assert res["status"] == "connected"
    assert res["auth_source"] == "live_browser_cdp"
    assert res["browser"] == "chrome"
    assert res["already_paired_in_browser"] is True
    assert res["pairing_method"] == "google_account"
    assert "Device pairing complete!" in res["message"]
    fake_pw.chromium.connect_over_cdp.assert_called_once_with(
        "ws://127.0.0.1:9222/devtools/browser/test-id",
        timeout=60_000,
    )
    temp_page.close.assert_called_once()
    fake_cdp_browser.close.assert_called_once()

    # Cookies were saved encrypted via DPAPI / OS crypto
    prof = store.get_account("personal")
    assert prof.email == "roshi@example.com"
    assert prof.pairing_method == "google_account"
    loaded = store.load_cookies(prof)
    assert any(c["name"] == "SAPISID" for c in loaded)


def test_vault_dashboard_endpoints_search_sync_and_otp_redaction(tmp_path: Path) -> None:
    """Dashboard exposes conversations, thread messages, FTS5 search (OTP redacted), and loopback-only live sync."""
    state_dir = tmp_path / "state"
    vault_dir = tmp_path / "vault"
    store = auth.AccountStore(state_dir=state_dir)
    prof = store.upsert_account(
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
    pol.enable_redaction_preset("otp")
    vlt = vault.MessagesVault(vault_dir=vault_dir, policy=pol)
    vlt.upsert_conversation(
        prof.alias,
        {
            "conversation_id": "conv_mom",
            "display_name": "Mom",
            "phone_numbers": ["+15551234567"],
            "snippet": "Dinner at 6pm",
            "last_message_ms": 1_730_000_000_000,
        },
        account_email=prof.email,
    )
    vlt.upsert_message(
        prof.alias,
        {
            "conversation_id": "conv_mom",
            "conversation_name": "Mom",
            "message_id": "m1",
            "sender_name": "Mom",
            "is_outgoing": False,
            "protocol": "RCS",
            "timestamp_ms": 1_730_000_000_000,
            "text": "Dinner at 6pm! Your verification code is 849201.",
        },
        account_email=prof.email,
    )

    mgr = hosting.HostingManager(state_dir=state_dir, vault_dir=vault_dir)
    with mock.patch.object(hosting, "register_async"):
        mgr.start(port=0, bind_host="127.0.0.1")
        try:
            port = mgr.bound_port
            assert port and port > 0

            # HTML includes Messages & Search tab and Pairing Complete celebration panel
            code, html_body, _ = _http_call(port, "/")
            assert code == 200
            assert "Messages &amp; Search" in html_body
            assert "Device Pairing Complete!" in html_body
            assert "Sync Messages Now" in html_body

            # Conversations list
            code, body, _ = _http_call(port, "/api/v1/vault/conversations")
            assert code == 200
            cdata = json.loads(body)
            assert cdata["count"] == 1
            assert cdata["conversations"][0]["display_name"] == "Mom"

            # Messages thread (OTP code redacted!)
            code, body, _ = _http_call(port, "/api/v1/vault/messages?conversation=conv_mom&account=roshi")
            assert code == 200
            mdata = json.loads(body)
            assert mdata["count"] == 1
            assert "Dinner at 6pm!" in mdata["messages"][0]["text"]
            assert "849201" not in body

            # FTS5 search
            code, body, _ = _http_call(port, "/api/v1/vault/search?q=Dinner")
            assert code == 200
            sdata = json.loads(body)
            assert sdata["count"] == 1
            assert sdata["results"][0]["conversation_id"] == "conv_mom"
            assert "849201" not in body

            # Live sync endpoint enforces loopback-only 403 for LAN clients
            mgr.enable_intranet(require_auth=False, rebind=False, sync_server_manager=False)
            code, _, _ = _http_call(
                port,
                "/api/v1/vault/sync",
                method="POST",
                payload={"account": "roshi"},
                headers={"X-Forwarded-For": "192.168.1.50"},
            )
            assert code == 403

            # Live sync job runs cleanly in background
            fake_cli = mock.MagicMock()
            fake_cli.sync_all_conversations.return_value = {
                "synced_conversations": 3,
                "messages_fetched": 25,
                "messages_added": 7,
                "results": [],
                "vault_stats": vlt.stats(),
            }
            with mock.patch.object(mgr, "_client", return_value=fake_cli):
                code, body, _ = _http_call(port, "/api/v1/vault/sync", method="POST", payload={"account": "roshi"})
                assert code == 200
                started = json.loads(body)
                assert started["status"] == "started"
                import time as _t

                final_job = None
                for _ in range(40):
                    code, sbody, _ = _http_call(port, "/api/v1/vault/sync/status")
                    assert code == 200
                    st = json.loads(sbody)
                    if st["sync_job"] and st["sync_job"]["status"] != "running":
                        final_job = st["sync_job"]
                        break
                    _t.sleep(0.05)
                assert final_job is not None
                assert final_job["status"] == "completed"
                assert final_job["synced_conversations"] == 3
                assert final_job["messages_added"] == 7
        finally:
            mgr.stop()


def test_isolated_fallback_uses_zero_unsupported_flags_and_hydrates_cookies(tmp_path: Path) -> None:
    """Playwright persistent context MUST NOT pass --disable-blink-features=AutomationControlled and MUST hydrate cookies."""
    state_dir = tmp_path / "state"
    store = auth.AccountStore(state_dir=state_dir)
    pol = policy.PrivacyPolicy(path=state_dir / "privacy_policy.json")
    vlt = vault.MessagesVault(vault_dir=tmp_path / "vault", policy=pol)
    prof = store.upsert_account(auth.AccountProfile(alias="personal", mode="web"))
    store.save_cookies(
        prof,
        [{"name": "SAPISID", "value": "val123", "domain": ".google.com", "path": "/", "sameSite": "Lax"}],
    )

    fake_ctx = mock.MagicMock()
    fake_pw = mock.MagicMock()
    fake_pw.chromium.launch_persistent_context.return_value = fake_ctx

    cli_obj = client.GoogleMessagesClient(store=store, policy=pol, vault=vlt)
    with mock.patch.object(client, "detect_system_browser_channel", return_value=("chrome", None)):
        ctx = cli_obj._open_web_context(fake_pw, prof, headless=True)

    assert ctx is fake_ctx
    kwargs = fake_pw.chromium.launch_persistent_context.call_args.kwargs
    assert "args" not in kwargs or "--disable-blink-features=AutomationControlled" not in kwargs.get("args", [])
    assert kwargs["ignore_default_args"] == ["--enable-automation", "--no-sandbox"]
    fake_ctx.add_cookies.assert_called_once()
    added = fake_ctx.add_cookies.call_args[0][0]
    assert added[0]["name"] == "SAPISID"


def test_desktop_app_never_false_matches_google_messages_pwa_or_passes_user_data_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`desktop_app._candidate_match_keys` must NEVER false-match Google's own `Messages.lnk` Chrome PWA."""
    keys = desktop_app._candidate_match_keys(
        desktop_app.APP_NAME,
        desktop_app.APP_SHORT_NAME,
        desktop_app.CANONICAL_HOSTNAME,
    )
    assert "messages" not in keys
    assert not desktop_app._name_matches("Messages", keys)
    assert not desktop_app._name_matches("Google Messages", keys)
    assert desktop_app._name_matches("Roshi Messages", keys)
    assert desktop_app._name_matches("Roshi's Google Messages", keys)

    # Also verify chromeless --app launch does not isolate --user-data-dir or pass --no-proxy-server
    fake_home = tmp_path / "home"
    fake_appdata = fake_home / "AppData" / "Roaming"
    fake_home.mkdir(parents=True, exist_ok=True)
    fake_appdata.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    monkeypatch.setenv("APPDATA", str(fake_appdata))
    state_dir = tmp_path / "state"
    mgr = hosting.HostingManager(state_dir=state_dir, status_provider=lambda: {"accounts_count": 0})
    try:
        with (
            mock.patch.object(hosting, "register_async"),
            mock.patch.object(
                desktop_app,
                "get_desktop_session_info",
                return_value={"os": "win32", "desktop_name": "Default", "is_interactive_default": True, "warning": ""},
            ),
            mock.patch.object(desktop_app, "find_app_mode_browser", return_value=(r"C:\fake\chrome.exe", "Google Chrome")),
            mock.patch.object(desktop_app, "_hostname_resolves", return_value=True),
            mock.patch.object(desktop_app, "_promote_dashboard_window"),
            mock.patch.object(desktop_app.subprocess, "Popen", return_value=mock.MagicMock(pid=999)) as mock_popen,
        ):
            res = desktop_app.open_dashboard_window(port=0, state_dir=state_dir, hosting_manager=mgr)
            assert res["launched"] is True
            cmd = mock_popen.call_args[0][0]
            assert not any(arg.startswith("--user-data-dir=") for arg in cmd)
            assert "--no-proxy-server" not in cmd
    finally:
        mgr.stop()


def test_cdp_403_and_offline_auto_open_remote_debugging_and_delegate_from_exebox(tmp_path: Path) -> None:
    """On Chrome 144+ 403 Forbidden or offline CDP, client._open_session auto-opens remote debugging (delegating from exebox)."""
    state_dir = tmp_path / "state"
    store = auth.AccountStore(state_dir=state_dir)
    pol = policy.PrivacyPolicy(path=state_dir / "privacy_policy.json")
    vlt = vault.MessagesVault(vault_dir=tmp_path / "vault", policy=pol)
    prof = store.upsert_account(
        auth.AccountProfile(
            alias="roshi",
            mode="web",
            extra={"browser": "chrome", "auth_source": "live_browser_cdp"},
        )
    )
    cli_obj = client.GoogleMessagesClient(store=store, policy=pol, vault=vlt)

    fake_guide = {
        "status": "opened_setup_page",
        "browser": "chrome",
        "browser_name": "Google Chrome",
        "inspect_url": "chrome://inspect/#remote-debugging",
        "opened_in_browser": True,
        "instructions": [],
    }
    fake_live_cdp = {
        "browser_id": "chrome",
        "port": 9222,
        "ws_url": "ws://127.0.0.1:9222/devtools/browser/test-id",
        "source": "devtools_active_port",
    }

    # 1. Chrome rejects CDP attach with 403 Forbidden -> brings browser to front, then auto-opens remote debugging with force_open=True
    fake_pw = mock.MagicMock()
    fake_pw.chromium.connect_over_cdp.side_effect = RuntimeError("BrowserType.connect_over_cdp: WebSocket error: 403 Forbidden")
    with (
        mock.patch("gmessages_mcp.twin_bridge_client.ensure_twin_bridge_session", return_value=None),
        mock.patch.object(client, "detect_live_browser_cdp", return_value=fake_live_cdp),
        mock.patch.object(client, "bring_browser_window_to_front", return_value={"focused": True}) as mock_focus,
        mock.patch.object(client, "open_remote_debugging_setup", return_value=fake_guide) as mock_open_rd,
    ):
        with pytest.raises(PermissionError, match="403 Forbidden"):
            with cli_obj._open_session(fake_pw, prof):
                pass
        mock_focus.assert_called_once()
        mock_open_rd.assert_called_once_with("chrome", state_dir=state_dir, force_open=True)

    # 2. Live CDP offline -> auto-opens remote debugging with force_open=True
    with (
        mock.patch("gmessages_mcp.twin_bridge_client.ensure_twin_bridge_session", return_value=None),
        mock.patch.object(client, "detect_live_browser_cdp", return_value=None),
        mock.patch.object(client, "_wake_live_browser_for_cdp", return_value=None),
        mock.patch.object(client, "open_remote_debugging_setup", return_value=fake_guide) as mock_open_rd2,
    ):
        with pytest.raises(PermissionError, match="Automatically opened chrome://inspect/#remote-debugging"):
            with cli_obj._open_session(fake_pw, prof):
                pass
        mock_open_rd2.assert_called_once_with("chrome", state_dir=state_dir, force_open=True)

    # 3. force_open=True opens chrome://inspect/#remote-debugging even when DevToolsActivePort is already listening,
    #    and delegates over loopback when running inside an isolated exebox-* desktop.
    fake_browser = {"id": "chrome", "name": "Google Chrome", "is_chromium": True}
    with (
        mock.patch.object(auth, "resolve_browser_choice", return_value=fake_browser),
        mock.patch.object(auth, "detect_live_browser_cdp", return_value=fake_live_cdp),
        mock.patch.object(auth, "_is_isolated_desktop", return_value=True),
        mock.patch.object(
            auth,
            "_post_loopback_auth_endpoint",
            return_value={**fake_guide, "delegated_via_loopback": True},
        ) as mock_delegate,
    ):
        res = auth.open_remote_debugging_setup("chrome", state_dir=state_dir, force_open=True)
        assert res["delegated_via_loopback"] is True
        assert res["opened_in_browser"] is True
        mock_delegate.assert_called_once_with(
            "/api/v1/auth/open-remote-debugging",
            {"browser": "chrome", "force_open": True},
            state_dir=state_dir,
        )


def test_avatar_cache_24h_throttle_sha256_dedupe_and_http_serving(tmp_path: Path) -> None:
    """Avatars are fetched once per person/self, throttled to <= 1 check per 24h on interaction, and served with privacy enforcement."""
    state_dir = tmp_path / "state"
    vault_dir = tmp_path / "vault"
    store = auth.AccountStore(state_dir=state_dir)
    store.upsert_account(auth.AccountProfile(alias="roshi", mode="web", email="roshi@example.com"), make_default=True)

    pol = policy.PrivacyPolicy(path=state_dir / "privacy_policy.json")
    vlt = vault.MessagesVault(vault_dir=vault_dir, policy=pol)

    t0 = 1_730_000_000_000
    png_v1 = b"\x89PNG\r\n\x1a\nfake-avatar-v1"
    png_v2 = b"\x89PNG\r\n\x1a\nfake-avatar-v2-updated"

    # Never checked -> needs check
    assert vlt.needs_avatar_check("roshi", "self", "roshi", now_ms=t0) is True
    assert vlt.needs_avatar_check("roshi", "conversation", "conv_aaron", now_ms=t0) is True

    # First save writes file and sets 24h throttle
    s1 = vlt.save_avatar(
        "roshi",
        "self",
        "roshi",
        display_name="roshi@example.com",
        source_url="https://lh3.googleusercontent.com/a/roshi",
        content_type="image/png",
        data=png_v1,
        now_ms=t0,
    )
    assert s1["has_file"] is True
    assert s1["changed"] is True
    path_v1 = Path(s1["local_path"])
    assert path_v1.is_file()

    # Within 24h -> MUST NOT re-check
    assert vlt.needs_avatar_check("roshi", "self", "roshi", now_ms=t0 + 60_000) is False
    assert vlt.needs_avatar_check("roshi", "self", "roshi", now_ms=t0 + vault.AVATAR_REFRESH_TTL_MS - 1) is False

    # Touching a person with no photo also suppresses checks for 24h
    vlt.touch_avatar_checked("roshi", "conversation", "conv_no_photo", display_name="No Photo", now_ms=t0)
    assert vlt.needs_avatar_check("roshi", "conversation", "conv_no_photo", now_ms=t0 + 3600_000) is False

    # After 24h -> eligible for periodic check on next interaction
    t_next_day = t0 + vault.AVATAR_REFRESH_TTL_MS + 1000
    assert vlt.needs_avatar_check("roshi", "self", "roshi", now_ms=t_next_day) is True

    # Same image bytes -> changed=False, file preserved
    s_same = vlt.save_avatar("roshi", "self", "roshi", content_type="image/png", data=png_v1, now_ms=t_next_day)
    assert s_same["changed"] is False
    assert Path(s_same["local_path"]) == path_v1

    # Updated image bytes -> changed=True, new file written & old file cleaned up
    t_day3 = t_next_day + vault.AVATAR_REFRESH_TTL_MS + 1000
    s_new = vlt.save_avatar("roshi", "self", "roshi", content_type="image/png", data=png_v2, now_ms=t_day3)
    assert s_new["changed"] is True
    assert Path(s_new["local_path"]).is_file()
    assert Path(s_new["local_path"]).read_bytes() == png_v2
    assert not path_v1.exists()

    # Save responder avatar and verify HTTP serving + anti-oracle ignore enforcement
    vlt.upsert_conversation(
        "roshi",
        {"conversation_id": "conv_aaron", "display_name": "Aaron", "snippet": "Hey!"},
    )
    vlt.save_avatar("roshi", "conversation", "conv_aaron", display_name="Aaron", content_type="image/png", data=png_v1, now_ms=t0)

    mgr = hosting.HostingManager(state_dir=state_dir, vault_dir=vault_dir)
    with mock.patch.object(hosting, "register_async"):
        mgr.start(port=0, bind_host="127.0.0.1")
        try:
            port = mgr.bound_port
            assert port and port > 0

            # Account payload carries self avatar_url
            code, body, _ = _http_call(port, "/api/v1/accounts")
            assert code == 200
            accts = json.loads(body)["accounts"]
            assert accts[0]["has_avatar"] is True
            assert "/api/v1/vault/avatar?" in accts[0]["avatar_url"]

            # Conversation payload carries responder avatar_url
            code, body, _ = _http_call(port, "/api/v1/vault/conversations")
            assert code == 200
            convs = json.loads(body)["conversations"]
            assert convs[0]["has_avatar"] is True
            av_url = convs[0]["avatar_url"]
            assert av_url.startswith("/api/v1/vault/avatar?")

            # Serving responder avatar returns exact image bytes
            req = urllib.request.Request(f"http://127.0.0.1:{port}{av_url}", method="GET")
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(req, timeout=3.0) as resp:
                assert resp.status == 200
                assert resp.headers.get("Content-Type") == "image/png"
                assert resp.read() == png_v1

            # Ignored conversation returns 404 anti-oracle
            pol.add_ignore("conversations", "conv_aaron")
            code, _, _ = _http_call(port, av_url)
            assert code == 404
        finally:
            mgr.stop()

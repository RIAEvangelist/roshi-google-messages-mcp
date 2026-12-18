"""Comprehensive tests for Roshi's Google Messages MCP Local-Only / Intranet Hosting & Dashboard."""

from __future__ import annotations

import io
import json
import re
import threading
import time
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from gmessages_mcp import cli, hosting, server
from gmessages_mcp.auth import AccountProfile, AccountStore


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


def test_rfc1918_and_token_masking() -> None:
    assert hosting.is_rfc1918_ipv4("10.1.2.3") is True
    assert hosting.is_rfc1918_ipv4("172.20.0.5") is True
    assert hosting.is_rfc1918_ipv4("192.168.0.15") is True
    assert hosting.is_rfc1918_ipv4("127.0.0.1") is False
    assert hosting.is_rfc1918_ipv4("169.254.2.1") is False
    assert hosting.is_rfc1918_ipv4("1.1.1.1") is False

    tok = hosting.generate_bearer_token()
    assert tok.startswith("rsh_")
    masked = hosting.mask_token(tok)
    assert masked.startswith("rsh_...")
    assert masked.endswith(tok[-4:])
    assert tok not in masked


def test_config_persistence_and_server_manager_sync(tmp_path: Path) -> None:
    mgr = hosting.HostingManager(
        state_dir=tmp_path,
        status_provider=lambda: {"accounts_count": 1, "privacy_locked": True, "redaction_enabled": True},
    )
    st0 = mgr.status()
    assert st0["mode"] == "local_only"
    assert st0["bind_host"] == "127.0.0.1"
    assert st0["port"] == 8789
    assert st0["canonical_url"] == "https://roshi.messages.local/"
    assert st0["require_auth"] is True
    assert st0["token_configured"] is False
    assert "bearer_token" not in st0

    reg_calls: list[dict[str, Any]] = []
    with mock.patch.object(hosting, "register_async", side_effect=lambda **kw: reg_calls.append(kw)):
        st1 = mgr.enable_intranet(require_auth=True)
        assert st1["mode"] == "intranet"
        assert st1["bind_host"] == "0.0.0.0"
        assert st1["token_configured"] is True
        assert st1["token_preview"].startswith("rsh_...")

        raw_tok = json.loads((tmp_path / "hosting.json").read_text(encoding="utf-8"))["bearer_token"]
        assert raw_tok.startswith("rsh_")
        assert raw_tok not in json.dumps(st1)
        assert reg_calls and reg_calls[-1]["expected_exposure"] == "intranet"
        assert reg_calls[-1]["local_hostname"] == "roshi.messages.local"

        st2 = mgr.rotate_token()
        raw_tok_2 = json.loads((tmp_path / "hosting.json").read_text(encoding="utf-8"))["bearer_token"]
        assert raw_tok_2 != raw_tok
        assert raw_tok_2 not in json.dumps(st2)

        st3 = mgr.disable_intranet()
        assert st3["mode"] == "local_only"
        assert reg_calls[-1]["expected_exposure"] == "local_only"


def test_http_dashboard_api_and_bearer_auth_enforcement(tmp_path: Path) -> None:
    mgr = hosting.HostingManager(
        state_dir=tmp_path,
        status_provider=lambda: {
            "accounts_count": 2,
            "default_account": "personal",
            "vault_conversations_count": 8,
            "vault_messages_count": 340,
            "privacy_locked": True,
            "redaction_enabled": True,
            "watch_rules_count": 2,
        },
    )
    with mock.patch.object(hosting, "register_async"):
        mgr.start(port=0, bind_host="127.0.0.1")
        try:
            port = mgr.bound_port
            assert port and port > 0

            code, body, _ = _http_call(port, "/api/v1/health")
            assert code == 200
            health = json.loads(body)
            assert health["status"] == "ok"
            assert health["service"] == "roshi-google-messages-mcp"
            assert health["dashboard_url"] == "https://roshi.messages.local/"

            code, html_body, _ = _http_call(port, "/")
            assert code == 200
            assert "https://roshi.messages.local/" in html_body
            assert "mokugyo.png" in html_body
            assert "Enable Intranet Access" in html_body

            code, _, _ = _http_call(port, "/assets/mokugyo-mallet.png")
            assert code == 200

            # Non-loopback denied in local_only mode
            code, _, _ = _http_call(port, "/api/v1/hosting", headers={"X-Forwarded-For": "10.0.0.42"})
            assert code == 403

            # Enable intranet over loopback
            code, body, _ = _http_call(
                port,
                "/api/v1/hosting",
                method="POST",
                payload={"action": "enable_intranet", "require_auth": True},
            )
            assert code == 200
            assert json.loads(body)["hosting"]["mode"] == "intranet"

            # Loopback reveal works
            code, body, _ = _http_call(port, "/api/v1/hosting", method="POST", payload={"action": "reveal_token"})
            assert code == 200
            raw_token = json.loads(body)["bearer_token"]
            assert raw_token.startswith("rsh_")

            # Non-loopback auth enforcement
            code, _, _ = _http_call(port, "/api/v1/hosting", headers={"X-Forwarded-For": "10.0.0.42"})
            assert code == 401
            lan_headers = {"X-Forwarded-For": "10.0.0.42", "Authorization": f"Bearer {raw_token}"}
            code, body, _ = _http_call(port, "/api/v1/hosting", headers=lan_headers)
            assert code == 200
            assert raw_token not in body

            # Reveal token strictly blocked for non-loopback even with valid Bearer token
            code, _, _ = _http_call(
                port,
                "/api/v1/hosting",
                method="POST",
                payload={"action": "reveal_token"},
                headers=lan_headers,
            )
            assert code == 403

            # Disable back to local_only
            code, body, _ = _http_call(port, "/api/v1/hosting", method="POST", payload={"action": "disable_intranet"})
            assert code == 200
            assert json.loads(body)["hosting"]["mode"] == "local_only"
        finally:
            mgr.stop()


def test_mcp_tool_manage_hosting_and_cli_hosting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ROSHI_GMESSAGES_STATE_DIR", str(tmp_path))
    mgr = hosting.get_hosting_manager()
    mgr.stop()

    with mock.patch.object(hosting, "register_async"):
        st = server.manage_hosting(action="status")
        assert st["mode"] == "local_only"
        assert st["canonical_url"] == "https://roshi.messages.local/"

        en = server.manage_hosting(action="enable_intranet", require_auth=True)
        assert en["mode"] == "intranet"
        raw_tok = json.loads((tmp_path / "hosting.json").read_text(encoding="utf-8"))["bearer_token"]
        assert raw_tok not in json.dumps(en)

        rot = server.manage_hosting(action="rotate_token")
        raw_tok2 = json.loads((tmp_path / "hosting.json").read_text(encoding="utf-8"))["bearer_token"]
        assert raw_tok2 != raw_tok
        assert raw_tok2 not in json.dumps(rot)

        started = server.manage_hosting(action="start", port=0)
        assert started["running"] is True
        stopped = server.manage_hosting(action="stop")
        assert stopped["running"] is False

        dis = server.manage_hosting(action="disable_intranet")
        assert dis["mode"] == "local_only"

        with pytest.raises(ValueError):
            server.manage_hosting(action="invalid")

        def _run_cli(args: list[str]) -> dict[str, Any]:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(args)
            assert rc == 0
            return json.loads(buf.getvalue())

        assert _run_cli(["hosting", "status"])["mode"] == "local_only"
        assert _run_cli(["hosting", "enable-intranet"])["mode"] == "intranet"
        assert _run_cli(["hosting", "rotate-token"])["token_preview"].startswith("rsh_...")
        assert _run_cli(["hosting", "disable-intranet"])["mode"] == "local_only"
        assert _run_cli(["hosting", "stop"])["running"] is False

        fake_mcp = mock.MagicMock()
        mgr.serve_mcp_http(fake_mcp, port=8899, start_dashboard=False)
        fake_mcp.run.assert_called_once_with(
            transport="streamable-http",
            host="127.0.0.1",
            port=8899,
            streamable_http_path="/mcp",
        )


def _wait_for_job_done(port: int, job_id: str, timeout: float = 5.0) -> dict[str, Any]:
    deadline = time.time() + timeout
    last_payload: dict[str, Any] = {}
    while time.time() < deadline:
        code, body, _ = _http_call(port, "/api/v1/accounts")
        assert code == 200
        last_payload = json.loads(body)
        aj = last_payload.get("active_job")
        if aj and aj.get("job_id") == job_id and aj.get("status") != "running":
            return last_payload
        time.sleep(0.03)
    return last_payload


def test_accounts_api_loopback_guard_local_connect_and_actions(tmp_path: Path) -> None:
    mgr = hosting.HostingManager(state_dir=tmp_path)
    with mock.patch.object(hosting, "register_async"):
        mgr.start(port=0, bind_host="127.0.0.1")
        try:
            port = mgr.bound_port
            assert port and port > 0

            # Initially empty safe payload
            code, body, _ = _http_call(port, "/api/v1/accounts")
            assert code == 200
            data = json.loads(body)
            assert data["accounts"] == []
            assert data["default_account"] is None
            assert data["active_job"] is None
            assert not re.search(r"http://(?:127\.0\.0\.1|localhost):\d+", body)

            # Instant local archive connect
            code, body, _ = _http_call(
                port,
                "/api/v1/accounts/connect",
                method="POST",
                payload={
                    "alias": "old-backup",
                    "mode": "local",
                    "pairing_method": "local",
                    "phone_label": "Pixel 7 Archive",
                    "email": "archive@example.com",
                    "label": "archive, history",
                    "make_default": True,
                },
            )
            assert code == 200
            res = json.loads(body)
            assert res["status"] == "connected"
            assert res["alias"] == "old-backup"
            assert res["account"]["mode"] == "local"
            assert res["account"]["pairing_method"] == "local"
            assert res["account"]["phone_label"] == "Pixel 7 Archive"
            assert res["account"]["email"] == "archive@example.com"
            assert res["account"]["labels"] == ["archive", "history"]
            assert res["account"]["is_default"] is True
            assert "cookies_file" not in res["account"]
            assert "profile_dir" not in res["account"]

            # Add second local account so we can test set_default / add_label / remove_label / remove
            code, body, _ = _http_call(
                port,
                "/api/v1/accounts/connect",
                method="POST",
                payload={"alias": "work-archive", "mode": "local", "phone_label": "Work SIM"},
            )
            assert code == 200

            # set_default
            code, body, _ = _http_call(
                port,
                "/api/v1/accounts/action",
                method="POST",
                payload={"action": "set_default", "account": "work-archive"},
            )
            assert code == 200
            act = json.loads(body)
            assert act["default_account"] == "work-archive"
            assert act["account"]["is_default"] is True

            # add_label
            code, body, _ = _http_call(
                port,
                "/api/v1/accounts/action",
                method="POST",
                payload={"action": "add_label", "account": "work-archive", "label": "office"},
            )
            assert code == 200
            assert "office" in json.loads(body)["account"]["labels"]

            # remove_label
            code, body, _ = _http_call(
                port,
                "/api/v1/accounts/action",
                method="POST",
                payload={"action": "remove_label", "account": "work-archive", "label": "office"},
            )
            assert code == 200
            assert "office" not in json.loads(body)["account"]["labels"]

            # Loopback-only 403 guard on connect / refresh / action even in intranet mode with valid Bearer token
            mgr.enable_intranet(require_auth=True, rebind=False, sync_server_manager=False)
            raw_token = json.loads((tmp_path / "hosting.json").read_text(encoding="utf-8"))["bearer_token"]
            lan_headers = {"X-Forwarded-For": "192.168.1.55", "Authorization": f"Bearer {raw_token}"}

            # GET /api/v1/accounts works on LAN with valid Bearer, 401 without Bearer
            code, _, _ = _http_call(port, "/api/v1/accounts", headers={"X-Forwarded-For": "192.168.1.55"})
            assert code == 401
            code, body, _ = _http_call(port, "/api/v1/accounts", headers=lan_headers)
            assert code == 200
            assert json.loads(body)["is_loopback_client"] is False
            assert raw_token not in body

            # All three POST mutation endpoints strictly return 403 for non-loopback
            for ep, pl in (
                ("/api/v1/accounts/connect", {"alias": "lan-try", "mode": "local"}),
                ("/api/v1/accounts/refresh", {"account": "work-archive"}),
                ("/api/v1/accounts/action", {"action": "set_default", "account": "old-backup"}),
            ):
                code, _, _ = _http_call(port, ep, method="POST", payload=pl, headers=lan_headers)
                assert code == 403, f"Expected 403 for non-loopback POST {ep}, got {code}"

            # remove account (non-destructive: vault preserved)
            code, body, _ = _http_call(
                port,
                "/api/v1/accounts/action",
                method="POST",
                payload={"action": "remove", "account": "work-archive"},
            )
            assert code == 200
            rm = json.loads(body)
            assert rm["removed"] == "work-archive"
            assert rm["vault_preserved"] is True
            assert rm["default_account"] == "old-backup"

            # Invalid action / unknown account error handling
            code, _, _ = _http_call(
                port,
                "/api/v1/accounts/action",
                method="POST",
                payload={"action": "bogus", "account": "old-backup"},
            )
            assert code == 400
            code, _, _ = _http_call(
                port,
                "/api/v1/accounts/action",
                method="POST",
                payload={"action": "set_default", "account": "does-not-exist"},
            )
            assert code == 404
        finally:
            mgr.stop()


def test_browser_qr_emoji_connect_refresh_lifecycle_and_zero_cookie_leakage(tmp_path: Path) -> None:
    mgr = hosting.HostingManager(state_dir=tmp_path)
    gate = threading.Event()
    calls: list[dict[str, Any]] = []
    secret_sapisid = "SAPISID_SUPER_SECRET_99112233"
    secret_osid = "OSID_PRIVATE_COOKIE_778899"

    def _fake_browser_login(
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
        browser: str | None = None,
        use_live_browser: bool | None = None,
        progress_cb: Any = None,
    ) -> dict[str, Any]:
        calls.append(
            {
                "alias": alias,
                "mode": mode,
                "pairing_method": pairing_method,
                "phone_label": phone_label,
                "labels": list(labels or []),
                "headless": headless,
                "timeout_seconds": timeout_seconds,
                "make_default": make_default,
            }
        )
        gate.wait(timeout=3.0)
        slug = alias or "personal"
        profile_dir = store.accounts_dir / slug / "browser_profile"
        profile_dir.mkdir(parents=True, exist_ok=True)
        prof = AccountProfile(
            alias=slug,
            mode=mode,
            pairing_method=pairing_method,
            email=f"{slug}@example.com",
            phone_label=phone_label,
            labels=list(labels or []),
            authuser=authuser,
            profile_dir=str(profile_dir),
            last_verified_at="2026-12-06T03:00:00Z",
        )
        prof = store.upsert_account(prof, make_default=make_default)
        store.save_cookies(
            prof,
            [
                {"name": "SAPISID", "value": secret_sapisid},
                {"name": "OSID", "value": secret_osid},
            ],
        )
        # Even if a caller accidentally returned raw cookies in the result dict, hosting must strip them!
        return {
            "status": "connected",
            "account": {
                **prof.safe_dict(),
                "cookies": [{"name": "SAPISID", "value": secret_sapisid}],
                "cookies_file": prof.cookies_file,
                "profile_dir": prof.profile_dir,
            },
        }

    with (
        mock.patch.object(hosting, "register_async"),
        mock.patch.object(hosting, "browser_login_google_messages", side_effect=_fake_browser_login),
    ):
        mgr.start(port=0, bind_host="127.0.0.1")
        try:
            port = mgr.bound_port
            assert port and port > 0

            # 1. Start QR Code browser pairing job
            code, body, _ = _http_call(
                port,
                "/api/v1/accounts/connect",
                method="POST",
                payload={
                    "alias": "work-phone",
                    "mode": "web",
                    "pairing_method": "qr",
                    "phone_label": "Pixel 9 Pro",
                    "label": "work",
                    "make_default": True,
                },
            )
            assert code == 200
            started = json.loads(body)
            assert started["status"] == "started"
            assert started["alias"] == "work-phone"
            job_id = started["job_id"]
            assert job_id

            # Poll while running -> active_job is running, concurrent connect gets 409
            code, poll_running_body, _ = _http_call(port, "/api/v1/accounts")
            assert code == 200
            poll_running = json.loads(poll_running_body)
            assert poll_running["active_job"]["job_id"] == job_id
            assert poll_running["active_job"]["status"] == "running"

            code_409, _, _ = _http_call(
                port,
                "/api/v1/accounts/connect",
                method="POST",
                payload={"alias": "second-phone", "mode": "web", "pairing_method": "google_account"},
            )
            assert code_409 == 409

            # Release background worker and wait for completion
            gate.set()
            done_payload = _wait_for_job_done(port, job_id)
            assert done_payload["active_job"]["status"] == "connected"
            assert done_payload["default_account"] == "work-phone"
            assert len(done_payload["accounts"]) == 1
            acct = done_payload["accounts"][0]
            assert acct["alias"] == "work-phone"
            assert acct["mode"] == "web"
            assert acct["pairing_method"] == "qr"
            assert acct["phone_label"] == "Pixel 9 Pro"
            assert acct["labels"] == ["work"]
            assert acct["is_default"] is True
            assert acct["has_browser_profile"] is True
            assert acct["last_verified_at"] == "2026-12-06T03:00:00Z"

            # Zero cookie leakage in JSON payload or job tracker
            dumped = json.dumps(done_payload)
            assert secret_sapisid not in dumped
            assert secret_osid not in dumped
            assert "cookies_file" not in dumped
            assert "profile_dir" not in dumped

            # Verify browser_login_google_messages received expected args
            assert calls[0]["headless"] is False
            assert calls[0]["pairing_method"] == "qr"
            assert calls[0]["make_default"] is True

            # 2. Google Account Emoji pairing job
            code, body, _ = _http_call(
                port,
                "/api/v1/accounts/connect",
                method="POST",
                payload={
                    "alias": "personal-emoji",
                    "mode": "web",
                    "pairing_method": "google_account",
                    "phone_label": "Personal Pixel",
                    "make_default": False,
                },
            )
            assert code == 200
            emoji_job_id = json.loads(body)["job_id"]
            done_emoji = _wait_for_job_done(port, emoji_job_id)
            assert done_emoji["active_job"]["status"] == "connected"
            assert {a["alias"] for a in done_emoji["accounts"]} == {"work-phone", "personal-emoji"}
            assert calls[1]["pairing_method"] == "google_account"
            assert calls[1]["headless"] is False

            # 3. Headless session verification via POST /api/v1/accounts/refresh
            code, body, _ = _http_call(
                port,
                "/api/v1/accounts/refresh",
                method="POST",
                payload={"account": "work-phone"},
            )
            assert code == 200
            ref_started = json.loads(body)
            assert ref_started["status"] == "started"
            ref_done = _wait_for_job_done(port, ref_started["job_id"])
            assert ref_done["active_job"]["status"] == "verified"
            assert calls[2]["headless"] is True
            assert calls[2]["timeout_seconds"] == 45

            # 4. Error redaction: if a browser exception contains a cookie token, it must be redacted!
            with mock.patch.object(
                hosting,
                "browser_login_google_messages",
                side_effect=RuntimeError(f"Auth failed with SAPISID={secret_sapisid}"),
            ):
                code, body, _ = _http_call(
                    port,
                    "/api/v1/accounts/refresh",
                    method="POST",
                    payload={"account": "work-phone"},
                )
                assert code == 200
                err_job_id = json.loads(body)["job_id"]
                err_done = _wait_for_job_done(port, err_job_id)
                assert err_done["active_job"]["status"] == "error"
                assert secret_sapisid not in json.dumps(err_done)
                assert "[REDACTED]" in err_done["active_job"]["error"]

            # 5. Dashboard HTML assertions (One-Legal-style UI + zero raw loopback URLs + zero cookie leaks)
            code, html_body, _ = _http_call(port, "/")
            assert code == 200
            assert "Connected Google Messages Accounts" in html_body
            assert "+ Add Account" in html_body
            assert "Connect Phone / Google Messages Account" in html_body
            assert "QR Code Device Pairing" in html_body
            assert "Google Account Emoji Pairing" in html_body
            assert "Google Fi Sync" in html_body
            assert "Local Backup Archive" in html_body
            assert "Remember this computer" in html_body
            assert "/api/v1/accounts" in html_body
            assert "mokugyo.png" in html_body
            assert "mokugyo-mallet.png" in html_body
            assert secret_sapisid not in html_body
            assert secret_osid not in html_body
            assert not re.search(r"http://(?:127\.0\.0\.1|localhost):\d+", html_body)
        finally:
            mgr.stop()


def test_dashboard_html_scripts_pass_syntax_check(tmp_path: Path) -> None:
    """Every inline <script> rendered by render_dashboard_html must parse cleanly with zero JS syntax errors."""
    import shutil
    import subprocess

    html = hosting.render_dashboard_html(
        {
            "host": "127.0.0.1",
            "port": 8789,
            "intranet_enabled": False,
            "require_auth": True,
            "masked_token": "rsh_...abcd",
            "canonical_url": "https://roshi.messages.local/",
            "bind_mode": "local_only",
            "lan_urls": [],
            "service_name": "Roshi's Google Messages",
            "version": "0.3.1",
        }
    )
    scripts = re.findall(r"<script[^>]*>(.*?)</script>", html, flags=re.S)
    assert len(scripts) >= 1
    assert "textContent=''" not in html
    node_bin = shutil.which("node")
    assert node_bin, "Node.js is required to syntax-check rendered dashboard script blocks"
    for idx, script in enumerate(scripts):
        js_file = tmp_path / f"dashboard_script_{idx}.js"
        js_file.write_text(script, encoding="utf-8")
        proc = subprocess.run([node_bin, "--check", str(js_file)], capture_output=True, text=True)
        assert proc.returncode == 0, f"Dashboard script[{idx}] failed node --check: {proc.stderr}"

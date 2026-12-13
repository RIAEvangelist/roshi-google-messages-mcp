"""Multi-account pairing and session management for Roshi's Google Messages MCP.

Supports three modes under one unified local store (`~/.roshi-google-messages-mcp/`):
1. `web`   — Google Messages for Web (`messages.google.com/web`) attaching directly to your live
             signed-in system browser via user-consented `DevToolsActivePort` CDP (Chrome 144+,
             Edge, Brave, Vivaldi, Opera, Chromium), with a clean zero-flag dedicated profile fallback.
             Works with BOTH Google Account pairing (emoji match on phone) AND QR Code device pairing.
2. `fi`    — Google Fi Sync on `messages.google.com/web` (syncs SMS/MMS even when phone is offline).
3. `local` — Archive-only account for SMS Backup & Restore XML and Google Takeout imports (zero browser needed).

SECURITY CONTRACT:
- Never return Google session cookies (`SAPISID`, `SID`, `HSID`, `SSID`, `OSID`), pairing tokens,
  or CDP `ws_url` / `ws_path` values in tool outputs, HTTP API responses, or logs.
- All browser profiles and encrypted session artifacts (`cookies.enc` via OS-native DPAPI/Keychain/Secret Service)
  live privately inside `~/.roshi-google-messages-mcp/` (0600 on POSIX).
"""

from __future__ import annotations

import base64
import contextlib
import datetime as dt
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator

from .crypto import active_crypto_backend, read_encrypted_file, write_encrypted_file
from .policy import DEFAULT_STATE_DIR
from .tab_indicator import clear_agent_control_indicator, set_agent_control_indicator

MESSAGES_WEB_ORIGIN = "https://messages.google.com"
MESSAGES_WEB_AUTH_URL = "https://messages.google.com/web/authentication"
MESSAGES_WEB_CONVERSATIONS_URL = "https://messages.google.com/web/conversations"
CANONICAL_DASHBOARD_URL = "https://roshi.messages.local/"
AUTH_PREFS_FILENAME = "auth_preferences.json"


def slugify_account(name: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", (name or "").strip().lower()).strip("_.")
    return slug or "default"


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


_ACCOUNT_STORE_LOCK = threading.RLock()


def _atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for attempt in range(4):
        try:
            os.replace(tmp, path)
            break
        except PermissionError:
            if attempt == 3:
                raise
            time.sleep(0.02 * (attempt + 1))
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _browser_specs_for_platform() -> list[dict[str, Any]]:
    """Canonical installed-browser detection table across Windows, macOS, and Linux (Chrome-first)."""
    local_app = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    if sys.platform == "win32":
        return [
            {
                "id": "chrome",
                "name": "Google Chrome",
                "playwright_channel": "chrome",
                "is_chromium": True,
                "paths": [
                    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
                    str(Path(local_app) / "Google" / "Chrome" / "Application" / "chrome.exe"),
                ],
                "bins": ["chrome", "google-chrome"],
            },
            {
                "id": "brave",
                "name": "Brave",
                "playwright_channel": None,
                "is_chromium": True,
                "paths": [
                    r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
                    r"C:\Program Files (x86)\BraveSoftware\Brave-Browser\Application\brave.exe",
                    str(Path(local_app) / "BraveSoftware" / "Brave-Browser" / "Application" / "brave.exe"),
                ],
                "bins": ["brave", "brave-browser"],
            },
            {
                "id": "msedge",
                "name": "Microsoft Edge",
                "playwright_channel": "msedge",
                "is_chromium": True,
                "paths": [
                    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                    str(Path(local_app) / "Microsoft" / "Edge" / "Application" / "msedge.exe"),
                ],
                "bins": ["msedge", "microsoft-edge"],
            },
            {
                "id": "vivaldi",
                "name": "Vivaldi",
                "playwright_channel": None,
                "is_chromium": True,
                "paths": [
                    str(Path(local_app) / "Vivaldi" / "Application" / "vivaldi.exe"),
                    r"C:\Program Files\Vivaldi\Application\vivaldi.exe",
                ],
                "bins": ["vivaldi"],
            },
            {
                "id": "opera",
                "name": "Opera",
                "playwright_channel": None,
                "is_chromium": True,
                "paths": [
                    str(Path(local_app) / "Programs" / "Opera" / "opera.exe"),
                    str(Path(local_app) / "Programs" / "Opera GX" / "opera.exe"),
                ],
                "bins": ["opera"],
            },
            {
                "id": "chromium",
                "name": "Chromium",
                "playwright_channel": None,
                "is_chromium": True,
                "paths": [
                    str(Path(local_app) / "Chromium" / "Application" / "chrome.exe"),
                ],
                "bins": ["chromium", "chromium-browser"],
            },
            {
                "id": "firefox",
                "name": "Mozilla Firefox",
                "playwright_channel": None,
                "is_chromium": False,
                "paths": [
                    r"C:\Program Files\Mozilla Firefox\firefox.exe",
                    r"C:\Program Files (x86)\Mozilla Firefox\firefox.exe",
                    str(Path(local_app) / "Mozilla Firefox" / "firefox.exe"),
                ],
                "bins": ["firefox"],
            },
        ]
    if sys.platform == "darwin":
        return [
            {
                "id": "chrome",
                "name": "Google Chrome",
                "playwright_channel": "chrome",
                "is_chromium": True,
                "paths": ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"],
                "bins": ["google-chrome", "chrome"],
            },
            {
                "id": "brave",
                "name": "Brave",
                "playwright_channel": None,
                "is_chromium": True,
                "paths": ["/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"],
                "bins": ["brave-browser", "brave"],
            },
            {
                "id": "msedge",
                "name": "Microsoft Edge",
                "playwright_channel": "msedge",
                "is_chromium": True,
                "paths": ["/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"],
                "bins": ["microsoft-edge", "msedge"],
            },
            {
                "id": "vivaldi",
                "name": "Vivaldi",
                "playwright_channel": None,
                "is_chromium": True,
                "paths": ["/Applications/Vivaldi.app/Contents/MacOS/Vivaldi"],
                "bins": ["vivaldi"],
            },
            {
                "id": "opera",
                "name": "Opera",
                "playwright_channel": None,
                "is_chromium": True,
                "paths": ["/Applications/Opera.app/Contents/MacOS/Opera"],
                "bins": ["opera"],
            },
            {
                "id": "chromium",
                "name": "Chromium",
                "playwright_channel": None,
                "is_chromium": True,
                "paths": ["/Applications/Chromium.app/Contents/MacOS/Chromium"],
                "bins": ["chromium"],
            },
            {
                "id": "firefox",
                "name": "Mozilla Firefox",
                "playwright_channel": None,
                "is_chromium": False,
                "paths": ["/Applications/Firefox.app/Contents/MacOS/firefox"],
                "bins": ["firefox"],
            },
            {
                "id": "safari",
                "name": "Safari",
                "playwright_channel": None,
                "is_chromium": False,
                "paths": ["/Applications/Safari.app/Contents/MacOS/Safari"],
                "bins": [],
            },
        ]
    return [
        {
            "id": "chrome",
            "name": "Google Chrome",
            "playwright_channel": "chrome",
            "is_chromium": True,
            "paths": ["/usr/bin/google-chrome", "/usr/bin/google-chrome-stable"],
            "bins": ["google-chrome", "google-chrome-stable", "chrome"],
        },
        {
            "id": "brave",
            "name": "Brave",
            "playwright_channel": None,
            "is_chromium": True,
            "paths": ["/usr/bin/brave-browser", "/usr/bin/brave"],
            "bins": ["brave-browser", "brave"],
        },
        {
            "id": "msedge",
            "name": "Microsoft Edge",
            "playwright_channel": "msedge",
            "is_chromium": True,
            "paths": ["/usr/bin/microsoft-edge", "/usr/bin/microsoft-edge-stable"],
            "bins": ["microsoft-edge", "microsoft-edge-stable", "msedge"],
        },
        {
            "id": "vivaldi",
            "name": "Vivaldi",
            "playwright_channel": None,
            "is_chromium": True,
            "paths": ["/usr/bin/vivaldi", "/usr/bin/vivaldi-stable"],
            "bins": ["vivaldi", "vivaldi-stable"],
        },
        {
            "id": "opera",
            "name": "Opera",
            "playwright_channel": None,
            "is_chromium": True,
            "paths": ["/usr/bin/opera"],
            "bins": ["opera"],
        },
        {
            "id": "chromium",
            "name": "Chromium",
            "playwright_channel": None,
            "is_chromium": True,
            "paths": ["/usr/bin/chromium", "/usr/bin/chromium-browser"],
            "bins": ["chromium", "chromium-browser"],
        },
        {
            "id": "firefox",
            "name": "Mozilla Firefox",
            "playwright_channel": None,
            "is_chromium": False,
            "paths": ["/usr/bin/firefox"],
            "bins": ["firefox"],
        },
    ]


def _discover_windows_registry_browsers() -> list[dict[str, Any]]:
    """Discover any additional registered Windows browsers via StartMenuInternet (excluding legacy IE)."""
    if sys.platform != "win32":
        return []
    try:
        import winreg
    except ImportError:
        return []

    discovered: list[dict[str, Any]] = []
    for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        try:
            base = winreg.OpenKey(root, r"SOFTWARE\Clients\StartMenuInternet")
        except OSError:
            continue
        with base:
            idx = 0
            while True:
                try:
                    sub_name = winreg.EnumKey(base, idx)
                    idx += 1
                except OSError:
                    break
                if sub_name.upper() == "IEXPLORE.EXE":
                    continue
                try:
                    with winreg.OpenKey(base, sub_name) as sk:
                        try:
                            display_name = str(winreg.QueryValue(sk, None) or sub_name).strip()
                        except OSError:
                            display_name = sub_name
                    with winreg.OpenKey(base, rf"{sub_name}\shell\open\command") as ck:
                        raw_cmd = str(winreg.QueryValue(ck, None) or "").strip()
                except OSError:
                    continue
                if not raw_cmd:
                    continue
                if raw_cmd.startswith('"') and '"' in raw_cmd[1:]:
                    exe_path = raw_cmd[1 : raw_cmd.index('"', 1)]
                else:
                    exe_path = raw_cmd.split()[0]
                if not exe_path or not Path(exe_path).is_file():
                    continue
                low_exe = exe_path.lower()
                if low_exe.endswith("iexplore.exe"):
                    continue
                low_name = f"{display_name} {Path(exe_path).stem}".lower()
                is_chromium = any(
                    tok in low_name
                    for tok in ("chrome", "edge", "brave", "vivaldi", "opera", "chromium", "arc", "thorium", "zen")
                ) and "firefox" not in low_name
                if "chrome" in low_name and "chromium" not in low_name:
                    bid, ch = "chrome", "chrome"
                elif "edge" in low_name:
                    bid, ch = "msedge", "msedge"
                elif "brave" in low_name:
                    bid, ch = "brave", None
                elif "vivaldi" in low_name:
                    bid, ch = "vivaldi", None
                elif "opera" in low_name:
                    bid, ch = "opera", None
                elif "firefox" in low_name or "waterfox" in low_name or "librewolf" in low_name:
                    bid, ch = slugify_account(display_name), None
                    is_chromium = False
                else:
                    bid, ch = slugify_account(display_name), None
                discovered.append(
                    {
                        "id": bid,
                        "name": display_name or bid,
                        "executable_path": str(Path(exe_path)),
                        "playwright_channel": ch,
                        "is_chromium": is_chromium,
                        "supports_web_session": is_chromium,
                        "supports_app_window": is_chromium,
                        "source": "windows_registry",
                    }
                )
    return discovered


def _browser_user_data_dirs(browser_id: str) -> list[Path]:
    """Return standard OS user-data directories where Chromium writes `DevToolsActivePort`."""
    bid = (browser_id or "").strip().lower()
    if sys.platform == "win32":
        local_app = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
        mapping = {
            "chrome": [local_app / "Google" / "Chrome" / "User Data"],
            "msedge": [local_app / "Microsoft" / "Edge" / "User Data"],
            "brave": [local_app / "BraveSoftware" / "Brave-Browser" / "User Data"],
            "vivaldi": [local_app / "Vivaldi" / "User Data"],
            "opera": [
                Path(os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming"))
                / "Opera Software"
                / "Opera Stable",
            ],
            "chromium": [local_app / "Chromium" / "User Data"],
        }
        return mapping.get(bid, [])
    if sys.platform == "darwin":
        app_sup = Path.home() / "Library" / "Application Support"
        mapping = {
            "chrome": [app_sup / "Google" / "Chrome"],
            "msedge": [app_sup / "Microsoft Edge"],
            "brave": [app_sup / "BraveSoftware" / "Brave-Browser"],
            "vivaldi": [app_sup / "Vivaldi"],
            "chromium": [app_sup / "Chromium"],
        }
        return mapping.get(bid, [])
    cfg = Path(os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config"))
    mapping = {
        "chrome": [cfg / "google-chrome"],
        "msedge": [cfg / "microsoft-edge"],
        "brave": [cfg / "BraveSoftware" / "Brave-Browser"],
        "vivaldi": [cfg / "vivaldi"],
        "chromium": [cfg / "chromium"],
    }
    return mapping.get(bid, [])


def detect_live_browser_cdp(browser_id: str) -> dict[str, Any] | None:
    """Detect an active user-consented `DevToolsActivePort` (e.g. Chrome's `chrome://inspect/#remote-debugging`).

    Verifies the local loopback port is actually listening so stale files from closed browsers are ignored.
    SECURITY: Never expose `ws_url` / `ws_path` in public API responses or logs.
    """
    for udir in _browser_user_data_dirs(browser_id):
        port_file = udir / "DevToolsActivePort"
        if not port_file.is_file():
            continue
        try:
            lines = [
                ln.strip()
                for ln in port_file.read_text(encoding="utf-8", errors="ignore").splitlines()
                if ln.strip()
            ]
            if len(lines) < 2:
                continue
            port = int(lines[0])
            ws_path = lines[1]
            if not (1 <= port <= 65535) or not ws_path.startswith("/"):
                continue
            with socket.create_connection(("127.0.0.1", port), timeout=0.35):
                pass
            return {
                "browser_id": browser_id,
                "port": port,
                "ws_url": f"ws://127.0.0.1:{port}{ws_path}",
                "source": "devtools_active_port",
            }
        except (OSError, ValueError):
            continue
    return None


def _has_devtools_port_file(browser_id: str) -> bool:
    """Return True if the browser's user-data directory has a `DevToolsActivePort` file (even if currently closed)."""
    return any((udir / "DevToolsActivePort").is_file() for udir in _browser_user_data_dirs(browser_id))


def _wake_live_browser_for_cdp(
    browser_id: str,
    *,
    wake_url: str = MESSAGES_WEB_CONVERSATIONS_URL,
    state_dir: Path | str | None = None,
    wait_seconds: float = 8.0,
    profile_directory: str | None = None,
    account_hint: str | None = None,
) -> dict[str, Any] | None:
    """Wake or open the user's real browser directly into the resolved `--profile-directory` and target URL.

    Never gets stuck when the browser is closed (even if no `DevToolsActivePort` file exists yet).
    """
    live = detect_live_browser_cdp(browser_id)
    if live is not None:
        return live
    open_url_in_browser(
        wake_url,
        browser=browser_id,
        state_dir=state_dir,
        profile_directory=profile_directory,
        account_hint=account_hint,
    )
    deadline = time.time() + max(2.0, float(wait_seconds))
    while time.time() < deadline:
        live = detect_live_browser_cdp(browser_id)
        if live is not None:
            return live
        time.sleep(0.4)
    return None


def get_remote_debugging_url(browser_id: str) -> str:
    """Return the built-in browser URL for enabling user-consented remote debugging."""
    bid = (browser_id or "").strip().lower()
    if bid == "msedge":
        return "edge://inspect/#remote-debugging"
    return "chrome://inspect/#remote-debugging"


def _resolve_active_dashboard_port(state_dir: Path | str | None = None) -> int:
    """Read configured local dashboard port from `<state_dir>/hosting.json` (default 8789)."""
    sdir = _resolve_prefs_state_dir(state_dir)
    cfg_path = sdir / "hosting.json"
    if cfg_path.is_file():
        try:
            raw = json.loads(cfg_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and raw.get("port"):
                p = int(raw["port"])
                if 1 <= p <= 65535:
                    return p
        except Exception:
            pass
    return 8789


def _post_loopback_auth_endpoint(
    path: str,
    payload: dict[str, Any],
    *,
    state_dir: Path | str | None = None,
    timeout: float = 3.0,
) -> dict[str, Any] | None:
    """Delegate a GUI browser action to the Default-desktop local daemon when invoked from an isolated desktop."""
    port = _resolve_active_dashboard_port(state_dir)
    url = f"http://127.0.0.1:{port}{path}"
    body = json.dumps(payload).encode("utf-8")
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
            parsed = json.loads(raw) if raw.strip() else {}
            if isinstance(parsed, dict):
                parsed["delegated_via_loopback"] = True
                return parsed
    except Exception:
        return None
    return None


def _is_isolated_desktop() -> bool:
    """Return True if the current process runs inside an isolated Windows desktop (e.g., `exebox-*`)."""
    try:
        from .desktop_app import get_desktop_session_info

        return not bool(get_desktop_session_info().get("is_interactive_default", True))
    except Exception:
        return False


def bring_browser_window_to_front(
    browser_id: str | None = None,
    *,
    state_dir: Path | str | None = None,
    delegated: bool = False,
) -> dict[str, Any]:
    """Gently surface the user's running browser window so Chrome 144+'s 'Allow remote debugging?' prompt is visible."""
    bid = (browser_id or "chrome").strip().lower() or "chrome"
    if not delegated and _is_isolated_desktop():
        delegated_res = _post_loopback_auth_endpoint(
            "/api/v1/auth/focus-browser",
            {"browser": bid},
            state_dir=state_dir,
        )
        if delegated_res is not None:
            return delegated_res
        return {"focused": False, "browser": bid, "reason": "isolated_desktop_daemon_offline"}

    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes

            user32 = ctypes.windll.user32
            markers_map = {
                "chrome": ("google chrome", " - chrome"),
                "msedge": ("microsoft edge", " - edge"),
                "brave": ("brave",),
                "vivaldi": ("vivaldi",),
                "opera": ("opera",),
                "chromium": ("chromium",),
            }
            markers = markers_map.get(bid, ("google chrome", "chrome"))
            matched_hwnds: list[int] = []

            @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
            def _enum_cb(hwnd: int, _lparam: int) -> bool:
                if not user32.IsWindowVisible(hwnd):
                    return True
                length = user32.GetWindowTextLengthW(hwnd)
                if length <= 0:
                    return True
                buf = ctypes.create_unicode_buffer(length + 1)
                user32.GetWindowTextW(hwnd, buf, length + 1)
                title = (buf.value or "").lower()
                if any(m in title for m in markers):
                    matched_hwnds.append(hwnd)
                return True

            user32.EnumWindows(_enum_cb, 0)
            if matched_hwnds:
                hwnd = matched_hwnds[0]
                if user32.IsIconic(hwnd):
                    user32.ShowWindow(hwnd, 9)  # SW_RESTORE
                user32.SetForegroundWindow(hwnd)
                return {"focused": True, "browser": bid, "hwnd": int(hwnd)}
        except Exception:
            pass
    elif sys.platform == "darwin":
        app_map = {
            "chrome": "Google Chrome",
            "msedge": "Microsoft Edge",
            "brave": "Brave Browser",
            "vivaldi": "Vivaldi",
            "opera": "Opera",
            "chromium": "Chromium",
        }
        app_name = app_map.get(bid)
        if app_name:
            try:
                subprocess.Popen(
                    ["osascript", "-e", f'tell application "{app_name}" to activate'],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                return {"focused": True, "browser": bid}
            except OSError:
                pass
    return {"focused": False, "browser": bid}


def open_remote_debugging_setup(
    browser: str | None = None,
    *,
    state_dir: Path | str | None = None,
    force_open: bool = False,
    delegated: bool = False,
) -> dict[str, Any]:
    """Open the browser's built-in remote debugging settings page so the user can toggle/verify 1-click live sign-in.

    When invoked from an isolated Windows desktop (`exebox-*`) and `delegated=False`, delegates via
    loopback HTTP (`POST /api/v1/auth/open-remote-debugging`) to the Default-desktop daemon so the
    `chrome://inspect/#remote-debugging` (or `edge://`) tab actually pops open on the user's real desktop.
    Set `force_open=True` after a `403 Forbidden` CDP rejection so the pane opens even if `DevToolsActivePort`
    is currently listening.
    """
    chosen = resolve_browser_choice(browser, state_dir=state_dir, require_chromium=True)
    bid = str(chosen.get("id") or "chrome")
    bname = str(chosen.get("name") or "Google Chrome")
    inspect_url = get_remote_debugging_url(bid)
    already_ready = bool(detect_live_browser_cdp(bid))
    opened = False
    delegated_via_loopback = False

    if force_open or not already_ready:
        if not delegated and _is_isolated_desktop():
            delegated_res = _post_loopback_auth_endpoint(
                "/api/v1/auth/open-remote-debugging",
                {"browser": bid, "force_open": bool(force_open)},
                state_dir=state_dir,
            )
            if delegated_res is not None:
                return delegated_res
        open_res = open_url_in_browser(inspect_url, browser=bid, state_dir=state_dir)
        opened = bool(open_res.get("opened"))
        if opened:
            bring_browser_window_to_front(bid, state_dir=state_dir, delegated=delegated)

    return {
        "status": "opened_setup_page" if opened else ("already_ready" if already_ready else "setup_required"),
        "live_attach_ready": already_ready,
        "opened_in_browser": opened,
        "delegated_via_loopback": delegated_via_loopback,
        "browser": bid,
        "browser_name": bname,
        "inspect_url": inspect_url,
        "instructions": [
            f"1. In the {bname} tab that just opened ({inspect_url}), verify 'Allow remote debugging for this browser instance' is checked.",
            f"2. Return to Roshi's Google Messages dashboard ({CANONICAL_DASHBOARD_URL}) or ask your AI assistant to retry.",
            f"3. When {bname} prompts 'Allow remote debugging?', click 'Allow' so messages.google.com/web attaches directly inside your signed-in browser.",
        ],
    }


def detect_installed_browsers() -> list[dict[str, Any]]:
    """Detect all installed system browsers (Chrome first, then Brave, Edge, Vivaldi, Opera, Chromium, Firefox).

    SECURITY: Never returns `ws_url` or `ws_path` — exposes only boolean `live_attach_ready` and `remote_debugging_url`.
    """
    found: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_exes: set[str] = set()

    for spec in _browser_specs_for_platform():
        exe_found: str | None = None
        src = "known_path"
        for p in spec["paths"]:
            if Path(p).is_file():
                exe_found = p
                break
        if not exe_found:
            for b in spec["bins"]:
                w = shutil.which(b)
                if w:
                    exe_found = w
                    src = "path"
                    break
        if exe_found:
            norm_exe = os.path.normcase(str(Path(exe_found)))
            if spec["id"] in seen_ids or norm_exe in seen_exes:
                continue
            seen_ids.add(spec["id"])
            seen_exes.add(norm_exe)
            is_chromium = bool(spec["is_chromium"])
            found.append(
                {
                    "id": spec["id"],
                    "name": spec["name"],
                    "executable_path": str(exe_found),
                    "playwright_channel": spec["playwright_channel"],
                    "is_chromium": is_chromium,
                    "supports_web_session": is_chromium,
                    "supports_app_window": is_chromium,
                    "live_attach_ready": bool(is_chromium and detect_live_browser_cdp(spec["id"])),
                    "remote_debugging_url": get_remote_debugging_url(spec["id"]) if is_chromium else "",
                    "source": src,
                }
            )

    for reg_entry in _discover_windows_registry_browsers():
        norm_exe = os.path.normcase(str(Path(reg_entry["executable_path"])))
        if reg_entry["id"] in seen_ids or norm_exe in seen_exes:
            continue
        seen_ids.add(reg_entry["id"])
        seen_exes.add(norm_exe)
        reg_entry["live_attach_ready"] = bool(
            reg_entry.get("is_chromium") and detect_live_browser_cdp(str(reg_entry["id"]))
        )
        reg_entry["remote_debugging_url"] = (
            get_remote_debugging_url(str(reg_entry["id"])) if reg_entry.get("is_chromium") else ""
        )
        found.append(reg_entry)

    return found


def _resolve_prefs_state_dir(state_dir: Path | str | None = None) -> Path:
    if state_dir is not None:
        return Path(state_dir).expanduser()
    env_dir = (os.environ.get("ROSHI_GMESSAGES_STATE_DIR") or "").strip()
    return Path(env_dir).expanduser() if env_dir else DEFAULT_STATE_DIR


def load_auth_preferences(state_dir: Path | str | None = None) -> dict[str, Any]:
    path = _resolve_prefs_state_dir(state_dir) / AUTH_PREFS_FILENAME
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def get_preferred_browser(state_dir: Path | str | None = None) -> str | None:
    """Return the user's saved preferred sign-in browser id (e.g. 'chrome', 'msedge', 'brave')."""
    val = str(load_auth_preferences(state_dir).get("preferred_browser") or "").strip()
    return val or None


def set_preferred_browser(
    browser: str | None,
    *,
    state_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Persist the user's preferred sign-in browser in `<state_dir>/auth_preferences.json`."""
    sdir = _resolve_prefs_state_dir(state_dir)
    path = sdir / AUTH_PREFS_FILENAME
    prefs = load_auth_preferences(sdir)
    cleaned = (browser or "").strip()
    if not cleaned or cleaned.lower() == "auto":
        prefs.pop("preferred_browser", None)
        resolved = resolve_browser_choice(None, state_dir=sdir, require_chromium=False)
    else:
        resolved = resolve_browser_choice(cleaned, state_dir=sdir, require_chromium=False)
        prefs["preferred_browser"] = resolved["id"]
    prefs["updated_at"] = _now_iso()
    _atomic_write_json(path, prefs)
    return {
        "preferred_browser": prefs.get("preferred_browser"),
        "effective_browser": resolved,
        "browsers": detect_installed_browsers(),
    }


def _match_browser_entry(browser: str, installed: list[dict[str, Any]]) -> dict[str, Any] | None:
    raw = browser.strip()
    low = raw.lower()
    aliases = {
        "google chrome": "chrome",
        "google-chrome": "chrome",
        "edge": "msedge",
        "microsoft edge": "msedge",
        "microsoft-edge": "msedge",
        "brave browser": "brave",
        "brave-browser": "brave",
        "mozilla firefox": "firefox",
    }
    target_id = aliases.get(low, low)
    for b in installed:
        if b["id"].lower() == target_id or b["name"].lower() == low:
            return dict(b)
    cand_path = Path(raw).expanduser()
    if cand_path.is_file():
        stem = cand_path.stem.lower()
        is_chromium = any(k in stem for k in ("chrome", "edge", "msedge", "brave", "vivaldi", "opera", "chromium"))
        ch = "chrome" if stem == "chrome" else ("msedge" if stem == "msedge" else None)
        return {
            "id": str(cand_path),
            "name": cand_path.name,
            "executable_path": str(cand_path),
            "playwright_channel": ch,
            "is_chromium": is_chromium,
            "supports_web_session": is_chromium,
            "supports_app_window": is_chromium,
            "live_attach_ready": False,
            "remote_debugging_url": get_remote_debugging_url(ch or "chrome") if is_chromium else "",
            "source": "custom_path",
        }
    return None


def resolve_browser_choice(
    browser: str | None = None,
    *,
    state_dir: Path | str | None = None,
    require_chromium: bool = False,
) -> dict[str, Any]:
    """Resolve an explicit or saved browser preference into a concrete installed browser descriptor."""
    installed = detect_installed_browsers()
    explicit = (browser or "").strip()
    saved = get_preferred_browser(state_dir) if not explicit else None
    requested = explicit or saved or ""

    if requested.lower() in ("", "auto"):
        pool = [b for b in installed if b.get("is_chromium")] if require_chromium else installed
        if pool:
            return dict(pool[0])
        return {
            "id": "playwright-chromium" if require_chromium else "system",
            "name": "Playwright Chromium" if require_chromium else "System Default Browser",
            "executable_path": None,
            "playwright_channel": None,
            "is_chromium": require_chromium,
            "supports_web_session": require_chromium,
            "supports_app_window": False,
            "live_attach_ready": False,
            "remote_debugging_url": "chrome://inspect/#remote-debugging" if require_chromium else "",
            "source": "fallback",
        }

    if requested.lower() == "system":
        if require_chromium:
            chromiums = [b for b in installed if b.get("is_chromium")]
            if chromiums:
                return dict(chromiums[0])
            return {
                "id": "playwright-chromium",
                "name": "Playwright Chromium",
                "executable_path": None,
                "playwright_channel": None,
                "is_chromium": True,
                "supports_web_session": True,
                "supports_app_window": False,
                "live_attach_ready": False,
                "remote_debugging_url": "chrome://inspect/#remote-debugging",
                "source": "fallback",
            }
        return {
            "id": "system",
            "name": "System Default Browser",
            "executable_path": None,
            "playwright_channel": None,
            "is_chromium": False,
            "supports_web_session": False,
            "supports_app_window": False,
            "live_attach_ready": False,
            "remote_debugging_url": "",
            "source": "system_default",
        }

    matched = _match_browser_entry(requested, installed)
    if matched is None:
        if explicit:
            avail = ", ".join(f"{b['id']} ({b['name']})" for b in installed) or "none detected"
            raise ValueError(
                f"Requested browser {explicit!r} was not found on this system. Available browsers: {avail}."
            )
        return resolve_browser_choice(None, state_dir=state_dir, require_chromium=require_chromium)

    if require_chromium and not matched.get("is_chromium"):
        if explicit:
            chromiums = ", ".join(b["name"] for b in installed if b.get("is_chromium")) or "Chrome/Edge/Brave"
            raise ValueError(
                f"{matched['name']} does not support Chromium Web Session pairing. "
                f"Pick a Chromium browser ({chromiums}) for Google Messages for Web."
            )
        chromiums = [b for b in installed if b.get("is_chromium")]
        if chromiums:
            return dict(chromiums[0])
    return matched


def open_url_in_browser(
    url: str,
    *,
    browser: str | None = None,
    state_dir: Path | str | None = None,
    profile_directory: str | None = None,
    account_hint: str | None = None,
    mcp_id: str = "roshi-google-messages-mcp",
) -> dict[str, Any]:
    """Open a URL directly in the resolved `--profile-directory` of the user's chosen system browser.

    Works whether the browser is closed or already running, never opens `about:blank`, and uses zero
    unsupported/automation flags. Delegates via Server Manager when invoked from an isolated Windows desktop.
    """
    from .browser_profiles import (
        is_isolated_windows_desktop,
        resolve_profile_for_account,
        try_delegate_open_via_server_manager,
    )

    chosen = resolve_browser_choice(browser, state_dir=state_dir, require_chromium=False)
    bid = str(chosen.get("id") or "chrome").lower()
    resolved = resolve_profile_for_account(
        account_hint=account_hint,
        profile_directory=profile_directory,
        browser_id=bid,
        mcp_id=mcp_id,
    )
    target_profile = resolved.get("profile_directory")

    if is_isolated_windows_desktop():
        delegated = try_delegate_open_via_server_manager(
            url,
            browser_id=bid,
            profile_directory=target_profile,
            account_hint=account_hint,
            mcp_id=mcp_id,
        )
        if delegated is not None:
            return {"opened": True, "browser": chosen, "profile_directory": target_profile, "delegated": True}

    exe = chosen.get("executable_path")
    popen_kwargs: dict[str, Any] = {
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "stdin": subprocess.DEVNULL,
    }
    if sys.platform == "win32":
        popen_kwargs["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0
        )
    else:
        popen_kwargs["start_new_session"] = True

    if exe and Path(exe).is_file():
        cmd = [exe]
        if target_profile and chosen.get("is_chromium", True):
            cmd.append(f"--profile-directory={target_profile}")
        cmd.append(url)
        try:
            subprocess.Popen(cmd, **popen_kwargs)
            return {"opened": True, "browser": chosen, "profile_directory": target_profile}
        except OSError:
            pass

    if sys.platform == "darwin" and chosen.get("id") not in ("system", "fallback"):
        mac_app_names = {
            "chrome": "Google Chrome",
            "msedge": "Microsoft Edge",
            "brave": "Brave Browser",
            "firefox": "Firefox",
            "safari": "Safari",
            "vivaldi": "Vivaldi",
            "opera": "Opera",
            "chromium": "Chromium",
        }
        app_name = mac_app_names.get(bid, str(chosen.get("name") or ""))
        if app_name:
            try:
                mac_cmd = ["open", "-a", app_name]
                if target_profile and chosen.get("is_chromium", True):
                    mac_cmd += ["--args", f"--profile-directory={target_profile}", url]
                else:
                    mac_cmd.append(url)
                subprocess.Popen(mac_cmd, **popen_kwargs)
                return {"opened": True, "browser": chosen, "profile_directory": target_profile}
            except OSError:
                pass

    webbrowser.open(url)
    return {"opened": True, "browser": chosen, "profile_directory": target_profile}


def detect_system_browser_channel(
    browser: str | None = None,
    *,
    state_dir: Path | str | None = None,
) -> tuple[str | None, str | None]:
    """Detect preferred installed Chromium browser channel/path so Playwright doesn't require a large download."""
    try:
        chosen = resolve_browser_choice(browser, state_dir=state_dir, require_chromium=True)
        return chosen.get("playwright_channel"), chosen.get("executable_path")
    except ValueError:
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
            "browser": str(self.extra.get("browser") or "") if isinstance(self.extra, dict) else "",
            "auth_source": str(self.extra.get("auth_source") or "") if isinstance(self.extra, dict) else "",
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
        with _ACCOUNT_STORE_LOCK:
            if self.accounts_file.exists():
                for attempt in range(4):
                    try:
                        data = json.loads(self.accounts_file.read_text(encoding="utf-8"))
                        if isinstance(data, dict):
                            return data
                    except PermissionError:
                        if attempt < 3:
                            time.sleep(0.02 * (attempt + 1))
                            continue
                    except Exception:
                        break
            return {"default_account": None, "accounts": {}}

    def _save_raw(self, data: dict[str, Any]) -> None:
        with _ACCOUNT_STORE_LOCK:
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


@contextlib.contextmanager
def _account_wizard_lock(acct_dir: Path, *, stale_seconds: float = 300.0) -> Iterator[None]:
    """Cross-process per-account `.wizard.lock` preventing concurrent Chromium profile collisions."""
    acct_dir.mkdir(parents=True, exist_ok=True)
    lock_path = acct_dir / ".wizard.lock"
    acquired = False
    deadline = time.time() + 15.0
    while time.time() < deadline:
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            try:
                os.write(fd, f"{os.getpid()} {int(time.time())}\n".encode("ascii"))
            finally:
                os.close(fd)
            acquired = True
            break
        except FileExistsError:
            try:
                age = time.time() - lock_path.stat().st_mtime
                if age > stale_seconds:
                    lock_path.unlink(missing_ok=True)
                    continue
            except OSError:
                pass
            time.sleep(0.25)
    if not acquired:
        raise RuntimeError(
            f"Another sign-in or verification is already running for {acct_dir.name!r} ({lock_path})."
        )
    try:
        yield
    finally:
        try:
            lock_path.unlink(missing_ok=True)
        except OSError:
            pass


def _sanitize_playwright_cookies(cookies: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert stored cookie dicts into Playwright `context.add_cookies()` format."""
    out: list[dict[str, Any]] = []
    for c in cookies or []:
        if not isinstance(c, dict):
            continue
        name = str(c.get("name") or "").strip()
        value = c.get("value")
        domain = str(c.get("domain") or "").strip()
        if not name or value is None or not domain:
            continue
        item: dict[str, Any] = {
            "name": name,
            "value": str(value),
            "domain": domain,
            "path": str(c.get("path") or "/") or "/",
        }
        if c.get("expires") is not None:
            try:
                exp = float(c["expires"])
                if exp > 0:
                    item["expires"] = exp
            except (TypeError, ValueError):
                pass
        if "httpOnly" in c:
            item["httpOnly"] = bool(c["httpOnly"])
        if "secure" in c:
            item["secure"] = bool(c["secure"])
        same_site = str(c.get("sameSite") or "").strip()
        if same_site in ("Strict", "Lax", "None"):
            item["sameSite"] = same_site
        out.append(item)
    return out


def _poll_google_messages_session(
    context: Any,
    page: Any,
    *,
    headless: bool,
    timeout_seconds: int,
    progress_cb: Callable[[str, str], None] | None = None,
) -> dict[str, Any]:
    """Wait until `messages.google.com/web/conversations` renders live threads, then capture cookies, email, & pairing telemetry."""
    captured_cookies: list[dict[str, Any]] = []
    detected_email = ""
    self_avatar: dict[str, Any] | None = None
    paired = False
    saw_qr_screen = False
    saw_auth_screen = False
    conversation_count = 0
    last_stage = ""

    def _emit(stage: str, msg: str) -> None:
        nonlocal last_stage
        if progress_cb is not None and stage != last_stage:
            last_stage = stage
            try:
                progress_cb(stage, msg)
            except Exception:
                pass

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

        if "accounts.google.com" in cur_url:
            saw_auth_screen = True
            _emit("awaiting_google_signin", "Sign in to your Google Account in the browser tab…")
        elif "/authentication" in cur_url:
            saw_auth_screen = True
            try:
                has_qr = bool(
                    page.evaluate(
                        """() => Boolean(
                            document.querySelector('mw-qr-code, [data-e2e-qr-code], img[alt*="QR"], canvas')
                        )"""
                    )
                )
            except Exception:
                has_qr = False
            if has_qr:
                saw_qr_screen = True
                _emit(
                    "awaiting_qr",
                    "QR code is visible in your browser — on your phone open Google Messages → Device pairing → QR code scanner.",
                )
            else:
                _emit(
                    "awaiting_pairing",
                    "Complete pairing in your browser tab (tap the matching emoji on your Android phone, or click 'Pair with QR code').",
                )

        in_conversations = (
            "messages.google.com/web/conversations" in cur_url
            and "/authentication" not in cur_url
            and "accounts.google.com" not in cur_url
        )
        has_conv_dom = False
        if in_conversations:
            try:
                dom_info = page.evaluate(
                    """() => {
                        const convs = document.querySelectorAll(
                            'mws-conversation-list-item, mw-conversation-list-item, [data-e2e-conversation], a[href*="/web/conversations/"]'
                        );
                        const list = document.querySelector('mws-conversations-list, mw-conversations-list');
                        return {
                            hasDom: Boolean(convs.length > 0 || list),
                            count: convs.length,
                        };
                    }"""
                )
                if isinstance(dom_info, dict):
                    has_conv_dom = bool(dom_info.get("hasDom"))
                    conversation_count = int(dom_info.get("count") or 0)
                else:
                    has_conv_dom = bool(dom_info)
            except Exception:
                has_conv_dom = False

        if in_conversations and has_conv_dom:
            _emit("capturing_session", "Conversations detected! Capturing encrypted session…")
            try:
                page.wait_for_timeout(800)
            except Exception:
                pass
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
            try:
                av_res = page.evaluate(
                    """async () => {
                        const sels = [
                            'a[aria-label*="Google Account"] img[src]',
                            'button[aria-label*="Google Account"] img[src]',
                            'a[aria-label*="@"] img[src]',
                            'button[aria-label*="@"] img[src]',
                            'header img[src*="googleusercontent.com"]',
                            'img[src*="googleusercontent.com/ogw/"]',
                            'img[src*="googleusercontent.com/a/"]'
                        ];
                        let src = '';
                        for (const s of sels) {
                            const el = document.querySelector(s);
                            if (el && el.getAttribute('src')) { src = el.getAttribute('src'); break; }
                        }
                        if (!src) return null;
                        try {
                            const resp = await fetch(src, { credentials: 'include' });
                            if (!resp.ok) return { src: src, ct: '', b64: '' };
                            const ct = (resp.headers.get('content-type') || 'image/jpeg').split(';')[0].trim();
                            if (!ct.startsWith('image/')) return { src: src, ct: '', b64: '' };
                            const buf = await resp.arrayBuffer();
                            if (!buf.byteLength || buf.byteLength > 2 * 1024 * 1024) return { src: src, ct: '', b64: '' };
                            const bytes = new Uint8Array(buf);
                            let bin = '';
                            for (let i = 0; i < bytes.length; i += 8192) {
                                bin += String.fromCharCode(...bytes.subarray(i, i + 8192));
                            }
                            return { src: src, ct: ct, b64: btoa(bin) };
                        } catch (_) {
                            return { src: src, ct: '', b64: '' };
                        }
                    }"""
                )
                if isinstance(av_res, dict) and av_res.get("b64"):
                    self_avatar = av_res
            except Exception:
                pass
            captured_cookies = context.cookies(
                [
                    "https://messages.google.com",
                    "https://google.com",
                    "https://accounts.google.com",
                ]
            )
            paired = True
            break

        page.wait_for_timeout(1500)
        if headless and (deadline - time.time()) > 15:
            deadline = time.time() + 12

    return {
        "paired": paired,
        "cookies": captured_cookies,
        "detected_email": detected_email,
        "self_avatar": self_avatar,
        "saw_qr_screen": saw_qr_screen,
        "saw_auth_screen": saw_auth_screen,
        "already_paired_in_browser": bool(paired and not saw_auth_screen and not saw_qr_screen),
        "conversation_count": conversation_count,
    }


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
    browser: str | None = None,
    use_live_browser: bool | None = None,
    progress_cb: Callable[[str, str], None] | None = None,
) -> dict[str, Any]:
    """Connect to `messages.google.com/web` (Google Account emoji pairing, QR code, or Google Fi Sync).

    When `headless=False` and `use_live_browser` is True or None (auto), first checks whether
    the chosen system browser has an active user-consented remote debugging session
    (`chrome://inspect/#remote-debugging` -> `DevToolsActivePort`). When active, opens
    `messages.google.com/web/conversations` as a tab directly inside your already-open browser
    window with your loaded Google profile (zero sandboxed browser, zero password re-typing!),
    captures the authenticated session cookies into OS-native encrypted `cookies.enc`, closes only
    the temporary tab (never leaving `about:blank`), and detaches cleanly without closing your browser.

    Falls back to a clean zero-flag dedicated per-account browser profile when `use_live_browser=False`
    (or `headless=True` silent verification, which hydrates saved encrypted cookies first).
    """
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise RuntimeError(
            "Playwright is not installed. Run `setup.ps1` or `pip install playwright`."
        ) from exc

    def _emit(stage: str, msg: str) -> None:
        if progress_cb is not None:
            try:
                progress_cb(stage, msg)
            except Exception:
                pass

    existing_profile: AccountProfile | None = None
    if alias:
        try:
            cand = store.get_account(alias)
            if cand.mode in ("web", "fi"):
                existing_profile = cand
        except LookupError:
            existing_profile = None

    saved_acct_browser = (
        str(existing_profile.extra.get("browser") or "").strip()
        if (existing_profile and isinstance(existing_profile.extra, dict))
        else ""
    )
    chosen_browser = resolve_browser_choice(
        browser or saved_acct_browser or None,
        state_dir=store.state_dir,
        require_chromium=True,
    )
    channel = chosen_browser.get("playwright_channel")
    browser_path = chosen_browser.get("executable_path")
    slug = existing_profile.alias if existing_profile else slugify_account(alias or ("fi" if mode == "fi" else f"phone_{authuser}"))
    acct_dir = store.accounts_dir / slug
    profile_dir = (
        Path(existing_profile.profile_dir)
        if (existing_profile and existing_profile.profile_dir)
        else (acct_dir / "browser_profile")
    )
    profile_dir.mkdir(parents=True, exist_ok=True)

    # If user explicitly requested QR pairing in an isolated profile, navigate directly to /web/authentication
    if pairing_method == "qr" and use_live_browser is False:
        base_url = MESSAGES_WEB_AUTH_URL
    else:
        base_url = MESSAGES_WEB_CONVERSATIONS_URL
    target_url = f"{base_url}?authuser={int(authuser)}" if authuser else base_url

    poll_result: dict[str, Any] = {
        "paired": False,
        "cookies": [],
        "detected_email": "",
        "saw_qr_screen": False,
        "saw_auth_screen": False,
        "already_paired_in_browser": False,
        "conversation_count": 0,
    }
    auth_source = "isolated_profile"

    live_cdp = None
    tb_sess = None
    tb_prof_dir = ""
    if not headless and use_live_browser is not False:
        bid_str = str(chosen_browser.get("id") or "")
        saved_chrome_prof = (
            str(existing_profile.extra.get("chrome_profile_directory") or "").strip()
            if (existing_profile and isinstance(existing_profile.extra, dict))
            else ""
        )
        acct_hint = (existing_profile.email if existing_profile and existing_profile.email else "") or (alias or "")
        try:
            from .twin_bridge_client import (
                TwinBridgeClient,
                TwinBridgeInstalledButUnavailableError,
                ensure_twin_bridge_session,
            )

            tb_sess = ensure_twin_bridge_session(
                target_url,
                browser_id=bid_str,
                profile_directory=saved_chrome_prof or None,
                account_hint=acct_hint or None,
                mcp_id="roshi-google-messages-mcp",
                wake_if_closed=True,
                raise_if_installed=True,
            )
        except TwinBridgeInstalledButUnavailableError:
            raise
        except Exception:
            tb_sess = None

        if tb_sess is not None:
            tb_prof_dir = str(tb_sess.get("profile_directory") or saved_chrome_prof or "").strip()
            with _account_wizard_lock(acct_dir):
                tb_client = TwinBridgeClient(
                    mcp_id="roshi-google-messages-mcp",
                    session_id=str(tb_sess.get("session_id") or ""),
                    browser_id=str(tb_sess.get("browser") or tb_sess.get("browser_id") or bid_str),
                    profile_directory=tb_prof_dir,
                    account_hint=acct_hint,
                )
                tb_ctx, tb_page, opened_temp_tab = tb_client.open_context_and_page(
                    target_url,
                    match_prefixes=["https://messages.google.com/web"],
                    activate=True,
                    service_name="Roshi Google Messages",
                    status_text="Connecting account…",
                )
                try:
                    poll_result = _poll_google_messages_session(
                        tb_ctx,
                        tb_page,
                        headless=False,
                        timeout_seconds=timeout_seconds,
                        progress_cb=progress_cb,
                    )
                    auth_source = "twin_bridge"
                except Exception:
                    tb_sess = None
                finally:
                    try:
                        clear_agent_control_indicator(tb_page)
                    except Exception:
                        pass
                    if opened_temp_tab and auth_source == "twin_bridge":
                        try:
                            tb_page.close()
                        except Exception:
                            pass
            if auth_source == "twin_bridge":
                return _finalize_paired_login(
                    store=store,
                    poll_result=poll_result,
                    auth_source=auth_source,
                    tb_prof_dir=tb_prof_dir,
                    chosen_browser=chosen_browser,
                    channel=channel,
                    browser_path=browser_path,
                    existing_profile=existing_profile,
                    alias=alias,
                    slug=slug,
                    mode=mode,
                    pairing_method=pairing_method,
                    phone_label=phone_label,
                    labels=labels,
                    authuser=authuser,
                    profile_dir=profile_dir,
                    make_default=make_default,
                    headless=headless,
                    timeout_seconds=timeout_seconds,
                )

        if tb_sess is None:
            live_cdp = detect_live_browser_cdp(bid_str)
            if live_cdp is None:
                live_cdp = _wake_live_browser_for_cdp(
                    bid_str,
                    wake_url=target_url,
                    state_dir=store.state_dir,
                    profile_directory=saved_chrome_prof or None,
                    account_hint=acct_hint or None,
                )
            if use_live_browser is True and live_cdp is None:
                setup_guide = open_remote_debugging_setup(
                    bid_str,
                    state_dir=store.state_dir,
                )
                return {
                    "status": "needs_remote_debugging_toggle",
                    "mode": mode,
                    "pairing_method": "fi" if mode == "fi" else pairing_method,
                    "browser": setup_guide["browser"],
                    "browser_name": setup_guide["browser_name"],
                    "inspect_url": setup_guide["inspect_url"],
                    "opened_in_browser": setup_guide["opened_in_browser"],
                    "instructions": setup_guide["instructions"],
                    "message": (
                        f"Opened {setup_guide['inspect_url']} in {setup_guide['browser_name']}. "
                        "Check 'Allow remote debugging for this browser instance', then retry pairing "
                        "to connect directly inside your already-open signed-in browser."
                    ),
                }

    with _account_wizard_lock(acct_dir):
        with sync_playwright() as p:
            if live_cdp is not None:
                bid_str = str(chosen_browser.get("id") or "chrome")
                _emit(
                    "connecting_browser",
                    f"Connecting to your open {chosen_browser['name']} window (click 'Allow' if prompted)…",
                )
                bring_browser_window_to_front(bid_str, state_dir=store.state_dir)
                try:
                    cdp_browser = p.chromium.connect_over_cdp(
                        str(live_cdp["ws_url"]),
                        timeout=60_000,
                    )
                except Exception as exc:
                    err_low = str(exc).lower()
                    if any(tok in err_low for tok in ("403", "forbidden", "websocket", "refused", "timeout", "rejected")):
                        setup_guide = open_remote_debugging_setup(
                            bid_str,
                            state_dir=store.state_dir,
                            force_open=True,
                        )
                        return {
                            "status": "needs_remote_debugging_toggle",
                            "reason": "cdp_attach_rejected",
                            "mode": mode,
                            "pairing_method": "fi" if mode == "fi" else pairing_method,
                            "browser": setup_guide["browser"],
                            "browser_name": setup_guide["browser_name"],
                            "inspect_url": setup_guide["inspect_url"],
                            "opened_in_browser": setup_guide["opened_in_browser"],
                            "instructions": setup_guide["instructions"],
                            "message": (
                                f"{setup_guide['browser_name']} rejected the live CDP attach (Chrome 144+ requires clicking 'Allow' "
                                f"and having remote debugging enabled). Automatically opened {setup_guide['inspect_url']} — "
                                "verify 'Allow remote debugging for this browser instance' is checked, then retry and click 'Allow' when prompted."
                            ),
                        }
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
                    try:
                        page.bring_to_front()
                    except Exception:
                        pass
                    cur_pg_url = str(getattr(page, "url", "") or "")
                    if opened_temp_tab or not cur_pg_url.lower().startswith("https://messages.google.com/web"):
                        _emit("navigating", "Opening messages.google.com/web in your live browser…")
                        page.goto(target_url, wait_until="domcontentloaded", timeout=40_000)
                    set_agent_control_indicator(page, "Connecting account…", mode="active")
                    poll_result = _poll_google_messages_session(
                        context,
                        page,
                        headless=False,
                        timeout_seconds=timeout_seconds,
                        progress_cb=progress_cb,
                    )
                    auth_source = "live_browser_cdp"
                finally:
                    if page is not None:
                        try:
                            clear_agent_control_indicator(page)
                        except Exception:
                            pass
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
            else:
                _emit("connecting_browser", f"Launching dedicated {chosen_browser['name']} profile…")
                launch_kwargs: dict[str, Any] = {
                    "user_data_dir": str(profile_dir),
                    "headless": bool(headless),
                    "ignore_default_args": ["--enable-automation", "--no-sandbox"],
                }
                if channel:
                    launch_kwargs["channel"] = channel
                elif browser_path and Path(browser_path).is_file():
                    launch_kwargs["executable_path"] = browser_path
                try:
                    context = p.chromium.launch_persistent_context(**launch_kwargs)
                except Exception:
                    launch_kwargs.pop("channel", None)
                    launch_kwargs.pop("executable_path", None)
                    context = p.chromium.launch_persistent_context(**launch_kwargs)

                try:
                    if headless and existing_profile is not None:
                        try:
                            saved_cookies = _sanitize_playwright_cookies(store.load_cookies(existing_profile))
                            if saved_cookies:
                                context.add_cookies(saved_cookies)
                        except Exception:
                            pass
                    page = context.pages[0] if context.pages else context.new_page()
                    _emit("navigating", "Opening messages.google.com/web…")
                    page.goto(target_url, wait_until="domcontentloaded", timeout=40_000)
                    poll_result = _poll_google_messages_session(
                        context,
                        page,
                        headless=bool(headless),
                        timeout_seconds=timeout_seconds,
                        progress_cb=progress_cb,
                    )
                finally:
                    context.close()

    return _finalize_paired_login(
        store=store,
        poll_result=poll_result,
        auth_source=auth_source,
        tb_prof_dir=tb_prof_dir,
        chosen_browser=chosen_browser,
        channel=channel,
        browser_path=browser_path,
        existing_profile=existing_profile,
        alias=alias,
        slug=slug,
        mode=mode,
        pairing_method=pairing_method,
        phone_label=phone_label,
        labels=labels,
        authuser=authuser,
        profile_dir=profile_dir,
        make_default=make_default,
        headless=headless,
        timeout_seconds=timeout_seconds,
    )


def _finalize_paired_login(
    *,
    store: AccountStore,
    poll_result: dict[str, Any],
    auth_source: str,
    tb_prof_dir: str,
    chosen_browser: dict[str, Any],
    channel: str | None,
    browser_path: str | None,
    existing_profile: AccountProfile | None,
    alias: str | None,
    slug: str,
    mode: str,
    pairing_method: str,
    phone_label: str,
    labels: list[str] | None,
    authuser: int,
    profile_dir: Path,
    make_default: bool,
    headless: bool,
    timeout_seconds: int,
) -> dict[str, Any]:
    paired = bool(poll_result.get("paired"))
    captured_cookies = list(poll_result.get("cookies") or [])
    detected_email = str(poll_result.get("detected_email") or "")
    already_paired = bool(poll_result.get("already_paired_in_browser"))
    saw_qr = bool(poll_result.get("saw_qr_screen"))
    conv_count = int(poll_result.get("conversation_count") or 0)

    if not paired:
        mode_note = "headless session check" if headless else "interactive pairing"
        raise TimeoutError(
            f"Google Messages for Web {mode_note} did not reach the conversations view within {timeout_seconds}s. "
            f"Open {CANONICAL_DASHBOARD_URL} or call `connect_account(alias={slug!r}, mode={mode!r}, headless=False)` "
            "and complete either Google Account emoji pairing or QR code pairing in your browser."
        )

    # Determine accurate pairing method based on what actually occurred in the browser
    if mode == "fi":
        effective_pairing_method = "fi"
    elif saw_qr:
        effective_pairing_method = "qr"
    elif detected_email or (auth_source in ("live_browser_cdp", "twin_bridge") and already_paired):
        effective_pairing_method = "google_account"
    else:
        effective_pairing_method = pairing_method

    final_alias = existing_profile.alias if existing_profile else slugify_account(alias or detected_email or slug)
    final_email = detected_email or (existing_profile.email if existing_profile else "")
    merged_extra = (
        dict(existing_profile.extra)
        if (existing_profile and isinstance(existing_profile.extra, dict))
        else {}
    )
    merged_extra["browser"] = chosen_browser["id"]
    merged_extra["auth_source"] = auth_source
    if tb_prof_dir:
        merged_extra["chrome_profile_directory"] = tb_prof_dir
    profile = AccountProfile(
        alias=final_alias,
        mode=mode,
        pairing_method=effective_pairing_method,
        email=final_email,
        phone_label=phone_label.strip() or (existing_profile.phone_label if existing_profile else ""),
        labels=_normalize_labels(labels) if labels else (list(existing_profile.labels) if existing_profile else []),
        authuser=int(authuser),
        profile_dir=str(profile_dir),
        cookies_file=str(store.accounts_dir / final_alias / "cookies.enc"),
        last_verified_at=_now_iso(),
        last_sync_at=existing_profile.last_sync_at if existing_profile else "",
        extra=merged_extra,
    )
    profile = store.upsert_account(
        profile,
        make_default=bool(make_default or (existing_profile.is_default if existing_profile else False)),
    )
    if captured_cookies:
        store.save_cookies(profile, captured_cookies)

    # Cache the user's own avatar locally (throttled to at most once per 24h)
    self_av = poll_result.get("self_avatar")
    if isinstance(self_av, dict) and self_av.get("b64"):
        try:
            from .vault import MessagesVault

            vlt = MessagesVault()
            if vlt.needs_avatar_check(profile.alias, "self", profile.alias):
                vlt.save_avatar(
                    profile.alias,
                    "self",
                    profile.alias,
                    display_name=final_email or profile.alias,
                    source_url=str(self_av.get("src") or ""),
                    content_type=str(self_av.get("ct") or "image/jpeg"),
                    data=base64.b64decode(str(self_av["b64"])),
                )
        except Exception:
            pass

    email_label = f" ({final_email})" if final_email else ""
    conv_label = f" — {conv_count} conversation(s) detected" if conv_count > 0 else ""
    if already_paired and auth_source in ("live_browser_cdp", "twin_bridge"):
        summary_msg = (
            f"Device pairing complete! Reused your active Google Messages session in {chosen_browser['name']}"
            f"{email_label}{conv_label} — no QR code scan was needed."
        )
    elif saw_qr:
        summary_msg = (
            f"Device pairing complete! QR code paired for '{final_alias}'{email_label}{conv_label}."
        )
    else:
        summary_msg = (
            f"Device pairing complete! Connected '{final_alias}'{email_label} via {chosen_browser['name']}{conv_label}."
        )

    return {
        "status": "refreshed" if headless else "connected",
        "mode": mode,
        "pairing_method": profile.pairing_method,
        "already_paired_in_browser": already_paired,
        "saw_qr_screen": saw_qr,
        "conversation_count": conv_count,
        "headless": bool(headless),
        "auth_source": auth_source,
        "browser": chosen_browser["id"],
        "browser_name": chosen_browser["name"],
        "browser_channel": channel or chosen_browser["id"] or "playwright-chromium",
        "browser_path": browser_path or "",
        "message": summary_msg,
        "account": profile.safe_dict(),
    }

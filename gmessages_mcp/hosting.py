"""Local-Only / Intranet (LAN) Hosting, Sanctuary Status Dashboard & Streamable HTTP MCP helper.

Default behavior:
  - Strictly `local_only` (bound to 127.0.0.1); stdio MCP operation is 100% unchanged.
  - Opt-in `intranet` (LAN) mode binds 0.0.0.0, auto-generates a `rsh_...` Bearer token stored
    privately in `<state_dir>/hosting.json` (0600 on POSIX), enforces Bearer auth on all
    non-loopback API requests, and restricts `reveal_token` strictly to loopback clients.
  - Self-registers exposure, port, bind_host, and canonical `https://roshi.messages.local/` hostname
    with `roshi-server-manager-mcp` (`https://roshi.servers.local/`) whenever started or toggled.
  - Zero new external dependencies (uses Python stdlib `http.server.ThreadingHTTPServer`).
"""

from __future__ import annotations

import datetime as dt
import hmac
import html
import ipaddress
import json
import mimetypes
import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Mapping

from . import __version__
from .auth import (
    AccountStore,
    bring_browser_window_to_front,
    browser_login_google_messages,
    detect_installed_browsers,
    get_preferred_browser,
    open_remote_debugging_setup,
    register_local_account,
    resolve_browser_choice,
    set_preferred_browser,
    slugify_account,
)
from .browser_bridge import PersistentCDPBridge
from .desktop_app import (
    APP_NAME,
    SERVICE_WORKER_JS,
    build_manifest_json,
    dismiss_app_install_prompt,
    find_installed_pwa_or_app,
    get_desktop_session_info,
    install_local_desktop_app,
    open_dashboard_window,
    render_app_install_widget,
)
from .roshi_ecosystem import SERVER_MANAGER_URL, register_async, register_with_server_manager

SERVICE_ID = "roshi-google-messages-mcp"
SERVICE_NAME = "Roshi's Google Messages MCP"
SERVICE_TAGLINE = "Calm Local-First SMS, MMS & RCS"
SERVICE_BLURB = (
    "Read, search, sync, import, watch, redact, and send SMS/MMS/RCS via Google Messages."
)
LOCAL_HOSTNAME = "roshi.messages.local"
CANONICAL_URL = f"https://{LOCAL_HOSTNAME}/"
HEALTH_URL = f"https://{LOCAL_HOSTNAME}/api/v1/health"
DEFAULT_PORT = 8789
DEFAULT_MCP_HTTP_PORT = 8889
STATE_DIR_ENV = "ROSHI_GMESSAGES_STATE_DIR"
DEFAULT_STATE_DIR_NAME = ".roshi-google-messages-mcp"
CLI_PROG = "roshi-gmessages-cli"
PACKAGE_NAME = "gmessages_mcp"

VALID_MODES = ("local_only", "intranet")
VALID_CONNECT_MODES = ("web", "fi", "local")
VALID_PAIRING_METHODS = ("qr", "google_account", "fi", "local")
_SAFE_ACCOUNT_KEYS = (
    "alias",
    "mode",
    "pairing_method",
    "email",
    "phone_label",
    "labels",
    "is_default",
    "authuser",
    "browser",
    "auth_source",
    "has_cookies",
    "cookies_encrypted",
    "has_browser_profile",
    "last_verified_at",
    "last_sync_at",
)
_SENSITIVE_COOKIE_RE = re.compile(
    r"(SAPISID|__Secure-[13]PAPISID|SID|HSID|SSID|OSID|SAPISIDHASH)\s*[:=]\s*[^\s,;\"']+",
    re.IGNORECASE,
)
_RFC1918_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_ALLOWED_ASSET_FILES = {
    "logo.png",
    "mokugyo.png",
    "mokugyo-mallet.png",
    "roshi-google-messages-mcp-header.png",
}
_ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def resolve_state_dir(state_dir: Path | str | None = None) -> Path:
    if state_dir is not None:
        return Path(state_dir).expanduser()
    env_dir = (os.environ.get(STATE_DIR_ENV) or "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    return Path.home() / DEFAULT_STATE_DIR_NAME


def generate_bearer_token() -> str:
    return f"rsh_{secrets.token_urlsafe(24)}"


def mask_token(token: str | None) -> str:
    raw = (token or "").strip()
    if not raw:
        return ""
    if len(raw) >= 10:
        return f"{raw[:4]}...{raw[-4:]}"
    return "rsh_..."


def is_rfc1918_ipv4(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return False
    if not isinstance(addr, ipaddress.IPv4Address):
        return False
    return any(addr in net for net in _RFC1918_NETWORKS)


def detect_lan_ipv4_addresses() -> list[str]:
    """Detect local private RFC 1918 IPv4 addresses cleanly without sending network packets."""
    found: list[str] = []

    def _add(candidate: str) -> None:
        c = (candidate or "").strip()
        if c and is_rfc1918_ipv4(c) and c not in found:
            found.append(c)

    for target in (("10.255.255.255", 1), ("192.168.1.1", 80), ("8.8.8.8", 80)):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(0.15)
            sock.connect(target)
            _add(sock.getsockname()[0])
        except OSError:
            pass
        finally:
            try:
                sock.close()
            except OSError:
                pass

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            if info and len(info) >= 5 and info[4]:
                _add(str(info[4][0]))
    except OSError:
        pass

    try:
        _, _, ips = socket.gethostbyname_ex(socket.gethostname())
        for ip in ips:
            _add(ip)
    except OSError:
        pass

    return found


def is_loopback_ip(ip: str | None) -> bool:
    raw = (ip or "").strip()
    if not raw:
        return False
    if raw.startswith("[") and "]" in raw:
        raw = raw[1 : raw.index("]")]
    if "%" in raw:
        raw = raw.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped.is_loopback
    return addr.is_loopback


def is_request_loopback(client_ip: str, headers: Mapping[str, str] | None = None) -> bool:
    """Return True only if both direct peer IP and any forwarded client headers are loopback."""
    if not is_loopback_ip(client_ip):
        return False
    if headers is None:
        return True

    xff = (headers.get("X-Forwarded-For") or headers.get("x-forwarded-for") or "").strip()
    if xff:
        for part in xff.split(","):
            hop = part.strip()
            if hop and not is_loopback_ip(hop):
                return False

    x_real = (headers.get("X-Real-IP") or headers.get("x-real-ip") or "").strip()
    if x_real and not is_loopback_ip(x_real):
        return False

    return True


def _extract_bearer_token(headers: Mapping[str, str] | None) -> str:
    if not headers:
        return ""
    auth = (headers.get("Authorization") or headers.get("authorization") or "").strip()
    if len(auth) > 7 and auth[:7].lower() == "bearer ":
        return auth[7:].strip()
    return ""


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


@dataclass
class HostingConfig:
    mode: str = "local_only"
    port: int = DEFAULT_PORT
    mcp_http_port: int = DEFAULT_MCP_HTTP_PORT
    require_auth: bool = True
    bearer_token: str = ""
    updated_at: str = ""

    @property
    def bind_host(self) -> str:
        return "0.0.0.0" if self.mode == "intranet" else "127.0.0.1"

    def to_storage_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode if self.mode in VALID_MODES else "local_only",
            "port": int(self.port),
            "mcp_http_port": int(self.mcp_http_port),
            "require_auth": bool(self.require_auth),
            "bearer_token": str(self.bearer_token or ""),
            "updated_at": self.updated_at or _now_iso(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> HostingConfig:
        raw = dict(data or {})
        mode = str(raw.get("mode") or "local_only").strip().lower()
        if mode not in VALID_MODES:
            mode = "local_only"
        try:
            port = int(raw.get("port") if raw.get("port") is not None else DEFAULT_PORT)
        except (TypeError, ValueError):
            port = DEFAULT_PORT
        if port < 0 or port > 65535:
            port = DEFAULT_PORT
        try:
            mcp_http_port = int(
                raw.get("mcp_http_port") if raw.get("mcp_http_port") is not None else DEFAULT_MCP_HTTP_PORT
            )
        except (TypeError, ValueError):
            mcp_http_port = DEFAULT_MCP_HTTP_PORT
        if mcp_http_port <= 0 or mcp_http_port > 65535:
            mcp_http_port = DEFAULT_MCP_HTTP_PORT
        require_auth = bool(raw.get("require_auth", True))
        bearer_token = str(raw.get("bearer_token") or "").strip()
        updated_at = str(raw.get("updated_at") or "").strip()
        return cls(
            mode=mode,
            port=port,
            mcp_http_port=mcp_http_port,
            require_auth=require_auth,
            bearer_token=bearer_token,
            updated_at=updated_at,
        )


def _sanitize_account_dict(data: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """Return strictly safe account metadata (NEVER cookies, file paths, or pairing secrets)."""
    if not isinstance(data, Mapping):
        return None
    raw_labels = data.get("labels")
    labels: list[str] = []
    if isinstance(raw_labels, (list, tuple)):
        seen: set[str] = set()
        for item in raw_labels:
            clean = str(item or "").strip()
            if clean and clean.lower() not in seen:
                seen.add(clean.lower())
                labels.append(clean)
    try:
        authuser = int(data.get("authuser", 0) or 0)
    except (TypeError, ValueError):
        authuser = 0
    return {
        "alias": str(data.get("alias") or "").strip(),
        "mode": str(data.get("mode") or "web").strip(),
        "pairing_method": str(data.get("pairing_method") or "google_account").strip(),
        "email": str(data.get("email") or "").strip(),
        "phone_label": str(data.get("phone_label") or "").strip(),
        "labels": labels,
        "is_default": bool(data.get("is_default", False)),
        "authuser": authuser,
        "browser": str(data.get("browser") or "").strip(),
        "auth_source": str(data.get("auth_source") or "").strip(),
        "has_cookies": bool(data.get("has_cookies", False)),
        "cookies_encrypted": bool(data.get("cookies_encrypted", False)),
        "has_browser_profile": bool(data.get("has_browser_profile", False)),
        "last_verified_at": str(data.get("last_verified_at") or "").strip(),
        "last_sync_at": str(data.get("last_sync_at") or "").strip(),
    }


def _sanitize_error_text(exc_or_msg: Any) -> str:
    text = str(exc_or_msg or "").strip()
    if not text:
        return "Account pairing or verification failed."
    text = _SENSITIVE_COOKIE_RE.sub(r"\1=[REDACTED]", text)
    if len(text) > 400:
        text = text[:397] + "..."
    return text


def _parse_labels_input(label: Any = None, labels: Any = None) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    candidates: list[str] = []
    if isinstance(label, str) and label.strip():
        candidates.extend(part.strip() for part in label.split(","))
    if isinstance(labels, str) and labels.strip():
        candidates.extend(part.strip() for part in labels.split(","))
    elif isinstance(labels, (list, tuple)):
        for item in labels:
            if isinstance(item, str):
                candidates.extend(part.strip() for part in item.split(","))
            elif item is not None:
                candidates.append(str(item).strip())
    for c in candidates:
        if c and c.lower() not in seen:
            seen.add(c.lower())
            out.append(c)
    return out


def _safe_job_snapshot(job: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(job, Mapping):
        return None
    raw_instr = job.get("instructions")
    instructions = [str(x) for x in raw_instr] if isinstance(raw_instr, (list, tuple)) else []
    return {
        "job_id": str(job.get("job_id") or ""),
        "kind": str(job.get("kind") or "connect"),
        "alias": str(job.get("alias") or ""),
        "mode": str(job.get("mode") or "web"),
        "pairing_method": str(job.get("pairing_method") or "google_account"),
        "phone_label": str(job.get("phone_label") or ""),
        "browser": str(job.get("browser") or ""),
        "browser_name": str(job.get("browser_name") or ""),
        "auth_source": str(job.get("auth_source") or ""),
        "stage": str(job.get("stage") or ""),
        "already_paired_in_browser": bool(job.get("already_paired_in_browser", False)),
        "conversation_count": int(job.get("conversation_count") or 0),
        "inspect_url": str(job.get("inspect_url") or ""),
        "instructions": instructions,
        "status": str(job.get("status") or "running"),
        "message": str(job.get("message") or ""),
        "error": str(job.get("error") or ""),
        "started_at": str(job.get("started_at") or ""),
        "finished_at": str(job.get("finished_at") or ""),
        "account": _sanitize_account_dict(job.get("account"))
        if isinstance(job.get("account"), Mapping)
        else None,
    }


def _safe_sync_job_snapshot(job: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(job, Mapping):
        return None
    return {
        "job_id": str(job.get("job_id") or ""),
        "account": str(job.get("account") or ""),
        "all_accounts": bool(job.get("all_accounts", False)),
        "status": str(job.get("status") or "running"),
        "stage": str(job.get("stage") or "connecting"),
        "current": int(job.get("current") or 0),
        "total": int(job.get("total") or 0),
        "conversation": str(job.get("conversation") or ""),
        "synced_conversations": int(job.get("synced_conversations") or 0),
        "messages_fetched": int(job.get("messages_fetched") or 0),
        "messages_added": int(job.get("messages_added") or 0),
        "message": str(job.get("message") or ""),
        "error": str(job.get("error") or ""),
        "started_at": str(job.get("started_at") or ""),
        "finished_at": str(job.get("finished_at") or ""),
    }


def _default_service_metadata(state_dir: Path | str | None = None) -> dict[str, Any]:
    """Collect safe service metadata without ever touching secrets, cookies, or SMS/MMS bodies."""
    try:
        from .policy import PrivacyPolicy
        from .vault import MessagesVault
        from .watcher import MessagesWatchEngine

        policy = PrivacyPolicy()
        store = AccountStore(state_dir=state_dir)
        accounts = store.list_accounts()
        vault = MessagesVault(policy=policy)
        vstats = vault.stats()
        watcher = MessagesWatchEngine(client=None, vault=vault, policy=policy)  # type: ignore[arg-type]
        return {
            "accounts_count": len(accounts),
            "default_account": store.get_default_alias(),
            "vault_conversations_count": int(vstats.get("conversations", 0)),
            "vault_messages_count": int(vstats.get("messages", 0)),
            "privacy_locked": bool(policy.locked),
            "redaction_enabled": bool(policy.redaction_enabled),
            "watch_rules_count": len(watcher.list_rules()),
        }
    except Exception:
        return {
            "accounts_count": 0,
            "default_account": None,
            "vault_conversations_count": 0,
            "vault_messages_count": 0,
            "privacy_locked": False,
            "redaction_enabled": True,
            "watch_rules_count": 0,
        }


class _SanctuaryHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def render_dashboard_html(status: dict[str, Any]) -> str:
    """Render the Roshi midnight-navy / gold / cyan Sanctuary Status & Hosting Dashboard."""
    svc_name = html.escape(SERVICE_NAME)
    svc_tagline = html.escape(SERVICE_TAGLINE)
    svc_version = html.escape(str(__version__))
    canonical = html.escape(CANONICAL_URL)
    sm_url = html.escape(f"{SERVER_MANAGER_URL.rstrip('/')}/")
    cli_prog = html.escape(CLI_PROG)
    initial_json = json.dumps(status, ensure_ascii=False).replace("</", "<\\/")
    app_install_widget = render_app_install_widget(APP_NAME, CANONICAL_URL)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="theme-color" content="#08101c" />
  <link rel="manifest" href="/manifest.webmanifest" />
  <link rel="icon" type="image/png" href="/assets/logo.png" />
  <title>{svc_name} — Sanctuary Hosting Dashboard</title>
  <style>
    :root {{
      --bg: #08101c;
      --surface: #0f1929;
      --surface-2: #152238;
      --border: rgba(212, 168, 83, 0.24);
      --border-cyan: rgba(56, 189, 248, 0.30);
      --gold: #d4a853;
      --gold-bright: #f0c975;
      --cyan: #38bdf8;
      --text: #e8eef7;
      --muted: #93a4bd;
      --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      --sans: system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
    }}
    * {{ box-sizing: border-box; }}
    :focus-visible {{ outline: 2px solid var(--cyan); outline-offset: 2px; }}
    .sr-only {{ position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0,0,0,0); white-space: nowrap; border: 0; }}
    .skip-link {{
      position: fixed; inset-inline-start: 14px; top: -60px; z-index: 9999;
      padding: 8px 14px; border-radius: 9px; font-size: 12px; font-weight: 700;
      background: var(--gold); color: #08101c; text-decoration: none;
    }}
    .skip-link:focus, .skip-link:focus-visible {{ top: 10px; }}
    body {{
      margin: 0;
      font-family: var(--sans);
      background:
        radial-gradient(900px 460px at 15% -10%, rgba(56, 189, 248, 0.12), transparent 60%),
        radial-gradient(800px 420px at 88% 0%, rgba(212, 168, 83, 0.14), transparent 58%),
        var(--bg);
      color: var(--text);
      min-height: 100vh;
      line-height: 1.5;
    }}
    a {{ color: var(--cyan); text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    .wrap {{ max-width: 1040px; margin: 0 auto; padding: 28px 20px 56px; }}
    header.hero {{
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
      gap: 18px; padding: 22px 24px; border-radius: 18px;
      background: linear-gradient(145deg, rgba(15,25,41,0.96), rgba(21,34,56,0.92));
      border: 1px solid var(--border); box-shadow: 0 18px 48px rgba(0, 0, 0, 0.35);
      margin-bottom: 22px;
    }}
    .brand {{ display: flex; align-items: center; gap: 16px; }}
    .brand img {{ width: 58px; height: 58px; object-fit: contain; filter: drop-shadow(0 0 14px rgba(212, 168, 83, 0.28)); }}
    .brand h1 {{ margin: 0; font-size: 1.45rem; color: var(--gold-bright); }}
    .brand .sub {{ color: var(--muted); font-size: 0.9rem; margin-top: 2px; }}
    .pill {{
      display: inline-flex; align-items: center; gap: 8px;
      padding: 7px 14px; border-radius: 999px; font-weight: 700; font-size: 0.82rem;
      letter-spacing: 0.05em; text-transform: uppercase;
      border: 1px solid var(--border-cyan); background: rgba(56, 189, 248, 0.12); color: var(--cyan);
    }}
    .pill.intranet {{ border-color: rgba(212, 168, 83, 0.55); background: rgba(212, 168, 83, 0.16); color: var(--gold-bright); }}
    .pill .dot {{ width: 9px; height: 9px; border-radius: 50%; background: currentColor; box-shadow: 0 0 10px currentColor; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; margin-bottom: 20px; }}
    .card {{
      background: var(--surface); border: 1px solid var(--border); border-radius: 16px;
      padding: 18px 20px; box-shadow: 0 10px 28px rgba(0, 0, 0, 0.24);
    }}
    .card h2 {{ margin: 0 0 12px; font-size: 1.02rem; color: var(--gold); letter-spacing: 0.02em; }}
    .metric-label {{ font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }}
    .metric-val {{ font-size: 1.65rem; font-weight: 700; color: var(--text); margin-top: 4px; }}
    .metric-note {{ font-size: 0.82rem; color: var(--muted); margin-top: 4px; }}
    .two-col {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 18px; margin-bottom: 20px; }}
    .btn-row {{ display: flex; flex-wrap: wrap; gap: 10px; margin-top: 14px; }}
    button {{
      cursor: pointer; border-radius: 10px; padding: 10px 16px; font-weight: 600; font-size: 0.9rem;
      border: 1px solid var(--border); background: var(--surface-2); color: var(--text);
      transition: transform 0.12s ease, border-color 0.15s ease;
    }}
    button:hover {{ border-color: var(--gold); transform: translateY(-1px); }}
    button.primary {{ background: linear-gradient(135deg, #d4a853, #b58932); color: #08101c; border-color: #f0c975; }}
    button.primary.local-switch {{ background: linear-gradient(135deg, #38bdf8, #0284c7); color: #06101c; border-color: #7dd3fc; }}
    button:disabled {{ opacity: 0.5; cursor: not-allowed; transform: none; }}
    .kv {{ display: flex; justify-content: space-between; gap: 12px; padding: 8px 0; border-bottom: 1px solid rgba(147,164,189,0.12); font-size: 0.9rem; }}
    .kv:last-child {{ border-bottom: none; }}
    .kv .k {{ color: var(--muted); }}
    .kv .v {{ font-family: var(--mono); color: var(--text); text-align: right; word-break: break-all; }}
    pre.code {{
      background: #060c16; border: 1px solid rgba(56, 189, 248, 0.22); border-radius: 12px;
      padding: 13px 15px; overflow-x: auto; font-family: var(--mono); font-size: 0.82rem;
      color: #cfe7ff; margin: 10px 0 0;
    }}
    .token-box {{
      margin-top: 10px; padding: 10px 12px; border-radius: 10px;
      background: rgba(212, 168, 83, 0.09); border: 1px dashed rgba(212, 168, 83, 0.45);
      font-family: var(--mono); font-size: 0.86rem; word-break: break-all; display: none;
    }}
    .auth-banner {{
      display: none; margin-bottom: 18px; padding: 14px 18px; border-radius: 14px;
      background: rgba(251, 191, 36, 0.12); border: 1px solid rgba(251, 191, 36, 0.4);
    }}
    .auth-banner input {{
      background: #08101c; color: var(--text); border: 1px solid var(--border);
      border-radius: 8px; padding: 8px 12px; font-family: var(--mono); width: 280px; max-width: 100%;
    }}
    .toast {{
      position: fixed; right: 20px; bottom: 20px; padding: 11px 16px; border-radius: 12px;
      background: #12233b; border: 1px solid var(--gold); color: var(--text); font-size: 0.88rem;
      box-shadow: 0 12px 32px rgba(0,0,0,0.45); display: none; z-index: 40;
    }}
    .mokugyo-overlay {{
      display: none; align-items: center; gap: 14px; padding: 10px 14px; border-radius: 12px;
      background: rgba(8, 16, 28, 0.86); border: 1px solid rgba(212, 168, 83, 0.35); margin-bottom: 16px;
    }}
    .mokugyo-overlay.active {{ display: flex; }}
    .mokugyo-stage {{ position: relative; width: 52px; height: 42px; flex-shrink: 0; }}
    .mokugyo-body {{ position: absolute; left: 4px; bottom: 2px; width: 36px; height: 30px; object-fit: contain; animation: mokugyo-resonate 1.1s ease-in-out infinite; }}
    .mokugyo-mallet {{ position: absolute; right: 0; top: 0; width: 32px; height: 32px; object-fit: contain; transform-origin: 85% 75%; animation: mallet-tap 1.1s ease-in-out infinite; }}
    .mokugyo-ripple {{ position: absolute; left: 10px; top: 8px; width: 22px; height: 22px; border-radius: 50%; border: 2px solid var(--gold); opacity: 0; animation: ripple-out 1.1s ease-out infinite; }}
    @keyframes mallet-tap {{ 0%, 100% {{ transform: rotate(16deg); }} 45% {{ transform: rotate(-18deg); }} 60% {{ transform: rotate(8deg); }} }}
    @keyframes mokugyo-resonate {{ 0%, 42%, 100% {{ transform: scale(1); }} 50% {{ transform: scale(1.05, 0.96); }} }}
    @keyframes ripple-out {{ 0%, 44% {{ opacity: 0; transform: scale(0.5); border-color: var(--gold); }} 52% {{ opacity: 0.85; transform: scale(0.9); border-color: var(--gold); }} 100% {{ opacity: 0; transform: scale(1.9); border-color: var(--cyan); }} }}
    .accounts-card {{ margin-bottom: 20px; }}
    .card-head {{
      display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between;
      gap: 12px; margin-bottom: 14px;
    }}
    .card-head h2 {{ margin: 0; }}
    .card-sub {{ color: var(--muted); font-size: 0.85rem; margin-top: 4px; }}
    .card-actions {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }}
    .btn-sm {{ padding: 6px 11px; font-size: 0.8rem; border-radius: 8px; }}
    .btn-danger {{ border-color: rgba(248, 113, 113, 0.45); color: #fecaca; background: rgba(248, 113, 113, 0.08); }}
    .btn-danger:hover {{ border-color: #f87171; background: rgba(248, 113, 113, 0.18); }}
    .accounts-list {{ display: grid; gap: 10px; }}
    .acct-empty {{
      padding: 22px 18px; border-radius: 12px; text-align: center;
      background: rgba(6, 12, 22, 0.65); border: 1px dashed rgba(212, 168, 83, 0.35);
      color: var(--muted); font-size: 0.9rem;
    }}
    .acct-empty strong {{ color: var(--gold-bright); display: block; margin-bottom: 4px; font-size: 0.98rem; }}
    .acct-row {{
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px;
      padding: 13px 15px; border-radius: 12px;
      background: rgba(8, 16, 28, 0.72); border: 1px solid rgba(56, 189, 248, 0.18);
    }}
    .acct-row.is-default {{ border-color: rgba(212, 168, 83, 0.5); box-shadow: inset 0 0 0 1px rgba(212, 168, 83, 0.14); }}
    .acct-main {{ min-width: 220px; flex: 1; }}
    .acct-title-line {{ display: flex; flex-wrap: wrap; align-items: center; gap: 7px; }}
    .acct-alias {{ font-weight: 700; font-size: 0.98rem; color: var(--text); }}
    .acct-meta {{ color: var(--muted); font-size: 0.82rem; margin-top: 4px; }}
    .acct-meta code {{ color: var(--cyan); font-family: var(--mono); font-size: 0.79rem; }}
    .badge {{
      display: inline-flex; align-items: center; gap: 5px;
      padding: 2px 9px; border-radius: 999px; font-size: 0.72rem; font-weight: 700;
      letter-spacing: 0.04em; text-transform: uppercase;
      border: 1px solid rgba(56, 189, 248, 0.35); background: rgba(56, 189, 248, 0.12); color: var(--cyan);
    }}
    .badge.gold {{ border-color: rgba(212, 168, 83, 0.55); background: rgba(212, 168, 83, 0.18); color: var(--gold-bright); }}
    .badge.ok {{ border-color: rgba(52, 211, 153, 0.45); background: rgba(52, 211, 153, 0.12); color: #6ee7b7; }}
    .badge.muted {{ border-color: rgba(147, 164, 189, 0.32); background: rgba(147, 164, 189, 0.1); color: var(--muted); }}
    .label-row {{ display: flex; flex-wrap: wrap; gap: 6px; margin-top: 7px; }}
    .label-pill {{
      display: inline-flex; align-items: center; gap: 5px;
      padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 600;
      background: rgba(56, 189, 248, 0.12); border: 1px solid rgba(56, 189, 248, 0.32); color: #bae6fd;
    }}
    .label-pill button {{
      padding: 0 3px; border: none; background: transparent; color: #bae6fd;
      font-size: 0.85rem; line-height: 1; border-radius: 4px; cursor: pointer;
    }}
    .label-pill button:hover {{ color: #fecaca; transform: none; }}
    .acct-actions {{ display: flex; flex-wrap: wrap; gap: 7px; align-items: center; }}
    .job-banner {{
      display: none; align-items: center; justify-content: space-between; gap: 12px;
      padding: 11px 14px; border-radius: 12px; margin-bottom: 14px;
      background: rgba(8, 16, 28, 0.88); border: 1px solid rgba(212, 168, 83, 0.4);
      font-size: 0.86rem;
    }}
    .job-banner.active {{ display: flex; }}
    .job-banner.ok {{ border-color: rgba(52, 211, 153, 0.5); background: rgba(16, 185, 129, 0.12); color: #a7f3d0; }}
    .job-banner.err {{ border-color: rgba(248, 113, 113, 0.5); background: rgba(248, 113, 113, 0.12); color: #fecaca; }}
    .job-banner-left {{ display: flex; align-items: center; gap: 12px; }}
    .modal-backdrop {{
      position: fixed; inset: 0; z-index: 90;
      background: rgba(4, 9, 18, 0.82); backdrop-filter: blur(8px);
      display: none; align-items: center; justify-content: center; padding: 18px;
      overflow-y: auto;
    }}
    .modal-backdrop.open {{ display: flex; }}
    .modal-card {{
      width: 100%; max-width: 680px; border-radius: 20px; padding: 22px 24px;
      background: linear-gradient(180deg, #101f36 0%, #0b1526 100%);
      border: 1px solid rgba(212, 168, 83, 0.45);
      box-shadow: 0 30px 90px rgba(0, 0, 0, 0.72);
    }}
    .modal-head {{ display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; margin-bottom: 12px; }}
    .modal-head-brand {{ display: flex; align-items: center; gap: 12px; }}
    .modal-head-brand img {{ width: 46px; height: 46px; object-fit: contain; }}
    .modal-head h2 {{ margin: 0; font-size: 1.2rem; color: var(--gold-bright); }}
    .modal-head p {{ margin: 3px 0 0; font-size: 0.85rem; color: var(--muted); }}
    .summary-strip {{
      background: rgba(6, 13, 24, 0.78); border: 1px solid var(--border-cyan); border-radius: 12px;
      padding: 10px 13px; margin-bottom: 14px; display: grid; gap: 5px; font-size: 0.82rem; color: var(--muted);
    }}
    .summary-strip strong {{ color: var(--text); }}
    .summary-strip code {{ color: var(--gold-bright); font-family: var(--mono); font-size: 0.8rem; }}
    .method-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 9px; margin-bottom: 14px; }}
    .method-tile {{
      text-align: left; padding: 11px 13px; border-radius: 12px;
      background: rgba(8, 16, 28, 0.75); border: 1px solid rgba(147, 164, 189, 0.25);
      color: var(--text); cursor: pointer; transition: border-color 0.15s ease, background 0.15s ease;
    }}
    .method-tile:hover {{ border-color: var(--cyan); transform: none; }}
    .method-tile.selected {{
      border-color: var(--gold-bright); background: rgba(212, 168, 83, 0.13);
      box-shadow: 0 0 0 1px rgba(212, 168, 83, 0.24);
    }}
    .method-tile .mt-title {{ font-weight: 700; font-size: 0.9rem; color: var(--gold-bright); display: block; }}
    .method-tile .mt-desc {{ font-size: 0.78rem; color: var(--muted); margin-top: 3px; display: block; font-weight: 400; }}
    .method-hint {{
      padding: 10px 12px; border-radius: 10px; margin-bottom: 14px; font-size: 0.83rem;
      background: rgba(56, 189, 248, 0.09); border: 1px solid rgba(56, 189, 248, 0.28); color: #dbeafe;
    }}
    .form-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 11px; }}
    .form-row {{ margin-bottom: 10px; }}
    .form-row label {{ display: block; font-size: 0.78rem; font-weight: 600; color: var(--gold-bright); margin-bottom: 4px; }}
    .form-row input {{
      width: 100%; padding: 9px 11px; border-radius: 9px; font-size: 0.88rem;
      background: #07101d; color: var(--text); border: 1px solid rgba(147, 164, 189, 0.3);
    }}
    .form-row input:focus {{ outline: none; border-color: var(--cyan); }}
    .check-row {{ display: flex; align-items: center; gap: 8px; margin: 6px 0 12px; font-size: 0.85rem; color: var(--muted); cursor: pointer; }}
    .modal-status {{
      display: none; margin-top: 12px; padding: 10px 12px; border-radius: 10px; font-size: 0.84rem;
      background: rgba(56, 189, 248, 0.1); border: 1px solid var(--border-cyan); color: var(--text);
    }}
    .modal-status.active {{ display: block; }}
    .modal-status.ok {{ background: rgba(52, 211, 153, 0.12); border-color: rgba(52, 211, 153, 0.45); color: #a7f3d0; }}
    .modal-status.err {{ background: rgba(248, 113, 113, 0.12); border-color: rgba(248, 113, 113, 0.45); color: #fecaca; }}
    .visually-hidden {{
      position: absolute; clip-path: inset(50%); overflow: hidden;
      width: 1px; height: 1px; margin: -1px; padding: 0; border: 0; white-space: nowrap;
    }}
    .modal-browser-picker {{
      border: 1px solid rgba(212, 168, 83, 0.36);
      background: linear-gradient(155deg, rgba(212, 168, 83, 0.08), rgba(56, 189, 248, 0.05));
      border-radius: 12px; padding: 10px 12px 12px; margin: 0 0 13px;
    }}
    .modal-browser-picker legend {{
      padding: 0 6px; font-size: 0.76rem; font-weight: 700; text-transform: uppercase;
      letter-spacing: 0.06em; color: var(--gold-bright);
    }}
    .modal-browser-grid {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 8px;
    }}
    .modal-browser-tile {{
      display: flex; flex-direction: column; gap: 4px;
      padding: 9px 11px; border-radius: 10px;
      border: 2px solid rgba(148, 163, 184, 0.24);
      background: #08101c; cursor: pointer; font-size: 0.85rem; font-weight: 600; color: var(--text);
      transition: border-color 0.14s ease, background 0.14s ease;
    }}
    .modal-browser-tile:hover {{ border-color: rgba(56, 189, 248, 0.6); }}
    .modal-browser-tile.selected,
    .modal-browser-tile:has(input:checked) {{
      border-color: var(--gold-bright);
      background: rgba(212, 168, 83, 0.15);
    }}
    .modal-browser-tile:has(input:focus-visible) {{ outline: 2px solid var(--cyan); outline-offset: 2px; }}
    .modal-browser-top {{ display: flex; align-items: center; justify-content: space-between; gap: 6px; }}
    .modal-browser-sub {{ font-size: 0.73rem; font-weight: 500; color: var(--muted); }}
    .modal-browser-sub.ready {{ color: #6ee7b7; }}
    .modal-browser-badge {{
      display: none; font-size: 0.68rem; font-weight: 700; color: var(--gold-bright);
      text-transform: uppercase; letter-spacing: 0.04em;
    }}
    .modal-browser-tile.selected .modal-browser-badge,
    .modal-browser-tile:has(input:checked) .modal-browser-badge {{ display: inline; }}
    .modal-browser-note {{ font-size: 0.79rem; color: var(--muted); margin-top: 8px; line-height: 1.45; }}
    .live-setup-panel {{
      display: none; margin-top: 10px; padding: 11px 13px; border-radius: 10px;
      background: rgba(8, 16, 28, 0.86); border: 1px solid rgba(212, 168, 83, 0.42);
    }}
    .live-setup-panel.visible {{ display: block; }}
    .live-setup-panel h4 {{ margin: 0 0 6px; font-size: 0.86rem; color: var(--gold-bright); }}
    .live-setup-steps {{ margin: 0 0 10px; padding-left: 18px; font-size: 0.79rem; color: var(--muted); line-height: 1.5; }}
    .live-setup-steps strong {{ color: var(--text); }}
    .live-setup-steps code {{ color: var(--cyan); font-family: var(--mono); }}
    .live-setup-status {{ font-size: 0.78rem; color: var(--cyan); margin-top: 6px; min-height: 1em; }}
    /* Sanctuary Navigation Tabs & Messages Workbench */
    .nav-tabs {{
      display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 18px;
      padding: 6px; border-radius: 14px;
      background: rgba(15, 25, 41, 0.9); border: 1px solid var(--border);
    }}
    .nav-tab {{
      display: inline-flex; align-items: center; gap: 8px;
      padding: 9px 16px; border-radius: 10px; border: 1px solid transparent;
      background: transparent; color: var(--muted); font-weight: 700; font-size: 0.88rem; cursor: pointer;
    }}
    .nav-tab:hover {{ color: var(--text); border-color: rgba(56, 189, 248, 0.3); transform: none; }}
    .nav-tab.active {{
      background: linear-gradient(135deg, rgba(212, 168, 83, 0.22), rgba(56, 189, 248, 0.14));
      border-color: rgba(212, 168, 83, 0.55); color: var(--gold-bright);
    }}
    .nav-count {{
      padding: 1px 7px; border-radius: 999px; font-size: 0.74rem;
      background: rgba(8, 16, 28, 0.75); border: 1px solid rgba(147, 164, 189, 0.28); color: var(--cyan);
    }}
    .tab-panel {{ display: none; }}
    .tab-panel.active {{ display: block; }}
    .msg-toolbar {{
      display: flex; flex-wrap: wrap; align-items: center; gap: 9px; margin-bottom: 14px;
    }}
    .msg-toolbar input[type="search"], .msg-toolbar select {{
      background: #07101d; color: var(--text); border: 1px solid rgba(147, 164, 189, 0.32);
      border-radius: 9px; padding: 9px 11px; font-size: 0.88rem;
    }}
    .msg-toolbar input[type="search"] {{ flex: 1; min-width: 210px; }}
    .msg-toolbar input:focus, .msg-toolbar select:focus {{ outline: none; border-color: var(--cyan); }}
    .msg-check {{ display: inline-flex; align-items: center; gap: 6px; font-size: 0.82rem; color: var(--muted); cursor: pointer; }}
    .workbench {{
      display: grid; grid-template-columns: 310px 1fr; gap: 14px; min-height: 500px;
    }}
    @media (max-width: 820px) {{
      .workbench {{ grid-template-columns: 1fr; }}
    }}
    .wb-pane {{
      background: rgba(8, 16, 28, 0.78); border: 1px solid rgba(56, 189, 248, 0.2);
      border-radius: 14px; display: flex; flex-direction: column; overflow: hidden;
      max-height: 640px;
    }}
    .wb-pane-head {{
      display: flex; align-items: center; justify-content: space-between; gap: 8px;
      padding: 11px 14px; border-bottom: 1px solid rgba(147, 164, 189, 0.14);
      background: rgba(15, 25, 41, 0.88);
    }}
    .wb-pane-head h3 {{ margin: 0; font-size: 0.92rem; color: var(--gold-bright); }}
    .wb-pane-sub {{ font-size: 0.77rem; color: var(--muted); }}
    .conv-filter-bar {{
      display: flex; gap: 8px; align-items: center; padding: 9px 10px;
      border-bottom: 1px solid rgba(147, 164, 189, 0.12);
    }}
    .conv-filter-bar input {{
      flex: 1; background: #060c16; color: var(--text); border: 1px solid rgba(147, 164, 189, 0.25);
      border-radius: 8px; padding: 6px 9px; font-size: 0.82rem;
    }}
    .conv-list {{ overflow-y: auto; flex: 1; padding: 6px; display: flex; flex-direction: column; gap: 5px; }}
    .conv-item {{
      text-align: left; width: 100%; padding: 10px 11px; border-radius: 10px;
      background: transparent; border: 1px solid transparent; color: var(--text); cursor: pointer;
    }}
    .conv-item:hover {{ background: rgba(56, 189, 248, 0.08); border-color: rgba(56, 189, 248, 0.25); transform: none; }}
    .conv-item.active {{
      background: rgba(212, 168, 83, 0.14); border-color: rgba(212, 168, 83, 0.52);
    }}
    .conv-top {{ display: flex; align-items: center; justify-content: space-between; gap: 8px; }}
    .conv-name {{ font-weight: 700; font-size: 0.88rem; color: var(--text); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
    .conv-time {{ font-size: 0.72rem; color: var(--muted); flex-shrink: 0; }}
    .conv-snippet {{
      font-size: 0.78rem; color: var(--muted); margin-top: 3px;
      overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
    }}
    .conv-meta {{ display: flex; align-items: center; gap: 6px; margin-top: 5px; font-size: 0.7rem; color: var(--muted); }}
    .unread-dot {{ width: 8px; height: 8px; border-radius: 50%; background: var(--cyan); display: inline-block; }}
    .thread-body {{
      overflow-y: auto; flex: 1; padding: 14px; display: flex; flex-direction: column; gap: 10px;
    }}
    .wb-empty {{
      margin: auto; text-align: center; padding: 28px 20px; color: var(--muted); font-size: 0.88rem; max-width: 420px;
    }}
    .wb-empty strong {{ color: var(--gold-bright); display: block; margin-bottom: 6px; font-size: 0.98rem; }}
    .msg-bubble-row {{ display: flex; flex-direction: column; max-width: 82%; }}
    .msg-bubble-row.in {{ align-self: flex-start; }}
    .msg-bubble-row.out {{ align-self: flex-end; align-items: flex-end; }}
    .msg-bubble {{
      padding: 9px 13px; border-radius: 14px; font-size: 0.88rem; line-height: 1.48;
      white-space: pre-wrap; word-break: break-word;
      background: #132238; border: 1px solid rgba(56, 189, 248, 0.24); color: var(--text);
    }}
    .msg-bubble-row.out .msg-bubble {{
      background: linear-gradient(135deg, rgba(212, 168, 83, 0.24), rgba(181, 137, 50, 0.16));
      border-color: rgba(212, 168, 83, 0.48); color: #fef9ed;
    }}
    .msg-bubble-meta {{
      font-size: 0.72rem; color: var(--muted); margin-top: 4px; display: flex; flex-wrap: wrap; gap: 6px; align-items: center;
    }}
    .msg-att-pill {{
      display: inline-flex; align-items: center; gap: 5px; margin-top: 6px;
      padding: 3px 8px; border-radius: 8px; font-size: 0.75rem;
      background: rgba(56, 189, 248, 0.12); border: 1px solid rgba(56, 189, 248, 0.3); color: #bae6fd;
    }}
    .search-hit {{
      padding: 11px 13px; border-radius: 11px; text-align: left; width: 100%;
      background: rgba(15, 25, 41, 0.88); border: 1px solid rgba(56, 189, 248, 0.22);
      color: var(--text); cursor: pointer;
    }}
    .search-hit:hover {{ border-color: var(--gold); transform: none; }}
    .search-hit-head {{ display: flex; justify-content: space-between; gap: 8px; font-size: 0.8rem; color: var(--gold-bright); font-weight: 700; margin-bottom: 4px; }}
    .search-hit-body {{ font-size: 0.86rem; color: var(--text); white-space: pre-wrap; word-break: break-word; }}
    .search-hit mark {{ background: rgba(212, 168, 83, 0.35); color: #fff; padding: 0 2px; border-radius: 3px; }}
    /* Modal Pairing Complete Celebration Panel */
    .pairing-success-panel {{
      display: none; padding: 20px 18px; border-radius: 16px; text-align: center;
      background: linear-gradient(155deg, rgba(16, 185, 129, 0.16), rgba(212, 168, 83, 0.12));
      border: 1px solid rgba(52, 211, 153, 0.55);
    }}
    .pairing-success-panel.active {{ display: block; }}
    .pairing-success-icon {{
      width: 56px; height: 56px; margin: 0 auto 10px; border-radius: 50%;
      display: flex; align-items: center; justify-content: center; font-size: 1.8rem; font-weight: 800;
      background: rgba(52, 211, 153, 0.22); border: 2px solid #34d399; color: #6ee7b7;
    }}
    .pairing-success-panel h3 {{ margin: 0 0 8px; font-size: 1.2rem; color: #a7f3d0; }}
    .pairing-success-msg {{ font-size: 0.9rem; color: var(--text); line-height: 1.5; margin: 0 0 14px; }}
    .pairing-success-badges {{ display: flex; flex-wrap: wrap; justify-content: center; gap: 7px; margin-bottom: 16px; }}
    /* Circular User & Responder Avatars */
    .avatar-circle {{
      width: 36px; height: 36px; border-radius: 50%; flex-shrink: 0;
      display: inline-flex; align-items: center; justify-content: center;
      font-weight: 700; font-size: 0.82rem; color: var(--gold-bright);
      background: linear-gradient(135deg, rgba(56, 189, 248, 0.2), rgba(212, 168, 83, 0.22));
      border: 1px solid rgba(212, 168, 83, 0.42); overflow: hidden;
    }}
    .avatar-circle.sm {{ width: 26px; height: 26px; font-size: 0.7rem; }}
    .avatar-circle img {{ width: 100%; height: 100%; object-fit: cover; display: block; }}
    .conv-row-flex {{ display: flex; align-items: center; gap: 10px; }}
    .conv-row-body {{ min-width: 0; flex: 1; }}
    .msg-line-flex {{ display: flex; align-items: flex-end; gap: 8px; max-width: 86%; }}
    .msg-line-flex.in {{ align-self: flex-start; }}
    .msg-line-flex.out {{ align-self: flex-end; flex-direction: row-reverse; }}
    .msg-line-flex .msg-bubble-row {{ max-width: 100%; }}
    .acct-head-flex {{ display: flex; align-items: center; gap: 11px; }}
    .thread-head-flex {{ display: flex; align-items: center; gap: 10px; }}
    footer {{ text-align: center; color: var(--muted); font-size: 0.82rem; margin-top: 26px; }}
    @media (max-width: 640px) {{
      .wrap {{ padding: 16px 12px 40px; }}
      header.hero {{ padding: 16px; }}
      .grid {{ grid-template-columns: 1fr; }}
    }}
  </style>
</head>
<body>
  <a class="skip-link" href="#main-content">Skip to main content</a>
  <div class="wrap">
    <header class="hero">
      <div class="brand">
        <img src="/assets/logo.png" alt="{svc_name} logo" onerror="this.style.display='none'" />
        <div>
          <h1>{svc_name}</h1>
          <div class="sub">{svc_tagline} · v{svc_version} · Sanctuary Status &amp; Hosting</div>
        </div>
      </div>
      <div id="exposure-pill" class="pill"><span class="dot"></span><span id="exposure-label">LOCAL ONLY</span></div>
    </header>

    <div id="mokugyo-loader" class="mokugyo-overlay" role="status" aria-live="polite">
      <div class="mokugyo-stage">
        <span class="mokugyo-ripple"></span>
        <img class="mokugyo-body" src="/assets/mokugyo.png" alt="Zen mokugyo" />
        <img class="mokugyo-mallet" src="/assets/mokugyo-mallet.png" alt="Mallet" />
      </div>
      <div id="loader-text">Synchronizing sanctuary hosting state…</div>
    </div>

    <div id="lan-auth-banner" class="auth-banner">
      <strong>Intranet Bearer Token Required:</strong> Enter your <code>rsh_...</code> token to manage hosting from this LAN device.
      <div class="btn-row">
        <label for="lan-token-input" class="sr-only">Intranet Bearer Token</label>
        <input id="lan-token-input" type="password" placeholder="rsh_..." autocomplete="off" />
        <button id="btn-save-lan-token" class="primary" type="button">Unlock Session</button>
      </div>
    </div>

    <section class="grid">
      <div class="card">
        <div class="metric-label">Paired Accounts</div>
        <div class="metric-val" id="m-accounts">—</div>
        <div class="metric-note" id="m-default-account">Safe metadata only · zero secrets</div>
      </div>
      <div class="card">
        <div class="metric-label">Privacy Policy Lock</div>
        <div class="metric-val" id="m-privacy">—</div>
        <div class="metric-note" id="m-redaction">OTP &amp; PII redaction status</div>
      </div>
      <div class="card">
        <div class="metric-label">Vault / Watch Rules</div>
        <div class="metric-val" id="m-vault">—</div>
        <div class="metric-note" id="m-watch">Local SHA-256 FTS5 archive</div>
      </div>
      <div class="card">
        <div class="metric-label">Bearer Authentication</div>
        <div class="metric-val" id="m-auth">—</div>
        <div class="metric-note" id="m-token-preview">Masked preview only</div>
      </div>
    </section>

    <nav class="nav-tabs" role="tablist" aria-label="Sanctuary Views">
      <button type="button" class="nav-tab active" data-tab="messages" role="tab" aria-selected="true">
        <span>Messages &amp; Search</span>
        <span class="nav-count" id="tab-badge-messages">0</span>
      </button>
      <button type="button" class="nav-tab" data-tab="accounts" role="tab" aria-selected="false">
        <span>Accounts</span>
        <span class="nav-count" id="tab-badge-accounts">0</span>
      </button>
      <button type="button" class="nav-tab" data-tab="hosting" role="tab" aria-selected="false">
        <span>Hosting &amp; MCP</span>
      </button>
    </nav>

    <main id="main-content" tabindex="-1">
    <div id="tab-messages" class="tab-panel active">
      <section class="card" style="margin-bottom:20px;">
        <div class="card-head">
          <div>
            <h2>Messages Vault &amp; Full-Text Search</h2>
            <div class="card-sub">
              Sync SMS, MMS &amp; RCS from your connected Google Messages account into your local SHA-256 SQLite FTS5 vault and browse or search instantly (with automatic 2FA OTP &amp; PII redaction).
            </div>
          </div>
          <div class="card-actions">
            <button id="btn-sync-messages" class="primary" type="button">↻ Sync Messages Now</button>
            <button id="btn-reload-vault" class="btn-sm" type="button">Reload Vault</button>
          </div>
        </div>

        <div id="sync-job-banner" class="job-banner" role="status" aria-live="polite">
          <div class="job-banner-left">
            <div id="sync-job-mokugyo" class="mokugyo-stage">
              <span class="mokugyo-ripple"></span>
              <img class="mokugyo-body" src="/assets/mokugyo.png" alt="Zen mokugyo" />
              <img class="mokugyo-mallet" src="/assets/mokugyo-mallet.png" alt="Mallet" />
            </div>
            <div id="sync-job-text">Syncing messages…</div>
          </div>
          <button id="btn-dismiss-sync-job" class="btn-sm" type="button" style="display:none;">Dismiss</button>
        </div>

        <form id="vault-search-form" class="msg-toolbar">
          <select id="vault-account-filter" aria-label="Filter by account">
            <option value="">All Accounts</option>
          </select>
          <input id="vault-search-input" type="search" placeholder="Search messages, contacts, phone numbers (FTS5)…" autocomplete="off" />
          <select id="vault-protocol-filter" aria-label="Filter by protocol">
            <option value="">All Protocols</option>
            <option value="RCS">RCS</option>
            <option value="SMS">SMS</option>
            <option value="MMS">MMS</option>
          </select>
          <label class="msg-check">
            <input id="vault-media-only" type="checkbox" />
            <span>Has Media</span>
          </label>
          <button id="btn-vault-search" class="primary btn-sm" type="submit">Search</button>
          <button id="btn-vault-clear" class="btn-sm" type="button" style="display:none;">Clear</button>
        </form>

        <div class="workbench">
          <div class="wb-pane">
            <div class="wb-pane-head">
              <h3>Conversations</h3>
              <span class="wb-pane-sub" id="conv-count-label">0 threads</span>
            </div>
            <div class="conv-filter-bar">
              <input id="conv-filter-input" type="search" placeholder="Filter conversations…" autocomplete="off" />
              <label class="msg-check"><input id="conv-unread-only" type="checkbox" /><span>Unread</span></label>
            </div>
            <div id="conv-list" class="conv-list">
              <div class="wb-empty">
                <strong>Loading vault conversations…</strong>
                Click <strong>↻ Sync Messages Now</strong> to pull your live threads from Google Messages.
              </div>
            </div>
          </div>

          <div class="wb-pane">
            <div class="wb-pane-head">
              <div class="thread-head-flex">
                <div id="thread-avatar"></div>
                <div>
                  <h3 id="thread-title">Select a Conversation</h3>
                  <div class="wb-pane-sub" id="thread-subtitle">Browse threads on the left or search across all synced messages above.</div>
                </div>
              </div>
              <div class="card-actions">
                <button id="btn-back-to-thread" class="btn-sm" type="button" style="display:none;">Back to Thread</button>
                <button id="btn-refresh-thread" class="btn-sm" type="button" style="display:none;">Refresh</button>
              </div>
            </div>
            <div id="thread-body" class="thread-body">
              <div class="wb-empty">
                <strong>Your Local SMS, MMS &amp; RCS Sanctuary</strong>
                Sync your connected account to browse conversations, read threads, and run instant FTS5 searches locally.
              </div>
            </div>
          </div>
        </div>
      </section>
    </div>

    <div id="tab-accounts" class="tab-panel">
    <section class="card accounts-card" id="accounts-card">
      <div class="card-head">
        <div>
          <h2>Connected Google Messages Accounts</h2>
          <div class="card-sub">
            Connect directly through your live signed-in Chrome/Edge browser profile (zero sandboxed browser needed) or use isolated per-account profiles for multiple phones, SIMs, Google Fi lines, and local archives.
          </div>
        </div>
        <div class="card-actions">
          <button id="btn-refresh-accounts" class="btn-sm" type="button">Refresh Accounts</button>
          <button id="btn-add-account" class="primary" type="button">+ Add Account</button>
        </div>
      </div>

      <div id="account-job-banner" class="job-banner" role="status" aria-live="polite">
        <div class="job-banner-left">
          <div id="account-job-mokugyo" class="mokugyo-stage">
            <span class="mokugyo-ripple"></span>
            <img class="mokugyo-body" src="/assets/mokugyo.png" alt="Zen mokugyo" />
            <img class="mokugyo-mallet" src="/assets/mokugyo-mallet.png" alt="Mallet" />
          </div>
          <div id="account-job-text">Waiting for Google Messages pairing…</div>
        </div>
        <button id="btn-dismiss-job" class="btn-sm" type="button" style="display:none;">Dismiss</button>
      </div>

      <div id="accounts-list" class="accounts-list">
        <div class="acct-empty">
          <strong>Loading connected Google Messages accounts…</strong>
          Safe metadata only — zero cookies or pairing secrets are ever exposed.
        </div>
      </div>
    </section>
    </div>

    <div id="tab-hosting" class="tab-panel">
    <section class="two-col">
      <div class="card">
        <h2>Exposure &amp; Intranet Control</h2>
        <div class="kv"><span class="k">Hosting Mode</span><span class="v" id="kv-mode">local_only</span></div>
        <div class="kv"><span class="k">Bind Address</span><span class="v" id="kv-bind">127.0.0.1</span></div>
        <div class="kv"><span class="k">Canonical URL</span><span class="v"><a href="{canonical}">{canonical}</a></span></div>
        <div class="kv"><span class="k">LAN Access URLs</span><span class="v" id="kv-lan-urls">Disabled (Local Only)</span></div>
        <div class="kv"><span class="k">Server Manager</span><span class="v"><a href="{sm_url}">{sm_url}</a></span></div>
        <div class="btn-row">
          <button id="btn-toggle-mode" class="primary" type="button">Enable Intranet Access</button>
          <button id="btn-refresh" type="button">Refresh Status</button>
        </div>
      </div>

      <div class="card">
        <h2>Intranet Bearer Token</h2>
        <p style="margin:0 0 10px;color:var(--muted);font-size:0.88rem;">
          Required on all non-loopback API requests when Intranet (LAN) access is enabled.
          Token reveal is restricted strictly to local loopback connections.
        </p>
        <div class="kv"><span class="k">Token Preview</span><span class="v" id="kv-token-preview">Not generated yet</span></div>
        <div class="kv"><span class="k">Config File</span><span class="v" id="kv-config-path">—</span></div>
        <div class="btn-row">
          <button id="btn-reveal" type="button">Reveal Token (Local Only)</button>
          <button id="btn-rotate" type="button">Rotate Token</button>
        </div>
        <div id="revealed-token-box" class="token-box"></div>
      </div>
    </section>

    <section class="card">
      <h2>Multi-Device &amp; Remote MCP Connect Instructions</h2>
      <p style="margin:0 0 10px;color:var(--muted);font-size:0.88rem;">
        Stdio MCP remains the default for local hosts (Antigravity, Hermes, Claude Code, Codex, OpenClaw).
        To connect remote LAN devices or Streamable HTTP MCP clients, enable Intranet Access and run the optional Streamable HTTP server:
      </p>
      <pre class="code" id="connect-snippet"># 1. Enable Intranet (LAN) Access (auto-generates rsh_... Bearer token)
{cli_prog} hosting enable-intranet

# 2. Run Streamable HTTP MCP endpoint for remote LAN clients (Hermes, OpenClaw, Claude, Codex)
{cli_prog} hosting serve --mcp-http

# Canonical Dashboard: {canonical}
# Streamable HTTP MCP Path: /mcp</pre>
    </section>
    </div>
    </main>

    <footer>
      Roshi Sanctuary Hosting · Strictly Local-Only by Default · Controlled via <a href="{sm_url}">Roshi Server Manager</a>
    </footer>
  </div>
  <div id="toast" class="toast" role="status" aria-live="polite"></div>

  <div id="add-account-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="add-account-title">
    <div class="modal-card">
      <div class="modal-head">
        <div class="modal-head-brand">
          <img src="/assets/logo.png" alt="{svc_name} logo" onerror="this.style.display='none'" />
          <div>
            <h2 id="add-account-title">Connect Phone / Google Messages Account</h2>
            <p>Attach directly to your already-open Chrome/Edge profile or register a local backup archive.</p>
          </div>
        </div>
        <button id="btn-close-modal" class="btn-sm" type="button" aria-label="Close modal">✕</button>
      </div>

      <div id="modal-pairing-success" class="pairing-success-panel" role="status" aria-live="polite">
        <div class="pairing-success-icon">&#10003;</div>
        <h3 id="pairing-success-title">Device Pairing Complete!</h3>
        <p id="pairing-success-msg" class="pairing-success-msg"></p>
        <div id="pairing-success-badges" class="pairing-success-badges"></div>
        <div class="btn-row" style="justify-content:center;margin-top:4px;">
          <button id="btn-success-sync-now" class="primary" type="button">↻ Sync Messages Now &amp; View Inbox</button>
          <button id="btn-success-done" type="button">Done</button>
        </div>
      </div>

      <div id="modal-pairing-body">
      <div class="summary-strip">
        <div><strong>Live Browser First (No QR Needed if Already Signed In):</strong> Attaches to your already-open Chrome/Edge profile so you reuse your existing Google Messages pairing with zero password re-typing. Need to pair a different phone via QR code? Choose <strong>QR Code Device Pairing</strong> below.</div>
        <div><strong>Loopback-Only Security:</strong> Pairing runs strictly on your local machine; cookies are encrypted with OS DPAPI/Keychain and never exposed to AI models or LAN clients.</div>
      </div>

      <fieldset class="modal-browser-picker" id="connect-browser-fieldset">
        <legend>Sign-In Browser (Live Profile Preferred)</legend>
        <div class="modal-browser-grid" id="connect-browser-grid">
          <label class="modal-browser-tile selected" data-browser-id="chrome">
            <input class="visually-hidden" type="radio" name="connect_browser" value="chrome" checked />
            <div class="modal-browser-top">
              <span>Google Chrome</span>
              <span class="modal-browser-badge">&#10003; Active</span>
            </div>
            <div class="modal-browser-sub">Detecting installed browsers…</div>
          </label>
        </div>
        <div class="modal-browser-note" id="connect-browser-note" role="status" aria-live="polite">
          Checking for active live browser profile…
        </div>
        <div class="live-setup-panel" id="modal-live-setup-panel">
          <h4 id="live-setup-title">Enable 1-Click Live Browser Profile (Skip Sandboxed Chrome)</h4>
          <ol class="live-setup-steps">
            <li>Click <strong id="live-setup-step1-btn">Open Remote Debugging Page</strong> below (opens <code id="live-setup-url">chrome://inspect/#remote-debugging</code> in your running browser).</li>
            <li>Check <strong>Allow remote debugging for this browser instance</strong> on that page.</li>
            <li>Come back here &mdash; this dialog detects it automatically and switches to <strong>Live Profile Ready</strong>.</li>
          </ol>
          <div class="btn-row" style="margin-top:0;">
            <button id="btn-modal-open-remote-debugging" class="primary btn-sm" type="button">Open chrome://inspect/#remote-debugging in Google Chrome</button>
            <button id="btn-modal-copy-remote-url" class="btn-sm" type="button">Copy URL</button>
            <button id="btn-modal-check-live" class="btn-sm" type="button">Check Again</button>
          </div>
          <div class="live-setup-status" id="modal-live-setup-status" role="status" aria-live="polite"></div>
        </div>
      </fieldset>

      <div class="method-grid" id="method-grid">
        <button type="button" class="method-tile selected" data-mode="web" data-method="google_account">
          <span class="mt-title">Live Browser / Google Account (Recommended)</span>
          <span class="mt-desc">Reuses your active Google Messages session in Chrome (zero QR scan if already paired) or pairs via emoji prompt.</span>
        </button>
        <button type="button" class="method-tile" data-mode="web" data-method="qr">
          <span class="mt-title">QR Code Device Pairing (New Phone)</span>
          <span class="mt-desc">Opens a dedicated QR code pairing window so you can scan from a separate phone &amp; check "Remember this computer".</span>
        </button>
        <button type="button" class="method-tile" data-mode="fi" data-method="fi">
          <span class="mt-title">Google Fi Sync</span>
          <span class="mt-desc">Pair via Google Fi on messages.google.com/web (syncs even when phone is off).</span>
        </button>
        <button type="button" class="method-tile" data-mode="local" data-method="local">
          <span class="mt-title">Local Backup Archive</span>
          <span class="mt-desc">Instant zero-browser account for SMS Backup &amp; Restore XML or Takeout imports.</span>
        </button>
      </div>

      <div id="method-hint" class="method-hint">
        <strong>Live Browser / Google Account:</strong> Attaches to your open Chrome window and connects directly to <code>messages.google.com/web</code>.
      </div>

      <form id="add-account-form">
        <div class="form-grid">
          <div class="form-row">
            <label for="acct-alias">Account Alias *</label>
            <input id="acct-alias" type="text" placeholder="e.g. personal, work-phone, pixel-9" required />
          </div>
          <div class="form-row">
            <label for="acct-phone-label">Phone / Device Label (optional)</label>
            <input id="acct-phone-label" type="text" placeholder="e.g. Pixel 9 Pro, Work SIM" />
          </div>
        </div>
        <div class="form-grid">
          <div class="form-row">
            <label for="acct-email">Email (optional)</label>
            <input id="acct-email" type="email" placeholder="you@example.com" />
          </div>
          <div class="form-row">
            <label for="acct-label">Labels (optional, comma-separated)</label>
            <input id="acct-label" type="text" placeholder="e.g. personal, primary" />
          </div>
        </div>
        <label class="check-row">
          <input id="acct-make-default" type="checkbox" />
          <span>Set as default Google Messages account</span>
        </label>

        <div class="btn-row" style="margin-top:8px;">
          <button id="btn-submit-account" class="primary" type="submit">Connect via Live Google Chrome</button>
          <button id="btn-submit-isolated" type="button" title="Use a separate dedicated browser profile instead of your live browser">Launch Dedicated Isolated Profile</button>
          <button id="btn-cancel-modal" type="button">Cancel</button>
        </div>
      </form>

      <div id="modal-mokugyo" class="mokugyo-overlay" style="margin-top:14px;margin-bottom:0;" role="status" aria-live="polite">
        <div class="mokugyo-stage">
          <span class="mokugyo-ripple"></span>
          <img class="mokugyo-body" src="/assets/mokugyo.png" alt="Zen mokugyo" />
          <img class="mokugyo-mallet" src="/assets/mokugyo-mallet.png" alt="Mallet" />
        </div>
        <div id="modal-mokugyo-text">Waiting for Google Messages pairing to finish…</div>
      </div>
      <div id="modal-status" class="modal-status"></div>
      </div>
    </div>
  </div>

  <script>
    let currentState = {initial_json};
    let sessionToken = sessionStorage.getItem("roshi_hosting_bearer") || "";
    let accountsData = {{ accounts: [], default_account: null, active_job: null, is_loopback_client: !!currentState.is_loopback_client }};
    let browserInfo = {{ browsers: [], preferred_browser: null, effective_browser: {{ id: "chrome", name: "Google Chrome", live_attach_ready: false, remote_debugging_url: "chrome://inspect/#remote-debugging" }} }};
    let selectedMode = "web";
    let selectedMethod = "google_account";
    let selectedBrowserId = "chrome";
    let accountPollTimer = null;
    let syncPollTimer = null;
    let liveBrowserWatchTimer = null;
    let browserSaveSeq = 0;
    let dismissedJobId = "";
    let dismissedSyncJobId = "";
    let lastConnectedAccountAlias = "";
    let vaultConversations = [];
    let activeConversation = null;
    let isSearchMode = false;
    let lastSyncJobState = null;
    let activeTab = "messages";

    function escHtml(val) {{
      return String(val ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
    }}

    function showLoader(on, msg) {{
      const el = document.getElementById("mokugyo-loader");
      if (msg) document.getElementById("loader-text").textContent = msg;
      el.classList.toggle("active", !!on);
    }}

    function toast(msg) {{
      const t = document.getElementById("toast");
      t.textContent = msg;
      t.style.display = "block";
      clearTimeout(window.__toastTimer);
      window.__toastTimer = setTimeout(() => {{ t.style.display = "none"; }}, 3600);
    }}

    function authHeaders() {{
      const h = {{"Content-Type": "application/json"}};
      if (sessionToken) h["Authorization"] = "Bearer " + sessionToken;
      return h;
    }}

    function render(data) {{
      currentState = data || currentState;
      const isIntranet = currentState.mode === "intranet";
      const pill = document.getElementById("exposure-pill");
      pill.classList.toggle("intranet", isIntranet);
      document.getElementById("exposure-label").textContent = isIntranet ? "INTRANET (LAN)" : "LOCAL ONLY";

      const svc = currentState.service_status || {{}};
      document.getElementById("m-accounts").textContent = String(svc.accounts_count ?? 0);
      document.getElementById("m-default-account").textContent = svc.default_account
        ? ("Default: " + svc.default_account)
        : "Safe metadata only · zero secrets";
      document.getElementById("m-privacy").textContent = svc.privacy_locked ? "LOCKED" : "UNLOCKED";
      document.getElementById("m-redaction").textContent = svc.redaction_enabled ? "OTP & PII Redaction Active" : "Redaction Off";
      document.getElementById("m-vault").textContent = String(svc.vault_messages_count ?? 0) + " msgs";
      document.getElementById("m-watch").textContent = String(svc.watch_rules_count ?? 0) + " watch rules · " + String(svc.vault_conversations_count ?? 0) + " threads";
      document.getElementById("m-auth").textContent = currentState.require_auth ? "REQUIRED" : "OPTIONAL";
      document.getElementById("m-token-preview").textContent = currentState.token_preview || "Not generated yet";

      document.getElementById("kv-mode").textContent = currentState.mode;
      document.getElementById("kv-bind").textContent = currentState.bind_host + ":" + currentState.port;
      document.getElementById("kv-token-preview").textContent = currentState.token_preview || "Not generated yet";
      document.getElementById("kv-config-path").textContent = currentState.config_path || "—";

      const lanEl = document.getElementById("kv-lan-urls");
      const lanUrls = currentState.lan_urls || [];
      if (isIntranet && lanUrls.length) {{
        lanEl.textContent = lanUrls.join(" , ");
      }} else if (isIntranet) {{
        lanEl.textContent = "Listening on LAN (no RFC1918 IPv4 detected)";
      }} else {{
        lanEl.textContent = "Disabled (Local Only)";
      }}

      const btn = document.getElementById("btn-toggle-mode");
      btn.textContent = isIntranet ? "Switch to Local Only" : "Enable Intranet Access";
      btn.classList.toggle("local-switch", isIntranet);

      const revealBtn = document.getElementById("btn-reveal");
      revealBtn.disabled = !currentState.is_loopback_client || !currentState.token_configured;

      const mcpPort = currentState.mcp_http_port || {DEFAULT_MCP_HTTP_PORT};
      const lanHint = lanUrls.length
        ? ("# LAN Streamable HTTP MCP: http://" + (currentState.lan_ips[0] || "<lan-ip>") + ":" + mcpPort + "/mcp")
        : ("# Streamable HTTP MCP port: " + mcpPort + " (path: /mcp)");
      document.getElementById("connect-snippet").textContent =
        "# 1. Enable Intranet (LAN) Access (auto-generates rsh_... Bearer token)\\n" +
        "{cli_prog} hosting enable-intranet\\n\\n" +
        "# 2. Run Streamable HTTP MCP endpoint for remote LAN clients (Hermes, OpenClaw, Claude, Codex)\\n" +
        "{cli_prog} hosting serve --mcp-http --mcp-port " + mcpPort + "\\n\\n" +
        "# Canonical Dashboard: {canonical}\\n" + lanHint;
    }}

    async function refreshStatus() {{
      showLoader(true, "Refreshing sanctuary status…");
      try {{
        const res = await fetch("/api/v1/hosting", {{ headers: authHeaders() }});
        if (res.status === 401) {{
          document.getElementById("lan-auth-banner").style.display = "block";
          toast("Bearer token required on LAN");
          return;
        }}
        document.getElementById("lan-auth-banner").style.display = "none";
        const data = await res.json();
        render(data);
      }} catch (err) {{
        toast("Refresh failed: " + err.message);
      }} finally {{
        showLoader(false);
      }}
    }}

    async function postHosting(payload, label) {{
      showLoader(true, label);
      try {{
        const res = await fetch("/api/v1/hosting", {{
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify(payload),
        }});
        const data = await res.json();
        if (res.status === 401) {{
          document.getElementById("lan-auth-banner").style.display = "block";
          toast("Unauthorized: enter Bearer token");
          return null;
        }}
        if (!res.ok) {{
          toast(data.error || ("Error " + res.status));
          return null;
        }}
        if (data.hosting) render(data.hosting);
        return data;
      }} catch (err) {{
        toast("Request failed: " + err.message);
        return null;
      }} finally {{
        showLoader(false);
      }}
    }}

    document.getElementById("btn-toggle-mode").addEventListener("click", async () => {{
      const next = currentState.mode === "intranet" ? "disable_intranet" : "enable_intranet";
      const res = await postHosting({{ action: next, require_auth: true }}, "Updating hosting exposure…");
      if (res) toast(next === "enable_intranet" ? "Intranet (LAN) Access enabled" : "Switched to Local Only");
    }});

    document.getElementById("btn-refresh").addEventListener("click", refreshStatus);

    document.getElementById("btn-reveal").addEventListener("click", async () => {{
      const res = await postHosting({{ action: "reveal_token" }}, "Revealing local token…");
      if (res && res.bearer_token) {{
        const box = document.getElementById("revealed-token-box");
        box.textContent = "Bearer Token: " + res.bearer_token;
        box.style.display = "block";
        toast("Token revealed locally (never transmitted in status)");
      }}
    }});

    document.getElementById("btn-rotate").addEventListener("click", async () => {{
      const res = await postHosting({{ action: "rotate_token" }}, "Rotating Bearer token…");
      if (res) {{
        document.getElementById("revealed-token-box").style.display = "none";
        toast("Bearer token rotated (" + (res.hosting?.token_preview || "updated") + ")");
      }}
    }});

    document.getElementById("btn-save-lan-token").addEventListener("click", () => {{
      const v = document.getElementById("lan-token-input").value.trim();
      if (!v) return;
      sessionToken = v;
      sessionStorage.setItem("roshi_hosting_bearer", v);
      refreshStatus();
      loadAccounts();
    }});

    const METHOD_INFO = {{
      "web:google_account": {{
        hintLive: '<strong>Live Browser / Google Account (Recommended):</strong> Attaches to your already-open <strong>__BROWSER__</strong> (click <strong>Allow</strong> if Chrome prompts) and connects to <code>messages.google.com/web</code>. If you are already paired there, it completes automatically with <strong>no QR scan needed</strong>; otherwise tap the matching emoji on your Android phone.',
        hintIso: '<strong>Google Account Emoji Pairing:</strong> Opens <code>messages.google.com/web</code> in <strong>__BROWSER__</strong>. Sign in with your Google Account and tap the matching emoji prompt on your Android phone.',
        btnLive: "Connect via Live __BROWSER__",
        btnIso: "Open __BROWSER__ & Pair via Emoji",
        defaultUseLive: true,
        placeholder: "e.g. personal, roshi, pixel-9",
      }},
      "web:qr": {{
        hintLive: '<strong>QR Code Device Pairing (New Phone):</strong> Opens a fresh <strong>__BROWSER__</strong> window directly at <code>messages.google.com/web/authentication</code> so the <strong>QR code always appears</strong> (because your already-signed-in Chrome skips the QR screen). On your phone open <strong>Google Messages → Device pairing → QR code scanner</strong>, scan the QR code, and check <strong>"Remember this computer"</strong>.',
        hintIso: '<strong>QR Code Device Pairing:</strong> Opens a dedicated <strong>__BROWSER__</strong> window directly at <code>messages.google.com/web/authentication</code>. On your phone open <strong>Google Messages → Device pairing → QR code scanner</strong>, scan the QR code, and check <strong>"Remember this computer"</strong>.',
        btnLive: "Open QR Code Window (__BROWSER__)",
        btnIso: "Open QR Code Window (__BROWSER__)",
        defaultUseLive: false,
        placeholder: "e.g. work-phone, second-sim",
      }},
      "fi:fi": {{
        hintLive: '<strong>Google Fi Sync (Live Browser):</strong> Opens <code>messages.google.com/web</code> in your already signed-in <strong>__BROWSER__</strong> to pair Google Fi Sync (syncs SMS/MMS even when your phone is offline).',
        hintIso: '<strong>Google Fi Sync:</strong> Opens <code>messages.google.com/web</code> in <strong>__BROWSER__</strong> to sign into Google Fi Sync (syncs SMS/MMS even when your phone is offline).',
        btnLive: "Connect Google Fi in Live __BROWSER__",
        btnIso: "Open __BROWSER__ for Google Fi Sync",
        defaultUseLive: true,
        placeholder: "e.g. fi-line, personal-fi",
      }},
      "local:local": {{
        hintLive: '<strong>Local Backup Archive:</strong> Registers instantly with zero browser window. Ideal for importing Android <em>SMS Backup &amp; Restore</em> XML files or Google Takeout archives into your local SHA-256 vault.',
        hintIso: '<strong>Local Backup Archive:</strong> Registers instantly with zero browser window. Ideal for importing Android <em>SMS Backup &amp; Restore</em> XML files or Google Takeout archives into your local SHA-256 vault.',
        btnLive: "Register Local Archive Instantly",
        btnIso: "Register Local Archive Instantly",
        defaultUseLive: false,
        placeholder: "e.g. archive, old-phone-backup",
      }},
    }};

    function switchTab(tabName) {{
      activeTab = tabName || "messages";
      document.querySelectorAll(".nav-tab").forEach((btn) => {{
        const on = btn.dataset.tab === activeTab;
        btn.classList.toggle("active", on);
        btn.setAttribute("aria-selected", on ? "true" : "false");
      }});
      ["messages", "accounts", "hosting"].forEach((t) => {{
        const p = document.getElementById("tab-" + t);
        if (p) p.classList.toggle("active", t === activeTab);
      }});
      if (activeTab === "messages") {{
        loadVaultConversations(true);
      }}
    }}

    document.querySelectorAll(".nav-tab").forEach((btn) => {{
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    }});

    function modeBadgeText(acct) {{
      if (acct.mode === "local" || acct.pairing_method === "local") return "Local Archive";
      if (acct.mode === "fi" || acct.pairing_method === "fi") return "Google Fi";
      if (acct.pairing_method === "qr") return "QR Code";
      return "Google Emoji";
    }}

    function getChromiumBrowsers() {{
      const list = (browserInfo && Array.isArray(browserInfo.browsers)) ? browserInfo.browsers : [];
      return list.filter((b) => b && b.supports_web_session);
    }}

    function getSelectedBrowserObj() {{
      const list = getChromiumBrowsers();
      const hit = list.find((b) => b.id === selectedBrowserId);
      if (hit) return hit;
      if (list.length) return list[0];
      return (browserInfo && browserInfo.effective_browser) || {{
        id: "chrome",
        name: "Google Chrome",
        live_attach_ready: false,
        remote_debugging_url: "chrome://inspect/#remote-debugging",
      }};
    }}

    function renderBrowserCards() {{
      const grid = document.getElementById("connect-browser-grid");
      const list = getChromiumBrowsers();
      if (!grid) return;
      if (!list.length) {{
        grid.innerHTML =
          '<label class="modal-browser-tile selected" data-browser-id="playwright-chromium">' +
          '  <input class="visually-hidden" type="radio" name="connect_browser" value="playwright-chromium" checked />' +
          '  <div class="modal-browser-top"><span>Playwright Chromium</span><span class="modal-browser-badge">&#10003; Active</span></div>' +
          '  <div class="modal-browser-sub">Dedicated browser profile</div>' +
          '</label>';
        selectedBrowserId = "playwright-chromium";
        updateModalBrowserUI();
        return;
      }}
      if (!list.some((b) => b.id === selectedBrowserId)) {{
        const effId = (browserInfo.preferred_browser || (browserInfo.effective_browser && browserInfo.effective_browser.id) || list[0].id);
        selectedBrowserId = list.some((b) => b.id === effId) ? effId : list[0].id;
      }}
      grid.innerHTML = list.map((b) => {{
        const isSel = b.id === selectedBrowserId;
        const subCls = b.live_attach_ready ? "modal-browser-sub ready" : "modal-browser-sub";
        const subTxt = b.live_attach_ready ? "Live Profile Ready" : "Remote debugging off";
        return (
          '<label class="modal-browser-tile' + (isSel ? " selected" : "") + '" data-browser-id="' + escHtml(b.id) + '">' +
          '  <input class="visually-hidden" type="radio" name="connect_browser" value="' + escHtml(b.id) + '"' + (isSel ? " checked" : "") + ' />' +
          '  <div class="modal-browser-top">' +
          '    <span>' + escHtml(b.name) + '</span>' +
          '    <span class="modal-browser-badge">&#10003; Active</span>' +
          '  </div>' +
          '  <div class="' + subCls + '">' + subTxt + '</div>' +
          '</label>'
        );
      }}).join("");

      grid.querySelectorAll("input[name='connect_browser']").forEach((inp) => {{
        inp.addEventListener("change", () => {{
          if (!inp.checked) return;
          selectedBrowserId = inp.value;
          grid.querySelectorAll(".modal-browser-tile").forEach((t) => {{
            t.classList.toggle("selected", t.dataset.browserId === selectedBrowserId);
          }});
          updateModalBrowserUI("saving");
          savePreferredBrowser(selectedBrowserId);
        }});
      }});
      updateModalBrowserUI();
    }}

    function updateModalBrowserUI(saveState) {{
      const isLocal = selectedMode === "local";
      const fieldset = document.getElementById("connect-browser-fieldset");
      const isoBtn = document.getElementById("btn-submit-isolated");
      if (fieldset) fieldset.style.display = isLocal ? "none" : "block";
      if (isoBtn) isoBtn.style.display = isLocal ? "none" : "inline-block";

      const chosen = getSelectedBrowserObj();
      const bName = chosen.name || "Google Chrome";
      const liveReady = !!chosen.live_attach_ready;
      const inspectUrl = chosen.remote_debugging_url || (chosen.id === "msedge" ? "edge://inspect/#remote-debugging" : "chrome://inspect/#remote-debugging");

      const saveBadge = saveState === "saved" ? " · ✓ Saved" : (saveState === "saving" ? " · Saving…" : "");
      const note = document.getElementById("connect-browser-note");
      if (note) {{
        note.innerHTML = liveReady
          ? ('<strong style="color:#6ee7b7;">Live ' + escHtml(bName) + ' profile detected</strong> — opens <code>messages.google.com/web</code> directly as a tab in your already-open window (click <strong>Allow</strong> if Chrome prompts)' + saveBadge + '.')
          : ('Remote debugging is not enabled in <strong>' + escHtml(bName) + '</strong> yet. Enable it below in 1 click to pair inside your already-open browser, or click <em>Launch Dedicated Isolated Profile</em>' + saveBadge + '.');
      }}

      const setupPanel = document.getElementById("modal-live-setup-panel");
      if (setupPanel) {{
        setupPanel.classList.toggle("visible", !isLocal && !liveReady);
      }}
      const urlEl = document.getElementById("live-setup-url");
      if (urlEl) urlEl.textContent = inspectUrl;
      const openBtn = document.getElementById("btn-modal-open-remote-debugging");
      if (openBtn) openBtn.textContent = "Open " + inspectUrl + " in " + bName;

      const info = METHOD_INFO[selectedMode + ":" + selectedMethod] || METHOD_INFO["web:google_account"];
      const isQrMode = selectedMode === "web" && selectedMethod === "qr";
      const hintTpl = liveReady ? info.hintLive : info.hintIso;
      const btnTpl = (isLocal || isQrMode || liveReady) ? info.btnLive : ("Enable & " + info.btnLive);
      document.getElementById("method-hint").innerHTML = hintTpl.split("__BROWSER__").join(escHtml(bName));
      const submitBtn = document.getElementById("btn-submit-account");
      if (submitBtn && !submitBtn.disabled) {{
        submitBtn.textContent = btnTpl.split("__BROWSER__").join(bName);
      }}
      if (isoBtn && !isLocal) {{
        isoBtn.textContent = isQrMode ? ("Use Live " + bName + " Instead") : "Launch Dedicated Isolated Profile";
      }}
      document.getElementById("acct-alias").placeholder = info.placeholder;

      // Auto-poll every 2s while modal is open and remote debugging is not yet enabled
      const modalOpen = document.getElementById("add-account-modal").classList.contains("open");
      if (modalOpen && !isLocal && !liveReady) {{
        if (!liveBrowserWatchTimer) {{
          liveBrowserWatchTimer = setInterval(() => loadBrowserOptions(true), 2000);
        }}
      }} else if (liveBrowserWatchTimer) {{
        clearInterval(liveBrowserWatchTimer);
        liveBrowserWatchTimer = null;
      }}
    }}

    async function loadBrowserOptions(silent) {{
      try {{
        const res = await fetch("/api/v1/auth/browsers", {{ headers: authHeaders() }});
        if (!res.ok) return;
        const data = await res.json();
        browserInfo = data || browserInfo;
        if (!silent) {{
          const pref = browserInfo.preferred_browser || (browserInfo.effective_browser && browserInfo.effective_browser.id);
          if (pref) selectedBrowserId = pref;
        }}
        renderBrowserCards();
      }} catch (_err) {{
        updateModalBrowserUI();
      }}
    }}

    async function savePreferredBrowser(browserId) {{
      const seq = ++browserSaveSeq;
      try {{
        const res = await fetch("/api/v1/auth/browser", {{
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({{ browser: browserId }}),
        }});
        if (!res.ok) return;
        const data = await res.json();
        if (seq !== browserSaveSeq) return;
        browserInfo = data || browserInfo;
        renderBrowserCards();
        updateModalBrowserUI("saved");
      }} catch (_err) {{
        // non-fatal
      }}
    }}

    function selectConnectMethod(mode, method) {{
      selectedMode = mode;
      selectedMethod = method;
      document.querySelectorAll("#method-grid .method-tile").forEach((el) => {{
        const match = el.dataset.mode === mode && el.dataset.method === method;
        el.classList.toggle("selected", match);
      }});
      updateModalBrowserUI();
    }}

    function showModalSuccessPanel(title, message, accountObj, jobObj) {{
      const bodyEl = document.getElementById("modal-pairing-body");
      const succEl = document.getElementById("modal-pairing-success");
      if (bodyEl) bodyEl.style.display = "none";
      if (succEl) succEl.classList.add("active");
      document.getElementById("pairing-success-title").textContent = title || "Device Pairing Complete!";
      document.getElementById("pairing-success-msg").textContent = message || "Your Google Messages account is connected and encrypted.";
      const acct = accountObj || {{}};
      lastConnectedAccountAlias = acct.alias || (jobObj && jobObj.alias) || "";
      const badges = [];
      if (lastConnectedAccountAlias) badges.push('<span class="badge gold">' + escHtml(lastConnectedAccountAlias) + '</span>');
      if (acct.email) badges.push('<span class="badge">' + escHtml(acct.email) + '</span>');
      if (acct.pairing_method) badges.push('<span class="badge">' + escHtml(modeBadgeText(acct)) + '</span>');
      if (acct.auth_source === "live_browser_cdp") badges.push('<span class="badge ok">Live Browser Profile</span>');
      else if (acct.mode !== "local") badges.push('<span class="badge ok">Isolated Profile</span>');
      if (acct.cookies_encrypted) badges.push('<span class="badge ok">OS DPAPI Encrypted</span>');
      if (jobObj && jobObj.conversation_count > 0) badges.push('<span class="badge ok">' + escHtml(String(jobObj.conversation_count)) + ' Conversations Detected</span>');
      document.getElementById("pairing-success-badges").innerHTML = badges.join("");
      const syncNowBtn = document.getElementById("btn-success-sync-now");
      if (syncNowBtn) syncNowBtn.style.display = (acct.mode === "local") ? "none" : "inline-block";
    }}

    function resetModalToForm() {{
      const bodyEl = document.getElementById("modal-pairing-body");
      const succEl = document.getElementById("modal-pairing-success");
      if (bodyEl) bodyEl.style.display = "block";
      if (succEl) succEl.classList.remove("active");
    }}

    function openAddAccountModal() {{
      if (!accountsData.is_loopback_client && !currentState.is_loopback_client) {{
        toast("Adding accounts is strictly restricted to local loopback connections.");
        return;
      }}
      resetModalToForm();
      document.getElementById("add-account-form").reset();
      document.getElementById("modal-mokugyo").classList.remove("active");
      const ms = document.getElementById("modal-status");
      ms.className = "modal-status";
      ms.textContent = "";
      const ls = document.getElementById("modal-live-setup-status");
      if (ls) ls.textContent = "";
      document.getElementById("btn-submit-account").disabled = false;
      document.getElementById("btn-submit-isolated").disabled = false;
      document.getElementById("add-account-modal").classList.add("open");
      selectConnectMethod("web", "google_account");
      loadBrowserOptions(false);
      document.getElementById("acct-alias").focus();
    }}

    function closeAddAccountModal() {{
      document.getElementById("add-account-modal").classList.remove("open");
      if (liveBrowserWatchTimer) {{
        clearInterval(liveBrowserWatchTimer);
        liveBrowserWatchTimer = null;
      }}
    }}

    function syncAccountPoll(activeJob) {{
      if (activeJob && activeJob.status === "running") {{
        if (!accountPollTimer) {{
          accountPollTimer = setInterval(() => loadAccounts(true), 1800);
        }}
      }} else if (accountPollTimer) {{
        clearInterval(accountPollTimer);
        accountPollTimer = null;
      }}
    }}

    function renderJobState(job) {{
      const banner = document.getElementById("account-job-banner");
      const mk = document.getElementById("account-job-mokugyo");
      const txt = document.getElementById("account-job-text");
      const dismissBtn = document.getElementById("btn-dismiss-job");
      const modalOpen = document.getElementById("add-account-modal").classList.contains("open");
      const modalMk = document.getElementById("modal-mokugyo");
      const modalMkTxt = document.getElementById("modal-mokugyo-text");
      const modalStatus = document.getElementById("modal-status");

      if (!job || (job.status !== "running" && job.job_id === dismissedJobId)) {{
        banner.className = "job-banner";
        return;
      }}

      if (job.status === "running") {{
        banner.className = "job-banner active";
        mk.style.display = "block";
        dismissBtn.style.display = "none";
        txt.textContent = job.message || ("Working on '" + job.alias + "'…");
        if (modalOpen && job.kind === "connect") {{
          modalMk.classList.add("active");
          modalMkTxt.textContent = job.message || ("Waiting for '" + job.alias + "' pairing…");
          document.getElementById("btn-submit-account").disabled = true;
          document.getElementById("btn-submit-isolated").disabled = true;
        }}
      }} else if (job.status === "needs_remote_debugging_toggle") {{
        banner.className = "job-banner active";
        mk.style.display = "none";
        dismissBtn.style.display = "inline-block";
        txt.textContent = job.message || "Enable remote debugging in your browser, then click Pair again.";
        if (modalOpen && job.kind === "connect") {{
          modalMk.classList.remove("active");
          modalStatus.className = "modal-status active";
          modalStatus.textContent = job.message || "Opened remote debugging settings in your browser. Check 'Allow remote debugging for this browser instance' and try again.";
          document.getElementById("btn-submit-account").disabled = false;
          document.getElementById("btn-submit-isolated").disabled = false;
          loadBrowserOptions(true);
        }}
      }} else if (job.status === "connected" || job.status === "verified") {{
        banner.className = "job-banner active ok";
        mk.style.display = "none";
        dismissBtn.style.display = "inline-block";
        txt.textContent = job.message || ("Device pairing complete! Account '" + job.alias + "' ready.");
        if (modalOpen && job.kind === "connect") {{
          modalMk.classList.remove("active");
          document.getElementById("btn-submit-account").disabled = false;
          document.getElementById("btn-submit-isolated").disabled = false;
          showModalSuccessPanel(
            "Device Pairing Complete!",
            job.message || ("Account '" + job.alias + "' is paired and encrypted!"),
            job.account,
            job
          );
        }}
      }} else if (job.status === "error") {{
        banner.className = "job-banner active err";
        mk.style.display = "none";
        dismissBtn.style.display = "inline-block";
        txt.textContent = "Error (" + job.alias + "): " + (job.error || job.message || "Pairing failed.");
        if (modalOpen && job.kind === "connect") {{
          modalMk.classList.remove("active");
          modalStatus.className = "modal-status active err";
          modalStatus.textContent = job.error || job.message || "Pairing failed.";
          document.getElementById("btn-submit-account").disabled = false;
          document.getElementById("btn-submit-isolated").disabled = false;
        }}
      }}
    }}

    function renderAccounts(payload) {{
      if (payload) accountsData = payload;
      const list = accountsData.accounts || [];
      const isLoopback = accountsData.is_loopback_client !== false && currentState.is_loopback_client !== false;
      const addBtn = document.getElementById("btn-add-account");
      addBtn.disabled = !isLoopback;
      addBtn.title = isLoopback ? "Connect a phone, Google Fi line, or local archive" : "Loopback-only action";

      document.getElementById("m-accounts").textContent = String(list.length);
      document.getElementById("tab-badge-accounts").textContent = String(list.length);
      document.getElementById("m-default-account").textContent = accountsData.default_account
        ? ("Default: " + accountsData.default_account)
        : "Safe metadata only · zero secrets";

      const acctSel = document.getElementById("vault-account-filter");
      if (acctSel) {{
        const prev = acctSel.value;
        acctSel.innerHTML = '<option value="">All Accounts</option>' + list.map((a) =>
          '<option value="' + escHtml(a.alias) + '">' + escHtml(a.alias + (a.email ? (" (" + a.email + ")") : "")) + '</option>'
        ).join("");
        if (list.some((a) => a.alias === prev)) acctSel.value = prev;
      }}
      const syncTopBtn = document.getElementById("btn-sync-messages");
      if (syncTopBtn) syncTopBtn.disabled = !isLoopback || !list.some((a) => a.mode !== "local");

      const container = document.getElementById("accounts-list");
      if (!list.length) {{
        container.innerHTML =
          '<div class="acct-empty">' +
          '<strong>No Google Messages accounts connected yet</strong>' +
          'Click <strong>+ Add Account</strong> to pair an Android phone via QR code or Google Emoji, connect Google Fi, or register a local SMS Backup archive.' +
          '</div>';
      }} else {{
        container.innerHTML = list.map((acct) => {{
          const aliasEsc = escHtml(acct.alias);
          const aliasAttr = encodeURIComponent(acct.alias);
          const details = [];
          if (acct.phone_label) details.push(escHtml(acct.phone_label));
          if (acct.email) details.push("<code>" + escHtml(acct.email) + "</code>");
          if (acct.mode === "local") {{
            details.push("Archive only");
          }} else if (acct.auth_source === "live_browser_cdp") {{
            details.push("Live " + escHtml(acct.browser || "browser") + " profile (encrypted cookies)");
          }} else {{
            details.push(acct.has_browser_profile ? "Isolated browser profile ready" : "Browser profile pending");
          }}
          if (acct.last_verified_at) details.push("Verified: " + escHtml(acct.last_verified_at));

          const labelsHtml = (acct.labels || []).length
            ? '<div class="label-row">' +
              acct.labels.map((lbl) => {{
                const lblAttr = encodeURIComponent(lbl);
                const rmBtn = isLoopback
                  ? '<button type="button" title="Remove label" data-acct-act="remove_label" data-acct="' + aliasAttr + '" data-label="' + lblAttr + '">×</button>'
                  : "";
                return '<span class="label-pill">' + escHtml(lbl) + rmBtn + '</span>';
              }}).join("") +
              '</div>'
            : "";

          const dis = isLoopback ? "" : " disabled";
          const syncBtn = acct.mode === "local"
            ? ""
            : '<button type="button" class="btn-sm primary" data-acct-act="sync" data-acct="' + aliasAttr + '"' + dis + '>↻ Sync Now</button>';
          const makeDefBtn = acct.is_default
            ? ""
            : '<button type="button" class="btn-sm" data-acct-act="set_default" data-acct="' + aliasAttr + '"' + dis + '>Make Default</button>';
          const verifyBtn = acct.mode === "local"
            ? ""
            : '<button type="button" class="btn-sm" data-acct-act="verify" data-acct="' + aliasAttr + '"' + dis + '>Verify Session</button>';

          const acctAv = renderAvatarHtml(acct.alias || acct.email || "?", acct.avatar_url || "", "");
          return (
            '<div class="acct-row' + (acct.is_default ? " is-default" : "") + '">' +
            '  <div class="acct-main">' +
            '    <div class="acct-head-flex">' +
                   acctAv +
            '      <div style="min-width:0;flex:1;">' +
            '        <div class="acct-title-line">' +
            '          <span class="acct-alias">' + aliasEsc + '</span>' +
            (acct.is_default ? '<span class="badge gold">DEFAULT</span>' : "") +
            '          <span class="badge">' + escHtml(modeBadgeText(acct)) + '</span>' +
            (acct.auth_source === "live_browser_cdp" && acct.mode !== "local"
              ? '<span class="badge ok">Live Browser</span>'
              : (acct.has_browser_profile && acct.mode !== "local" ? '<span class="badge ok">Profile Isolated</span>' : "")) +
            '        </div>' +
            '        <div class="acct-meta">' + details.join(" · ") + '</div>' +
                     labelsHtml +
            '      </div>' +
            '    </div>' +
            '  </div>' +
            '  <div class="acct-actions">' +
                 syncBtn +
                 makeDefBtn +
            '    <button type="button" class="btn-sm" data-acct-act="add_label" data-acct="' + aliasAttr + '"' + dis + '>+ Label</button>' +
                 verifyBtn +
            '    <button type="button" class="btn-sm btn-danger" data-acct-act="remove" data-acct="' + aliasAttr + '"' + dis + '>Remove</button>' +
            '  </div>' +
            '</div>'
          );
        }}).join("");
      }}

      renderJobState(accountsData.active_job);
      syncAccountPoll(accountsData.active_job);
    }}

    async function loadAccounts(silent) {{
      if (!silent) showLoader(true, "Loading connected Google Messages accounts…");
      try {{
        const res = await fetch("/api/v1/accounts", {{ headers: authHeaders() }});
        if (res.status === 401) {{
          document.getElementById("lan-auth-banner").style.display = "block";
          return;
        }}
        if (!res.ok) return;
        const data = await res.json();
        const prevRunning = accountsData.active_job && accountsData.active_job.status === "running";
        renderAccounts(data);
        if (prevRunning && data.active_job && data.active_job.status !== "running") {{
          if (data.active_job.status === "connected" || data.active_job.status === "verified") {{
            toast(data.active_job.message || "Account ready");
          }} else if (data.active_job.status === "error") {{
            toast("Account job failed: " + (data.active_job.error || "check banner"));
          }}
        }}
      }} catch (err) {{
        if (!silent) toast("Could not load accounts: " + err.message);
      }} finally {{
        if (!silent) showLoader(false);
      }}
    }}

    async function runAccountAction(action, account, label) {{
      showLoader(true, "Updating account '" + account + "'…");
      try {{
        const res = await fetch("/api/v1/accounts/action", {{
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({{ action: action, account: account, label: label || "" }}),
        }});
        const data = await res.json();
        if (!res.ok) {{
          toast(data.error || ("Error " + res.status));
          return;
        }}
        toast(
          action === "set_default" ? ("Default account set to " + account) :
          action === "add_label" ? ("Added label '" + label + "' to " + account) :
          action === "remove_label" ? ("Removed label '" + label + "'") :
          ("Removed account '" + account + "' (vault preserved)")
        );
        await loadAccounts(true);
      }} catch (err) {{
        toast("Account action failed: " + err.message);
      }} finally {{
        showLoader(false);
      }}
    }}

    async function verifyAccountSession(account) {{
      dismissedJobId = "";
      try {{
        const res = await fetch("/api/v1/accounts/refresh", {{
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({{ account: account }}),
        }});
        const data = await res.json();
        if (!res.ok) {{
          toast(data.error || ("Error " + res.status));
          return;
        }}
        if (data.status === "verified") {{
          toast(data.message || "Verified");
        }} else {{
          toast("Verifying session for '" + account + "' headlessly…");
        }}
        await loadAccounts(true);
      }} catch (err) {{
        toast("Verify failed: " + err.message);
      }}
    }}

    document.getElementById("btn-add-account").addEventListener("click", openAddAccountModal);
    document.getElementById("btn-refresh-accounts").addEventListener("click", () => loadAccounts(false));
    document.getElementById("btn-close-modal").addEventListener("click", closeAddAccountModal);
    document.getElementById("btn-cancel-modal").addEventListener("click", closeAddAccountModal);
    document.getElementById("add-account-modal").addEventListener("click", (ev) => {{
      if (ev.target.id === "add-account-modal") closeAddAccountModal();
    }});
    document.addEventListener("keydown", (ev) => {{
      if (ev.key === "Escape") closeAddAccountModal();
    }});
    document.getElementById("btn-dismiss-job").addEventListener("click", () => {{
      if (accountsData.active_job && accountsData.active_job.job_id) {{
        dismissedJobId = accountsData.active_job.job_id;
      }}
      document.getElementById("account-job-banner").className = "job-banner";
    }});

    document.querySelectorAll("#method-grid .method-tile").forEach((tile) => {{
      tile.addEventListener("click", () => {{
        selectConnectMethod(tile.dataset.mode, tile.dataset.method);
      }});
    }});

    async function submitAddAccount(useLiveBrowser) {{
      dismissedJobId = "";
      const alias = document.getElementById("acct-alias").value.trim();
      const phoneLabel = document.getElementById("acct-phone-label").value.trim();
      const email = document.getElementById("acct-email").value.trim();
      const label = document.getElementById("acct-label").value.trim();
      const makeDefault = document.getElementById("acct-make-default").checked;
      if (!alias) {{
        toast("Please enter an account alias.");
        return;
      }}

      const chosen = getSelectedBrowserObj();
      const submitBtn = document.getElementById("btn-submit-account");
      const isoBtn = document.getElementById("btn-submit-isolated");
      const modalMk = document.getElementById("modal-mokugyo");
      const modalMkTxt = document.getElementById("modal-mokugyo-text");
      const modalStatus = document.getElementById("modal-status");
      modalStatus.className = "modal-status";
      submitBtn.disabled = true;
      isoBtn.disabled = true;
      modalMk.classList.add("active");
      modalMkTxt.textContent = selectedMode === "local"
        ? "Registering local backup archive account…"
        : (useLiveBrowser
          ? ("Attaching to your live " + (chosen.name || "browser") + " window (click Allow if prompted)…")
          : ("Launching dedicated " + (chosen.name || "browser") + " profile for Google Messages pairing…"));

      try {{
        const res = await fetch("/api/v1/accounts/connect", {{
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({{
            alias: alias,
            mode: selectedMode,
            pairing_method: selectedMethod,
            phone_label: phoneLabel,
            email: email,
            label: label,
            make_default: makeDefault,
            browser: chosen.id,
            use_live_browser: !!useLiveBrowser,
          }}),
        }});
        const data = await res.json();
        if (!res.ok) {{
          modalMk.classList.remove("active");
          modalStatus.className = "modal-status active err";
          modalStatus.textContent = data.error || ("Connection error " + res.status);
          submitBtn.disabled = false;
          isoBtn.disabled = false;
          return;
        }}
        if (data.status === "connected") {{
          modalMk.classList.remove("active");
          submitBtn.disabled = false;
          isoBtn.disabled = false;
          toast("Registered local archive '" + (data.alias || alias) + "'");
          await loadAccounts(true);
          showModalSuccessPanel(
            "Local Archive Registered!",
            "Local backup archive account '" + (data.alias || alias) + "' is ready for SMS Backup & Restore XML or Takeout imports.",
            data.account,
            null
          );
        }} else if (data.status === "needs_remote_debugging_toggle") {{
          modalMk.classList.remove("active");
          modalStatus.className = "modal-status active";
          modalStatus.textContent = data.message || "Enable remote debugging in the opened browser tab, then try again.";
          submitBtn.disabled = false;
          isoBtn.disabled = false;
          loadBrowserOptions(true);
        }} else {{
          modalMkTxt.textContent = (data.job && data.job.message) || "Waiting for Google Messages pairing in your browser…";
          toast("Pairing started for '" + (data.alias || alias) + "'");
          await loadAccounts(true);
        }}
      }} catch (err) {{
        modalMk.classList.remove("active");
        modalStatus.className = "modal-status active err";
        modalStatus.textContent = "Request failed: " + err.message;
        submitBtn.disabled = false;
        isoBtn.disabled = false;
      }}
    }}

    document.getElementById("add-account-form").addEventListener("submit", (ev) => {{
      ev.preventDefault();
      const info = METHOD_INFO[selectedMode + ":" + selectedMethod] || METHOD_INFO["web:google_account"];
      submitAddAccount(info.defaultUseLive !== false);
    }});

    document.getElementById("btn-submit-isolated").addEventListener("click", () => {{
      const isQrMode = selectedMode === "web" && selectedMethod === "qr";
      submitAddAccount(isQrMode ? true : false);
    }});

    document.getElementById("btn-success-done").addEventListener("click", () => {{
      closeAddAccountModal();
    }});

    document.getElementById("btn-success-sync-now").addEventListener("click", () => {{
      const targetAlias = lastConnectedAccountAlias || accountsData.default_account || "";
      closeAddAccountModal();
      switchTab("messages");
      startVaultSync(targetAlias);
    }});

    document.getElementById("btn-modal-open-remote-debugging").addEventListener("click", async () => {{
      const chosen = getSelectedBrowserObj();
      const statusEl = document.getElementById("modal-live-setup-status");
      if (statusEl) statusEl.textContent = "Opening remote debugging settings in " + (chosen.name || "your browser") + "…";
      try {{
        const res = await fetch("/api/v1/auth/open-remote-debugging", {{
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({{ browser: chosen.id }}),
        }});
        const data = await res.json();
        if (res.ok && !data.error) {{
          if (statusEl) statusEl.textContent = "Opened " + data.inspect_url + " in " + data.browser_name + ". Check 'Allow remote debugging for this browser instance' — checking automatically…";
          loadBrowserOptions(true);
        }} else if (statusEl) {{
          statusEl.textContent = data.error || "Could not open browser settings.";
        }}
      }} catch (err) {{
        if (statusEl) statusEl.textContent = "Request failed: " + err.message;
      }}
    }});

    document.getElementById("btn-modal-copy-remote-url").addEventListener("click", async () => {{
      const chosen = getSelectedBrowserObj();
      const url = chosen.remote_debugging_url || (chosen.id === "msedge" ? "edge://inspect/#remote-debugging" : "chrome://inspect/#remote-debugging");
      try {{
        await navigator.clipboard.writeText(url);
        toast("Copied " + url);
      }} catch (_err) {{
        toast("URL: " + url);
      }}
    }});

    document.getElementById("btn-modal-check-live").addEventListener("click", async () => {{
      const statusEl = document.getElementById("modal-live-setup-status");
      if (statusEl) statusEl.textContent = "Checking for active live browser profile…";
      await loadBrowserOptions(true);
      const chosen = getSelectedBrowserObj();
      if (statusEl) {{
        statusEl.textContent = chosen.live_attach_ready
          ? ("Live " + chosen.name + " profile detected!")
          : ("Not detected yet in " + chosen.name + " — make sure 'Allow remote debugging for this browser instance' is checked.");
      }}
    }});

    document.getElementById("accounts-list").addEventListener("click", (ev) => {{
      const btn = ev.target.closest("button[data-acct-act]");
      if (!btn || btn.disabled) return;
      const act = btn.dataset.acctAct;
      const acct = decodeURIComponent(btn.dataset.acct || "");
      if (!acct) return;
      if (act === "sync") {{
        switchTab("messages");
        startVaultSync(acct);
      }} else if (act === "set_default") {{
        runAccountAction("set_default", acct);
      }} else if (act === "add_label") {{
        const lbl = window.prompt("Enter label to add to '" + acct + "' (e.g. personal, work, sim-2):", "");
        if (lbl && lbl.trim()) runAccountAction("add_label", acct, lbl.trim());
      }} else if (act === "remove_label") {{
        const lbl = decodeURIComponent(btn.dataset.label || "");
        if (lbl) runAccountAction("remove_label", acct, lbl);
      }} else if (act === "verify") {{
        verifyAccountSession(acct);
      }} else if (act === "remove") {{
        if (window.confirm("Remove account '" + acct + "' from the account list? Your local vaulted messages and media will NOT be deleted.")) {{
          runAccountAction("remove", acct);
        }}
      }}
    }});

    /* ---- Messages Vault, Live Sync & FTS5 Search Workbench ---- */

    function initialsFor(label) {{
      const clean = String(label || "?").replace(/[^A-Za-z0-9 ]+/g, " ").trim();
      if (!clean) return "?";
      const parts = clean.split(/\\s+/).filter(Boolean);
      if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
      return clean.slice(0, 2).toUpperCase();
    }}

    function renderAvatarHtml(label, avatarUrl, extraClass) {{
      const cls = "avatar-circle" + (extraClass ? (" " + extraClass) : "");
      const init = escHtml(initialsFor(label));
      if (avatarUrl) {{
        return '<span class="' + cls + '" title="' + escHtml(label || "") + '"><img src="' + escHtml(avatarUrl) + '" alt="" loading="lazy" data-init="' + init + '" onerror="this.parentNode.textContent=this.dataset.init" /></span>';
      }}
      return '<span class="' + cls + '" title="' + escHtml(label || "") + '">' + init + '</span>';
    }}

    function formatShortTime(isoStr) {{
      if (!isoStr) return "";
      try {{
        const d = new Date(isoStr);
        if (isNaN(d.getTime())) return String(isoStr).slice(0, 16);
        const now = new Date();
        if (d.toDateString() === now.toDateString()) {{
          return d.toLocaleTimeString([], {{ hour: "numeric", minute: "2-digit" }});
        }}
        return d.toLocaleDateString([], {{ month: "short", day: "numeric" }}) + " " + d.toLocaleTimeString([], {{ hour: "numeric", minute: "2-digit" }});
      }} catch (_e) {{
        return String(isoStr).slice(0, 16);
      }}
    }}

    function highlightText(text, query) {{
      const safe = escHtml(text || "");
      const q = (query || "").trim();
      if (!q) return safe;
      const qEsc = q.replace(/[.*+?^${{}}()|[\\]\\\\]/g, "\\\\$&");
      try {{
        return safe.replace(new RegExp("(" + qEsc + ")", "gi"), "<mark>$1</mark>");
      }} catch (_e) {{
        return safe;
      }}
    }}

    function renderSyncJobBanner(job) {{
      const banner = document.getElementById("sync-job-banner");
      const mk = document.getElementById("sync-job-mokugyo");
      const txt = document.getElementById("sync-job-text");
      const disBtn = document.getElementById("btn-dismiss-sync-job");
      const syncBtn = document.getElementById("btn-sync-messages");

      if (!job || (job.status !== "running" && job.job_id === dismissedSyncJobId)) {{
        banner.className = "job-banner";
        if (syncBtn && accountsData.is_loopback_client !== false) {{
          syncBtn.disabled = !(accountsData.accounts || []).some((a) => a.mode !== "local");
        }}
        return;
      }}
      if (job.status === "running") {{
        banner.className = "job-banner active";
        mk.style.display = "block";
        disBtn.style.display = "none";
        if (syncBtn) syncBtn.disabled = true;
        const pct = job.total > 0 ? (" (" + job.current + "/" + job.total + ")") : "";
        txt.textContent = (job.message || "Syncing messages…") + pct;
        if (!syncPollTimer) {{
          syncPollTimer = setInterval(pollSyncStatus, 1600);
        }}
      }} else {{
        if (syncPollTimer) {{
          clearInterval(syncPollTimer);
          syncPollTimer = null;
        }}
        if (syncBtn && accountsData.is_loopback_client !== false) {{
          syncBtn.disabled = !(accountsData.accounts || []).some((a) => a.mode !== "local");
        }}
        mk.style.display = "none";
        disBtn.style.display = "inline-block";
        if (job.status === "completed") {{
          banner.className = "job-banner active ok";
          txt.textContent = job.message || "Sync complete!";
        }} else {{
          banner.className = "job-banner active err";
          txt.textContent = "Sync error: " + (job.error || job.message || "Could not sync messages.");
        }}
      }}
    }}

    async function pollSyncStatus() {{
      try {{
        const res = await fetch("/api/v1/vault/sync/status", {{ headers: authHeaders() }});
        if (!res.ok) return;
        const data = await res.json();
        const prevRunning = lastSyncJobState && lastSyncJobState.status === "running";
        lastSyncJobState = data.sync_job || null;
        renderSyncJobBanner(lastSyncJobState);
        if (data.vault_stats) {{
          const mCount = Number(data.vault_stats.messages || 0);
          const cCount = Number(data.vault_stats.conversations || 0);
          document.getElementById("m-vault").textContent = mCount + " msgs";
          document.getElementById("tab-badge-messages").textContent = String(mCount);
          const watchEl = document.getElementById("m-watch");
          if (watchEl && currentState.service_status) {{
            watchEl.textContent = String(currentState.service_status.watch_rules_count ?? 0) + " watch rules · " + cCount + " threads";
          }}
        }}
        if (prevRunning && lastSyncJobState && lastSyncJobState.status !== "running") {{
          if (lastSyncJobState.status === "completed") {{
            toast(lastSyncJobState.message || "Sync complete!");
          }} else {{
            toast("Sync failed: " + (lastSyncJobState.error || "check banner"));
          }}
          await loadVaultConversations(true);
          if (activeConversation) {{
            await loadConversationThread(activeConversation, true);
          }}
          await loadAccounts(true);
        }}
      }} catch (_err) {{
        // ignore transient poll error
      }}
    }}

    async function startVaultSync(accountAlias) {{
      dismissedSyncJobId = "";
      const acctVal = accountAlias !== undefined ? accountAlias : (document.getElementById("vault-account-filter").value || "");
      try {{
        const res = await fetch("/api/v1/vault/sync", {{
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({{
            account: acctVal || null,
            all_accounts: !acctVal && (accountsData.accounts || []).filter((a) => a.mode !== "local").length > 1,
            max_conversations: 30,
            max_messages_per_conversation: 60,
            download_media: true,
          }}),
        }});
        const data = await res.json();
        if (!res.ok) {{
          toast(data.error || ("Sync error " + res.status));
          if (data.sync_job) {{
            lastSyncJobState = data.sync_job;
            renderSyncJobBanner(lastSyncJobState);
          }}
          return;
        }}
        lastSyncJobState = data.sync_job || null;
        renderSyncJobBanner(lastSyncJobState);
        toast("Live sync started — click 'Allow' in Chrome if prompted");
      }} catch (err) {{
        toast("Sync request failed: " + err.message);
      }}
    }}

    function renderConversationList() {{
      const listEl = document.getElementById("conv-list");
      const countEl = document.getElementById("conv-count-label");
      countEl.textContent = vaultConversations.length + (vaultConversations.length === 1 ? " thread" : " threads");

      if (!vaultConversations.length) {{
        const hasLive = (accountsData.accounts || []).some((a) => a.mode !== "local");
        listEl.innerHTML = hasLive
          ? '<div class="wb-empty"><strong>No synced conversations yet</strong>Click <strong>↻ Sync Messages Now</strong> above to pull your SMS, MMS &amp; RCS threads into your local vault.<div class="btn-row" style="justify-content:center;"><button type="button" class="primary btn-sm" id="btn-empty-sync">↻ Sync Messages Now</button></div></div>'
          : '<div class="wb-empty"><strong>Connect an account to view messages</strong>Pair your phone via Live Google Chrome or QR Code, or import an Android SMS Backup XML archive.<div class="btn-row" style="justify-content:center;"><button type="button" class="primary btn-sm" id="btn-empty-connect">+ Connect Account</button></div></div>';
        const emptySync = document.getElementById("btn-empty-sync");
        if (emptySync) emptySync.addEventListener("click", () => startVaultSync());
        const emptyConn = document.getElementById("btn-empty-connect");
        if (emptyConn) emptyConn.addEventListener("click", () => {{ switchTab("accounts"); openAddAccountModal(); }});
        return;
      }}

      listEl.innerHTML = vaultConversations.map((c) => {{
        const isActive = activeConversation && activeConversation.conversation_id === c.conversation_id && activeConversation.account === c.account;
        const name = escHtml(c.display_name || c.conversation_id);
        const snippet = escHtml(c.snippet || "(no preview)");
        const t = escHtml(formatShortTime(c.last_message_at));
        const metaParts = [String(c.message_count || 0) + " msgs"];
        if (c.is_group) metaParts.push("Group");
        if (c.account) metaParts.push(escHtml(c.account));
        const avHtml = renderAvatarHtml(c.display_name || c.conversation_id, c.avatar_url || "", "");
        return (
          '<button type="button" class="conv-item' + (isActive ? " active" : "") + '" data-conv-id="' + encodeURIComponent(c.conversation_id) + '" data-conv-acct="' + encodeURIComponent(c.account || "") + '">' +
          '  <div class="conv-row-flex">' +
               avHtml +
          '    <div class="conv-row-body">' +
          '      <div class="conv-top">' +
          '        <span class="conv-name">' + (c.unread ? '<span class="unread-dot"></span> ' : "") + name + '</span>' +
          '        <span class="conv-time">' + t + '</span>' +
          '      </div>' +
          '      <div class="conv-snippet">' + snippet + '</div>' +
          '      <div class="conv-meta">' + metaParts.join(" · ") + '</div>' +
          '    </div>' +
          '  </div>' +
          '</button>'
        );
      }}).join("");
    }}

    async function loadVaultConversations(silent) {{
      const acct = document.getElementById("vault-account-filter").value || "";
      const filterQ = (document.getElementById("conv-filter-input").value || "").trim();
      const unread = document.getElementById("conv-unread-only").checked;
      const params = new URLSearchParams();
      if (acct) params.set("account", acct);
      if (filterQ) params.set("search", filterQ);
      if (unread) params.set("unread_only", "1");
      params.set("limit", "150");
      try {{
        const res = await fetch("/api/v1/vault/conversations?" + params.toString(), {{ headers: authHeaders() }});
        if (res.status === 401) {{
          document.getElementById("lan-auth-banner").style.display = "block";
          return;
        }}
        if (!res.ok) return;
        const data = await res.json();
        vaultConversations = data.conversations || [];
        if (data.vault_stats) {{
          const mCount = Number(data.vault_stats.messages || 0);
          document.getElementById("m-vault").textContent = mCount + " msgs";
          document.getElementById("tab-badge-messages").textContent = String(mCount);
        }}
        if (data.sync_job) {{
          lastSyncJobState = data.sync_job;
          renderSyncJobBanner(lastSyncJobState);
        }}
        renderConversationList();
        if (!isSearchMode && !activeConversation && vaultConversations.length) {{
          loadConversationThread(vaultConversations[0], true);
        }}
      }} catch (err) {{
        if (!silent) toast("Could not load conversations: " + err.message);
      }}
    }}

    async function loadConversationThread(convObj, silent) {{
      if (!convObj || !convObj.conversation_id) return;
      isSearchMode = false;
      activeConversation = convObj;
      renderConversationList();
      document.getElementById("btn-back-to-thread").style.display = "none";
      document.getElementById("btn-refresh-thread").style.display = "inline-block";
      document.getElementById("thread-title").textContent = convObj.display_name || convObj.conversation_id;
      document.getElementById("thread-subtitle").textContent = "Loading messages…";

      const params = new URLSearchParams();
      params.set("conversation", convObj.conversation_id);
      if (convObj.account) params.set("account", convObj.account);
      const proto = document.getElementById("vault-protocol-filter").value || "";
      if (proto) params.set("protocol", proto);
      if (document.getElementById("vault-media-only").checked) params.set("has_media", "1");
      params.set("ascending", "1");
      params.set("limit", "200");

      try {{
        const res = await fetch("/api/v1/vault/messages?" + params.toString(), {{ headers: authHeaders() }});
        const data = await res.json();
        if (!res.ok) {{
          document.getElementById("thread-body").innerHTML = '<div class="wb-empty"><strong>Could not load thread</strong>' + escHtml(data.error || ("Error " + res.status)) + '</div>';
          return;
        }}
        const conv = data.conversation || convObj;
        const msgs = data.messages || [];
        const phones = (conv.phone_numbers || []).join(", ");
        const subParts = [msgs.length + " message" + (msgs.length === 1 ? "" : "s")];
        if (phones) subParts.push(phones);
        if (conv.account) subParts.push("account: " + conv.account);
        document.getElementById("thread-title").textContent = conv.display_name || conv.conversation_id;
        document.getElementById("thread-subtitle").textContent = subParts.join(" · ");
        const threadAvEl = document.getElementById("thread-avatar");
        if (threadAvEl) {{
          threadAvEl.innerHTML = renderAvatarHtml(conv.display_name || conv.conversation_id, conv.avatar_url || "", "");
        }}
        const selfAvUrl = data.self_avatar_url || "";
        const convAvUrl = conv.avatar_url || "";

        const bodyEl = document.getElementById("thread-body");
        if (!msgs.length) {{
          bodyEl.innerHTML = '<div class="wb-empty"><strong>No messages match the current filters</strong>Try clearing protocol/media filters or click <strong>↻ Sync Messages Now</strong>.</div>';
          return;
        }}
        bodyEl.innerHTML = msgs.map((m) => {{
          const dir = m.is_outgoing ? "out" : "in";
          const sender = escHtml(m.sender_name || (m.is_outgoing ? "Me" : (conv.display_name || "Contact")));
          const ts = escHtml(formatShortTime(m.timestamp_iso || m.timestamp));
          const protoTag = escHtml(m.protocol || "SMS");
          const rxHtml = (m.reactions || []).length
            ? '<span>' + m.reactions.map((r) => escHtml(r.emoji || "")).join(" ") + '</span>'
            : "";
          const attsHtml = (m.attachments || []).length
            ? '<div>' + m.attachments.map((a) => '<span class="msg-att-pill">📎 ' + escHtml(a.file_name || a.name || a.content_type || "attachment") + '</span>').join(" ") + '</div>'
            : "";
          const flags = [];
          if ((m.edit_history || []).length) flags.push("Edited");
          if (m.deleted_remotely_at) flags.push("Preserved after remote delete");
          const msgAvUrl = m.is_outgoing ? selfAvUrl : (m.sender_avatar_url || convAvUrl);
          const msgAvHtml = renderAvatarHtml(m.is_outgoing ? (conv.account || "Me") : (m.sender_name || conv.display_name || "?"), msgAvUrl, "sm");
          return (
            '<div class="msg-line-flex ' + dir + '">' +
               msgAvHtml +
            '  <div class="msg-bubble-row ' + dir + '">' +
            '    <div class="msg-bubble">' + escHtml(m.text || (attsHtml ? "" : "(media message)")) + attsHtml + '</div>' +
            '    <div class="msg-bubble-meta">' +
            '      <span>' + sender + '</span>' +
            '      <span>· ' + ts + '</span>' +
            '      <span class="badge muted" style="font-size:0.65rem;padding:1px 6px;">' + protoTag + '</span>' +
                   rxHtml +
                   (flags.length ? '<span class="badge gold" style="font-size:0.65rem;padding:1px 6px;">' + escHtml(flags.join(" · ")) + '</span>' : "") +
            '    </div>' +
            '  </div>' +
            '</div>'
          );
        }}).join("");
        bodyEl.scrollTop = bodyEl.scrollHeight;
      }} catch (err) {{
        if (!silent) toast("Failed to load thread: " + err.message);
      }}
    }}

    async function runVaultSearch() {{
      const q = (document.getElementById("vault-search-input").value || "").trim();
      const acct = document.getElementById("vault-account-filter").value || "";
      const proto = document.getElementById("vault-protocol-filter").value || "";
      const mediaOnly = document.getElementById("vault-media-only").checked;
      const clearBtn = document.getElementById("btn-vault-clear");
      clearBtn.style.display = (q || proto || mediaOnly) ? "inline-block" : "none";

      if (!q && !proto && !mediaOnly) {{
        isSearchMode = false;
        if (activeConversation) loadConversationThread(activeConversation, true);
        return;
      }}

      isSearchMode = true;
      document.getElementById("btn-back-to-thread").style.display = activeConversation ? "inline-block" : "none";
      document.getElementById("btn-refresh-thread").style.display = "none";
      document.getElementById("thread-title").textContent = q ? ('Search Results for "' + q + '"') : "Filtered Vault Messages";
      document.getElementById("thread-subtitle").textContent = "Searching local SQLite FTS5 vault…";

      const params = new URLSearchParams();
      if (q) params.set("q", q);
      if (acct) params.set("account", acct);
      if (proto) params.set("protocol", proto);
      if (mediaOnly) params.set("has_media", "1");
      params.set("limit", "80");

      try {{
        const res = await fetch("/api/v1/vault/search?" + params.toString(), {{ headers: authHeaders() }});
        const data = await res.json();
        if (!res.ok) {{
          document.getElementById("thread-body").innerHTML = '<div class="wb-empty"><strong>Search error</strong>' + escHtml(data.error || ("Error " + res.status)) + '</div>';
          return;
        }}
        const hits = data.results || [];
        document.getElementById("thread-subtitle").textContent = hits.length + " matching message" + (hits.length === 1 ? "" : "s") + " (click any match to open thread)";
        const bodyEl = document.getElementById("thread-body");
        if (!hits.length) {{
          bodyEl.innerHTML = '<div class="wb-empty"><strong>No matching messages found</strong>Try broader keywords or click <strong>↻ Sync Messages Now</strong> to pull more threads into your local vault.</div>';
          return;
        }}
        bodyEl.innerHTML = hits.map((m) => {{
          const convName = escHtml(m.conversation_name || m.conversation_id);
          const sender = escHtml(m.sender_name || (m.is_outgoing ? "Me" : "Contact"));
          const ts = escHtml(formatShortTime(m.timestamp_iso || m.timestamp));
          const bodyHtml = highlightText(m.text || "(attachment)", q);
          return (
            '<button type="button" class="search-hit" data-hit-conv="' + encodeURIComponent(m.conversation_id) + '" data-hit-acct="' + encodeURIComponent(m.account || "") + '" data-hit-name="' + encodeURIComponent(m.conversation_name || m.conversation_id) + '">' +
            '  <div class="search-hit-head">' +
            '    <span>' + convName + ' · ' + sender + '</span>' +
            '    <span>' + ts + ' · ' + escHtml(m.protocol || "SMS") + '</span>' +
            '  </div>' +
            '  <div class="search-hit-body">' + bodyHtml + '</div>' +
            '</button>'
          );
        }}).join("");
      }} catch (err) {{
        toast("Search failed: " + err.message);
      }}
    }}

    document.getElementById("btn-sync-messages").addEventListener("click", () => startVaultSync());
    document.getElementById("btn-reload-vault").addEventListener("click", () => {{
      loadVaultConversations(false);
      if (activeConversation && !isSearchMode) loadConversationThread(activeConversation, false);
    }});
    document.getElementById("btn-dismiss-sync-job").addEventListener("click", () => {{
      if (lastSyncJobState && lastSyncJobState.job_id) dismissedSyncJobId = lastSyncJobState.job_id;
      document.getElementById("sync-job-banner").className = "job-banner";
    }});
    document.getElementById("vault-search-form").addEventListener("submit", (ev) => {{
      ev.preventDefault();
      runVaultSearch();
    }});
    document.getElementById("btn-vault-clear").addEventListener("click", () => {{
      document.getElementById("vault-search-input").value = "";
      document.getElementById("vault-protocol-filter").value = "";
      document.getElementById("vault-media-only").checked = false;
      document.getElementById("btn-vault-clear").style.display = "none";
      isSearchMode = false;
      if (activeConversation) loadConversationThread(activeConversation, true);
    }});
    document.getElementById("vault-account-filter").addEventListener("change", () => {{
      activeConversation = null;
      loadVaultConversations(true);
      if (isSearchMode) runVaultSearch();
    }});
    document.getElementById("vault-protocol-filter").addEventListener("change", () => {{
      if (isSearchMode || document.getElementById("vault-search-input").value.trim()) runVaultSearch();
      else if (activeConversation) loadConversationThread(activeConversation, true);
    }});
    document.getElementById("vault-media-only").addEventListener("change", () => {{
      if (isSearchMode || document.getElementById("vault-search-input").value.trim()) runVaultSearch();
      else if (activeConversation) loadConversationThread(activeConversation, true);
    }});
    let convFilterTimer = null;
    document.getElementById("conv-filter-input").addEventListener("input", () => {{
      clearTimeout(convFilterTimer);
      convFilterTimer = setTimeout(() => loadVaultConversations(true), 220);
    }});
    document.getElementById("conv-unread-only").addEventListener("change", () => loadVaultConversations(true));
    document.getElementById("conv-list").addEventListener("click", (ev) => {{
      const btn = ev.target.closest("button.conv-item");
      if (!btn) return;
      const cid = decodeURIComponent(btn.dataset.convId || "");
      const acct = decodeURIComponent(btn.dataset.convAcct || "");
      const found = vaultConversations.find((c) => c.conversation_id === cid && (!acct || c.account === acct));
      if (found) loadConversationThread(found, false);
    }});
    document.getElementById("thread-body").addEventListener("click", (ev) => {{
      const hit = ev.target.closest("button.search-hit");
      if (!hit) return;
      const cid = decodeURIComponent(hit.dataset.hitConv || "");
      const acct = decodeURIComponent(hit.dataset.hitAcct || "");
      const cname = decodeURIComponent(hit.dataset.hitName || cid);
      loadConversationThread({{ conversation_id: cid, account: acct, display_name: cname }}, false);
    }});
    document.getElementById("btn-back-to-thread").addEventListener("click", () => {{
      if (activeConversation) loadConversationThread(activeConversation, false);
    }});
    document.getElementById("btn-refresh-thread").addEventListener("click", () => {{
      if (activeConversation) loadConversationThread(activeConversation, false);
    }});

    (function syncDashboardDocumentLocale() {{
      try {{
        const raw = (Array.isArray(navigator.languages) && navigator.languages[0]) || navigator.language || "en";
        const base = (typeof Intl !== "undefined" && Intl.Locale) ? new Intl.Locale(raw).language : String(raw).split("-")[0];
        const clean = (base || "en").toLowerCase();
        document.documentElement.lang = clean;
        document.documentElement.dir = (clean === "ar" || clean === "he") ? "rtl" : "ltr";
      }} catch (_) {{}}
    }})();

    render(currentState);
    loadAccounts(true).then(() => {{
      loadVaultConversations(true);
    }});
  </script>
  {app_install_widget}
</body>
</html>
"""


class HostingManager:
    """Manages local/intranet hosting configuration, Sanctuary HTTP dashboard, and Server Manager sync."""

    def __init__(
        self,
        *,
        state_dir: Path | str | None = None,
        vault_dir: Path | str | None = None,
        status_provider: Callable[[], dict[str, Any]] | None = None,
    ) -> None:
        self._explicit_state_dir = Path(state_dir).expanduser() if state_dir is not None else None
        self._explicit_vault_dir = Path(vault_dir).expanduser() if vault_dir is not None else None
        self._status_provider = status_provider or (lambda: _default_service_metadata(self.state_dir))
        self._lock = threading.RLock()
        self._connect_jobs_lock = threading.Lock()
        self._connect_jobs: dict[str, dict[str, Any]] = {}
        self._last_job_id: str | None = None
        self._sync_jobs_lock = threading.Lock()
        self._sync_jobs: dict[str, dict[str, Any]] = {}
        self._last_sync_job_id: str | None = None
        self._cdp_bridge = PersistentCDPBridge(state_dir=self.state_dir)
        self._server: _SanctuaryHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._bound_host: str | None = None
        self._bound_port: int | None = None
        self._last_sm_result: dict[str, Any] | None = None

    @property
    def state_dir(self) -> Path:
        return resolve_state_dir(self._explicit_state_dir)

    @property
    def config_path(self) -> Path:
        return self.state_dir / "hosting.json"

    @property
    def pid_path(self) -> Path:
        return self.state_dir / "hosting.pid"

    def load_config(self) -> HostingConfig:
        with self._lock:
            path = self.config_path
            if path.is_file():
                try:
                    raw = json.loads(path.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        return HostingConfig.from_dict(raw)
                except (OSError, json.JSONDecodeError):
                    pass
            return HostingConfig()

    def save_config(self, cfg: HostingConfig) -> HostingConfig:
        with self._lock:
            cfg.updated_at = _now_iso()
            _atomic_write_json(self.config_path, cfg.to_storage_dict())
            return cfg

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._server is not None and self._thread is not None and self._thread.is_alive()

    @property
    def bound_port(self) -> int | None:
        with self._lock:
            return self._bound_port

    def _sync_server_manager(self, cfg: HostingConfig, *, async_call: bool = True) -> dict[str, Any]:
        port = self._bound_port if self.is_running and self._bound_port else cfg.port
        kwargs = {
            "server_id": SERVICE_ID,
            "name": SERVICE_NAME,
            "blurb": SERVICE_BLURB,
            "local_hostname": LOCAL_HOSTNAME,
            "port": port,
            "bind_host": cfg.bind_host,
            "expected_exposure": cfg.mode,
            "category": "mcp",
            "avatar_preset": "mcp-bridge",
            "health_url": HEALTH_URL,
        }
        try:
            if async_call:
                register_async(**kwargs)
                return {"scheduled": True, "expected_exposure": cfg.mode, "local_hostname": LOCAL_HOSTNAME}
            res = register_with_server_manager(**kwargs)
            self._last_sm_result = res
            return res
        except Exception:
            return {"registered": False, "opted_out_ok": True}

    def status(self, *, is_loopback_client: bool = True) -> dict[str, Any]:
        """Return safe hosting status metadata (NEVER includes raw bearer_token)."""
        cfg = self.load_config()
        running = self.is_running
        active_port = self._bound_port if (running and self._bound_port is not None) else cfg.port
        active_host = self._bound_host if (running and self._bound_host) else cfg.bind_host
        lan_ips = detect_lan_ipv4_addresses()
        lan_urls = [f"http://{ip}:{active_port}/" for ip in lan_ips] if cfg.mode == "intranet" else []
        lan_mcp_urls = [f"http://{ip}:{cfg.mcp_http_port}/mcp" for ip in lan_ips] if cfg.mode == "intranet" else []
        try:
            svc_meta = dict(self._status_provider() or {})
        except Exception:
            svc_meta = {}

        return {
            "service": SERVICE_ID,
            "name": SERVICE_NAME,
            "version": __version__,
            "mode": cfg.mode,
            "expected_exposure": cfg.mode,
            "running": running,
            "bind_host": active_host,
            "port": active_port,
            "mcp_http_port": cfg.mcp_http_port,
            "mcp_http_path": "/mcp",
            "local_hostname": LOCAL_HOSTNAME,
            "canonical_url": CANONICAL_URL,
            "dashboard_url": CANONICAL_URL,
            "health_url": HEALTH_URL,
            "lan_ips": lan_ips,
            "lan_urls": lan_urls,
            "lan_mcp_http_urls": lan_mcp_urls,
            "require_auth": cfg.require_auth,
            "token_configured": bool(cfg.bearer_token),
            "token_preview": mask_token(cfg.bearer_token),
            "config_path": str(self.config_path),
            "updated_at": cfg.updated_at or None,
            "is_loopback_client": bool(is_loopback_client),
            "service_status": svc_meta,
            "server_manager_url": f"{SERVER_MANAGER_URL.rstrip('/')}/",
            "server_manager": self._last_sm_result or {"local_hostname": LOCAL_HOSTNAME},
        }

    def enable_intranet(
        self,
        *,
        require_auth: bool = True,
        port: int | None = None,
        rebind: bool = True,
        sync_server_manager: bool = True,
    ) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            cfg.mode = "intranet"
            cfg.require_auth = bool(require_auth)
            if port is not None:
                cfg.port = int(port)
            if not cfg.bearer_token:
                cfg.bearer_token = generate_bearer_token()
            self.save_config(cfg)
            was_running = self.is_running
            cur_port = self._bound_port

        if was_running and rebind:
            self.stop()
            self.start(port=port if port is not None else cur_port, sync_server_manager=sync_server_manager)
        elif sync_server_manager:
            self._sync_server_manager(cfg, async_call=True)

        return self.status()

    def disable_intranet(
        self,
        *,
        rebind: bool = True,
        sync_server_manager: bool = True,
    ) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            cfg.mode = "local_only"
            self.save_config(cfg)
            was_running = self.is_running
            cur_port = self._bound_port

        if was_running and rebind:
            self.stop()
            self.start(port=cur_port, sync_server_manager=sync_server_manager)
        elif sync_server_manager:
            self._sync_server_manager(cfg, async_call=True)

        return self.status()

    def rotate_token(self, *, sync_server_manager: bool = False) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            cfg.bearer_token = generate_bearer_token()
            self.save_config(cfg)
        if sync_server_manager:
            self._sync_server_manager(cfg, async_call=True)
        return self.status()

    def _reveal_token_loopback(self) -> dict[str, Any]:
        cfg = self.load_config()
        if not cfg.bearer_token:
            cfg.bearer_token = generate_bearer_token()
            self.save_config(cfg)
        return {
            "status": "ok",
            "bearer_token": cfg.bearer_token,
            "token_preview": mask_token(cfg.bearer_token),
        }

    def _account_store(self) -> AccountStore:
        return AccountStore(state_dir=self.state_dir)

    def _policy(self) -> Any:
        from .policy import PrivacyPolicy

        return PrivacyPolicy(path=self.state_dir / "privacy_policy.json")

    def _vault(self) -> Any:
        from .vault import MessagesVault

        return MessagesVault(vault_dir=self._explicit_vault_dir, policy=self._policy())

    def _client(self) -> Any:
        from .client import GoogleMessagesClient

        pol = self._policy()
        from .vault import MessagesVault

        vlt = MessagesVault(vault_dir=self._explicit_vault_dir, policy=pol)
        return GoogleMessagesClient(
            store=self._account_store(),
            policy=pol,
            vault=vlt,
            cdp_bridge=self._cdp_bridge,
            allow_daemon_proxy=False,
        )

    def execute_bridge_op(self, payload: Mapping[str, Any]) -> tuple[int, dict[str, Any]]:
        """Execute a live-browser client operation on the daemon's persistent keep-alive CDP session."""
        op = str(payload.get("op") or "").strip().lower()
        cli_obj = self._client()
        try:
            if op == "list_conversations":
                res = cli_obj.list_conversations_live(
                    account=payload.get("account"),
                    search=payload.get("search"),
                    limit=int(payload.get("limit") or 80),
                )
            elif op == "sync_conversation":
                res = cli_obj.sync_conversation(
                    str(payload.get("conversation") or ""),
                    account=payload.get("account"),
                    max_messages=int(payload.get("max_messages") or 200),
                    download_media=bool(payload.get("download_media", True)),
                    detect_remote_deletions=bool(payload.get("detect_remote_deletions", True)),
                )
            elif op == "sync_all":
                res = cli_obj.sync_all_conversations(
                    account=payload.get("account"),
                    all_accounts=bool(payload.get("all_accounts", False)),
                    max_conversations=int(payload.get("max_conversations") or 30),
                    max_messages_per_conversation=int(payload.get("max_messages_per_conversation") or 100),
                    download_media=bool(payload.get("download_media", True)),
                )
            elif op == "delta_probe":
                res = cli_obj.delta_probe_conversations(
                    account=payload.get("account"),
                    hot_conversations=tuple(payload.get("hot_conversations") or ()),
                    force_all=bool(payload.get("force_all", False)),
                    max_conversations=int(payload.get("max_conversations") or 40),
                    max_messages_per_conversation=int(payload.get("max_messages_per_conversation") or 50),
                    sync_changed_only=bool(payload.get("sync_changed_only", True)),
                    download_media=bool(payload.get("download_media", False)),
                )
            elif op == "send_message":
                res = cli_obj.send_message(
                    str(payload.get("recipient_or_conversation") or ""),
                    str(payload.get("text") or ""),
                    account=payload.get("account"),
                    attachments=list(payload.get("attachments") or []) or None,
                    dry_run=bool(payload.get("dry_run", True)),
                )
            elif op == "add_reaction":
                res = cli_obj.add_reaction(
                    str(payload.get("conversation") or ""),
                    str(payload.get("message_id") or ""),
                    str(payload.get("emoji") or ""),
                    account=payload.get("account"),
                    dry_run=bool(payload.get("dry_run", True)),
                )
            elif op == "manage_conversation":
                res = cli_obj.manage_conversation(
                    str(payload.get("conversation") or ""),
                    str(payload.get("action") or ""),
                    account=payload.get("account"),
                    dry_run=bool(payload.get("dry_run", True)),
                )
            else:
                return int(HTTPStatus.BAD_REQUEST), {"error": f"Unsupported bridge op {op!r}.", "error_type": "ValueError"}
            return int(HTTPStatus.OK), {"status": "ok", "op": op, "result": res, "bridge": self._cdp_bridge.status()}
        except PermissionError as exc:
            return int(HTTPStatus.FORBIDDEN), {"error": str(exc), "error_type": "PermissionError"}
        except LookupError as exc:
            return int(HTTPStatus.NOT_FOUND), {"error": str(exc), "error_type": "LookupError"}
        except ValueError as exc:
            return int(HTTPStatus.BAD_REQUEST), {"error": str(exc), "error_type": "ValueError"}
        except TimeoutError as exc:
            return int(HTTPStatus.REQUEST_TIMEOUT), {"error": str(exc), "error_type": "TimeoutError"}
        except Exception as exc:
            return int(HTTPStatus.INTERNAL_SERVER_ERROR), {"error": _sanitize_error_text(exc), "error_type": type(exc).__name__}

    def _get_sync_job(self) -> dict[str, Any] | None:
        with self._sync_jobs_lock:
            for job in self._sync_jobs.values():
                if job.get("status") == "running":
                    return _safe_sync_job_snapshot(job)
            if self._last_sync_job_id and self._last_sync_job_id in self._sync_jobs:
                return _safe_sync_job_snapshot(self._sync_jobs[self._last_sync_job_id])
            return None

    def _get_running_sync_job(self) -> dict[str, Any] | None:
        with self._sync_jobs_lock:
            for job in self._sync_jobs.values():
                if job.get("status") == "running":
                    return _safe_sync_job_snapshot(job)
            return None

    @staticmethod
    def _avatar_api_url(account: str, entity_type: str, entity_id: str, sha: str = "") -> str:
        qs = urllib.parse.urlencode(
            {
                "account": account,
                "entity_type": entity_type,
                "entity_id": entity_id,
                **({"v": sha[:10]} if sha else {}),
            }
        )
        return f"/api/v1/vault/avatar?{qs}"

    def list_vault_conversations(self, qs: Mapping[str, list[str]]) -> tuple[int, dict[str, Any]]:
        account = (qs.get("account", [""])[0] or "").strip() or None
        search = (qs.get("search", [""])[0] or "").strip() or None
        unread_only = (qs.get("unread_only", ["0"])[0] or "0").lower() in ("1", "true", "yes")
        groups_only = (qs.get("groups_only", ["0"])[0] or "0").lower() in ("1", "true", "yes")
        include_archived = (qs.get("include_archived", ["0"])[0] or "0").lower() in ("1", "true", "yes")
        try:
            limit = max(1, min(300, int(qs.get("limit", ["100"])[0] or "100")))
        except ValueError:
            limit = 100
        vlt = self._vault()
        convs = vlt.list_conversations(
            account=account,
            search=search,
            unread_only=unread_only,
            groups_only=groups_only,
            include_archived=include_archived,
            limit=limit,
        )
        for c in convs:
            if c.get("has_avatar"):
                c["avatar_url"] = self._avatar_api_url(
                    str(c.get("account") or ""),
                    "conversation",
                    str(c.get("conversation_id") or ""),
                    str(c.get("avatar_sha256") or ""),
                )
            else:
                c["avatar_url"] = ""
        return (
            int(HTTPStatus.OK),
            {
                "status": "ok",
                "count": len(convs),
                "conversations": convs,
                "vault_stats": vlt.stats(),
                "sync_job": self._get_sync_job(),
            },
        )

    def get_vault_messages(self, qs: Mapping[str, list[str]]) -> tuple[int, dict[str, Any]]:
        conversation = (qs.get("conversation", [""])[0] or "").strip()
        if not conversation:
            return int(HTTPStatus.BAD_REQUEST), {"error": "Provide query parameter 'conversation'."}
        account = (qs.get("account", [""])[0] or "").strip() or None
        protocol = (qs.get("protocol", [""])[0] or "").strip() or None
        search = (qs.get("search", [""])[0] or "").strip() or None
        has_media = (qs.get("has_media", ["0"])[0] or "0").lower() in ("1", "true", "yes")
        ascending = (qs.get("ascending", ["1"])[0] or "1").lower() in ("1", "true", "yes")
        try:
            limit = max(1, min(500, int(qs.get("limit", ["150"])[0] or "150")))
        except ValueError:
            limit = 150
        vlt = self._vault()
        try:
            res = vlt.get_messages(
                conversation,
                account=account,
                protocol=protocol,
                has_media=has_media,
                search=search,
                ascending=ascending,
                limit=limit,
            )
            conv_obj = res.get("conversation") or {}
            acct_alias = str(conv_obj.get("account") or account or "")
            cid = str(conv_obj.get("conversation_id") or conversation)
            self_av = vlt.get_avatar(acct_alias, "self", acct_alias) if acct_alias else None
            conv_av = vlt.get_avatar(acct_alias, "conversation", cid) if acct_alias else None
            self_av_url = (
                self._avatar_api_url(acct_alias, "self", acct_alias, str(self_av.get("sha256") or ""))
                if (self_av and self_av.get("has_file"))
                else ""
            )
            conv_av_url = (
                self._avatar_api_url(acct_alias, "conversation", cid, str(conv_av.get("sha256") or ""))
                if (conv_av and conv_av.get("has_file"))
                else ""
            )
            conv_obj["avatar_url"] = conv_av_url
            contact_avs = {
                av["avatar_key"]: av
                for av in vlt.list_avatars(account=acct_alias)
                if av.get("entity_type") == "contact" and av.get("has_file")
            }
            for m in res.get("messages") or []:
                if not m.get("is_outgoing"):
                    sname = str(m.get("sender_name") or "").strip()
                    ckey = vlt.make_avatar_key(acct_alias, "contact", sname)
                    cav = contact_avs.get(ckey)
                    if cav:
                        m["sender_avatar_url"] = self._avatar_api_url(
                            acct_alias, "contact", sname, str(cav.get("sha256") or "")
                        )
                    else:
                        m["sender_avatar_url"] = conv_av_url
            return int(HTTPStatus.OK), {"status": "ok", "self_avatar_url": self_av_url, **res}
        except PermissionError as exc:
            return int(HTTPStatus.FORBIDDEN), {"error": str(exc)}
        except LookupError as exc:
            return int(HTTPStatus.NOT_FOUND), {"error": str(exc)}

    def get_vault_avatar_bytes(self, qs: Mapping[str, list[str]]) -> tuple[int, bytes, str]:
        account = (qs.get("account", [""])[0] or "").strip()
        entity_type = (qs.get("entity_type", ["conversation"])[0] or "conversation").strip().lower()
        entity_id = (qs.get("entity_id", [""])[0] or "").strip()
        if not account or not entity_id or entity_type not in ("self", "conversation", "contact"):
            return int(HTTPStatus.NOT_FOUND), b"", "application/octet-stream"
        pol = self._policy()
        if pol.is_account_ignored(account):
            return int(HTTPStatus.NOT_FOUND), b"", "application/octet-stream"
        if entity_type == "conversation" and pol.is_conversation_ignored({"conversation_id": entity_id}):
            return int(HTTPStatus.NOT_FOUND), b"", "application/octet-stream"
        if entity_type == "contact" and pol.is_contact_ignored([entity_id]):
            return int(HTTPStatus.NOT_FOUND), b"", "application/octet-stream"
        vlt = self._vault()
        av = vlt.get_avatar(account, entity_type, entity_id)
        if not av or not av.get("has_file"):
            return int(HTTPStatus.NOT_FOUND), b"", "application/octet-stream"
        p = Path(str(av["local_path"])).resolve()
        if vlt.avatars_root.resolve() not in p.parents or not p.is_file():
            return int(HTTPStatus.NOT_FOUND), b"", "application/octet-stream"
        return int(HTTPStatus.OK), p.read_bytes(), str(av.get("content_type") or "image/jpeg")

    def search_vault_messages(self, qs: Mapping[str, list[str]]) -> tuple[int, dict[str, Any]]:
        q = (qs.get("q", [""])[0] or qs.get("query", [""])[0] or "").strip()
        account = (qs.get("account", [""])[0] or "").strip() or None
        conversation = (qs.get("conversation", [""])[0] or "").strip() or None
        sender = (qs.get("sender", [""])[0] or "").strip() or None
        protocol = (qs.get("protocol", [""])[0] or "").strip() or None
        since = (qs.get("since", [""])[0] or "").strip() or None
        until = (qs.get("until", [""])[0] or "").strip() or None
        regex = (qs.get("regex", [""])[0] or "").strip() or None
        has_media = (qs.get("has_media", ["0"])[0] or "0").lower() in ("1", "true", "yes")
        try:
            limit = max(1, min(200, int(qs.get("limit", ["60"])[0] or "60")))
        except ValueError:
            limit = 60
        vlt = self._vault()
        try:
            hits = vlt.search_messages(
                q,
                account=account,
                conversation=conversation,
                sender=sender,
                protocol=protocol,
                since=since,
                until=until,
                has_media=has_media,
                regex=regex,
                limit=limit,
            )
            return (
                int(HTTPStatus.OK),
                {
                    "status": "ok",
                    "query": q,
                    "count": len(hits),
                    "results": hits,
                },
            )
        except PermissionError as exc:
            return int(HTTPStatus.FORBIDDEN), {"error": str(exc)}
        except re.error as exc:
            return int(HTTPStatus.BAD_REQUEST), {"error": f"Invalid regex: {exc}"}

    def start_vault_sync(self, payload: Mapping[str, Any]) -> tuple[int, dict[str, Any]]:
        """Start a background live sync into the local SHA-256 SQLite FTS5 vault."""
        running = self._get_running_sync_job()
        if running is not None:
            return (
                int(HTTPStatus.CONFLICT),
                {
                    "error": f"A sync job ({running['job_id']}) is already running.",
                    "sync_job": running,
                },
            )

        store = self._account_store()
        raw_account = str(payload.get("account") or "").strip() or None
        all_accounts = bool(payload.get("all_accounts", False))
        try:
            max_conversations = max(1, min(100, int(payload.get("max_conversations") or 25)))
        except (TypeError, ValueError):
            max_conversations = 25
        try:
            max_messages = max(1, min(250, int(payload.get("max_messages_per_conversation") or 60)))
        except (TypeError, ValueError):
            max_messages = 60
        download_media = bool(payload.get("download_media", True))

        target_label = "all accounts"
        if not all_accounts:
            try:
                prof = store.get_account(raw_account)
            except LookupError as exc:
                return int(HTTPStatus.NOT_FOUND), {"error": str(exc)}
            if prof.mode == "local":
                return (
                    int(HTTPStatus.BAD_REQUEST),
                    {
                        "error": (
                            f"Account '{prof.alias}' is a local archive-only account. "
                            "Import an SMS Backup & Restore XML / Takeout file, or pair a live Google Messages account."
                        )
                    },
                )
            raw_account = prof.alias
            target_label = prof.alias

        job_id = f"sync_{secrets.token_hex(6)}"
        job_rec: dict[str, Any] = {
            "job_id": job_id,
            "account": raw_account or "",
            "all_accounts": all_accounts,
            "status": "running",
            "stage": "connecting",
            "current": 0,
            "total": 0,
            "conversation": "",
            "synced_conversations": 0,
            "messages_fetched": 0,
            "messages_added": 0,
            "message": f"Starting live sync for {target_label} (click 'Allow' in Chrome if prompted)…",
            "error": "",
            "started_at": _now_iso(),
            "finished_at": "",
        }
        with self._sync_jobs_lock:
            self._sync_jobs[job_id] = job_rec
            self._last_sync_job_id = job_id
            while len(self._sync_jobs) > 12:
                oldest = next(iter(self._sync_jobs))
                if self._sync_jobs[oldest].get("status") == "running":
                    break
                self._sync_jobs.pop(oldest, None)
            initial_snap = _safe_sync_job_snapshot(job_rec)

        def _on_progress(info: dict[str, Any]) -> None:
            with self._sync_jobs_lock:
                job = self._sync_jobs.get(job_id)
                if job is None:
                    return
                if info.get("stage"):
                    job["stage"] = str(info["stage"])
                if info.get("current") is not None:
                    job["current"] = int(info["current"])
                if info.get("total") is not None:
                    job["total"] = int(info["total"])
                if info.get("conversation"):
                    job["conversation"] = str(info["conversation"])
                if info.get("messages_added") is not None:
                    job["messages_added"] = int(info["messages_added"])
                if info.get("message"):
                    job["message"] = str(info["message"])

        def _worker() -> None:
            try:
                cli_obj = self._client()
                res = cli_obj.sync_all_conversations(
                    account=raw_account,
                    all_accounts=all_accounts,
                    max_conversations=max_conversations,
                    max_messages_per_conversation=max_messages,
                    download_media=download_media,
                    progress_cb=_on_progress,
                )
                s_convs = int(res.get("synced_conversations") or 0)
                m_fetched = int(res.get("messages_fetched") or 0)
                m_added = int(res.get("messages_added") or 0)
                with self._sync_jobs_lock:
                    job = self._sync_jobs.get(job_id)
                    if job is not None:
                        job["status"] = "completed"
                        job["stage"] = "completed"
                        job["synced_conversations"] = s_convs
                        job["messages_fetched"] = m_fetched
                        job["messages_added"] = m_added
                        job["message"] = (
                            f"Sync complete! Synced {s_convs} conversation(s) "
                            f"({m_fetched} messages checked, {m_added} new saved to vault)."
                        )
                        job["error"] = ""
                        job["finished_at"] = _now_iso()
            except Exception as exc:
                err_txt = _sanitize_error_text(exc)
                with self._sync_jobs_lock:
                    job = self._sync_jobs.get(job_id)
                    if job is not None:
                        job["status"] = "error"
                        job["stage"] = "error"
                        job["error"] = err_txt
                        job["message"] = err_txt
                        job["finished_at"] = _now_iso()

        threading.Thread(
            target=_worker,
            daemon=True,
            name=f"roshi-gmessages-sync-{raw_account or 'all'}",
        ).start()

        return (
            int(HTTPStatus.OK),
            {
                "status": "started",
                "job_id": job_id,
                "sync_job": initial_snap,
            },
        )

    def _get_active_job(self) -> dict[str, Any] | None:
        with self._connect_jobs_lock:
            for job in self._connect_jobs.values():
                if job.get("status") == "running":
                    return _safe_job_snapshot(job)
            if self._last_job_id and self._last_job_id in self._connect_jobs:
                return _safe_job_snapshot(self._connect_jobs[self._last_job_id])
            return None

    def _get_running_job(self) -> dict[str, Any] | None:
        with self._connect_jobs_lock:
            for job in self._connect_jobs.values():
                if job.get("status") == "running":
                    return _safe_job_snapshot(job)
            return None

    def _trim_jobs_locked(self, max_jobs: int = 20) -> None:
        while len(self._connect_jobs) > max_jobs:
            oldest_key = next(iter(self._connect_jobs))
            if self._connect_jobs[oldest_key].get("status") == "running":
                break
            self._connect_jobs.pop(oldest_key, None)

    def list_accounts_payload(self, *, is_loopback_client: bool = True) -> dict[str, Any]:
        """Return strictly safe account metadata, default alias, self avatar URLs, and active connect/verify job."""
        store = self._account_store()
        try:
            vlt = self._vault()
            self_avs = {
                av["account"].lower(): av
                for av in vlt.list_avatars()
                if av.get("entity_type") == "self" and av.get("has_file")
            }
        except Exception:
            self_avs = {}
        accounts: list[dict[str, Any]] = []
        for prof in store.list_accounts():
            safe = _sanitize_account_dict(prof.safe_dict())
            if safe is not None:
                av = self_avs.get(prof.alias.lower())
                safe["has_avatar"] = bool(av)
                safe["avatar_url"] = (
                    self._avatar_api_url(prof.alias, "self", prof.alias, str(av.get("sha256") or ""))
                    if av
                    else ""
                )
                accounts.append(safe)
        return {
            "status": "ok",
            "accounts": accounts,
            "default_account": store.get_default_alias(),
            "active_job": self._get_active_job(),
            "is_loopback_client": bool(is_loopback_client),
        }

    def connect_account(self, payload: Mapping[str, Any]) -> tuple[int, dict[str, Any]]:
        """Register a local archive immediately or start a background browser pairing job."""
        mode = str(payload.get("mode") or "web").strip().lower()
        if mode not in VALID_CONNECT_MODES:
            return (
                int(HTTPStatus.BAD_REQUEST),
                {"error": "Unsupported mode. Use 'web', 'fi', or 'local'."},
            )

        raw_method = str(payload.get("pairing_method") or "").strip().lower()
        if not raw_method:
            pairing_method = "local" if mode == "local" else ("fi" if mode == "fi" else "qr")
        else:
            pairing_method = raw_method
        if pairing_method not in VALID_PAIRING_METHODS:
            return (
                int(HTTPStatus.BAD_REQUEST),
                {"error": "Unsupported pairing_method. Use 'qr', 'google_account', 'fi', or 'local'."},
            )
        if mode == "local":
            pairing_method = "local"
        elif mode == "fi":
            pairing_method = "fi"

        raw_alias = str(payload.get("alias") or "").strip()
        default_alias = "archive" if mode == "local" else ("fi" if mode == "fi" else "personal")
        slug = slugify_account(raw_alias or default_alias)
        phone_label = str(payload.get("phone_label") or "").strip()
        email = str(payload.get("email") or "").strip()
        labels = _parse_labels_input(payload.get("label"), payload.get("labels"))
        make_default = bool(payload.get("make_default", False))
        browser_arg = str(payload.get("browser") or "").strip() or None
        raw_use_live = payload.get("use_live_browser", True)
        use_live_browser: bool | None = None if raw_use_live is None else bool(raw_use_live)

        store = self._account_store()

        if mode == "local":
            res = register_local_account(
                store,
                alias=slug,
                phone_label=phone_label,
                email=email,
                labels=labels,
                make_default=make_default,
            )
            safe_acct = _sanitize_account_dict(res.get("account") if isinstance(res, Mapping) else None)
            accounts_payload = self.list_accounts_payload(is_loopback_client=True)
            return (
                int(HTTPStatus.OK),
                {
                    "status": "connected",
                    "mode": "local",
                    "pairing_method": "local",
                    "alias": (safe_acct or {}).get("alias") or slug,
                    "account": safe_acct,
                    "accounts": accounts_payload["accounts"],
                    "default_account": accounts_payload["default_account"],
                },
            )

        running = self._get_running_job()
        if running is not None:
            return (
                int(HTTPStatus.CONFLICT),
                {
                    "error": (
                        f"Another account job ({running['job_id']} for '{running['alias']}') is already running. "
                        "Finish or wait for it before starting a new browser pairing session."
                    ),
                    "active_job": running,
                },
            )

        try:
            chosen_browser = resolve_browser_choice(
                browser_arg,
                state_dir=self.state_dir,
                require_chromium=True,
            )
        except ValueError as exc:
            return int(HTTPStatus.BAD_REQUEST), {"error": str(exc)}
        chosen_bid = str(chosen_browser.get("id") or "chrome")
        chosen_bname = str(chosen_browser.get("name") or "Google Chrome")

        job_id = f"connect_{secrets.token_hex(6)}"
        live_prefix = (
            f"Attaching to your live {chosen_bname} window for '{slug}' (click 'Allow' if prompted)."
            if use_live_browser is not False
            else f"Opening dedicated {chosen_bname} profile for '{slug}'."
        )
        if pairing_method == "qr":
            start_msg = (
                f"{live_prefix} On your phone open Google Messages → "
                "Device pairing → QR code scanner, scan the code, and check 'Remember this computer'."
            )
        elif pairing_method == "google_account":
            start_msg = (
                f"{live_prefix} Confirm your Google Account and tap "
                "the matching emoji prompt on your Android phone."
            )
        else:
            start_msg = (
                f"{live_prefix} Sign in on messages.google.com/web to complete Google Fi Sync pairing."
            )

        job_record: dict[str, Any] = {
            "job_id": job_id,
            "kind": "connect",
            "alias": slug,
            "mode": mode,
            "pairing_method": pairing_method,
            "phone_label": phone_label,
            "browser": chosen_bid,
            "browser_name": chosen_bname,
            "auth_source": "",
            "stage": "connecting_browser",
            "already_paired_in_browser": False,
            "conversation_count": 0,
            "inspect_url": "",
            "instructions": [],
            "status": "running",
            "message": start_msg,
            "error": "",
            "started_at": _now_iso(),
            "finished_at": "",
            "account": None,
        }
        with self._connect_jobs_lock:
            self._connect_jobs[job_id] = job_record
            self._last_job_id = job_id
            self._trim_jobs_locked()
            initial_snap = _safe_job_snapshot(job_record)

        def _on_connect_progress(stage: str, msg: str) -> None:
            with self._connect_jobs_lock:
                job = self._connect_jobs.get(job_id)
                if job is not None and job.get("status") == "running":
                    job["stage"] = str(stage)
                    if msg:
                        job["message"] = str(msg)

        def _worker() -> None:
            try:
                res = browser_login_google_messages(
                    store,
                    alias=slug,
                    mode=mode,
                    pairing_method=pairing_method,
                    phone_label=phone_label,
                    labels=labels,
                    headless=False,
                    make_default=make_default,
                    browser=chosen_bid,
                    use_live_browser=use_live_browser,
                    progress_cb=_on_connect_progress,
                )
                if isinstance(res, Mapping) and res.get("status") == "needs_remote_debugging_toggle":
                    with self._connect_jobs_lock:
                        job = self._connect_jobs.get(job_id)
                        if job is not None:
                            job["status"] = "needs_remote_debugging_toggle"
                            job["stage"] = "needs_remote_debugging_toggle"
                            job["browser"] = str(res.get("browser") or chosen_bid)
                            job["browser_name"] = str(res.get("browser_name") or chosen_bname)
                            job["inspect_url"] = str(res.get("inspect_url") or "")
                            job["instructions"] = list(res.get("instructions") or [])
                            job["message"] = str(res.get("message") or "")
                            job["error"] = ""
                            job["finished_at"] = _now_iso()
                    return
                safe_acct = _sanitize_account_dict(res.get("account") if isinstance(res, Mapping) else None)
                if email and safe_acct and not safe_acct.get("email"):
                    try:
                        prof = store.get_account(safe_acct["alias"])
                        prof.email = email
                        prof = store.upsert_account(prof, make_default=prof.is_default)
                        safe_acct = _sanitize_account_dict(prof.safe_dict())
                    except Exception:
                        pass
                final_alias = (safe_acct or {}).get("alias") or slug
                auth_src = str(res.get("auth_source") or "") if isinstance(res, Mapping) else ""
                final_method = str((safe_acct or {}).get("pairing_method") or pairing_method)
                done_msg = (
                    str(res.get("message") or "").strip()
                    if isinstance(res, Mapping)
                    else ""
                ) or f"Device pairing complete! Account '{final_alias}' is paired and ready."
                with self._connect_jobs_lock:
                    job = self._connect_jobs.get(job_id)
                    if job is not None:
                        job["alias"] = final_alias
                        job["pairing_method"] = final_method
                        job["auth_source"] = auth_src
                        job["stage"] = "connected"
                        job["already_paired_in_browser"] = bool(
                            res.get("already_paired_in_browser", False) if isinstance(res, Mapping) else False
                        )
                        job["conversation_count"] = int(
                            res.get("conversation_count") or 0 if isinstance(res, Mapping) else 0
                        )
                        job["status"] = "connected"
                        job["message"] = done_msg
                        job["error"] = ""
                        job["account"] = safe_acct
                        job["finished_at"] = _now_iso()
            except Exception as exc:
                err_txt = _sanitize_error_text(exc)
                with self._connect_jobs_lock:
                    job = self._connect_jobs.get(job_id)
                    if job is not None:
                        job["status"] = "error"
                        job["stage"] = "error"
                        job["error"] = err_txt
                        job["message"] = err_txt
                        job["finished_at"] = _now_iso()

        threading.Thread(
            target=_worker,
            daemon=True,
            name=f"roshi-gmessages-connect-{slug}",
        ).start()

        return (
            int(HTTPStatus.OK),
            {
                "status": "started",
                "job_id": job_id,
                "alias": slug,
                "mode": mode,
                "pairing_method": pairing_method,
                "job": initial_snap,
            },
        )

    def refresh_account_session(self, payload: Mapping[str, Any]) -> tuple[int, dict[str, Any]]:
        """Silently verify/refresh a paired browser profile headlessly in the background."""
        target = str(payload.get("account") or payload.get("alias") or "").strip() or None
        store = self._account_store()
        try:
            profile = store.get_account(target)
        except LookupError as exc:
            return int(HTTPStatus.NOT_FOUND), {"error": str(exc)}

        if profile.mode == "local":
            return (
                int(HTTPStatus.OK),
                {
                    "status": "verified",
                    "alias": profile.alias,
                    "mode": "local",
                    "message": "Local backup archive account does not require browser session verification.",
                    "account": _sanitize_account_dict(profile.safe_dict()),
                },
            )

        running = self._get_running_job()
        if running is not None:
            return (
                int(HTTPStatus.CONFLICT),
                {
                    "error": (
                        f"Another account job ({running['job_id']} for '{running['alias']}') is already running."
                    ),
                    "active_job": running,
                },
            )

        job_id = f"verify_{secrets.token_hex(6)}"
        job_record: dict[str, Any] = {
            "job_id": job_id,
            "kind": "refresh",
            "alias": profile.alias,
            "mode": profile.mode,
            "pairing_method": profile.pairing_method,
            "phone_label": profile.phone_label,
            "status": "running",
            "message": f"Headlessly verifying persistent browser session for '{profile.alias}'…",
            "error": "",
            "started_at": _now_iso(),
            "finished_at": "",
            "account": None,
        }
        with self._connect_jobs_lock:
            self._connect_jobs[job_id] = job_record
            self._last_job_id = job_id
            self._trim_jobs_locked()
            initial_snap = _safe_job_snapshot(job_record)

        def _worker() -> None:
            try:
                is_live_acct = (
                    isinstance(profile.extra, dict)
                    and str(profile.extra.get("auth_source") or "") == "live_browser_cdp"
                )
                saved_b = (
                    str(profile.extra.get("browser") or "").strip() or None
                    if isinstance(profile.extra, dict)
                    else None
                )
                res = browser_login_google_messages(
                    store,
                    alias=profile.alias,
                    mode=profile.mode,
                    pairing_method=profile.pairing_method,
                    phone_label=profile.phone_label,
                    labels=list(profile.labels),
                    authuser=profile.authuser,
                    headless=not is_live_acct,
                    timeout_seconds=45,
                    make_default=profile.is_default,
                    browser=saved_b,
                    use_live_browser=True if is_live_acct else False,
                )
                safe_acct = _sanitize_account_dict(res.get("account") if isinstance(res, Mapping) else None)
                with self._connect_jobs_lock:
                    job = self._connect_jobs.get(job_id)
                    if job is not None:
                        job["status"] = "verified"
                        job["message"] = str(res.get("message") or f"Session verified for '{profile.alias}'.")
                        job["error"] = ""
                        job["account"] = safe_acct
                        job["finished_at"] = _now_iso()
            except Exception as exc:
                err_txt = _sanitize_error_text(exc)
                with self._connect_jobs_lock:
                    job = self._connect_jobs.get(job_id)
                    if job is not None:
                        job["status"] = "error"
                        job["error"] = err_txt
                        job["message"] = err_txt
                        job["finished_at"] = _now_iso()

        threading.Thread(
            target=_worker,
            daemon=True,
            name=f"roshi-gmessages-verify-{profile.alias}",
        ).start()

        return (
            int(HTTPStatus.OK),
            {
                "status": "started",
                "job_id": job_id,
                "alias": profile.alias,
                "mode": profile.mode,
                "job": initial_snap,
            },
        )

    def perform_account_action(self, payload: Mapping[str, Any]) -> tuple[int, dict[str, Any]]:
        """Manage default account, labels, or removal via AccountStore (never deletes vault data)."""
        action = str(payload.get("action") or "").strip().lower()
        target = str(payload.get("account") or payload.get("alias") or "").strip()
        label = str(payload.get("label") or "").strip()

        if action not in ("set_default", "add_label", "remove_label", "remove"):
            return (
                int(HTTPStatus.BAD_REQUEST),
                {"error": "Unsupported action. Use 'set_default', 'add_label', 'remove_label', or 'remove'."},
            )
        if not target:
            return (
                int(HTTPStatus.BAD_REQUEST),
                {"error": "Provide 'account' (alias, email, phone label, or label)."},
            )

        store = self._account_store()
        try:
            if action == "set_default":
                prof = store.set_default_account(target)
                accounts_payload = self.list_accounts_payload(is_loopback_client=True)
                return (
                    int(HTTPStatus.OK),
                    {
                        "status": "ok",
                        "action": "set_default",
                        "account": _sanitize_account_dict(prof.safe_dict()),
                        "accounts": accounts_payload["accounts"],
                        "default_account": accounts_payload["default_account"],
                    },
                )
            if action == "add_label":
                prof = store.add_label(target, label)
                accounts_payload = self.list_accounts_payload(is_loopback_client=True)
                return (
                    int(HTTPStatus.OK),
                    {
                        "status": "ok",
                        "action": "add_label",
                        "account": _sanitize_account_dict(prof.safe_dict()),
                        "accounts": accounts_payload["accounts"],
                        "default_account": accounts_payload["default_account"],
                    },
                )
            if action == "remove_label":
                prof = store.remove_label(target, label)
                accounts_payload = self.list_accounts_payload(is_loopback_client=True)
                return (
                    int(HTTPStatus.OK),
                    {
                        "status": "ok",
                        "action": "remove_label",
                        "account": _sanitize_account_dict(prof.safe_dict()),
                        "accounts": accounts_payload["accounts"],
                        "default_account": accounts_payload["default_account"],
                    },
                )
            res = store.remove_account(target)
            accounts_payload = self.list_accounts_payload(is_loopback_client=True)
            return (
                int(HTTPStatus.OK),
                {
                    "status": "ok",
                    "action": "remove",
                    "removed": res["removed"],
                    "vault_preserved": True,
                    "accounts": accounts_payload["accounts"],
                    "default_account": res["default_account"],
                },
            )
        except LookupError as exc:
            return int(HTTPStatus.NOT_FOUND), {"error": str(exc)}
        except ValueError as exc:
            return int(HTTPStatus.BAD_REQUEST), {"error": str(exc)}

    def _schedule_rebind(self, target_port: int) -> None:
        def _worker() -> None:
            time.sleep(0.04)
            try:
                self.stop()
                self.start(port=target_port, sync_server_manager=True)
            except Exception:
                pass

        threading.Thread(target=_worker, daemon=True, name=f"roshi-rebind-{SERVICE_ID}").start()

    def _build_handler(self) -> type[BaseHTTPRequestHandler]:
        manager = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _drain_unread_body(self) -> None:
                try:
                    length = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    length = 0
                if 0 < length <= 65536:
                    try:
                        self.rfile.read(length)
                    except OSError:
                        pass

            def _send_bytes(
                self,
                status: int,
                body: bytes,
                content_type: str,
                extra_headers: dict[str, str] | None = None,
            ) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def _send_json(
                self,
                payload: dict[str, Any],
                status: int = HTTPStatus.OK,
                extra_headers: dict[str, str] | None = None,
            ) -> None:
                body = (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
                self._send_bytes(status, body, "application/json; charset=utf-8", extra_headers)

            def _client_is_loopback(self) -> bool:
                client_ip = self.client_address[0] if self.client_address else ""
                return is_request_loopback(client_ip, self.headers)

            def _enforce_access(self, *, require_auth_if_intranet: bool) -> bool:
                cfg = manager.load_config()
                loopback = self._client_is_loopback()
                if loopback:
                    return True
                if cfg.mode != "intranet":
                    self._send_json(
                        {"error": "Service is in local_only mode; intranet/LAN access is disabled."},
                        status=HTTPStatus.FORBIDDEN,
                    )
                    return False
                if require_auth_if_intranet and cfg.require_auth:
                    provided = _extract_bearer_token(self.headers)
                    expected = cfg.bearer_token
                    if not expected or not provided or not hmac.compare_digest(provided, expected):
                        self._send_json(
                            {"error": "Unauthorized: valid Authorization: Bearer <token> header required."},
                            status=HTTPStatus.UNAUTHORIZED,
                            extra_headers={"WWW-Authenticate": f'Bearer realm="{SERVICE_ID}"'},
                        )
                        return False
                return True

            def do_GET(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path

                if path == "/api/v1/health":
                    if not self._enforce_access(require_auth_if_intranet=False):
                        return
                    cfg = manager.load_config()
                    self._send_json(
                        {
                            "status": "ok",
                            "service": SERVICE_ID,
                            "name": SERVICE_NAME,
                            "version": __version__,
                            "mode": cfg.mode,
                            "dashboard_url": CANONICAL_URL,
                        }
                    )
                    return

                if path == "/api/v1/hosting":
                    if not self._enforce_access(require_auth_if_intranet=True):
                        return
                    self._send_json(manager.status(is_loopback_client=self._client_is_loopback()))
                    return

                if path == "/api/v1/accounts":
                    if not self._enforce_access(require_auth_if_intranet=True):
                        return
                    self._send_json(manager.list_accounts_payload(is_loopback_client=self._client_is_loopback()))
                    return

                if path == "/api/v1/auth/browsers":
                    if not self._enforce_access(require_auth_if_intranet=True):
                        return
                    self._send_json(
                        {
                            "browsers": detect_installed_browsers(),
                            "preferred_browser": get_preferred_browser(manager.state_dir),
                            "effective_browser": resolve_browser_choice(
                                None,
                                state_dir=manager.state_dir,
                                require_chromium=False,
                            ),
                        }
                    )
                    return

                if path == "/api/v1/vault/conversations":
                    if not self._enforce_access(require_auth_if_intranet=True):
                        return
                    qs = urllib.parse.parse_qs(parsed.query)
                    code, payload = manager.list_vault_conversations(qs)
                    self._send_json(payload, status=code)
                    return

                if path == "/api/v1/vault/messages":
                    if not self._enforce_access(require_auth_if_intranet=True):
                        return
                    qs = urllib.parse.parse_qs(parsed.query)
                    code, payload = manager.get_vault_messages(qs)
                    self._send_json(payload, status=code)
                    return

                if path == "/api/v1/vault/search":
                    if not self._enforce_access(require_auth_if_intranet=True):
                        return
                    qs = urllib.parse.parse_qs(parsed.query)
                    code, payload = manager.search_vault_messages(qs)
                    self._send_json(payload, status=code)
                    return

                if path == "/api/v1/vault/avatar":
                    if not self._enforce_access(require_auth_if_intranet=True):
                        return
                    qs = urllib.parse.parse_qs(parsed.query)
                    code, raw_bytes, ctype = manager.get_vault_avatar_bytes(qs)
                    if code != int(HTTPStatus.OK):
                        self._send_json({"error": "Avatar not found."}, status=code)
                        return
                    self._send_bytes(
                        HTTPStatus.OK,
                        raw_bytes,
                        ctype,
                        extra_headers={"Cache-Control": "private, max-age=3600"},
                    )
                    return

                if path == "/api/v1/bridge/status":
                    if not self._enforce_access(require_auth_if_intranet=True):
                        return
                    self._send_json({"status": "ok", "bridge": manager._cdp_bridge.status()})
                    return

                if path == "/api/v1/vault/sync/status":
                    if not self._enforce_access(require_auth_if_intranet=True):
                        return
                    vlt = manager._vault()
                    self._send_json(
                        {
                            "status": "ok",
                            "sync_job": manager._get_sync_job(),
                            "vault_stats": vlt.stats(),
                        }
                    )
                    return

                if path == "/manifest.webmanifest":
                    if not self._enforce_access(require_auth_if_intranet=False):
                        return
                    manifest_body = (
                        json.dumps(build_manifest_json(), indent=2, ensure_ascii=False) + "\n"
                    ).encode("utf-8")
                    self._send_bytes(
                        HTTPStatus.OK,
                        manifest_body,
                        "application/manifest+json; charset=utf-8",
                    )
                    return

                if path == "/sw.js":
                    if not self._enforce_access(require_auth_if_intranet=False):
                        return
                    self._send_bytes(
                        HTTPStatus.OK,
                        SERVICE_WORKER_JS.encode("utf-8"),
                        "application/javascript; charset=utf-8",
                        extra_headers={"Service-Worker-Allowed": "/"},
                    )
                    return

                if path == "/api/v1/app/status":
                    if not self._enforce_access(require_auth_if_intranet=False):
                        return
                    loopback = self._client_is_loopback()
                    st = find_installed_pwa_or_app(state_dir=manager.state_dir)
                    st["is_loopback_client"] = loopback
                    if loopback:
                        st["desktop_session"] = get_desktop_session_info()
                    else:
                        st["launch_path"] = None
                        st["shortcut_paths"] = []
                        st["state_path"] = ""
                    self._send_json(st)
                    return

                if path.startswith("/assets/"):
                    if not self._enforce_access(require_auth_if_intranet=False):
                        return
                    name = path[len("/assets/") :]
                    if "/" in name or "\\" in name or ".." in name or name not in _ALLOWED_ASSET_FILES:
                        self._send_json({"error": "Asset not found."}, status=HTTPStatus.NOT_FOUND)
                        return
                    asset_path = _ASSETS_DIR / name
                    if not asset_path.is_file():
                        self._send_json({"error": "Asset not found."}, status=HTTPStatus.NOT_FOUND)
                        return
                    ctype = mimetypes.guess_type(str(asset_path))[0] or "application/octet-stream"
                    self._send_bytes(HTTPStatus.OK, asset_path.read_bytes(), ctype)
                    return

                if path in ("/", "/index.html"):
                    if not self._enforce_access(require_auth_if_intranet=False):
                        return
                    loopback = self._client_is_loopback()
                    cfg = manager.load_config()
                    if not loopback and cfg.require_auth:
                        provided = _extract_bearer_token(self.headers)
                        authed = bool(cfg.bearer_token and provided and hmac.compare_digest(provided, cfg.bearer_token))
                    else:
                        authed = True
                    st = manager.status(is_loopback_client=loopback)
                    if not authed:
                        st["config_path"] = "(unlock with Bearer token)"
                        st["service_status"] = {}
                    body = render_dashboard_html(st).encode("utf-8")
                    self._send_bytes(HTTPStatus.OK, body, "text/html; charset=utf-8")
                    return

                self._send_json({"error": "Not found."}, status=HTTPStatus.NOT_FOUND)

            def _read_json_body(self) -> dict[str, Any] | None:
                try:
                    length = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    length = 0
                if length > 65536:
                    self._send_json({"error": "Payload too large."}, status=HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                    return None
                raw = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    body = json.loads(raw.decode("utf-8") or "{}")
                    if not isinstance(body, dict):
                        raise ValueError("JSON body must be an object.")
                    return body
                except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                    self._send_json({"error": f"Invalid JSON body: {exc}"}, status=HTTPStatus.BAD_REQUEST)
                    return None

            def do_POST(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path

                if path in ("/api/v1/app/install", "/api/v1/app/dismiss-install", "/api/v1/app/open"):
                    if not self._client_is_loopback():
                        self._send_json(
                            {"error": "Desktop app endpoints are strictly restricted to local loopback requests."},
                            status=HTTPStatus.FORBIDDEN,
                        )
                        return
                    body = self._read_json_body()
                    if body is None:
                        return
                    if path == "/api/v1/app/install":
                        cfg = manager.load_config()
                        active_port = manager.bound_port or cfg.port
                        res = install_local_desktop_app(
                            port=active_port,
                            state_dir=manager.state_dir,
                            create_desktop_shortcut=bool(body.get("create_desktop_shortcut", True)),
                        )
                        status_code = HTTPStatus.OK if res.get("installed") else HTTPStatus.BAD_REQUEST
                        self._send_json(res, status=status_code)
                        return
                    if path == "/api/v1/app/dismiss-install":
                        st = dismiss_app_install_prompt(
                            state_dir=manager.state_dir,
                            dismissed=bool(body.get("dismissed", True)),
                        )
                        self._send_json({"status": "ok", "app": st})
                        return
                    if path == "/api/v1/app/open":
                        cfg = manager.load_config()
                        active_port = manager.bound_port or cfg.port
                        res = open_dashboard_window(
                            port=active_port,
                            state_dir=manager.state_dir,
                            start_path=str(body.get("start_path") or "/"),
                            prefer_installed=bool(body.get("prefer_installed", True)),
                            delegated=True,
                            hosting_manager=manager,
                        )
                        self._send_json(res)
                        return

                if path == "/api/v1/bridge/execute":
                    if not self._client_is_loopback():
                        self._drain_unread_body()
                        self._send_json(
                            {"error": "Persistent browser bridge endpoints are strictly restricted to local loopback requests."},
                            status=HTTPStatus.FORBIDDEN,
                        )
                        return
                    body = self._read_json_body()
                    if body is None:
                        return
                    status_code, res = manager.execute_bridge_op(body)
                    self._send_json(res, status=status_code)
                    return

                if path == "/api/v1/vault/sync":
                    if not self._client_is_loopback():
                        self._send_json(
                            {"error": "Live vault sync is strictly restricted to local loopback requests."},
                            status=HTTPStatus.FORBIDDEN,
                        )
                        return
                    body = self._read_json_body()
                    if body is None:
                        return
                    status_code, res = manager.start_vault_sync(body)
                    self._send_json(res, status=status_code)
                    return

                if path in ("/api/v1/auth/browser", "/api/v1/auth/open-remote-debugging", "/api/v1/auth/focus-browser"):
                    if not self._client_is_loopback():
                        self._drain_unread_body()
                        self._send_json(
                            {"error": "Browser auth configuration endpoints are strictly restricted to local loopback requests."},
                            status=HTTPStatus.FORBIDDEN,
                        )
                        return
                    body = self._read_json_body()
                    if body is None:
                        return
                    try:
                        if path == "/api/v1/auth/browser":
                            res = set_preferred_browser(
                                str(body.get("browser") or "") or None,
                                state_dir=manager.state_dir,
                            )
                        elif path == "/api/v1/auth/focus-browser":
                            res = bring_browser_window_to_front(
                                str(body.get("browser") or "") or None,
                                state_dir=manager.state_dir,
                                delegated=True,
                            )
                        else:
                            res = open_remote_debugging_setup(
                                str(body.get("browser") or "") or None,
                                state_dir=manager.state_dir,
                                force_open=bool(body.get("force_open", False)),
                                delegated=True,
                            )
                        self._send_json(res)
                    except ValueError as exc:
                        self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                    return

                if path in ("/api/v1/accounts/connect", "/api/v1/accounts/refresh", "/api/v1/accounts/action"):
                    if not self._client_is_loopback():
                        self._send_json(
                            {"error": "Account management endpoints are strictly restricted to local loopback requests."},
                            status=HTTPStatus.FORBIDDEN,
                        )
                        return
                    body = self._read_json_body()
                    if body is None:
                        return
                    if path == "/api/v1/accounts/connect":
                        status_code, res = manager.connect_account(body)
                    elif path == "/api/v1/accounts/refresh":
                        status_code, res = manager.refresh_account_session(body)
                    else:
                        status_code, res = manager.perform_account_action(body)
                    self._send_json(res, status=status_code)
                    return

                if path != "/api/v1/hosting":
                    self._send_json({"error": "Not found."}, status=HTTPStatus.NOT_FOUND)
                    return

                if not self._enforce_access(require_auth_if_intranet=True):
                    return

                body = self._read_json_body()
                if body is None:
                    return

                loopback = self._client_is_loopback()
                action = str(body.get("action") or "").strip().lower()
                mode_req = str(body.get("mode") or "").strip().lower()
                prev_cfg = manager.load_config()

                if action == "reveal_token":
                    if not loopback:
                        self._send_json(
                            {"error": "Token reveal is strictly restricted to local loopback requests."},
                            status=HTTPStatus.FORBIDDEN,
                        )
                        return
                    self._send_json(manager._reveal_token_loopback())
                    return

                if action == "rotate_token":
                    st = manager.rotate_token(sync_server_manager=False)
                    st["is_loopback_client"] = loopback
                    self._send_json({"status": "ok", "hosting": st})
                    return

                if action == "enable_intranet" or mode_req == "intranet":
                    req_auth = bool(body.get("require_auth", prev_cfg.require_auth))
                    st = manager.enable_intranet(
                        require_auth=req_auth,
                        rebind=False,
                        sync_server_manager=True,
                    )
                    st["is_loopback_client"] = loopback
                    rebind_default = bool(manager.bound_port and manager.bound_port == prev_cfg.port)
                    rebind_needed = prev_cfg.bind_host != "0.0.0.0" and bool(body.get("rebind", rebind_default))
                    self._send_json({"status": "ok", "hosting": st, "rebind_scheduled": rebind_needed})
                    if rebind_needed and manager.bound_port:
                        manager._schedule_rebind(manager.bound_port)
                    return

                if action == "disable_intranet" or mode_req == "local_only":
                    st = manager.disable_intranet(rebind=False, sync_server_manager=True)
                    st["is_loopback_client"] = loopback
                    rebind_default = bool(manager.bound_port and manager.bound_port == prev_cfg.port)
                    rebind_needed = prev_cfg.bind_host != "127.0.0.1" and bool(body.get("rebind", rebind_default))
                    self._send_json({"status": "ok", "hosting": st, "rebind_scheduled": rebind_needed})
                    if rebind_needed and manager.bound_port:
                        manager._schedule_rebind(manager.bound_port)
                    return

                if "require_auth" in body and not action and not mode_req:
                    cfg = manager.load_config()
                    cfg.require_auth = bool(body["require_auth"])
                    if cfg.mode == "intranet" and cfg.require_auth and not cfg.bearer_token:
                        cfg.bearer_token = generate_bearer_token()
                    manager.save_config(cfg)
                    st = manager.status(is_loopback_client=loopback)
                    self._send_json({"status": "ok", "hosting": st})
                    return

                if action == "status" or (not action and not mode_req):
                    self._send_json({"status": "ok", "hosting": manager.status(is_loopback_client=loopback)})
                    return

                self._send_json(
                    {
                        "error": (
                            f"Unsupported action/mode. Use action='enable_intranet'|'disable_intranet'|"
                            f"'rotate_token'|'reveal_token'|'status' or mode='local_only'|'intranet'."
                        )
                    },
                    status=HTTPStatus.BAD_REQUEST,
                )

        return _Handler

    def start(
        self,
        *,
        port: int | None = None,
        bind_host: str | None = None,
        sync_server_manager: bool = True,
    ) -> dict[str, Any]:
        """Start the Sanctuary Status & Hosting Dashboard HTTP server in a background thread."""
        with self._lock:
            if self.is_running:
                return self.status()
            cfg = self.load_config()
            if port is not None:
                target_port = int(port)
                if target_port > 0 and target_port != cfg.port:
                    cfg.port = target_port
                    self.save_config(cfg)
            else:
                target_port = cfg.port
            target_host = bind_host or cfg.bind_host
            handler_cls = self._build_handler()
            from .lan_share import wrap_handler_with_lan_share

            def _lan_state(_h: Any) -> dict[str, Any]:
                c = self.load_config()
                mode_v = c.get("mode") if isinstance(c, dict) else getattr(c, "mode", "local_only")
                req_v = c.get("require_auth", True) if isinstance(c, dict) else getattr(c, "require_auth", True)
                tok_v = c.get("bearer_token", "") if isinstance(c, dict) else getattr(c, "bearer_token", "")
                port_v = self._bound_port or (c.get("port") if isinstance(c, dict) else getattr(c, "port", target_port))
                return {
                    "intranet_enabled": str(mode_v or "local_only") == "intranet" or target_host in ("0.0.0.0", "::"),
                    "require_auth": bool(req_v),
                    "bearer_token": str(tok_v or "").strip(),
                    "port": int(port_v or target_port),
                }

            handler_cls = wrap_handler_with_lan_share(
                handler_cls,
                service_name=SERVICE_NAME,
                local_hostname=LOCAL_HOSTNAME,
                get_state_fn=_lan_state,
            )
            from .lan_share import bind_http_server_with_fallback

            httpd, _actual_p, _fell_back = bind_http_server_with_fallback(
                _SanctuaryHTTPServer, target_host, target_port, handler_cls
            )
            actual_host, actual_port = httpd.server_address[0], int(httpd.server_address[1])
            thread = threading.Thread(
                target=httpd.serve_forever,
                kwargs={"poll_interval": 0.15},
                daemon=True,
                name=f"roshi-hosting-{SERVICE_ID}",
            )
            thread.start()
            self._server = httpd
            self._thread = thread
            self._bound_host = str(actual_host)
            self._bound_port = actual_port

        if sync_server_manager:
            self._sync_server_manager(cfg, async_call=True)
        return self.status()

    def stop(self) -> dict[str, Any]:
        """Stop any running in-process Sanctuary Status & Hosting Dashboard server."""
        with self._lock:
            srv = self._server
            thr = self._thread
            self._server = None
            self._thread = None
            self._bound_host = None
            self._bound_port = None

        if srv is not None:
            try:
                srv.shutdown()
            except Exception:
                pass
            try:
                srv.server_close()
            except Exception:
                pass
        if thr is not None and thr.is_alive() and thr is not threading.current_thread():
            thr.join(timeout=2.0)

        try:
            self._cdp_bridge.close()
        except Exception:
            pass

        self.stop_background_process()
        return self.status()

    def start_background_process(self, *, port: int | None = None) -> dict[str, Any]:
        """Spawn a detached CLI `hosting serve` process and record its PID in `<state_dir>/hosting.pid`."""
        cfg = self.load_config()
        target_port = int(port) if port is not None else cfg.port
        if target_port != cfg.port and target_port > 0:
            cfg.port = target_port
            self.save_config(cfg)

        _launch_py = sys.executable
        _brand_env: dict[str, str] = {}
        try:
            from .process_identity import ensure_branded_launcher as _ebl
            _vd = Path(sys.executable).resolve().parent.parent
            if not (_vd / "pyvenv.cfg").exists():
                _cand = Path.home() / ".cache" / "roshi-google-messages-mcp" / "venv"
                if (_cand / "pyvenv.cfg").exists():
                    _vd = _cand
            _logo = Path(__file__).resolve().parent.parent / "assets" / "logo.png"
            _bexe, _benv = _ebl(plugin_id="roshi-google-messages-mcp", display_name="Roshi's Google Messages MCP", venv_dir=_vd, logo_png_path=_logo if _logo.exists() else None)
            if _bexe.exists():
                _launch_py = str(_bexe)
                _brand_env.update(_benv)
        except Exception:
            pass
        cmd = [_launch_py, "-m", f"{PACKAGE_NAME}.cli", "hosting", "serve", "--port", str(target_port)]
        _env = os.environ.copy()
        _env.update(_brand_env)
        popen_kwargs: dict[str, Any] = {
            "env": _env,
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL,
        }
        if os.name == "nt":
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(
                subprocess, "CREATE_NO_WINDOW", 0x08000000
            )
        else:
            popen_kwargs["start_new_session"] = True

        self.state_dir.mkdir(parents=True, exist_ok=True)
        proc = subprocess.Popen(cmd, **popen_kwargs)
        self.pid_path.write_text(f"{proc.pid}\n", encoding="utf-8")
        st = self.status()
        st["background_pid"] = proc.pid
        st["running"] = True
        return st

    def stop_background_process(self) -> bool:
        """Stop any detached background process recorded in `<state_dir>/hosting.pid`."""
        pid_file = self.pid_path
        if not pid_file.is_file():
            return False
        stopped = False
        try:
            pid = int(pid_file.read_text(encoding="utf-8").strip())
            if pid > 0 and pid != os.getpid():
                try:
                    os.kill(pid, signal.SIGTERM)
                    stopped = True
                except OSError:
                    pass
        except (OSError, ValueError):
            pass
        try:
            pid_file.unlink(missing_ok=True)
        except OSError:
            pass
        return stopped

    def serve_forever(self, *, port: int | None = None) -> None:
        """Run the Sanctuary Status & Hosting Dashboard server in the foreground until Ctrl+C."""
        st = self.start(port=port, sync_server_manager=True)
        print(
            f"[{SERVICE_ID}] Sanctuary Hosting Dashboard active ({st['mode']}) -> {CANONICAL_URL}",
            file=sys.stderr,
        )
        if st["mode"] == "intranet" and st["lan_urls"]:
            print(f"[{SERVICE_ID}] LAN URLs: {', '.join(st['lan_urls'])}", file=sys.stderr)
        try:
            while self.is_running:
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    def serve_mcp_http(
        self,
        mcp_server: Any,
        *,
        port: int | None = None,
        dashboard_port: int | None = None,
        streamable_http_path: str = "/mcp",
        start_dashboard: bool = True,
    ) -> None:
        """Run the MCP server over Streamable HTTP transport for local/LAN MCP clients."""
        cfg = self.load_config()
        mcp_port = int(port) if port is not None else cfg.mcp_http_port
        if mcp_port != cfg.mcp_http_port and mcp_port > 0:
            cfg.mcp_http_port = mcp_port
            self.save_config(cfg)

        if start_dashboard and not self.is_running:
            self.start(port=dashboard_port, sync_server_manager=True)

        bind_host = cfg.bind_host
        print(
            f"[{SERVICE_ID}] Starting Streamable HTTP MCP ({cfg.mode}) on {bind_host}:{mcp_port}{streamable_http_path} "
            f"(Dashboard: {CANONICAL_URL})",
            file=sys.stderr,
        )
        try:
            mcp_server.run(
                transport="streamable-http",
                host=bind_host,
                port=mcp_port,
                streamable_http_path=streamable_http_path,
            )
        finally:
            if start_dashboard:
                self.stop()


_DEFAULT_MANAGER = HostingManager()


def get_hosting_manager() -> HostingManager:
    return _DEFAULT_MANAGER


def hosting_status() -> dict[str, Any]:
    return _DEFAULT_MANAGER.status()


def start_hosting_server(*, port: int | None = None, sync_server_manager: bool = True) -> dict[str, Any]:
    return _DEFAULT_MANAGER.start(port=port, sync_server_manager=sync_server_manager)


def stop_hosting_server() -> dict[str, Any]:
    return _DEFAULT_MANAGER.stop()


def enable_intranet(*, require_auth: bool = True, port: int | None = None) -> dict[str, Any]:
    return _DEFAULT_MANAGER.enable_intranet(require_auth=require_auth, port=port)


def disable_intranet() -> dict[str, Any]:
    return _DEFAULT_MANAGER.disable_intranet()


def rotate_token() -> dict[str, Any]:
    return _DEFAULT_MANAGER.rotate_token()


def serve_mcp_http(
    mcp_server: Any,
    *,
    port: int | None = None,
    dashboard_port: int | None = None,
    streamable_http_path: str = "/mcp",
    start_dashboard: bool = True,
) -> None:
    _DEFAULT_MANAGER.serve_mcp_http(
        mcp_server,
        port=port,
        dashboard_port=dashboard_port,
        streamable_http_path=streamable_http_path,
        start_dashboard=start_dashboard,
    )

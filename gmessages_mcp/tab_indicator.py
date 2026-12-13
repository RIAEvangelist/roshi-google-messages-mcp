"""Visual "Under Agent Control" browser tab indicator for Roshi's Google Messages MCP.

Implements Roshi's global live-browser UX standard:
- Swaps `<link rel="icon">` to Roshi's Google Messages emblem (with an active/watching dot ring)
- Tints `<meta name="theme-color">` so Chrome/PWA tab chrome visibly reflects agent control
- Prefixes `document.title` with `[Roshi] ` while actively driving the tab
- Renders a non-blocking Shadow DOM luminous perimeter frame + compact top-right status pill
- Saves and cleanly restores original favicon, `theme-color`, and `document.title` on detach
"""

from __future__ import annotations

import base64
from functools import lru_cache
from pathlib import Path
from typing import Any

SERVICE_LABEL = "Roshi Messages"
ACCENT_ACTIVE = "#d4a853"  # Roshi metallic gold
ACCENT_WATCHING = "#38bdf8"  # Sanctuary sky-cyan
THEME_ACTIVE = "#1b2840"
THEME_WATCHING = "#0c1b2e"
TITLE_PREFIX = "[Roshi] "

_LOGO_PATH = Path(__file__).resolve().parent.parent / "assets" / "logo.png"


@lru_cache(maxsize=1)
def _logo_data_uri() -> str:
    """Return a base64 PNG data URI for Roshi's Google Messages logo if present on disk."""
    try:
        if _LOGO_PATH.is_file():
            raw = _LOGO_PATH.read_bytes()
            if 0 < len(raw) <= 512 * 1024:
                return "data:image/png;base64," + base64.b64encode(raw).decode("ascii")
    except OSError:
        pass
    return ""


_SET_INDICATOR_JS = """(cfg) => {
  const HOST_ID = "roshi-agent-control-host";
  const ringColor = cfg.mode === "watching" ? cfg.secondary : cfg.accent;

  // 1. Save & update document.title
  if (typeof window.__roshiOrigTitle !== "string") {
    window.__roshiOrigTitle = document.title || "";
  }
  if (cfg.mode === "active" && cfg.titlePrefix) {
    const cleanOrig = window.__roshiOrigTitle.startsWith(cfg.titlePrefix)
      ? window.__roshiOrigTitle.slice(cfg.titlePrefix.length)
      : window.__roshiOrigTitle;
    window.__roshiOrigTitle = cleanOrig;
    document.title = cfg.titlePrefix + cleanOrig;
  } else if (cfg.mode === "watching" && window.__roshiOrigTitle) {
    document.title = window.__roshiOrigTitle;
  }

  // 2. Save & swap favicon (<link rel="icon">) with Roshi emblem + live status ring
  if (!Array.isArray(window.__roshiOrigFavicons)) {
    window.__roshiOrigFavicons = Array.from(
      document.querySelectorAll('link[rel~="icon"], link[rel="shortcut icon"]')
    ).map((el) => ({ el, href: el.getAttribute("href") || "", rel: el.getAttribute("rel") || "icon" }));
  }
  const logoTag = cfg.logoDataUri
    ? `<image href="${cfg.logoDataUri}" x="9" y="9" width="46" height="46" preserveAspectRatio="xMidYMid meet"/>`
    : `<circle cx="32" cy="32" r="15" fill="none" stroke="${cfg.accent}" stroke-width="5" stroke-dasharray="78 18" stroke-linecap="round"/>`;
  const svgIcon = "data:image/svg+xml," + encodeURIComponent(
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">` +
    `<circle cx="32" cy="32" r="30" fill="#08101c" stroke="${ringColor}" stroke-width="4.5"/>` +
    logoTag +
    `<circle cx="52" cy="12" r="9.5" fill="${ringColor}" stroke="#08101c" stroke-width="3"/>` +
    `</svg>`
  );
  let iconEl = document.getElementById("roshi-agent-favicon");
  if (!iconEl) {
    window.__roshiOrigFavicons.forEach((f) => { try { f.el.remove(); } catch (_) {} });
    iconEl = document.createElement("link");
    iconEl.id = "roshi-agent-favicon";
    iconEl.rel = "icon";
    iconEl.type = "image/svg+xml";
    (document.head || document.documentElement).appendChild(iconEl);
  }
  iconEl.href = svgIcon;

  // 3. Save & tint <meta name="theme-color">
  let themeEl = document.querySelector('meta[name="theme-color"]');
  if (typeof window.__roshiOrigThemeColor === "undefined") {
    window.__roshiOrigThemeColor = themeEl ? (themeEl.getAttribute("content") || "") : null;
  }
  if (!themeEl) {
    themeEl = document.createElement("meta");
    themeEl.name = "theme-color";
    themeEl.id = "roshi-agent-theme-color";
    (document.head || document.documentElement).appendChild(themeEl);
  }
  themeEl.setAttribute("content", cfg.mode === "watching" ? cfg.themeWatching : cfg.themeActive);

  // 4. Non-blocking Shadow DOM perimeter frame + compact branded corner pill
  let host = document.getElementById(HOST_ID);
  if (!host) {
    host = document.createElement("div");
    host.id = HOST_ID;
    host.style.cssText = "position:fixed;inset:0;pointer-events:none;z-index:2147483647;";
    (document.documentElement || document.body).appendChild(host);
  }
  const shadow = host.shadowRoot || host.attachShadow({ mode: "open" });
  const borderOp = cfg.mode === "watching" ? "0.38" : "0.88";
  const pillLogo = cfg.logoDataUri ? `<img class="logo" src="${cfg.logoDataUri}" alt="" />` : "";
  const safeName = String(cfg.serviceName || "Roshi Messages").replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
  const safeStatus = String(cfg.statusText || "Agent Active").replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
  shadow.innerHTML = `
    <style>
      .frame {
        position: fixed; inset: 0; pointer-events: none;
        box-shadow: inset 0 0 0 3px ${ringColor}, inset 0 0 18px ${ringColor};
        opacity: ${borderOp}; transition: opacity 0.25s ease;
      }
      .pill {
        position: fixed; top: 10px; right: 14px; pointer-events: none;
        display: inline-flex; align-items: center; gap: 7px; padding: 5px 12px;
        border-radius: 999px;
        font: 600 12px/1.2 system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
        color: #e8eef7; background: rgba(8, 16, 28, 0.92);
        border: 1px solid ${ringColor};
        box-shadow: 0 8px 24px rgba(0, 0, 0, 0.45);
      }
      .logo { width: 16px; height: 16px; object-fit: contain; border-radius: 4px; }
      .dot {
        width: 8px; height: 8px; border-radius: 50%; background: ${ringColor};
        box-shadow: 0 0 10px ${ringColor};
        animation: roshi-pulse 1.5s ease-in-out infinite;
      }
      @keyframes roshi-pulse {
        0%, 100% { opacity: 1; transform: scale(1); }
        50% { opacity: 0.45; transform: scale(0.82); }
      }
      .sub { color: #93a4bd; font-weight: 500; }
    </style>
    <div class="frame"></div>
    <div class="pill" role="status" aria-live="polite">
      <span class="dot"></span>${pillLogo}
      <span>${safeName}</span>
      <span class="sub">· ${safeStatus}</span>
    </div>
  `;
  return { ok: true, mode: cfg.mode, title: document.title };
}"""

_CLEAR_INDICATOR_JS = """() => {
  const host = document.getElementById("roshi-agent-control-host");
  if (host) host.remove();
  const iconEl = document.getElementById("roshi-agent-favicon");
  if (iconEl) iconEl.remove();
  if (Array.isArray(window.__roshiOrigFavicons)) {
    window.__roshiOrigFavicons.forEach((f) => {
      try {
        f.el.setAttribute("href", f.href);
        (document.head || document.documentElement).appendChild(f.el);
      } catch (_) {}
    });
    delete window.__roshiOrigFavicons;
  }
  const themeEl = document.querySelector('meta[name="theme-color"]');
  if (typeof window.__roshiOrigThemeColor !== "undefined") {
    if (window.__roshiOrigThemeColor === null) {
      if (themeEl && themeEl.id === "roshi-agent-theme-color") themeEl.remove();
    } else if (themeEl) {
      themeEl.setAttribute("content", window.__roshiOrigThemeColor);
    }
    delete window.__roshiOrigThemeColor;
  }
  if (typeof window.__roshiOrigTitle === "string") {
    document.title = window.__roshiOrigTitle;
    delete window.__roshiOrigTitle;
  }
  return { ok: true };
}"""


def set_agent_control_indicator(
    page: Any,
    status_text: str = "Agent Active",
    *,
    mode: str = "active",
    service_name: str = SERVICE_LABEL,
) -> bool:
    """Apply or update the visual 'Under Agent Control' indicator (favicon, theme-color, title, border, pill)."""
    if page is None:
        return False
    if callable(getattr(type(page), "set_indicator", None)):
        try:
            return bool(page.set_indicator(status_text, mode=mode, service_name=service_name))
        except Exception:
            pass
    cfg = {
        "serviceName": service_name,
        "statusText": status_text,
        "accent": ACCENT_ACTIVE,
        "secondary": ACCENT_WATCHING,
        "themeActive": THEME_ACTIVE,
        "themeWatching": THEME_WATCHING,
        "titlePrefix": TITLE_PREFIX,
        "logoDataUri": _logo_data_uri(),
        "mode": "watching" if mode == "watching" else "active",
    }
    try:
        page.evaluate(_SET_INDICATOR_JS, cfg)
        return True
    except Exception:
        return False


def clear_agent_control_indicator(page: Any) -> bool:
    """Cleanly remove the visual overlay and restore original favicon, theme-color, and title."""
    if page is None:
        return False
    if callable(getattr(type(page), "clear_indicator", None)):
        try:
            return bool(page.clear_indicator())
        except Exception:
            pass
    try:
        page.evaluate(_CLEAR_INDICATOR_JS)
        return True
    except Exception:
        return False

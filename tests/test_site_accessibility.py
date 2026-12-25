"""WAI-ARIA, skip-link, mobile table-wrap & auto-locale tests for site/ and Dashboard/Pairing HTML."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

from gmessages_mcp.hosting import render_dashboard_html
from gmessages_mcp.lan_share import render_lan_signin_gate_html

SITE_PAGES = (
    "index.html",
    "capabilities.html",
    "workflows.html",
    "privacy.html",
    "tools.html",
    "cli.html",
)


def test_site_html_wai_aria_and_skip_links() -> None:
    repo = Path(__file__).resolve().parent.parent
    site_dir = repo / "site"
    css = (site_dir / "styles.css").read_text(encoding="utf-8")
    assert ".skip-link" in css
    assert ":focus-visible" in css
    assert ".sr-only" in css
    assert ".site-lang-select" in css
    assert ".table-wrap" in css

    for page in SITE_PAGES:
        html = (site_dir / page).read_text(encoding="utf-8")
        assert '<html lang="en">' in html, page
        assert 'class="skip-link" href="#main-content" data-i18n="skip_to_content"' in html, page
        assert '<header class="site-header">' in html, page
        assert '<nav class="site-nav" aria-label="Primary">' in html, page
        assert 'aria-current="page"' in html, page
        assert '<main id="main-content" tabindex="-1">' in html, page
        assert '<script src="app.js"></script>' in html, page
        if "<table" in html:
            assert 'class="table-wrap"' in html, f"{page} table must be wrapped in .table-wrap"
        for key in (
            "skip_to_content",
            "nav_overview",
            "nav_capabilities",
            "nav_workflows",
            "nav_privacy",
            "nav_tools",
            "nav_cli",
        ):
            assert f'data-i18n="{key}"' in html, f"{page} missing {key}"


def test_site_app_js_auto_locale_and_zero_inner_html(tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parent.parent
    app_js = repo / "site" / "app.js"
    js_text = app_js.read_text(encoding="utf-8")
    assert "innerHTML" not in js_text
    assert "navigator.languages" in js_text
    assert "Intl.Locale" in js_text
    assert "aria-live" in js_text

    chk = subprocess.run(["node", "--check", str(app_js)], capture_output=True, text=True)
    assert chk.returncode == 0, chk.stderr

    probe_js = tmp_path / "probe_i18n.mjs"
    probe_js.write_text(
        f"""
import assert from 'node:assert/strict';
import {{ readFileSync }} from 'node:fs';
import vm from 'node:vm';

const code = readFileSync({json.dumps(str(app_js))}, 'utf8');
const ctx = {{ globalThis: {{}}, URLSearchParams, Intl }};
ctx.globalThis = ctx;
vm.runInNewContext(code, ctx);
const api = ctx.RoshiGoogleMessagesSiteI18n;
assert.equal(api.SUPPORTED_LOCALES.length, 10);
assert.equal(api.resolveInitialLocale({{ search: '?lang=es-MX', navigatorLanguages: ['fr-FR'] }}), 'es');
assert.equal(api.resolveInitialLocale({{ search: '', storageLang: 'ar-EG', navigatorLanguages: ['en-US'] }}), 'ar');
assert.equal(api.resolveInitialLocale({{ search: '', storageLang: '', navigatorLanguages: ['ja-JP', 'en-US'] }}), 'ja');
assert.equal(api.resolveInitialLocale({{ search: '?lang=zz-INVALID', navigatorLanguages: ['pt-BR'] }}), 'pt');
assert.equal(api.resolveInitialLocale({{ search: '', navigatorLanguages: ['xx-UNKNOWN'] }}), 'en');
console.log('OK');
""",
        encoding="utf-8",
    )
    run = subprocess.run(["node", str(probe_js)], capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    assert "OK" in run.stdout


def test_dashboard_and_pairing_html_accessibility_and_locale_sync(tmp_path: Path) -> None:
    dash_html = render_dashboard_html({"mode": "local_only", "accounts": [], "vault": {}, "watch": {}})
    assert 'class="skip-link" href="#main-content"' in dash_html
    assert '<main id="main-content" tabindex="-1">' in dash_html
    assert 'aria-label="Sanctuary Views"' in dash_html
    assert 'role="dialog" aria-modal="true"' in dash_html
    assert 'for="lan-token-input"' in dash_html
    assert "syncDashboardDocumentLocale" in dash_html
    assert ":focus-visible" in dash_html

    pair_html = render_lan_signin_gate_html("Roshi's Google Messages MCP", canonical_hostname="roshi.messages.local").decode("utf-8")
    assert 'class="skip-link" href="#main-content"' in pair_html
    assert '<main id="main-content" tabindex="-1" class="card">' in pair_html
    assert 'for="tok-input"' in pair_html
    assert 'role="alert" aria-live="assertive"' in pair_html
    assert "syncPairingDocumentLocale" in pair_html
    assert ":focus-visible" in pair_html

    for label, html_doc in (("dashboard", dash_html), ("pair", pair_html)):
        scripts = re.findall(r"<script[^>]*>(.*?)</script>", html_doc, re.S)
        assert len(scripts) >= 1, label
        for idx, src in enumerate(scripts):
            if not src.strip():
                continue
            p = tmp_path / f"{label}_{idx}.js"
            p.write_text(src, encoding="utf-8")
            proc = subprocess.run(["node", "--check", str(p)], capture_output=True, text=True)
            assert proc.returncode == 0, f"{label}_{idx}: {proc.stderr}"

<#
.SYNOPSIS
  Zero-friction setup helper for Roshi's Google Messages MCP Antigravity Plugin & CLI (Windows).
.PARAMETER InstallPlugin
  Copy this plugin into ~/.gemini/config/plugins/roshi-google-messages-mcp for Antigravity auto-discovery.
.PARAMETER InstallChromium
  Download Playwright's bundled Chromium (only needed if Chrome/Edge is not installed on this machine).
#>
param(
    [switch]$InstallPlugin,
    [switch]$InstallChromium
)

$ErrorActionPreference = "Stop"
$RepoRoot = $PSScriptRoot

Write-Host "==> Checking Python..." -ForegroundColor Cyan
$py = Get-Command python -ErrorAction Stop
Write-Host "    Found: $($py.Source)"

Write-Host "==> Checking installed browsers (Chrome / Edge) for messages.google.com/web pairing..." -ForegroundColor Cyan
$chrome = @(
    "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
    "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
    "$env:LocalAppData\Google\Chrome\Application\chrome.exe",
    "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
    "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1

if ($chrome) {
    Write-Host "    Found system browser: $chrome (Playwright will reuse this directly!)" -ForegroundColor Green
} else {
    Write-Host "    No system Chrome/Edge detected — run with -InstallChromium if using live web pairing." -ForegroundColor Yellow
}

Write-Host "==> Pre-warming Python environment (mcp, httpx, playwright)..." -ForegroundColor Cyan
$VenvDir = Join-Path $env:USERPROFILE ".cache\roshi-google-messages-mcp\venv"
if (-not (Test-Path (Join-Path $VenvDir "Scripts\python.exe"))) {
    python -m venv $VenvDir
}
$VenvPy = Join-Path $VenvDir "Scripts\python.exe"
& $VenvPy -m pip install --quiet --upgrade pip
& $VenvPy -m pip install --quiet "mcp>=2.0.0" "httpx>=0.27.0" "playwright>=1.48.0"
if ($LASTEXITCODE -ne 0) {
    throw "pip install failed with exit code $LASTEXITCODE"
}
"ok" | Set-Content -Path (Join-Path $VenvDir ".deps_ready_v1") -Encoding ASCII
Write-Host "    Python environment ready at $VenvDir" -ForegroundColor Green

if ($InstallChromium) {
    Write-Host "==> Installing Playwright Chromium..." -ForegroundColor Cyan
    & $VenvPy -m playwright install chromium
}

if ($InstallPlugin) {
    $Target = Join-Path $env:USERPROFILE ".gemini\config\plugins\roshi-google-messages-mcp"
    Write-Host "==> Installing Roshi's Google Messages MCP plugin to $Target ..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Force -Path $Target | Out-Null
    $Items = @(
        "plugin.json",
        "mcp_config.json",
        "pyproject.toml",
        "README.md",
        "LICENSE",
        "bootstrap_mcp.py",
        "run_mcp.py",
        "setup.ps1",
        "setup.sh",
        "gmessages-tool.ps1",
        "assets",
        "rules",
        "skills",
        "gmessages_mcp"
    )
    foreach ($item in $Items) {
        $src = Join-Path $RepoRoot $item
        $dst = Join-Path $Target $item
        if (Test-Path $src) {
            if (Test-Path $dst) { Remove-Item -Recurse -Force $dst }
            Copy-Item -Recurse -Force $src $dst
        }
    }
    Get-ChildItem -Path $Target -Recurse -Directory -Filter "__pycache__" -ErrorAction SilentlyContinue |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "    Plugin installed!" -ForegroundColor Green
}

Write-Host ""
Write-Host "All set! Next steps:" -ForegroundColor Green
Write-Host "  - In Antigravity, ask: 'Run messages doctor and pair my Google Messages account'"
Write-Host "  - Pair messages.google.com/web: .\gmessages-tool.ps1 auth login --alias personal --mode web"
Write-Host "  - Import SMS Backup XML:        .\gmessages-tool.ps1 import-sms-backup path\to\sms.xml"
Write-Host "  - Redact 2FA OTPs & lock:       .\gmessages-tool.ps1 policy preset-on otp; .\gmessages-tool.ps1 policy lock"

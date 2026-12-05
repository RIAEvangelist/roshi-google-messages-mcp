<#
.SYNOPSIS
  Standalone CLI wrapper for Roshi's Google Messages MCP (no AI client required).
.EXAMPLE
  .\gmessages-tool.ps1 doctor
  .\gmessages-tool.ps1 auth login --alias personal --mode web
  .\gmessages-tool.ps1 conversations
  .\gmessages-tool.ps1 sync --all
  .\gmessages-tool.ps1 import-sms-backup "C:\Backups\sms-2026.xml"
  .\gmessages-tool.ps1 search "temple tea" --context 2
  .\gmessages-tool.ps1 export "Brother Kenji" --output "$HOME\GoogleMessagesExports\Kenji"
  .\gmessages-tool.ps1 policy preset-on otp
  .\gmessages-tool.ps1 policy lock
#>
$ErrorActionPreference = "Stop"
$RepoRoot = $PSScriptRoot
$VenvPy = Join-Path $env:USERPROFILE ".cache\roshi-google-messages-mcp\venv\Scripts\python.exe"
if (-not (Test-Path $VenvPy)) {
    $LocalVenvPy = Join-Path $RepoRoot ".venv\Scripts\python.exe"
    if (Test-Path $LocalVenvPy) {
        $VenvPy = $LocalVenvPy
    } else {
        Write-Host "[roshi-google-messages-mcp] Bootstrapping Python environment first..." -ForegroundColor Cyan
        & (Join-Path $RepoRoot "setup.ps1")
    }
}
$env:PYTHONPATH = $RepoRoot
& $VenvPy -m gmessages_mcp.cli @args
exit $LASTEXITCODE

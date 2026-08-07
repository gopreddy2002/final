# start.ps1 — ThreatMap full stack launcher (Windows PowerShell)
# Run from c:\ThreatMap with: powershell -ExecutionPolicy Bypass -File start.ps1
$ErrorActionPreference = "Continue"
Set-Location $PSScriptRoot

# ── Auto-restarting backend loop ──────────────────────────────────────────────
while ($true) {
    Write-Host "[$(Get-Date -Format 'HH:mm:ss')] Starting ThreatMap backend..." -ForegroundColor Cyan
    Push-Location ".\backend"
    & ".\venv\Scripts\uvicorn.exe" main:app `
        --host 0.0.0.0 `
        --port 8000 `
        --timeout-keep-alive 75 `
        --workers 1
    Pop-Location
    Write-Host "[$(Get-Date -Format 'HH:mm:ss')] Backend stopped. Restarting in 3 seconds..." -ForegroundColor Yellow
    Start-Sleep -Seconds 3
}

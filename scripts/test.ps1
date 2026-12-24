param([switch]$Browser)
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Python = Join-Path $Root '.venv\Scripts\python.exe'
if (!(Test-Path $Python)) { throw 'Run Start-Sentinel.cmd or scripts/setup.ps1 first.' }
Push-Location (Join-Path $Root 'backend')
try {
    & $Python -m unittest discover -s tests -v
    if ($LASTEXITCODE -ne 0) { throw 'Backend tests failed.' }
} finally { Pop-Location }
Push-Location (Join-Path $Root 'frontend')
try {
    & npm.cmd test
    if ($LASTEXITCODE -ne 0) { throw 'Frontend unit tests failed.' }
    & npm.cmd run build
    if ($LASTEXITCODE -ne 0) { throw 'Frontend build failed.' }
} finally { Pop-Location }
if ($Browser) {
    Push-Location (Join-Path $Root 'backend')
    try {
        & $Python -m playwright install chromium
        if ($LASTEXITCODE -ne 0) { throw 'Chromium installation failed.' }
        & $Python tests/browser_e2e.py
        if ($LASTEXITCODE -ne 0) { throw 'Browser test failed. Ensure port 8000 is free.' }
    } finally { Pop-Location }
}

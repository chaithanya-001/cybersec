$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
function Run-Checked {
    param([string]$Command, [string[]]$Arguments)
    & $Command @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Command failed: $Command (exit $LASTEXITCODE)" }
}
$Python = Join-Path $Root '.venv\Scripts\python.exe'
if (!(Test-Path $Python)) {
    if (Get-Command py.exe -ErrorAction SilentlyContinue) {
        Run-Checked 'py.exe' @('-3.12','-m','venv','.venv')
    } elseif (Get-Command python.exe -ErrorAction SilentlyContinue) {
        Run-Checked 'python.exe' @('-m','venv','.venv')
    } else { throw 'Install Python 3.12+ and add it to PATH.' }
}
if (!(Get-Command npm.cmd -ErrorAction SilentlyContinue)) { throw 'Install Node.js 22.12+ LTS, including npm.' }
Run-Checked $Python @('-m','pip','install','-r','backend\requirements-dev.txt')
Push-Location (Join-Path $Root 'frontend')
try {
    Run-Checked 'npm.cmd' @('ci','--no-fund','--no-audit')
    Run-Checked 'npm.cmd' @('run','build')
} finally { Pop-Location }
Push-Location (Join-Path $Root 'backend')
try { Run-Checked $Python @('-m','app.cli','init') } finally { Pop-Location }
Write-Host 'Setup complete. If this was the first run, save the one-time password shown above.' -ForegroundColor Green

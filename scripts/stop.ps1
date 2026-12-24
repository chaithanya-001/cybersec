$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$State = Join-Path $Root '.run\sentinel-process.json'
if (!(Test-Path $State)) { Write-Host 'No recorded Sentinel process.'; exit 0 }
$Saved = Get-Content $State -Raw | ConvertFrom-Json
$Process = Get-Process -Id $Saved.pid -ErrorAction SilentlyContinue
if (!$Process) { Remove-Item $State; Write-Host 'Sentinel was already stopped.'; exit 0 }
if ($Process.StartTime.ToUniversalTime().ToString('o') -ne $Saved.started -or $Process.Path -ne $Saved.path) {
    throw 'PID or process identity changed. Refusing to stop an unrelated process.'
}
# Terminate only this previously recorded process tree, not all Python processes.
& taskkill.exe /PID $Saved.pid /T /F
if ($LASTEXITCODE -ne 0) { throw 'Could not stop recorded server; inspect the process manually.' }
Remove-Item $State
Write-Host 'Sentinel stopped. The SQLite database has been retained.' -ForegroundColor Green

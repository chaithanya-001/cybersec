$Root = Split-Path -Parent $PSScriptRoot
$Python = Join-Path $Root '.venv\Scripts\python.exe'
if (!(Test-Path $Python)) { throw 'Run setup first.' }
Push-Location (Join-Path $Root 'backend')
try { & $Python -m app.cli assess; if ($LASTEXITCODE -ne 0) { throw 'Assessment failed.' } } finally { Pop-Location }

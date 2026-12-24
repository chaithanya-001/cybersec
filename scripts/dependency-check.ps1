$Root = Split-Path -Parent $PSScriptRoot
$Python = Join-Path $Root '.venv\Scripts\python.exe'
if (!(Test-Path $Python)) { throw 'Run setup first.' }
$Output = Join-Path $Root '.run'
New-Item -ItemType Directory -Path $Output -Force | Out-Null
Push-Location $Root
try {
    & $Python -m pip_audit -r backend/requirements.txt -f json -o .run/pip-audit.json
    $PythonStatus = $LASTEXITCODE
    Push-Location frontend
    try { & npm.cmd audit --json | Set-Content (Join-Path $Output 'npm-audit.json'); $NpmStatus=$LASTEXITCODE } finally { Pop-Location }
    Write-Host "pip-audit exit $PythonStatus; npm audit exit $NpmStatus. Review .run JSON reports (nonzero may mean findings or unavailable advisory service)."
    if ($PythonStatus -ne 0 -or $NpmStatus -ne 0) { exit 1 }
} finally { Pop-Location }

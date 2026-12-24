param([switch]$Rebuild, [switch]$NoBrowser)
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Run = Join-Path $Root '.run'
$Python = Join-Path $Root '.venv\Scripts\python.exe'
$State = Join-Path $Run 'sentinel-process.json'
New-Item -ItemType Directory -Path $Run -Force | Out-Null
if (Test-Path $State) {
    try {
        $saved = Get-Content $State -Raw | ConvertFrom-Json
        $existing = Get-Process -Id $saved.pid -ErrorAction SilentlyContinue
        if ($existing -and $existing.StartTime.ToUniversalTime().ToString('o') -eq $saved.started) {
            throw 'Sentinel already appears to be running. Use Stop-Sentinel.cmd before starting again.'
        }
    } catch {
        if ($_.Exception.Message -like 'Sentinel already*') { throw }
    }
    Remove-Item $State -ErrorAction SilentlyContinue
}
$Probe = New-Object Net.Sockets.TcpClient
try {
    $Probe.Connect('127.0.0.1',8000)
    $Taken = $true
} catch { $Taken = $false } finally { $Probe.Dispose() }
if ($Taken) { throw 'Port 8000 is occupied. Stop the existing service yourself or see the troubleshooting guide.' }
if ($Rebuild -or !(Test-Path $Python) -or !(Test-Path (Join-Path $Root 'frontend\dist\index.html'))) {
    & (Join-Path $PSScriptRoot 'setup.ps1')
}
# Local HTTP default. Do not expose this process on a public interface.
$env:SENTINEL_COOKIE_SECURE = '0'
Push-Location (Join-Path $Root 'backend')
try {
    & $Python -m app.cli init
    if ($LASTEXITCODE -ne 0) { throw 'Database initialization failed.' }
} finally { Pop-Location }
$p = Start-Process -FilePath $Python -ArgumentList '-m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers' -WorkingDirectory (Join-Path $Root 'backend') -RedirectStandardOutput (Join-Path $Run 'server.log') -RedirectStandardError (Join-Path $Run 'server-error.log') -PassThru -WindowStyle Hidden
@{pid=$p.Id;started=$p.StartTime.ToUniversalTime().ToString('o');path=$p.Path} | ConvertTo-Json | Set-Content $State -Encoding UTF8
$Ready = $false
for ($i=0;$i -lt 40;$i++) {
    if ($p.HasExited) { break }
    try {
        $health = Invoke-RestMethod 'http://127.0.0.1:8000/api/health' -TimeoutSec 2
        if ($health.status -eq 'ok' -and $health.initialized) { $Ready = $true; break }
    } catch { Start-Sleep -Milliseconds 500 }
}
if (!$Ready) { 
    & (Join-Path $PSScriptRoot 'stop.ps1')
    throw 'Server failed health check. Inspect .run\server-error.log.'
}
Write-Host 'Sentinel ZT: http://127.0.0.1:8000' -ForegroundColor Green
Write-Host 'API docs:    http://127.0.0.1:8000/docs'
if (!$NoBrowser) { Start-Process 'http://127.0.0.1:8000' }

@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\start.ps1"
if errorlevel 1 echo Startup failed. Review the message above and docs\TROUBLESHOOTING.md.
pause

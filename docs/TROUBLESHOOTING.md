# Windows deployment and troubleshooting

## Supported setup

Python 3.12, Node.js 22.12+ LTS, Windows 10/11 and PowerShell 5.1/7. Setup requires internet for PyPI/npm dependencies. After installation and frontend build, basic application operations do not call external services. Running audits or installing browser-test binaries does require network access.

1. Extract the archive, open its root directory and start via Start-Sentinel.cmd.
2. Keep the setup terminal open when the first password is shown. Passwords are random and are not written to a project log.
3. Open http://127.0.0.1:8000 in your browser.
4. Stop with Stop-Sentinel.cmd before deleting, moving, testing browser E2E or updating dependencies.

## Common issues

| Symptom | Action |
|---|---|
| Python not found | Install Python 3.12 with launcher. Run `py -3.12 --version`. Reopen terminal. |
| npm not found | Install current Node.js LTS (22.12+); run `node -v; npm -v`. Use npm.cmd in PowerShell if execution policies block npm.ps1. |
| Dependency install fails | Check internet/proxy/certificate trust; do not disable TLS validation. Rerun scripts/setup.ps1. |
| Port 8000 occupied | Stop the known app through Stop-Sentinel.cmd. Inspect your local processes with Task Manager. Do not kill an unrelated process. |
| Page shows API only | React build missing. Run scripts/setup.ps1 or `npm ci; npm run build` inside frontend; restart. |
| Browser opens but cannot sign in | Confirm first generated password, email admin@local.test, and correct address; check browser cookies, check /api/health. |
| HTTP 429 | Wait for the local 15-minute login throttle window. Do not disable checks. |
| HTTP 403 on saving | Reauthenticate. Use consistent host and port because cookies are origin-bound; verify account role. |
| App works but score unchanged | Review rule evidence. Edit the source record, then run assessment. Dashboard saved score tracks latest saved run, not unsaved changes. |
| PDF download appears small | It is a text-only, multi-page report (no remote assets). Open in any PDF reader. |
| Import rejected | Use the included normalized schema and allowed enums. Remove unknown properties; use unique record names per array. |
| E2E test port conflict | Stop the normal instance. E2E uses port 8000 and an isolated temp DB. |
| Dependency audit failed | Read .run/pip-audit.json and .run/npm-audit.json; failure can mean advisories or unavailable feed. |

## Start/stop manually

```powershell
cd backend
..\.venv\Scripts\python.exe -m app.cli init
..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers
```

Press Ctrl+C to stop. When using the background Windows script, the process ID, start timestamp and executable path are recorded in .run/sentinel-process.json; Stop-Sentinel only terminates the matching process tree. SQLite transactions/WAL protect consistency from abrupt shutdown, but regular backups and integrity verification are recommended.

## Data backup and recovery

1. Stop Sentinel through the script or Ctrl+C.
2. Copy the entire backend/data directory to a secure, access-restricted location. Do not copy a running DB without a consistent backup operation.
3. Restore into a stopped instance. Keep the DB and any WAL/SHM files together if present.
4. Run `python -m app.cli verify-audit` from backend using the virtualenv. Review any invalid chain.

If first-run credentials were lost, do not upload the database or credentials. Keep a backup, then use the local password reset command described below:

```powershell
cd backend
..\.venv\Scripts\python.exe -m app.cli reset-password --email admin@local.test
```

This requires local OS-level database access and prompts for a replacement password; it revokes existing sessions and logs the reset. It does not bypass application authentication remotely.

## Git workflow

The checked target was https://github.com/chaithanya-001/cybersec (empty public repository). Local commits are included in the versioned bundle when delivered. Do not push to a different repository without confirming it. Use GitHub authorization (Git Credential Manager or GitHub CLI login), never put a token in a command history, source file, or chat message. Confirm the remote and branch, review changes, then push only after approval.

```powershell
git clone path\to\repository.bundle Sentinel-ZT-git
cd Sentinel-ZT-git
git remote set-url origin https://github.com/chaithanya-001/cybersec.git
git status
git log --oneline
# after authenticated authorization and destination confirmation:
git push -u origin main
```

## Production boundary

This release is a local HTTP lab. Do not use --host 0.0.0.0, port forwarding, public tunnels, or a public cloud deployment as-is. Rework configuration, origin/host restrictions, HTTPS, secrets, identity federation, access control, logging and data retention for a reviewed deployment first.

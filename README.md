# Sentinel ZT — Zero Trust Security Management Platform

An original, local-first cybersecurity assessment and management application designed for an enterprise security portfolio. It implements a React security operations console, FastAPI REST services, a persistent SQLite database, evidence-based assessments, remediation workflows and defensive application testing.

**Scope:** Northstar Enterprise is a fictional lab. Azure and Microsoft Entra configurations are simulated or imported as normalized JSON. The application does not authenticate to Microsoft Graph, enforce tenant policies, scan network targets, verify third-party CVEs, or use a hosted AI model.

![Sentinel ZT executive dashboard](docs/screenshots/02-dashboard.png)

## Run locally on Windows

Requirements: Windows 10/11, Python 3.12 (recommended), Node.js 22.12+ LTS, and internet connectivity on the first setup for open-source dependencies. No cloud subscription, Azure account or AI token is required.

1. Extract the project archive to a normal folder outside OneDrive-synced or shared folders, or clone this repository once available.
2. Double-click **Start-Sentinel.cmd**. Alternatively, open PowerShell in the project folder and run:

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\start.ps1
   ```

   This creates a virtual environment, installs pinned backend dependencies, installs frontend dependencies from the lockfile, builds the React app, applies database migrations, seeds the sample enterprise, starts FastAPI on loopback, and opens the browser. The execution-policy override is scoped to this PowerShell process.
3. On a fresh database, a randomly generated password for **admin@local.test** is displayed once in the setup terminal. Store it privately. Sign in at **http://127.0.0.1:8000/** and change it in Administration.
4. Double-click **Stop-Sentinel.cmd** to stop only the recorded application process tree. Data persists in `backend/data/sentinel.sqlite3`.

**Frontend and API share port 8000 by default** so that authentication, CSRF and browser origin protections are consistent. API docs: http://127.0.0.1:8000/docs and http://127.0.0.1:8000/openapi.json. Port 3000 is optional for developer mode. See [Troubleshooting](docs/TROUBLESHOOTING.md).

### Manual developer setup (Windows PowerShell)

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements-dev.txt
cd frontend
npm ci
npm run build
cd ..\backend
..\.venv\Scripts\python.exe -m app.cli init
..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers
```

To use the Vite development frontend, leave the API running; in a second terminal run `cd frontend; npm run dev` and open http://127.0.0.1:3000. Vite proxies /api to port 8000. Keep both listeners on loopback.

## Demonstration walkthrough

1. **Executive dashboard:** view the actual seeded assessment score, identity readiness, risk severity, inventory counts, sign-in trend and incidents.
2. **Zero Trust assessment:** run all 20 deterministic controls. Inspect rule evidence; history stores each actual run. Network segments can be edited.
3. **Identity & access:** review a privileged identity and record retain, revoke (local simulated identity only), or investigate. Change its MFA readiness and rerun the assessment. The linked rule finding is marked resolved only after the evidence passes. Reintroduce the gap to see the same finding reopen.
4. **Asset inventory:** create/edit a simulated endpoint; assess managed state, encryption, patch readiness, compliance and public exposure.
5. **Security findings / vulnerabilities:** record a manual finding for the owned lab, classify it, assign owner and due date, record acceptance or remediation notes, and re-evaluate rule findings.
6. **Cloud security:** paste `examples/cloud-snapshot.json` into Import JSON. This imports normalized snapshots by name; inspect policy outcomes. No real tenant changes occur.
7. **Security monitoring:** simulate at least three authentication failure events for the same actor within 15 minutes to trigger an alert; actual console auth events are separately labeled local.
8. **Incident management:** create an incident from an alert, investigate, add notes, update ownership and status.
9. **Compliance & reports:** download executive PDF, risk register, access review, maturity, incidents and audit CSVs.
10. **Administration:** create local analyst and viewer accounts, review RBAC, change password, review actual database and hash-chain checks. Viewer mutation attempts are denied by the backend.

## Features and evidence

| Area | Implemented |
|---|---|
| Zero Trust | 20 control rules across seven domains, weighted posture score, maturity labels, snapshots, evidence-linked findings and reassessment |
| IAM | Enterprise identity inventory, risk factors, access reviews, MFA readiness, privilege and legacy authentication checks |
| Posture / vulnerabilities | Asset tracking, assessed findings, manual findings, 1–5 likelihood/impact scoring, owners/due dates, remediation and acceptance |
| Cloud | Local Azure resource/Entra policy schema, bounded JSON import, public access/logging/encryption/least privilege checks |
| Monitoring | Authentication records, simulation event API, same-source repeated-failure detection, alert states, incidents and investigation notes |
| Reporting | Calculated dashboard, security trends, NIST CSF 2.0 / CIS v8.1 illustrative mapping, safe CSV, self-contained PDF |
| Security | PBKDF2 hashes, opaque server-side sessions, RBAC, CSRF, origin restrictions, SQL parameterization, security headers, hash-chained audit logs |
| DevSecOps | SQLite migrations, Windows scripts, unittest API/DB/security suite, Node tests, Chromium E2E, advisory checks, GitHub Actions workflow |

## Project layout

```
backend/
  app/            FastAPI routers, validation, security, assessment, reporting
  migrations/     Versioned relational database migrations
  tests/          Unit, integration and browser tests
frontend/
  src/            React screens, UI components, API client, responsive styles
  tests/          JavaScript tests
scripts/          Windows setup, startup, shutdown, test, audit, scheduled assessment
examples/         Normalized sample cloud configuration
docs/             Architecture, security, API, demonstration, validation, interview materials
.github/workflows/ci.yml
```

## Test locally

Stop the running app before browser tests (they reserve local port 8000 and use a separate temporary database).

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\test.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\test.ps1 -Browser
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\dependency-check.ps1
```

Actual results from the build environment: see [Validation](docs/VALIDATION.md). CI is configured but has not run on GitHub until the repository is published.

## Automated assessment

Run `powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\run-assessment.ps1` on the installed local environment. It records a real snapshot and audit entry. You may create a Windows Task Scheduler task with this script under your local account at an appropriate interval; no external scheduler is required. The basic demo supports manual and command-triggered runs, not a built-in background job service.

## Documentation

- [Architecture and database](docs/ARCHITECTURE.md)
- [Security design, threat model, limitations](docs/SECURITY.md)
- [API and import reference](docs/API.md)
- [Troubleshooting and deployment](docs/TROUBLESHOOTING.md)
- [Validation and dependency checks](docs/VALIDATION.md)
- [Roadmap](docs/ROADMAP.md)
- [Resume and technical interview](docs/CAREER.md)
- [Screenshots](docs/screenshots/)
- [Sample exported reports](docs/samples/)

## Responsible use

Use only for systems and applications you own or are explicitly authorized to assess. All included checks are local/defensive. The platform is not a production security enforcement system, a penetration-testing tool, an official Azure assessment, or an independent compliance certification. It uses intentionally insecure **simulated configuration values** to generate useful lab findings; the app's own password is generated at initialization.

The public repository destination inspected for this project is `https://github.com/chaithanya-001/cybersec`; it was empty before development. Publishing requires confirmed destination and authenticated write authorization.

# Validation report — 24 December 2026

## Tested environment

Linux sandbox, Python 3.12.16, Node 24.24.0, npm 11.21.3, FastAPI 0.141.1, Uvicorn 0.52.1, React 19.3.1, Vite 7.3.8. SQLite in temporary directories; local Uvicorn server bound to 127.0.0.1:8000 during browser tests. Browser: Chromium obtained from an npm-distributed browser runtime for this environment; the normal Playwright browser download endpoint was unavailable here. The test script supports regular Playwright Chromium or SENTINEL_CHROMIUM path. No remote security targets were tested.

## Actual results

| Test | Actual result | Evidence |
|---|---|---|
| Python unittest (unit/API/auth/RBAC/DB/security/reporting) | 20 passed, 0 failed; 12.789 s final run | test-evidence/backend-tests.txt |
| Node tests | 5 passed, 0 failed | test-evidence/frontend-tests.txt |
| Vite production build | Passed; 1,671 modules transformed, 279.03 kB JS / 25.20 kB CSS before gzip | Build executed locally |
| Browser E2E | Passed: login, all 11 screens, run assessment, create asset, finding details, incident note, download PDF/CSV, viewer restrictions, mobile layout; no uncaught app errors | test-evidence/browser-tests.txt; screenshots/ |
| PDF structural and read check | Passed: 2 pages, A4, PDF 1.4; pdfinfo and pdftotext successfully read actual exported report | samples/executive-demo.pdf |
| CSV download | Passed: real risk-register data, UTF-8 BOM; formula-prefix handling unit tested | samples/risk-register-demo.csv |
| npm audit | Exit 0, 0 reported vulnerabilities (all dependency scopes scanned) | test-evidence/npm-audit.json |
| pip-audit production requirements | Exit 0, no known vulnerabilities found in resolved dependency report | test-evidence/pip-audit.json |
| Windows startup/shutdown | Scripts written, not executed on a Windows machine in this task | scripts/ |
| GitHub Actions | Workflow provided; not executed remotely unless pushed and CI runs | .github/workflows/ci.yml |

On an initial audit the reportlab dependency chain resolved to Pillow with a reported advisory and no fix listed. The project was revised to remove reportlab/Pillow entirely and use a dependency-free, escaped text-only PDF generator. Final pip-audit returned no known vulnerabilities. These are time-bound advisory snapshots, not a security guarantee. The installed test environment emitted a Starlette TestClient httpx deprecation warning but tests passed.

## Automated cases

- Password hashing, session token hash storage, session expiration, logout.
- Repeated failed login rate limit, invalid password, required client header.
- Unauthenticated API denials, viewer/analyst role enforcement, user creation and disabled account session revocation.
- Cross-origin/CSRF refusal and security headers.
- Input validation (range/unknown fields), safely parameterized literal strings and duplicate handling, sanitized validation details.
- Reproducible assessment, score improvement when MFA readiness changes, stable finding ID, verified closure, recurrence.
- Imported policy changes affecting live score and duplicate import rejection.
- Access review revoke within simulated data.
- Simulation failure threshold, no duplicate active alert, alert escalation and notes/status update.
- Report media types and filename/download; PDF literal escaping and structure; CSV formula sanitization.
- Audit hash-chain verification and tamper detection.
- Migration and seed idempotency, SQLite integrity.
- Password change revokes the active session.

## Screenshots

Actual built React application captured during browser test with fictional seed data, not mockups:
01 login, 02 executive dashboard, 03 Zero Trust assessment, 04 identity, 05 findings, 06 cloud, 07 monitoring, 08 incidents, 09 reporting, 10 administration, 11 responsive asset inventory. Browser test creates an extra lab endpoint; the mobile screenshot therefore reflects 11 rather than the initial 10 assets. No credentials are visible.

## Reproduce

Run scripts/test.ps1 and scripts/test.ps1 -Browser on Windows after installing dependencies. E2E requires port 8000 free and creates temporary credentials and DB, not modifying the normal database. Run scripts/dependency-check.ps1 to repeat advisory audits; results may change. On Linux: build frontend, then from backend run `python -m unittest discover -s tests -v`, `python tests/browser_e2e.py --screenshots`; from frontend run `npm test` and `npm audit`. Production checks are local and defensive, not an independent penetration test.

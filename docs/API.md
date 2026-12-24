# REST API reference

Default: http://127.0.0.1:8000. Human-readable offline API route list at /docs, full OpenAPI JSON at /openapi.json. No remote Swagger CDN is required. In production build, the React UI is served by FastAPI.

## Authentication

- POST /api/auth/login with JSON `{"email":"admin@local.test","password":"YOUR_GENERATED_PASSWORD"}` and `X-Sentinel-Client: local-console`.
- Browser receives HttpOnly `sentinel_session` cookie and a readable `sentinel_csrf` cookie. On every authenticated mutation, send the latter's value as `X-CSRF-Token`. No token goes in URL or localStorage.
- GET /api/auth/me returns only public account fields.
- POST /api/auth/logout clears cookies and revokes the session.
- POST /api/auth/password: old_password, new_password (12+ characters); revokes all of that account's sessions.

The local application uses first-party cookies by design. Do not add cross-origin CORS rules or expose it outside loopback.

## API endpoints

All except health and login require authentication. **W** = analyst/admin, **A** = admin only; unmarked endpoints are available to authenticated viewer/analyst/admin.

| Method | Route (prefix /api) | Purpose |
|---|---|---|
| GET | /health | Local API readiness |
| POST | /auth/login | Sign in |
| GET | /auth/me | Current account |
| POST | /auth/logout, /auth/password | Session and password |
| GET, POST | /users (A) | List/create platform users |
| PUT | /users/{id} (A) | Set role and active status |
| GET | /dashboard | Calculated overview |
| GET | /assessment | Live checks and saved history |
| POST | /assessment/run (W) | Evaluate and persist assessment |
| GET, POST | /identities | Read / create (W) enterprise identities |
| PUT | /identities/{id} (W) | Update identity snapshot |
| POST | /identities/{id}/review (W) | Record retain/revoke/investigate |
| GET | /reviews | Access review history |
| GET, POST | /assets | Read / create (W) asset |
| PUT | /assets/{id} (W) | Update asset |
| GET, POST | /policies | Read / create (W) policies |
| PUT | /policies/{id} (W) | Update policy |
| GET, POST | /cloud | Read / create (W) cloud resource |
| PUT | /cloud/{id} (W) | Update cloud resource |
| POST | /cloud/import (W) | Atomic normalized JSON import |
| GET, POST | /segments | Read / create (W) segment |
| PUT | /segments/{id} (W) | Update segment |
| GET, POST | /findings | Read / create (W) manual finding |
| PUT | /findings/{id} (W) | Owner, status, due date, notes |
| GET | /recommendations | Evidence-linked fallback recommendations |
| GET | /events?source=local or simulated&limit=250 | Filter recent events (max 500) |
| POST | /events/simulate (W) | Create labeled simulated event and correlate |
| GET | /alerts | Alert queue |
| PUT | /alerts/{id} (W) | Alert status |
| GET, POST | /incidents | Read / create (W) incident |
| PUT | /incidents/{id} (W) | Incident state/owner/summary |
| GET, POST | /incidents/{id}/notes | Read / add (W) notes |
| GET | /audit | Recent 500 audit records |
| GET | /audit/verify | Verify stored audit chain |
| GET | /compliance | Selected framework control mappings |
| GET | /reports/{kind}.csv | Risk register, access reviews, incidents, audit, maturity |
| GET | /reports/executive.pdf | Printable executive report |
| GET | /security/checks (A) | Local actual checks and saved advisory summaries |

CSV kinds: risk-register, access-reviews, incidents, audit, maturity. Use the UI downloads or authenticated requests.

## Cloud/Conditional Access import

Use the normalized JSON in `examples/cloud-snapshot.json` (paste it into the UI). This is **not** a raw Microsoft Graph export schema. The application accepts arrays of up to 100 per type, rejects unknown fields, applies each record by unique name (inserts or updates), forces source=imported, and writes the import audit record. The local input does not cause any network calls.

Policy scope values: all, privileged, guests, employees. Each flag is an assessment input; it does not represent actual Conditional Access policy evaluation in a tenant including exclusions, conditions, grant operators or report-only behavior.

## Responses

- 200 successful read/update, 201 created, 401 not signed in/expired, 403 role/CSRF/origin denial, 404 missing record, 409 duplicate or unresolved rule finding, 422 validation, 429 rate limited.
- Mutation error JSON contains `detail`; validation uses the location and safe message, not echoed inputs.
- UTC ISO-8601 timestamps are stored and shown with UTC labels.
- Report generation is on demand. Inputs to scoring are local, and saved assessment snapshots remain intact when later inventory changes occur.

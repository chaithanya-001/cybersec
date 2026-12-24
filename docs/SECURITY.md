# Security design and defensive assessment

## Security model

| Threat | Implemented mitigation | Residual concern |
|---|---|---|
| Password theft | Salted PBKDF2-HMAC-SHA256 hashes, 600,000 iterations; initial CSPRNG password, no plaintext stored | No local MFA yet; workstation compromise could expose DB/password hashes |
| Brute force | Failed login accounting per account and IP (5/account or 25/IP in rolling 15 minutes), generic denial response | Local denial-of-service via account lockout; distributed attacks not modeled |
| Session fixation / replay | Rotate login token, opaque 256-bit random tokens stored hashed; HttpOnly and SameSite=Strict session cookie; 8h expiry and 30m idle cutoff; revocation on logout/password/role changes | HTTP local default omits Secure; use TLS for any network deployment |
| CSRF | Per-session random CSRF token hash; matching custom header required for mutations; origin allowlist, cross-site write rejection and custom login header | Same-origin script compromise could send valid requests |
| Authorization | Server-side admin/analyst/viewer roles on routes; account disable and role update revoke sessions | Single organization; access to all records for authenticated roles, no per-resource ownership or multitenancy |
| Injection / XSS | Pydantic input constraints, reject unknown fields, parameterized SQLite values, React text rendering, no raw HTML data, sanitized validation errors, security headers and PDF/CSV escaping | Full DAST and formal pen-test not completed |
| Clickjacking / leakage | Frame denial, CSP, referrer policy, no-store for API, loopback binding, trusted hosts | CSP allows inline styles for charts; no TLS in local mode |
| Audit tampering | Mutation and audit record in the same transaction; linked SHA-256 hashes; verification route | Hash chain alone cannot prevent intentional DB rewrite with recomputed hashes, deletion of tail, or OS compromise; no external anchor |
| Supply chain | Python pins, npm lockfile, advisory checks, CI workflow | Advisory snapshots not a proof of no vulnerabilities; Python transitive dependencies not fully locked, audits need external feeds |
| Export injection | CSV formula-prefix escaping; PDF literal escaping in text-only PDF writer | Treat exports as sensitive; CSV consumer behavior varies |
| Unauthorized external actions | No scans, exploits, remote authentication or tenant enforcement | Only import permitted snapshots; user is responsible for authorization |

## Roles

| Operation | Viewer | Analyst | Admin |
|---|---:|---:|---:|
| Read inventory, controls, findings, dashboard, reports, events, audit | Yes | Yes | Yes |
| Create or update simulated identities, assets, CA/cloud/segments, access reviews | No | Yes | Yes |
| Run assessment, update findings, simulate events, manage incidents | No | Yes | Yes |
| Create/disable/change platform roles, security configuration checks | No | No | Yes |
| Change own password, sign out | Yes | Yes | Yes |

Enterprise identities are simulated data, separate from authenticated platform users. Revoking an enterprise identity is only a local inventory operation. No action reaches Entra ID. The platform never collects real tenant credentials.

## Local authorization and testing guidance

Perform tests only against your own local installation or with permission. Run the shipped unit, API integration and browser tests (temporary database). They verify login, refusal, throttling, CSRF and origin guards, role denials, session expiry, password hashing, database integrity, input validation, parameterized strings, assessment lifecycle, exports, audit verification and UI workflows. Tests use local synthetic data and do not perform external probing.

The Administration page evaluates SQLite quick_check, foreign_key_check, the audit chain, password hash configuration, Secure cookie flag, and availability of saved dependency advisory reports. It does **not** claim an automated OWASP full pass.

### OWASP Top 10:2025 defensive checklist

Reference: https://top10.owasp.org/2025/

- A01 Broken Access Control — role denials, CSRF, protected routes.
- A02 Security Misconfiguration — bind loopback, secure headers, production HTTPS; manual review required.
- A03 Software Supply Chain Failures — pinned direct requirements and npm lockfile, advisory tools; review CI actions and transitive dependencies.
- A04 Cryptographic Failures — passwords and session token hashes; TLS/encrypted storage remain production tasks.
- A05 Injection — typed validation, bound SQL fields, React escaping, formula-output mitigation.
- A06 Insecure Design — documented threat model and trust boundaries; independent review recommended.
- A07 Authentication Failures — salted KDF, expiry, throttling, revocation.
- A08 Software or Data Integrity Failures — audit hash chain and source labels; signed imports/anchoring not implemented.
- A09 Security Logging and Alerting Failures — auth/security events and repeated-failure alerts; external monitoring absent.
- A10 Mishandling of Exceptional Conditions — structured validation and bounded input; load/chaos testing not performed.

### Reference frameworks

The control labels map to selected categories of NIST CSF 2.0 (ID.AM, ID.RA, PR.AA, PR.DS, PR.PS, PR.IR, DE.CM, DE.AE) and CIS Controls v8.1 control groups. Mapping is an educational crosswalk, not full safeguard coverage or compliance verification.

- NIST CSF: https://www.nist.gov/cyberframework
- NIST SP 800-207, Zero Trust Architecture: https://csrc.nist.gov/publications/detail/sp/800-207/final
- CIS Controls v8.1: https://www.cisecurity.org/controls/v8-1
- OWASP application security verification: https://owasp.org/www-project-application-security-verification-standard/

## Before production

Do not deploy this demonstration as-is to the public internet. Require TLS/HSTS/Secure cookies behind a reviewed reverse proxy, rotate secrets, use real enterprise SSO/MFA and scoped roles, apply tenant isolation and least-privilege database roles, implement incident history with event integrity and external audit anchoring, define retention and redaction, add backup/restore, comprehensive security testing, continuous dependency checks and operational monitoring. Use documented Microsoft Graph permissions in a test tenant only after explicit consent and integration validation.

# Project roadmap

## v1.0 — Local lab (delivered)
- React console and modular FastAPI API; database migrations and simulated enterprise evidence.
- 20-control Zero Trust assessment, identity risk, asset and cloud configuration management.
- Access reviews, remediation tracking, alert correlation, investigations, reports.
- Local account security, audit verification, Windows startup/shutdown, offline API reference.
- Automated API, database, frontend and browser coverage; CI definition.

## v1.1 — Reliability and workflow improvements
- Fully resolved dependency lock with hashes, automated Software Bill of Materials, periodic audit ingestion.
- Scheduler and job state, record versioning, search pagination, explicit status-transition policies and incident SLA metrics.
- Configurable policy/risk weights with review workflow, differential assessment evidence, richer trend charts.
- Stronger bounded request streaming, full security test coverage and automated accessible UI checks.
- Signed audit checkpoints, encrypted backups and log retention.

## v2.0 — Authorized Azure / Entra read-only adapter
- Register dedicated app in a test tenant with least required permissions and administrator consent where applicable.
- Use official Microsoft Graph and Azure management APIs to retrieve permitted evidence, including CA policy state and identity configuration.
- Map Graph exports into normalized schema; preserve source IDs, timestamps, unknown states, collection errors and evidence integrity.
- Validate tenant authorization and test handling of throttling/partial permissions. Do not auto-change policies.
- Provide a consent and safety review before enabling integrations.

## v2.1 — Enterprise application security
- Federated SSO + application MFA, group-to-role mappings and scoped resource authorization.
- PostgreSQL, managed credentials, TLS, reverse proxy, worker isolation, tenant scoping, signed audit checkpoints, SIEM connector.
- Redaction, retention, performance and independent security review.

## v3 — Optional AI-assisted analyst workflow
- Add explicit opt-in external model adapter with redaction, evidence citations, cost controls and untrusted-input defenses.
- Require analyst confirmation; never allow model output to enforce live policy changes. Keep deterministic local rules and reproducible score as evidence layer.

## Release gates

Each release should include test logs, verified screenshots, documented limitations, known advisories, migration/rollback strategy, and approved destination before publishing. Do not represent simulated inventory as real cloud integration.

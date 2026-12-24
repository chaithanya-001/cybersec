# Architecture and data model

## C4-style component overview

```mermaid
flowchart LR
    U["Administrator / Analyst / Viewer"] -->|"Loopback browser"| UI["React security console"]
    UI -->|"Same-origin JSON and downloads"| API["FastAPI REST API"]
    API --> A["Auth + RBAC + CSRF"]
    A --> I["Inventory and policy services"]
    A --> O["Assessment and operations services"]
    A --> R["Reports and security checks"]
    I --> DB[("SQLite: relational state")]
    O --> DB
    R --> DB
    O --> E["Deterministic assessment engine"]
    E --> DB
    O --> C["15-minute event correlation"]
    C --> DB
    CLI["Local CLI / Windows Task Scheduler"] --> E
    I -.-> J["Simulated / imported configuration"]
    DB --> L["Hash-chained audit records"]
```

The default local topology serves the generated React application and REST endpoints from the same FastAPI process on 127.0.0.1:8000. Vite optionally provides port 3000 in development, forwarding /api to port 8000. SQLite avoids paid services and extra server setup. The UI never receives password hashes or session tokens as JSON.

## Authentication sequence

```mermaid
sequenceDiagram
    actor U as User
    participant B as Browser
    participant A as Auth API
    participant D as SQLite
    U->>B: Enter email and password
    B->>A: POST login (JSON, client header)
    A->>D: Check rate limits; lookup platform account
    A->>A: Verify PBKDF2 and active status
    A->>D: Store hashed random session + CSRF tokens; audit
    A-->>B: HttpOnly session cookie + readable CSRF cookie
    B->>A: Protected mutation with CSRF header
    A->>D: Validate expiry, role, token hashes and active status
    A->>D: Parameterized write and audit record
    A-->>B: Result
```

## Assessment & remediation

```mermaid
flowchart TD
    S["Inventory, policies, network and cloud snapshots"] --> E["20 control predicates + evidence"]
    E --> C["Per-control pass rate"]
    C --> W["Weighted posture score / maturity"]
    E --> F["Failure records with stable rule and target key"]
    F --> P["Prioritized risk register"]
    P --> R["Owner, due date, acceptance or remediation notes"]
    R --> X["Correct underlying simulated / imported configuration"]
    X --> S
    W --> H["Persist assessment snapshot"]
    E --> V["Re-evaluation: mark verified rule resolution or reopen recurrent gap"]
```

- Per-control score = round(100 × passed / applicable records); evidence missing means zero/not assessed. Global policy baseline predicates always evaluate a tenant baseline item.
- Overall score = rounded weighted mean of the 20 scores, including zero for not assessed. Weights (3–5) are local design assumptions, transparent in the control table. Bands: Initial 0–39; Developing 40–59; Defined 60–79; Managed 80–94; Optimized 95–100. Not an official NIST or CIS maturity rating.
- Rule risk = likelihood × impact × 4; severity chooses default likelihood/impact, with target criticality used for assets. Manual findings use analyst-selected likelihood, impact and severity. Score is not CVSS.
- Identity risk = 35 if not MFA-ready + 20 privileged + 25 legacy authentication + 15 stale/missing review + 25 for at least three recent failed sign-ins, capped at 100; inactive identities score zero. Privilege itself is a risk factor, not a confirmed compromise.
- Reassessment upserts by stable rule key. Rule findings require verified source correction; accepted and in-progress states persist until corrected. Missing entire evidence population is not considered resolution.
- Same-source failed authentication correlation uses a rolling 15-minute window, threshold three, suppresses duplicates while an active alert exists. There is no external scanning.
- Recommendations are deterministic and evidence-linked; no model or external credential required.

## Relational data

```mermaid
erDiagram
    USERS ||--o{ SESSIONS : owns
    IDENTITIES ||--o{ ACCESS_REVIEWS : reviewed
    ALERTS o|--o| INCIDENTS : escalates
    INCIDENTS ||--o{ INCIDENT_NOTES : contains
    USERS {
        int id PK
        string email UK
        string password_hash
        string role
        bool active
    }
    SESSIONS {
        string token_hash PK
        int user_id FK
        string csrf_hash
        string expires_at
        string last_seen
    }
    IDENTITIES {
        int id PK
        string email UK
        bool privileged
        bool mfa
        bool legacy_auth
    }
    ACCESS_REVIEWS {
        int id PK
        int identity_id FK
        string decision
        string reviewer
    }
    ALERTS {
        int id PK
        string dedupe_key UK
        string status
        string source
    }
    INCIDENTS {
        int id PK
        int alert_id FK
        string severity
        string status
    }
    INCIDENT_NOTES {
        int id PK
        int incident_id FK
        string note
    }
```

Other tables: assets, policies, cloud_configs, network_segments, findings, assessments, events, audit_logs, login_attempts, schema_migrations. Inventory sources label simulated or imported; local console events are labeled local. Findings identify underlying source targets through stable rule keys instead of a polymorphic FK. Audit records include previous and current hashes. The migration is in `backend/migrations/001_initial.sql` and is applied atomically, with a version record. Foreign keys, WAL, unique constraints and bounded SQLite lock waits support local durability.

## Deployment boundaries

Local single-tenant demonstration. Loopback is the default network boundary. No remote SaaS, payment or external AI. No live Microsoft integration. SQLite is appropriate for one workstation; PostgreSQL, reverse proxy/TLS, multi-tenant scoping and remote evidence ingestion are future production work.

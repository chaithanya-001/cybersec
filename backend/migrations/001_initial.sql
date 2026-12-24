CREATE TABLE users (
 id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE COLLATE NOCASE, display_name TEXT NOT NULL,
 password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','analyst','viewer')),
 active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)), created_at TEXT NOT NULL
);
CREATE TABLE sessions (
 token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 csrf_hash TEXT NOT NULL, expires_at TEXT NOT NULL, last_seen TEXT NOT NULL
);
CREATE TABLE login_attempts (id INTEGER PRIMARY KEY, account TEXT NOT NULL, ip TEXT NOT NULL, at TEXT NOT NULL, success INTEGER NOT NULL);
CREATE INDEX login_attempts_lookup ON login_attempts(account,ip,at);
CREATE TABLE identities (
 id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE COLLATE NOCASE, department TEXT NOT NULL,
 account_type TEXT NOT NULL CHECK(account_type IN ('employee','guest','service')),
 privileged INTEGER NOT NULL CHECK(privileged IN (0,1)), mfa INTEGER NOT NULL CHECK(mfa IN (0,1)),
 legacy_auth INTEGER NOT NULL CHECK(legacy_auth IN (0,1)), active INTEGER NOT NULL CHECK(active IN (0,1)),
 last_reviewed TEXT, source TEXT NOT NULL DEFAULT 'simulated'
);
CREATE TABLE assets (
 id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, kind TEXT NOT NULL, owner TEXT NOT NULL, criticality INTEGER NOT NULL CHECK(criticality BETWEEN 1 AND 5),
 managed INTEGER NOT NULL, encrypted INTEGER NOT NULL, patched INTEGER NOT NULL, compliant INTEGER NOT NULL,
 segment TEXT NOT NULL, internet_exposed INTEGER NOT NULL, source TEXT NOT NULL DEFAULT 'simulated'
);
CREATE TABLE policies (
 id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, scope TEXT NOT NULL,
 enabled INTEGER NOT NULL, mfa_required INTEGER NOT NULL, compliant_device INTEGER NOT NULL,
 block_legacy INTEGER NOT NULL, session_reauth INTEGER NOT NULL, exclude_privileged INTEGER NOT NULL,
 source TEXT NOT NULL DEFAULT 'simulated'
);
CREATE TABLE cloud_configs (
 id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, service TEXT NOT NULL, public_access INTEGER NOT NULL,
 encryption INTEGER NOT NULL, logging INTEGER NOT NULL, least_privilege INTEGER NOT NULL, source TEXT NOT NULL DEFAULT 'simulated'
);
CREATE TABLE network_segments (
 id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, default_deny INTEGER NOT NULL, isolated INTEGER NOT NULL, monitored INTEGER NOT NULL, source TEXT NOT NULL DEFAULT 'simulated'
);
CREATE TABLE findings (
 id INTEGER PRIMARY KEY, rule_key TEXT UNIQUE, title TEXT NOT NULL, domain TEXT NOT NULL, target TEXT NOT NULL,
 severity TEXT NOT NULL CHECK(severity IN ('critical','high','medium','low')), risk INTEGER NOT NULL CHECK(risk BETWEEN 0 AND 100),
 evidence TEXT NOT NULL, recommendation TEXT NOT NULL, framework TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('open','in_progress','accepted','resolved')),
 owner TEXT NOT NULL DEFAULT 'Unassigned', due_date TEXT, notes TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL, source TEXT NOT NULL, verified_at TEXT
);
CREATE INDEX findings_risk ON findings(status,risk);
CREATE TABLE assessments (
 id INTEGER PRIMARY KEY, at TEXT NOT NULL, score INTEGER NOT NULL, controls_json TEXT NOT NULL, findings_count INTEGER NOT NULL, actor TEXT NOT NULL
);
CREATE TABLE events (
 id INTEGER PRIMARY KEY, at TEXT NOT NULL, category TEXT NOT NULL, actor TEXT NOT NULL,
 target TEXT NOT NULL, outcome TEXT NOT NULL, location TEXT NOT NULL, detail TEXT NOT NULL, source TEXT NOT NULL
);
CREATE INDEX events_at ON events(at);
CREATE TABLE alerts (
 id INTEGER PRIMARY KEY, dedupe_key TEXT NOT NULL UNIQUE, title TEXT NOT NULL, severity TEXT NOT NULL,
 identity TEXT NOT NULL, evidence TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('new','acknowledged','closed')),
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL, source TEXT NOT NULL
);
CREATE TABLE incidents (
 id INTEGER PRIMARY KEY, alert_id INTEGER UNIQUE REFERENCES alerts(id), title TEXT NOT NULL, severity TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('open','investigating','contained','resolved')), owner TEXT NOT NULL,
 summary TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE incident_notes (
 id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
 at TEXT NOT NULL, author TEXT NOT NULL, note TEXT NOT NULL
);
CREATE TABLE access_reviews (
 id INTEGER PRIMARY KEY, identity_id INTEGER NOT NULL REFERENCES identities(id),
 at TEXT NOT NULL, reviewer TEXT NOT NULL, decision TEXT NOT NULL CHECK(decision IN ('retain','revoke','investigate')), note TEXT NOT NULL
);
CREATE TABLE audit_logs (
 id INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL,
 detail TEXT NOT NULL, previous_hash TEXT NOT NULL, entry_hash TEXT NOT NULL
);

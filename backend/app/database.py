import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from . import config

def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def connect(path=None):
    path = Path(path or config.DB_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=15, check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA busy_timeout=15000")
    return db

def migrate():
    with session() as db:
        db.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)")
        db.commit()
        for file in sorted((config.BASE / "migrations").glob("*.sql")):
            if not db.execute("SELECT 1 FROM schema_migrations WHERE version=?", (file.name,)).fetchone():
                # Each migration is atomic, including its version record.
                version = file.name.replace("'", "''")
                stamp = now()
                db.executescript("BEGIN IMMEDIATE;\n" + file.read_text(encoding="utf-8") + f"\nINSERT INTO schema_migrations VALUES ('{version}','{stamp}');\nCOMMIT;")
        db.execute("PRAGMA journal_mode=WAL")

@contextmanager
def session():
    db = connect()
    try:
        yield db
    finally:
        db.close()

def get_db():
    with session() as db:
        yield db

def rows(db, sql, args=()):
    return [dict(row) for row in db.execute(sql,args).fetchall()]

def one(db, sql, args=()):
    row = db.execute(sql,args).fetchone()
    return dict(row) if row else None

def insert(db, table, values):
    # All callers supply known, internal table/column names and bound values.
    cols = ",".join(values)
    marks = ",".join("?" for _ in values)
    return db.execute(f"INSERT INTO {table} ({cols}) VALUES ({marks})", tuple(values.values())).lastrowid

def update(db, table, identifier, values):
    sets = ",".join(f"{key}=?" for key in values)
    return db.execute(f"UPDATE {table} SET {sets} WHERE id=?", (*values.values(),identifier)).rowcount

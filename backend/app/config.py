from pathlib import Path
import os

BASE = Path(__file__).resolve().parents[1]
DB_PATH = Path(os.environ.get("SENTINEL_DB", str(BASE / "data" / "sentinel.sqlite3"))).resolve()
SESSION_HOURS = 8
IDLE_MINUTES = 30
COOKIE_NAME = "sentinel_session"
COOKIE_SECURE = os.environ.get("SENTINEL_COOKIE_SECURE", "0") == "1"
ALLOWED_ORIGINS = {"http://127.0.0.1:8000","http://localhost:8000","http://127.0.0.1:3000","http://localhost:3000"}
FRONTEND_DIST = BASE.parent / "frontend" / "dist"

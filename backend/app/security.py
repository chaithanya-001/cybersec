import hashlib, hmac, secrets
from datetime import datetime, timedelta, timezone
from fastapi import Depends, HTTPException, Request
from .database import get_db, one, now
from . import config

# PBKDF2-HMAC-SHA256 with unique 128-bit salt and versioned work factor.
ITERATIONS=600_000

def password_hash(password, salt=None):
    salt = salt or secrets.token_hex(16)
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), ITERATIONS).hex()
    return f"pbkdf2_sha256${ITERATIONS}${salt}${key}"

def verify_password(password, stored):
    try:
        algorithm, iterations, salt, expected = stored.split("$")
        if algorithm != "pbkdf2_sha256" or not 100_000 <= int(iterations) <= 2_000_000:
            return False
        actual = hashlib.pbkdf2_hmac("sha256",password.encode(),bytes.fromhex(salt),int(iterations)).hex()
        return hmac.compare_digest(actual,expected)
    except (ValueError,TypeError):
        return False

DUMMY_HASH=password_hash(secrets.token_urlsafe(32))

def hash_token(token):
    return hashlib.sha256(token.encode()).hexdigest()

def token():
    return secrets.token_urlsafe(32)

def public_user(user):
    return {k:user[k] for k in ("id","email","display_name","role","active")}

def current_user(request: Request, db=Depends(get_db)):
    raw=request.cookies.get(config.COOKIE_NAME)
    if not raw or len(raw)>100:
        raise HTTPException(401,"Authentication required")
    session=one(db,"SELECT s.*,u.email,u.display_name,u.role,u.active,u.id FROM sessions s JOIN users u ON u.id=s.user_id WHERE token_hash=?",(hash_token(raw),))
    if not session or not session["active"]:
        raise HTTPException(401,"Session expired or invalid")
    timestamp=datetime.now(timezone.utc)
    if datetime.fromisoformat(session["expires_at"]) <= timestamp or datetime.fromisoformat(session["last_seen"]) + timedelta(minutes=config.IDLE_MINUTES) <= timestamp:
        with db:
            db.execute("DELETE FROM sessions WHERE token_hash=?",(hash_token(raw),))
        raise HTTPException(401,"Session expired")
    if request.method not in ("GET","HEAD","OPTIONS"):
        csrf=request.headers.get("X-CSRF-Token","")
        if not csrf or len(csrf)>100 or not hmac.compare_digest(hash_token(csrf),session["csrf_hash"]):
            raise HTTPException(403,"CSRF validation failed")
    with db:
        db.execute("UPDATE sessions SET last_seen=? WHERE token_hash=?",(now(),hash_token(raw)))
    return session

def roles(*allowed):
    def authorize(user=Depends(current_user)):
        if user["role"] not in allowed:
            raise HTTPException(403,"Insufficient permissions")
        return user
    return authorize

writer=roles("admin","analyst")
admin=roles("admin")

from datetime import datetime, timedelta, timezone
import sqlite3
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from . import config
from .database import get_db, rows, one, insert, update, now
from .schemas import Login, UserCreate, UserChange, PasswordChange
from .security import current_user, admin, password_hash, verify_password, DUMMY_HASH, hash_token, token, public_user
from .audit import record
from .monitoring import event, detect_alerts

router=APIRouter(prefix="/api",tags=["Authentication and administration"])
CSRF_COOKIE="sentinel_csrf"

def clear(response):
    response.delete_cookie(config.COOKIE_NAME,path="/")
    response.delete_cookie(CSRF_COOKIE,path="/")

@router.post("/auth/login")
def login(body:Login, request:Request, response:Response, db=Depends(get_db)):
    # Non-simple custom header blocks cross-site form login. Origins additionally checked in middleware.
    if request.headers.get("X-Sentinel-Client")!="local-console":
        raise HTTPException(403,"Client header required")
    ip=request.client.host if request.client else "unknown"
    timestamp=datetime.now(timezone.utc)
    cutoff=(timestamp-timedelta(minutes=15)).isoformat(timespec="seconds")
    with db:
        db.execute("DELETE FROM login_attempts WHERE at<?",((timestamp-timedelta(days=1)).isoformat(timespec="seconds"),))
        db.execute("DELETE FROM sessions WHERE expires_at<?",(now(),))
        failures=one(db,"SELECT count(*) AS n FROM login_attempts WHERE at>=? AND success=0 AND account=?",(cutoff,body.email))["n"]
        ip_failures=one(db,"SELECT count(*) AS n FROM login_attempts WHERE at>=? AND success=0 AND ip=?",(cutoff,ip))["n"]
        if failures>=5 or ip_failures>=25:
            raise HTTPException(429,"Too many failed sign-ins. Try again in 15 minutes.")
        user=one(db,"SELECT * FROM users WHERE email=?",(body.email,))
        verified=verify_password(body.password,user["password_hash"] if user else DUMMY_HASH)
        success=bool(user and user["active"] and verified)
        insert(db,"login_attempts",dict(account=body.email,ip=ip,at=now(),success=int(success)))
        event(db,"authentication",body.email,"Sentinel console","success" if success else "failure","Local console","Application sign-in succeeded" if success else "Application sign-in denied")
        record(db,body.email,"auth.login" if success else "auth.failed","console","Local authentication")
        if not success:
            detect_alerts(db,"local")
        else:
            raw,csrf=token(),token()
            old=request.cookies.get(config.COOKIE_NAME)
            if old and len(old)<=100:
                db.execute("DELETE FROM sessions WHERE token_hash=?",(hash_token(old),))
            insert(db,"sessions",dict(token_hash=hash_token(raw),user_id=user["id"],csrf_hash=hash_token(csrf),
                    expires_at=(timestamp+timedelta(hours=config.SESSION_HOURS)).isoformat(timespec="seconds"),last_seen=now()))
    if not success:
        raise HTTPException(401,"Invalid email or password")
    options=dict(max_age=config.SESSION_HOURS*3600,secure=config.COOKIE_SECURE,samesite="strict",path="/")
    response.set_cookie(config.COOKIE_NAME,raw,httponly=True,**options)
    response.set_cookie(CSRF_COOKIE,csrf,httponly=False,**options)
    return public_user(user)

@router.get("/auth/me")
def me(user=Depends(current_user)):
    return public_user(user)

@router.post("/auth/logout")
def logout(request:Request,response:Response,user=Depends(current_user),db=Depends(get_db)):
    with db:
        db.execute("DELETE FROM sessions WHERE token_hash=?",(hash_token(request.cookies[config.COOKIE_NAME]),))
        record(db,user["email"],"auth.logout","console")
    clear(response)
    return {"ok":True}

@router.post("/auth/password")
def change_password(body:PasswordChange,response:Response,user=Depends(current_user),db=Depends(get_db)):
    u=one(db,"SELECT password_hash FROM users WHERE id=?",(user["id"],))
    if not verify_password(body.old_password,u["password_hash"]):
        raise HTTPException(400,"Current password is incorrect")
    if body.old_password==body.new_password: raise HTTPException(400,"Choose a different password")
    with db:
        update(db,"users",user["id"],{"password_hash":password_hash(body.new_password)})
        db.execute("DELETE FROM sessions WHERE user_id=?",(user["id"],))
        record(db,user["email"],"auth.password_changed",user["id"],"All sessions revoked")
    clear(response)
    return {"ok":True}

@router.get("/users")
def users(user=Depends(admin),db=Depends(get_db)):
    return rows(db,"SELECT id,email,display_name,role,active,created_at FROM users ORDER BY id")

@router.post("/users",status_code=201)
def create_user(body:UserCreate,user=Depends(admin),db=Depends(get_db)):
    try:
        with db:
            uid=insert(db,"users",dict(email=body.email,display_name=body.display_name,password_hash=password_hash(body.password),role=body.role,active=1,created_at=now()))
            record(db,user["email"],"user.create",uid,f"Role {body.role}")
    except sqlite3.IntegrityError:
        raise HTTPException(409,"Email already exists")
    return {"id":uid}

@router.put("/users/{uid}")
def edit_user(uid:int,body:UserChange,user=Depends(admin),db=Depends(get_db)):
    if uid==user["id"] and (not body.active or body.role!="admin"):
        raise HTTPException(400,"You cannot remove your own administrator access")
    if not one(db,"SELECT id FROM users WHERE id=?",(uid,)): raise HTTPException(404,"User not found")
    with db:
        update(db,"users",uid,body.model_dump())
        db.execute("DELETE FROM sessions WHERE user_id=?",(uid,))
        record(db,user["email"],"user.update",uid,f"Role {body.role}; active {body.active}; sessions revoked")
    return {"id":uid}

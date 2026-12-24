import hashlib, json
from .database import now, one, rows, insert

GENESIS = "0"*64

def digest(payload):
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",",":"), ensure_ascii=False).encode()).hexdigest()

def record(db, actor, action, target, detail=""):
    # Caller writes audit and mutation within the same transaction.
    last = one(db,"SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1")
    data = dict(at=now(),actor=actor,action=action,target=str(target),detail=str(detail),previous_hash=last["entry_hash"] if last else GENESIS)
    insert(db,"audit_logs",{**data,"entry_hash":digest(data)})

def verify(db):
    previous = GENESIS
    count = 0
    for row in rows(db,"SELECT * FROM audit_logs ORDER BY id"):
        count += 1
        data = {key:row[key] for key in ("at","actor","action","target","detail","previous_hash")}
        if row["previous_hash"] != previous or row["entry_hash"] != digest(data):
            return {"valid":False,"checked":count,"first_invalid_id":row["id"]}
        previous = row["entry_hash"]
    return {"valid":True,"checked":count,"first_invalid_id":None}

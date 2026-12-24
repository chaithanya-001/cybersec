"""Local defensive event correlation. No external probes or network calls."""
from datetime import datetime, timedelta, timezone
from .database import rows, one, insert, now

def detect_alerts(db, source=None):
    # Group only same-source simulated or actual local authentication events.
    # Window is relative to current time, and dedupe by source+actor+first event.
    cutoff=(datetime.now(timezone.utc)-timedelta(minutes=15)).isoformat(timespec="seconds")
    groups=rows(db,"SELECT actor,source,count(*) AS n,min(id) AS first_id FROM events WHERE category='authentication' AND outcome='failure' AND at>=? GROUP BY actor,source HAVING count(*)>=3",(cutoff,))
    created=0
    for group in groups:
        if source and group["source"]!=source:
            continue
        active=one(db,"SELECT id FROM alerts WHERE identity=? AND source=? AND status!='closed' AND title='Repeated failed sign-ins'",(group["actor"],group["source"]))
        if active: continue
        key=f"failed:{group['source']}:{group['actor']}:{group['first_id']}"
        if one(db,"SELECT id FROM alerts WHERE dedupe_key=?",(key,)): continue
        stamp=now()
        insert(db,"alerts",dict(dedupe_key=key,title="Repeated failed sign-ins",severity="high",identity=group["actor"],
                 evidence=f"{group['n']} failed sign-ins in rolling 15-minute window.",status="new",created_at=stamp,updated_at=stamp,source=group["source"]))
        created+=1
    return created

def event(db, category, actor, target, outcome, location, detail, source="local"):
    return insert(db,"events",dict(at=now(),category=category,actor=actor,target=target,outcome=outcome,location=location,detail=detail,source=source))

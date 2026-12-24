from fastapi import APIRouter, Depends, HTTPException, Query
from .database import rows, one, insert, update, get_db, now
from .security import current_user, writer
from .schemas import FindingCreate, FindingChange, EventCreate, AlertChange, IncidentCreate, IncidentChange, Note
from .assessment import run_assessment, latest, risk_score, FRAMEWORKS, evaluate
from .monitoring import event, detect_alerts
from .audit import record, verify

router=APIRouter(prefix="/api",tags=["Assessments and security operations"])

@router.get("/assessment")
def get_assessment(user=Depends(current_user),db=Depends(get_db)):
    previous=latest(db)
    controls,problems,score=evaluate(db)
    current={p["rule_key"]:(p["evidence"],p["risk"]) for p in problems}
    saved={r["rule_key"]:(r["evidence"],r["risk"]) for r in rows(db,"SELECT rule_key,evidence,risk FROM findings WHERE source='assessment' AND status!='resolved'")}
    return {"latest":previous,"live_score":score,"live_controls":controls,"live_failures":len(problems),
            "needs_assessment":not previous or previous["score"]!=score or previous["controls"]!=controls or current!=saved,
            "history":rows(db,"SELECT id,at,score,findings_count,actor FROM assessments ORDER BY id DESC LIMIT 30")[::-1]}
@router.post("/assessment/run")
def assess(user=Depends(writer),db=Depends(get_db)):
    with db:
        return run_assessment(db,user["email"])

@router.get("/findings")
def findings(user=Depends(current_user),db=Depends(get_db)):
    return rows(db,"SELECT * FROM findings ORDER BY CASE status WHEN 'resolved' THEN 1 ELSE 0 END,risk DESC,id DESC")
@router.post("/findings",status_code=201)
def create_finding(body:FindingCreate,user=Depends(writer),db=Depends(get_db)):
    data=body.model_dump(mode="json")
    score=risk_score(data.pop("likelihood"),data.pop("impact"))
    # Keep severity as analyst-reported and risk as likelihood x impact.
    with db:
        fid=insert(db,"findings",{**data,"risk":score,"status":"open","framework":FRAMEWORKS[body.domain],"source":"manual","created_at":now(),"updated_at":now()})
        record(db,user["email"],"finding.create",fid,body.domain)
    return {"id":fid}

@router.put("/findings/{identifier}")
def edit_finding(identifier:int,body:FindingChange,user=Depends(writer),db=Depends(get_db)):
    finding=one(db,"SELECT * FROM findings WHERE id=?",(identifier,))
    if not finding: raise HTTPException(404,"Finding not found")
    if finding["source"]=="assessment" and body.status=="resolved" and finding["status"]!="resolved":
        raise HTTPException(409,"Correct the source configuration and rerun the assessment to verify resolution")
    if body.status in ("accepted","resolved") and not body.notes.strip():
        raise HTTPException(422,"Document the risk acceptance or closure evidence")
    data=body.model_dump(mode="json")
    with db:
        update(db,"findings",identifier,{**data,"updated_at":now()})
        record(db,user["email"],"finding.update",identifier,body.status)
    return {"id":identifier}

@router.get("/recommendations")
def recommendations(user=Depends(current_user),db=Depends(get_db)):
    data=rows(db,"SELECT id,title,domain,target,risk,evidence,recommendation,framework,status FROM findings WHERE status IN ('open','in_progress') ORDER BY risk DESC,id LIMIT 50")
    return {"mode":"local deterministic rules (AI fallback; no external model)","items":data}

@router.get("/events")
def events(source:str|None=None,limit:int=Query(default=250,ge=1,le=500),user=Depends(current_user),db=Depends(get_db)):
    if source not in (None,"local","simulated"): raise HTTPException(422,"Invalid event source")
    return rows(db,"SELECT * FROM events "+("WHERE source=? " if source else "")+"ORDER BY at DESC,id DESC LIMIT ?",(source,limit) if source else (limit,))

@router.post("/events/simulate",status_code=201)
def simulate(body:EventCreate,user=Depends(writer),db=Depends(get_db)):
    with db:
        eid=event(db,**body.model_dump(),source="simulated")
        alerts=detect_alerts(db,"simulated")
        record(db,user["email"],"event.simulated",eid,f"{body.category}; {body.outcome}")
    return {"id":eid,"alerts_created":alerts}

@router.get("/alerts")
def alerts(user=Depends(current_user),db=Depends(get_db)):
    return rows(db,"SELECT * FROM alerts ORDER BY id DESC")
@router.put("/alerts/{identifier}")
def edit_alert(identifier:int,body:AlertChange,user=Depends(writer),db=Depends(get_db)):
    with db:
        if not update(db,"alerts",identifier,{"status":body.status,"updated_at":now()}): raise HTTPException(404,"Alert not found")
        record(db,user["email"],"alert.update",identifier,body.status)
    return {"id":identifier}

@router.get("/incidents")
def incidents(user=Depends(current_user),db=Depends(get_db)):
    return rows(db,"SELECT * FROM incidents ORDER BY id DESC")
@router.post("/incidents",status_code=201)
def create_incident(body:IncidentCreate,user=Depends(writer),db=Depends(get_db)):
    with db:
        if body.alert_id:
            if not one(db,"SELECT id FROM alerts WHERE id=?",(body.alert_id,)): raise HTTPException(404,"Alert not found")
            if one(db,"SELECT id FROM incidents WHERE alert_id=?",(body.alert_id,)): raise HTTPException(409,"Alert already has an incident")
        iid=insert(db,"incidents",{**body.model_dump(),"status":"open","created_at":now(),"updated_at":now()})
        if body.alert_id:
            update(db,"alerts",body.alert_id,{"status":"acknowledged","updated_at":now()})
        record(db,user["email"],"incident.create",iid,body.title)
    return {"id":iid}

@router.put("/incidents/{identifier}")
def edit_incident(identifier:int,body:IncidentChange,user=Depends(writer),db=Depends(get_db)):
    with db:
        if not update(db,"incidents",identifier,{**body.model_dump(),"updated_at":now()}): raise HTTPException(404,"Incident not found")
        record(db,user["email"],"incident.update",identifier,body.status)
    return {"id":identifier}

@router.get("/incidents/{identifier}/notes")
def get_notes(identifier:int,user=Depends(current_user),db=Depends(get_db)):
    if not one(db,"SELECT id FROM incidents WHERE id=?",(identifier,)): raise HTTPException(404,"Incident not found")
    return rows(db,"SELECT * FROM incident_notes WHERE incident_id=? ORDER BY id",(identifier,))
@router.post("/incidents/{identifier}/notes",status_code=201)
def add_note(identifier:int,body:Note,user=Depends(writer),db=Depends(get_db)):
    if not one(db,"SELECT id FROM incidents WHERE id=?",(identifier,)): raise HTTPException(404,"Incident not found")
    with db:
        nid=insert(db,"incident_notes",dict(incident_id=identifier,at=now(),author=user["email"],note=body.note))
        record(db,user["email"],"incident.note",identifier,f"Note {nid}")
    return {"id":nid}

@router.get("/audit")
def audit(user=Depends(current_user),db=Depends(get_db)):
    return rows(db,"SELECT id,at,actor,action,target,detail,entry_hash FROM audit_logs ORDER BY id DESC LIMIT 500")
@router.get("/audit/verify")
def verify_audit(user=Depends(current_user),db=Depends(get_db)):
    return verify(db)

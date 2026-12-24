import sqlite3
from fastapi import APIRouter, Depends, HTTPException
from .database import rows, one, insert, update, get_db, now
from .security import current_user, writer
from .schemas import Identity, Asset, Policy, CloudConfig, Segment, ImportBundle, Review
from .assessment import identity_risk
from .audit import record

router=APIRouter(prefix="/api",tags=["Identity, asset and configuration inventory"])

def save(db,table,body,user,identifier=None):
    data=body.model_dump()
    try:
        with db:
            if identifier is None:
                identifier=insert(db,table,data)
                operation="create"
            else:
                if not update(db,table,identifier,data): raise HTTPException(404,"Record not found")
                operation="update"
            record(db,user["email"],f"{table}.{operation}",identifier,data.get("name",""))
    except sqlite3.IntegrityError:
        raise HTTPException(409,"A record with this name or email already exists")
    return {"id":identifier}

@router.get("/identities")
def identities(user=Depends(current_user),db=Depends(get_db)):
    return identity_risk(db)
@router.post("/identities",status_code=201)
def create_identity(body:Identity,user=Depends(writer),db=Depends(get_db)):
    return save(db,"identities",body,user)
@router.put("/identities/{identifier}")
def edit_identity(identifier:int,body:Identity,user=Depends(writer),db=Depends(get_db)):
    return save(db,"identities",body,user,identifier)

@router.post("/identities/{identifier}/review",status_code=201)
def review_identity(identifier:int,body:Review,user=Depends(writer),db=Depends(get_db)):
    target=one(db,"SELECT * FROM identities WHERE id=?",(identifier,))
    if not target: raise HTTPException(404,"Identity not found")
    with db:
        rid=insert(db,"access_reviews",dict(identity_id=identifier,at=now(),reviewer=user["email"],decision=body.decision,note=body.note))
        if body.decision!="investigate":
            values={"last_reviewed":now()[:10]}
            if body.decision=="revoke": values["active"]=0
            update(db,"identities",identifier,values)
        record(db,user["email"],"identity.review",identifier,body.decision)
    return {"id":rid}
@router.get("/reviews")
def reviews(user=Depends(current_user),db=Depends(get_db)):
    return rows(db,"SELECT r.*,i.name,i.email FROM access_reviews r JOIN identities i ON i.id=r.identity_id ORDER BY r.id DESC")

@router.get("/assets")
def assets(user=Depends(current_user),db=Depends(get_db)):
    return rows(db,"SELECT * FROM assets ORDER BY criticality DESC,name")
@router.post("/assets",status_code=201)
def create_asset(body:Asset,user=Depends(writer),db=Depends(get_db)):
    return save(db,"assets",body,user)
@router.put("/assets/{identifier}")
def edit_asset(identifier:int,body:Asset,user=Depends(writer),db=Depends(get_db)):
    return save(db,"assets",body,user,identifier)

@router.get("/policies")
def policies(user=Depends(current_user),db=Depends(get_db)):
    return rows(db,"SELECT * FROM policies ORDER BY name")
@router.post("/policies",status_code=201)
def create_policy(body:Policy,user=Depends(writer),db=Depends(get_db)):
    return save(db,"policies",body,user)
@router.put("/policies/{identifier}")
def edit_policy(identifier:int,body:Policy,user=Depends(writer),db=Depends(get_db)):
    return save(db,"policies",body,user,identifier)

@router.get("/cloud")
def cloud(user=Depends(current_user),db=Depends(get_db)):
    return rows(db,"SELECT * FROM cloud_configs ORDER BY name")
@router.post("/cloud",status_code=201)
def create_cloud(body:CloudConfig,user=Depends(writer),db=Depends(get_db)):
    return save(db,"cloud_configs",body,user)
@router.put("/cloud/{identifier}")
def edit_cloud(identifier:int,body:CloudConfig,user=Depends(writer),db=Depends(get_db)):
    return save(db,"cloud_configs",body,user,identifier)

@router.get("/segments")
def segments(user=Depends(current_user),db=Depends(get_db)):
    return rows(db,"SELECT * FROM network_segments ORDER BY name")
@router.post("/segments",status_code=201)
def create_segment(body:Segment,user=Depends(writer),db=Depends(get_db)):
    return save(db,"network_segments",body,user)
@router.put("/segments/{identifier}")
def edit_segment(identifier:int,body:Segment,user=Depends(writer),db=Depends(get_db)):
    return save(db,"network_segments",body,user,identifier)

@router.post("/cloud/import")
def import_configs(body:ImportBundle,user=Depends(writer),db=Depends(get_db)):
    total=0
    with db:
        for table,items in [("policies",body.policies),("cloud_configs",body.cloud_configs),("network_segments",body.network_segments)]:
            seen=set()
            for item in items:
                data=item.model_dump(); data["source"]="imported"
                if data["name"] in seen: raise HTTPException(422,"Duplicate names in import")
                seen.add(data["name"])
                existing=one(db,f"SELECT id FROM {table} WHERE name=?",(data["name"],))
                if existing: update(db,table,existing["id"],data)
                else: insert(db,table,data)
                total+=1
        record(db,user["email"],"configuration.import","local JSON",f"Imported {total} records; not connected to Azure")
    return {"imported":total}

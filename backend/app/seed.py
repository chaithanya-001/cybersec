from datetime import datetime, timedelta, timezone
from .database import insert, one, now
from .assessment import run_assessment, FRAMEWORKS
from .monitoring import detect_alerts
from .audit import record

def seed(db):
    if one(db,"SELECT id FROM assessments LIMIT 1"):
        return False
    stamp=datetime.now(timezone.utc)
    date=lambda n:(stamp-timedelta(days=n)).date().isoformat()
    for name,email,dept,kind,priv,mfa,legacy,active,review in [
        ("Asha Menon","asha@northstar.example","Security","employee",1,1,0,1,12),
        ("Ravi Kumar","ravi@northstar.example","IT","employee",1,0,1,1,120),
        ("Meera Shah","meera@northstar.example","Finance","employee",0,1,0,1,28),
        ("Jordan Ellis","jordan@northstar.example","Engineering","employee",0,1,0,1,15),
        ("Nisha Rao","nisha@northstar.example","HR","employee",0,0,0,1,110),
        ("Luca Martin","luca@northstar.example","Engineering","employee",0,1,0,1,40),
        ("Sam Taylor","sam@partner.example","Vendor","guest",0,0,1,1,95),
        ("CI deployment","ci@northstar.example","Engineering","service",1,1,0,1,48),
        ("Data pipeline","pipeline@northstar.example","Data","service",0,1,0,1,21),
        ("Maya Chen","maya@northstar.example","Operations","employee",0,1,0,1,8),
        ("Former contractor","former@partner.example","Vendor","guest",0,0,0,0,None),
        ("Emergency admin","breakglass@northstar.example","Security","employee",1,0,0,1,10),
    ]:
        insert(db,"identities",dict(name=name,email=email,department=dept,account_type=kind,privileged=priv,mfa=mfa,legacy_auth=legacy,active=active,last_reviewed=date(review) if review is not None else None,source="simulated"))
    for name,kind,owner,crit,managed,enc,patched,comp,segment,exposed in [
        ("FIN-SQL-01","Server","Finance",5,1,1,1,1,"Production",0),
        ("ENG-WKS-014","Workstation","Engineering",3,1,1,0,0,"Corporate",0),
        ("HR-LT-003","Laptop","HR",4,1,0,1,0,"Corporate",0),
        ("AZ-APP-01","Cloud VM","IT",5,1,1,0,1,"Production",1),
        ("DEV-BUILD-02","Server","Engineering",4,1,1,1,1,"Development",0),
        ("FIN-LT-008","Laptop","Finance",4,1,1,1,1,"Corporate",0),
        ("VND-LT-001","Laptop","Vendor",2,0,0,0,0,"Guest",0),
        ("LOG-COLLECTOR","Server","Security",5,1,1,1,1,"Management",0),
        ("API-GATEWAY","Cloud VM","IT",5,1,1,1,1,"Production",1),
        ("OPS-LT-021","Laptop","Operations",3,1,1,1,1,"Corporate",0),
    ]:
        insert(db,"assets",dict(name=name,kind=kind,owner=owner,criticality=crit,managed=managed,encrypted=enc,patched=patched,compliant=comp,segment=segment,internet_exposed=exposed,source="simulated"))
    for name,scope,enabled,mfa,device,legacy,reauth,exclude in [
        ("Baseline MFA","all",1,1,0,0,0,1),
        ("Privileged access","privileged",1,1,1,1,1,0),
        ("Block legacy clients","all",1,0,0,1,0,0),
        ("Guest device trust","guests",0,1,1,0,1,0),
    ]:
        insert(db,"policies",dict(name=name,scope=scope,enabled=enabled,mfa_required=mfa,compliant_device=device,block_legacy=legacy,session_reauth=reauth,exclude_privileged=exclude,source="simulated"))
    for name,service,public,enc,logging,priv in [
        ("northstar-archive","Azure Storage",1,1,0,0),
        ("prod-key-vault","Azure Key Vault",0,1,1,1),
        ("finance-database","Azure SQL",0,1,1,1),
        ("corporate-tenant","Entra ID",0,1,0,0),
        ("app-compute","Azure VM",1,1,1,1),
    ]:
        insert(db,"cloud_configs",dict(name=name,service=service,public_access=public,encryption=enc,logging=logging,least_privilege=priv,source="simulated"))
    for name,deny,isolate,monitor in [("Production",1,1,1),("Corporate",1,1,1),("Development",0,0,1),("Guest",1,0,0),("Management",1,1,1)]:
        insert(db,"network_segments",dict(name=name,default_deny=deny,isolated=isolate,monitored=monitor,source="simulated"))
    for day in range(6,-1,-1):
        for j in range(4+day%3):
            at=(stamp-timedelta(days=day,minutes=40+j*11)).isoformat(timespec="seconds")
            insert(db,"events",dict(at=at,category="authentication",actor=["asha@northstar.example","meera@northstar.example","jordan@northstar.example"][j%3],target="Enterprise portal",outcome="success" if j%4 else "failure",location="Lab network",detail="Synthetic enterprise sign-in event",source="simulated"))
    for j in range(4):
        insert(db,"events",dict(at=(stamp-timedelta(minutes=1+j*2)).isoformat(timespec="seconds"),category="authentication",actor="ravi@northstar.example",target="Admin portal",outcome="failure",location="Unfamiliar lab zone",detail="Synthetic failed sign-in",source="simulated"))
    detect_alerts(db)
    alert=one(db,"SELECT id FROM alerts ORDER BY id LIMIT 1")
    if alert:
        iid=insert(db,"incidents",dict(alert_id=alert["id"],title="Privileged sign-in anomaly",severity="high",status="investigating",owner="SOC Tier 1",summary="Review simulated repeated failures for a privileged identity.",created_at=now(),updated_at=now()))
        insert(db,"incident_notes",dict(incident_id=iid,at=now(),author="Seed lab",note="Initial triage: check identity MFA readiness and confirm sign-in activity."))
    insert(db,"findings",dict(title="Unverified endpoint patch status",domain="Vulnerability",target="ENG-WKS-014",severity="medium",risk=48,
        evidence="Sample lab analyst report; vendor advisory has not been verified.",recommendation="Confirm software inventory and vendor patch guidance, then record verified remediation.",
        framework=FRAMEWORKS["Vulnerability"],status="open",owner="Endpoint team",created_at=now(),updated_at=now(),source="manual"))
    record(db,"system","lab.seed","enterprise","Simulated Northstar enterprise assets and events")
    run_assessment(db,"system")
    return True

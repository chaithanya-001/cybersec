"""Deterministic, evidence-backed local Zero Trust assessment and risk engine."""
import json
from datetime import datetime, timedelta, timezone
from .database import rows, one, insert, now, update
from .audit import record

FRAMEWORKS={
 "Identity":"NIST CSF PR.AA | CIS 5, 6",
 "Device":"NIST CSF ID.AM, PR.PS | CIS 1, 4, 7",
 "Network":"NIST CSF PR.IR, DE.CM | CIS 12, 13",
 "Application":"NIST CSF PR.AA, PR.PS | CIS 6, 16",
 "Data":"NIST CSF PR.DS | CIS 3",
 "Cloud":"NIST CSF PR.DS, PR.PS, DE.CM | CIS 3, 4, 8",
 "Monitoring":"NIST CSF DE.CM, DE.AE | CIS 8, 13",
 "Vulnerability":"NIST CSF ID.RA | CIS 7",
}
SEVERITY={"critical":(5,5),"high":(4,5),"medium":(3,3),"low":(2,2)}

def risk_score(likelihood, impact):
    return likelihood*impact*4

def maturity(score):
    return "Initial" if score<40 else "Developing" if score<60 else "Defined" if score<80 else "Managed" if score<95 else "Optimized"

def evaluate(db):
    controls=[]
    problems=[]
    identities=rows(db,"SELECT * FROM identities WHERE active=1")
    privileged=[i for i in identities if i["privileged"]]
    assets=rows(db,"SELECT * FROM assets")
    policies=rows(db,"SELECT * FROM policies WHERE enabled=1")
    cloud=rows(db,"SELECT * FROM cloud_configs")
    segments=rows(db,"SELECT * FROM network_segments")
    cutoff=(datetime.now(timezone.utc)-timedelta(days=90)).date().isoformat()

    def check(key,domain,label,weight,items,predicate,severity,recommendation,describe):
        passed=0
        for item in items:
            if predicate(item):
                passed+=1
            else:
                likelihood,impact=SEVERITY[severity]
                if "criticality" in item: impact=item["criticality"]
                problems.append(dict(rule_key=f"{key}:{item['id']}",title=label,domain=domain,target=item["name"],severity=severity,
                     risk=risk_score(likelihood,impact),evidence=describe(item),recommendation=recommendation,framework=FRAMEWORKS[domain],
                     source="assessment"))
        total=len(items)
        controls.append(dict(key=key,domain=domain,label=label,weight=weight,passed=passed,total=total,
                             score=round(100*passed/total) if total else 0,
                             status="not_assessed" if not total else "pass" if passed==total else "gap",framework=FRAMEWORKS[domain]))

    check("ID-MFA","Identity","MFA readiness",5,identities,lambda i:i["mfa"],"high","Enroll active accounts in appropriate strong MFA; validate enforcement through Conditional Access.",lambda i:f"{i['account_type']} account has MFA readiness disabled.")
    check("ID-PRIV","Identity","Privileged account MFA",5,privileged,lambda i:i["mfa"],"critical","Require strong MFA for privileged access and review emergency access separately.",lambda i:"Privileged identity is not marked MFA-ready.")
    check("ID-LEGACY","Identity","Legacy authentication blocked",4,identities,lambda i:not i["legacy_auth"],"high","Disable legacy authentication and migrate dependent applications to modern authentication.",lambda i:"Identity is marked as permitting legacy authentication.")
    check("ID-REVIEW","Identity","Timely access reviews",3,identities,lambda i:i["last_reviewed"] and i["last_reviewed"]>=cutoff,"medium","Perform and record an access review; remove access that is no longer justified.",lambda i:f"Last review: {i['last_reviewed'] or 'not recorded'}; target <= 90 days.")
    check("DEV-MANAGED","Device","Managed device inventory",4,assets,lambda a:a["managed"],"high","Enroll assets in device management and restrict unmanaged access.",lambda a:"Device management is not enabled.")
    check("DEV-COMP","Device","Device compliance",4,assets,lambda a:a["compliant"],"high","Validate endpoint baseline and require compliant devices for protected applications.",lambda a:"Asset is not marked compliant.")
    check("DEV-PATCH","Device","Patch baseline",4,assets,lambda a:a["patched"],"high","Validate vendor patch status, prioritize exposed or critical assets and retest.",lambda a:f"Patch baseline not met; asset criticality {a['criticality']}/5.")
    check("DATA-ENC","Data","Asset encryption",4,assets,lambda a:a["encrypted"],"high","Enable approved encryption at rest; verify recovery key handling.",lambda a:"Encryption at rest is not confirmed.")
    check("NET-DENY","Network","Default-deny segmentation",5,segments,lambda s:s["default_deny"],"high","Implement default-deny rules and explicit, documented allowed flows.",lambda s:"Segment permits traffic by default.")
    check("NET-ISO","Network","Segment isolation",4,segments,lambda s:s["isolated"],"high","Isolate trust zones; restrict cross-zone traffic to approved dependencies.",lambda s:"Segment isolation is not enabled.")
    check("NET-EXP","Network","Unnecessary public exposure",4,assets,lambda a:not a["internet_exposed"],"high","Review internet exposure; restrict access to approved gateways or private endpoints.",lambda a:f"Asset is marked internet-exposed in {a['segment']}.")
    # Global checks detect missing enforceable policies, not only misconfigured rows.
    all_scope=[p for p in policies if p["scope"]=="all"]
    global_item=[{"id":"tenant","name":"Tenant baseline","policies":all_scope}]
    check("CA-MFA","Application","Conditional Access MFA baseline",5,global_item,lambda x:any(p["mfa_required"] and not p["exclude_privileged"] for p in x["policies"]),"critical","Enable an all-scope MFA baseline without unreviewed privileged exclusions; test before enforcement.",lambda x:"No enabled all-scope policy requires MFA without privileged exclusion.")
    check("CA-LEGACY","Application","Conditional Access legacy authentication",4,global_item,lambda x:any(p["block_legacy"] and not p["exclude_privileged"] for p in x["policies"]),"high","Create and validate a legacy authentication blocking policy across in-scope identities.",lambda x:"No enabled all-scope policy blocks legacy authentication without privileged exclusion.")
    check("CA-DEVICE","Application","Conditional Access device trust",4,global_item,lambda x:any(p["compliant_device"] and not p["exclude_privileged"] for p in x["policies"]),"medium","Require managed/compliant devices where business requirements allow; use staged rollout.",lambda x:"No enabled all-scope baseline requires a compliant device.")
    check("CA-SESSION","Application","Continuous session verification",3,global_item,lambda x:any(p["session_reauth"] and not p["exclude_privileged"] for p in x["policies"]),"medium","Define sign-in frequency and validate session risk controls with real tenant evidence.",lambda x:"No enabled all-scope policy declares a reauthentication requirement.")
    check("CL-PUBLIC","Cloud","Cloud public access restricted",5,cloud,lambda c:not c["public_access"],"critical","Restrict public access and review approved exceptions; use private networking where appropriate.",lambda c:f"{c['service']} configuration indicates public access is enabled.")
    check("CL-ENC","Cloud","Cloud encryption enabled",4,cloud,lambda c:c["encryption"],"high","Enable service-appropriate encryption at rest and validate key configuration.",lambda c:f"{c['service']} configuration does not confirm encryption.")
    check("CL-PRIV","Cloud","Cloud least privilege",5,cloud,lambda c:c["least_privilege"],"high","Review role assignments; reduce standing privileges and scope permissions.",lambda c:f"{c['service']} configuration indicates excessive permissions.")
    check("CL-LOG","Monitoring","Cloud activity logging",4,cloud,lambda c:c["logging"],"medium","Enable diagnostic logging and validate collection and retention.",lambda c:f"{c['service']} logging is not enabled.")
    check("NET-MON","Monitoring","Network monitoring",3,segments,lambda s:s["monitored"],"medium","Enable zone-level monitoring and route events to a monitored destination.",lambda s:"Segment monitoring disabled.")
    score=round(sum(c["score"]*c["weight"] for c in controls)/sum(c["weight"] for c in controls))
    return controls,problems,score

def run_assessment(db, actor):
    controls,problems,score=evaluate(db)
    stamp=now()
    active_keys={p["rule_key"] for p in problems}
    existing={r["rule_key"]:r for r in rows(db,"SELECT * FROM findings WHERE source='assessment'")}
    for p in problems:
        previous=existing.get(p["rule_key"])
        if previous:
            # Reopen a resolved finding if evidence recurs; preserve accepted/in-progress decisions.
            status="open" if previous["status"]=="resolved" else previous["status"]
            update(db,"findings",previous["id"],{**p,"status":status,"updated_at":stamp,"verified_at":None})
        else:
            insert(db,"findings",{**p,"status":"open","created_at":stamp,"updated_at":stamp})
    assessed_keys={c["key"] for c in controls if c["total"]>0}
    for key, previous in existing.items():
        # Never declare resolution for a control with no evidence.
        if key not in active_keys and key.split(":")[0] in assessed_keys and previous["status"]!="resolved":
            update(db,"findings",previous["id"],{"status":"resolved","updated_at":stamp,"verified_at":stamp})
    aid=insert(db,"assessments",dict(at=stamp,score=score,controls_json=json.dumps(controls),findings_count=len(problems),actor=actor))
    record(db,actor,"assessment.run",aid,f"Score {score}; {len(problems)} rule failures")
    return {"id":aid,"at":stamp,"score":score,"maturity":maturity(score),"controls":controls,"findings_count":len(problems)}

def latest(db):
    r=one(db,"SELECT * FROM assessments ORDER BY id DESC LIMIT 1")
    if r:
        r["controls"]=json.loads(r.pop("controls_json"))
        r["maturity"]=maturity(r["score"])
    return r

def identity_risk(db):
    result=[]
    recent=(datetime.now(timezone.utc)-timedelta(hours=24)).isoformat(timespec="seconds")
    for i in rows(db,"SELECT * FROM identities ORDER BY name"):
        failed=one(db,"SELECT count(*) AS n FROM events WHERE category='authentication' AND outcome='failure' AND lower(actor)=lower(?) AND at>=?",(i["email"],recent))["n"]
        factors=[]
        if i["active"]:
            if not i["mfa"]: factors.append(("MFA not ready",35))
            if i["privileged"]: factors.append(("Privileged account",20))
            if i["legacy_auth"]: factors.append(("Legacy authentication",25))
            if not i["last_reviewed"] or i["last_reviewed"]<(datetime.now(timezone.utc)-timedelta(days=90)).date().isoformat(): factors.append(("Review overdue",15))
            if failed>=3: factors.append(("Repeated authentication failures",25))
        i["risk"]=min(100,sum(v for _,v in factors))
        i["risk_factors"]=[name for name,_ in factors]
        i["failed_24h"]=failed
        result.append(i)
    return sorted(result,key=lambda item:(-item["risk"],item["name"]))

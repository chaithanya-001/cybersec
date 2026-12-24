import csv, io, json
from collections import Counter
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from .pdf import Report
from .database import rows, one, get_db, now
from .assessment import latest, identity_risk, FRAMEWORKS
from .security import current_user, admin
from .audit import verify
from . import config

router=APIRouter(prefix="/api",tags=["Reporting and defensive verification"])

def dashboard_data(db):
    stats=one(db,"SELECT count(*) AS total,sum(CASE WHEN active=1 THEN 1 ELSE 0 END) AS active,sum(CASE WHEN active=1 AND mfa=1 THEN 1 ELSE 0 END) AS mfa FROM identities")
    open_findings=rows(db,"SELECT * FROM findings WHERE status!='resolved' ORDER BY risk DESC,id DESC")
    breakdown=Counter(f["severity"] for f in open_findings)
    assessment=latest(db)
    domains={}
    if assessment:
        for c in assessment["controls"]:
            d=domains.setdefault(c["domain"],[0,0])
            d[0]+=c["score"]*c["weight"]; d[1]+=c["weight"]
    dates=[(datetime.now(timezone.utc)-timedelta(days=i)).date().isoformat() for i in range(6,-1,-1)]
    counts=rows(db,"SELECT substr(at,1,10) AS day,source,outcome,count(*) AS n FROM events WHERE category='authentication' AND at>=? GROUP BY day,source,outcome",(dates[0],))
    series=[{"day":d,"simulated_success":0,"simulated_failure":0,"local_success":0,"local_failure":0} for d in dates]
    by_day={d["day"]:d for d in series}
    for row in counts:
        key=row["source"]+"_"+row["outcome"]
        if row["day"] in by_day and key in by_day[row["day"]]: by_day[row["day"]][key]=row["n"]
    identity_risks=identity_risk(db)
    return {
      "assessment":assessment and {k:assessment[k] for k in ("id","at","score","maturity","findings_count")},
      "identity_count":stats["total"],"active_identities":stats["active"] or 0,
      "mfa_ready":stats["mfa"] or 0,"mfa_coverage":round(100*(stats["mfa"] or 0)/stats["active"]) if stats["active"] else 0,
      "assets":one(db,"SELECT count(*) AS n FROM assets")["n"],
      "open_findings":len(open_findings),"critical_findings":breakdown["critical"],
      "open_alerts":one(db,"SELECT count(*) AS n FROM alerts WHERE status!='closed'")["n"],
      "active_incidents":one(db,"SELECT count(*) AS n FROM incidents WHERE status!='resolved'")["n"],
      "high_risk_identities":sum(i["risk"]>=60 for i in identity_risks),
      "severity":{k:breakdown[k] for k in ("critical","high","medium","low")},
      "domains":[{"name":name,"score":round(points/weight)} for name,(points,weight) in domains.items()],
      "events":series,"top_findings":open_findings[:6],
      "assessment_history":rows(db,"SELECT id,at,score,findings_count FROM assessments ORDER BY id DESC LIMIT 14")[::-1],
      "mode":"Local lab · simulated inventory; actual console audit events"
    }

@router.get("/dashboard")
def dashboard(user=Depends(current_user),db=Depends(get_db)):
    return dashboard_data(db)

@router.get("/compliance")
def compliance(user=Depends(current_user),db=Depends(get_db)):
    assessment=latest(db)
    return {"disclaimer":"Illustrative control mapping, not a certification or full framework assessment.",
      "frameworks":["NIST CSF 2.0","CIS Controls v8.1"],
      "controls":assessment["controls"] if assessment else [],
      "sources":["https://www.nist.gov/cyberframework","https://www.cisecurity.org/controls/v8-1"]}

CSV_QUERIES={
 "risk-register":"SELECT id,title,domain,target,severity,risk,status,owner,due_date,evidence,recommendation,framework,source,verified_at FROM findings ORDER BY risk DESC",
 "access-reviews":"SELECT r.id,i.email,r.at,r.reviewer,r.decision,r.note FROM access_reviews r JOIN identities i ON i.id=r.identity_id ORDER BY r.id DESC",
 "incidents":"SELECT id,title,severity,status,owner,summary,created_at,updated_at FROM incidents ORDER BY id DESC",
 "audit":"SELECT id,at,actor,action,target,detail,entry_hash,previous_hash FROM audit_logs ORDER BY id",
 "maturity":"SELECT id,at,score,findings_count,actor FROM assessments ORDER BY id",
}
CSV_HEADERS={
 "risk-register":["id","title","domain","target","severity","risk","status","owner","due_date","evidence","recommendation","framework","source","verified_at"],
 "access-reviews":["id","email","at","reviewer","decision","note"],
 "incidents":["id","title","severity","status","owner","summary","created_at","updated_at"],
 "audit":["id","at","actor","action","target","detail","entry_hash","previous_hash"],
 "maturity":["id","at","score","findings_count","actor"],
}

def csv_value(value):
    if value is None: return ""
    if isinstance(value,str) and (value.lstrip().startswith(("=","+","-","@")) or value.startswith(("\t","\r","\n"))):
        return "'"+value
    return value

@router.get("/reports/{kind}.csv")
def report_csv(kind:str,user=Depends(current_user),db=Depends(get_db)):
    if kind not in CSV_QUERIES: raise HTTPException(404,"Report not found")
    data=rows(db,CSV_QUERIES[kind])
    out=io.StringIO(newline="")
    writer=csv.writer(out)
    header=CSV_HEADERS[kind]; writer.writerow(header)
    writer.writerows([[csv_value(row[key]) for key in header] for row in data])
    return StreamingResponse(iter([out.getvalue().encode("utf-8-sig")]),media_type="text/csv",headers={"Content-Disposition":f'attachment; filename="{kind}.csv"'})

@router.get("/reports/executive.pdf")
def report_pdf(user=Depends(current_user),db=Depends(get_db)):
    d=dashboard_data(db); a=latest(db)
    report=Report("Executive security report",f"Generated {now()} | Local lab; simulated inventory and authentic console events. Not a compliance certification.")
    report.heading("Security posture overview")
    for label,value in [
        ("Last assessment score",str(a["score"])+"/100" if a else "No assessment"),
        ("Maturity",a["maturity"] if a else "Not assessed"),
        ("Unresolved findings",d["open_findings"]),("Critical findings",d["critical_findings"]),
        ("MFA readiness",f'{d["mfa_ready"]}/{d["active_identities"]} ({d["mfa_coverage"]}%)'),
        ("Active incidents",d["active_incidents"])]:
        report.paragraph(f"{label}: {value}",bold=True)
    report.heading("Control coverage")
    for r in d["domains"]: report.paragraph(f'{r["name"]}: {r["score"]}/100')
    report.heading("Priority risk register (top 10)")
    for f in rows(db,"SELECT * FROM findings WHERE status!='resolved' ORDER BY risk DESC LIMIT 10"):
        report.room(65)
        report.paragraph(f'{f["risk"]}/100 | {f["title"]} | {f["target"]}',bold=True)
        report.paragraph(f'Owner: {f["owner"]} | Status: {f["status"]} | {f["framework"]}',size=9,indent=10)
        report.paragraph(f['recommendation'],indent=10)
    report.heading("Methodology")
    report.paragraph("Control scores are observed pass rates weighted by locally configured importance. Unknown or absent evidence is scored zero. Risk is likelihood x impact x 4, not CVSS. NIST CSF 2.0 and CIS Controls v8.1 mappings are illustrative. Verify actual tenant posture independently.")
    return StreamingResponse(report.build(),media_type="application/pdf",headers={"Content-Disposition":'attachment; filename="sentinel-executive.pdf"'})

@router.get("/security/checks")
def security_checks(user=Depends(admin),db=Depends(get_db)):
    audit=verify(db)
    fk=db.execute("PRAGMA foreign_key_check").fetchall()
    integrity=db.execute("PRAGMA quick_check").fetchone()[0]
    hashes=rows(db,"SELECT password_hash FROM users")
    hashed=all(h["password_hash"].startswith("pbkdf2_sha256$600000$") for h in hashes)
    advisory=[]
    for name,filename in [("Python","pip-audit.json"),("JavaScript","npm-audit.json")]:
        path=config.BASE.parent/".run"/filename
        try:
            if path.stat().st_size>5_000_000: raise ValueError("report too large")
            raw=json.loads(path.read_text(encoding="utf-8-sig"))
            if name=="Python":
                count=sum(len(dep.get("vulns",[])) for dep in raw["dependencies"])
            else: count=raw["metadata"]["vulnerabilities"]["total"]
            stamp=datetime.fromtimestamp(path.stat().st_mtime,timezone.utc).isoformat(timespec="seconds")
            advisory.append({"name":name+" dependency advisory report","status":"warning" if count else "pass","detail":f"{count} advisories in saved report from {stamp}; rerun to refresh."})
        except (OSError,ValueError,KeyError,TypeError):
            advisory.append({"name":name+" dependency advisory report","status":"manual","detail":"No readable local report. Run scripts/dependency-check.ps1."})
    return {"checks":[
       {"name":"Database integrity","status":"pass" if integrity=="ok" and not fk else "fail","detail":"SQLite quick_check and foreign_key_check"},
       {"name":"Audit hash chain","status":"pass" if audit["valid"] else "fail","detail":f'{audit["checked"]} entries checked; not externally anchored'},
       {"name":"Password hash configuration","status":"pass" if hashes and hashed else "fail","detail":"PBKDF2-HMAC-SHA256; configured work factor; no password exposure"},
       {"name":"Secure cookie flag","status":"pass" if config.COOKIE_SECURE else "warning","detail":"Local HTTP mode deliberately omits Secure. Use HTTPS and enable SENTINEL_COOKIE_SECURE for deployment."},
       *advisory,
       {"name":"OWASP verification","status":"manual","detail":"Run automated API and browser tests; review remaining categories using the security test guide."}
    ]}

import io
import os
import tempfile
import unittest
from pathlib import Path
from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient
from app import config
from app.main import app
from app.database import migrate, session, insert, one, now
from app.security import password_hash, verify_password
from app.seed import seed
from app.audit import verify
from app.assessment import risk_score, maturity
from app.reporting import csv_value

PASSWORD="TestOnly-RandomPass-0001"
CLIENT={"X-Sentinel-Client":"local-console"}

class SentinelTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.old_db=config.DB_PATH
        config.DB_PATH=Path(self.temp.name)/"test.sqlite3"
        migrate()
        with session() as db, db:
            for role in ("admin","analyst","viewer"):
                insert(db,"users",dict(email=f"{role}@local.test",display_name=role.title(),role=role,password_hash=password_hash(PASSWORD),created_at=now(),active=1))
            seed(db)
        self.client=TestClient(app)
        self.client.__enter__()
    def tearDown(self):
        self.client.__exit__(None,None,None)
        config.DB_PATH=self.old_db
        self.temp.cleanup()
    def auth(self,role="admin"):
        self.client.cookies.clear()
        r=self.client.post("/api/auth/login",json={"email":role+"@local.test","password":PASSWORD},headers=CLIENT)
        self.assertEqual(r.status_code,200,r.text)
        return {"X-CSRF-Token":self.client.cookies["sentinel_csrf"],**CLIENT}
    def get(self,path):
        return self.client.get("/api"+path)
    def test_login_cookie_and_logout(self):
        h=self.auth()
        self.assertEqual(self.get("/auth/me").json()["role"],"admin")
        self.assertEqual(self.get("/dashboard").status_code,200)
        self.assertEqual(self.client.post("/api/auth/logout",headers=h).status_code,200)
        self.assertEqual(self.get("/dashboard").status_code,401)
    def test_unauthenticated_protected_routes(self):
        for path in ["/dashboard","/identities","/findings","/users","/audit","/reports/executive.pdf"]:
            self.assertEqual(self.get(path).status_code,401,path)
    def test_login_headers_and_invalid_password(self):
        self.assertEqual(self.client.post("/api/auth/login",json={"email":"admin@local.test","password":PASSWORD}).status_code,403)
        resp=self.client.post("/api/auth/login",headers=CLIENT,json={"email":"admin@local.test","password":"incorrect"})
        self.assertEqual(resp.status_code,401)
        with session() as db:
            self.assertEqual(one(db,"SELECT count(*) n FROM events WHERE source='local' AND outcome='failure'")["n"],1)
    def test_failed_attempt_rate_limit(self):
        for i in range(5):
            self.assertEqual(self.client.post("/api/auth/login",headers=CLIENT,json={"email":"admin@local.test","password":"wrong"}).status_code,401)
        self.assertEqual(self.client.post("/api/auth/login",headers=CLIENT,json={"email":"admin@local.test","password":PASSWORD}).status_code,429)
    def test_rbac_viewer_and_analyst(self):
        h=self.auth("viewer")
        self.assertEqual(self.get("/findings").status_code,200)
        self.assertEqual(self.client.post("/api/assessment/run",headers=h).status_code,403)
        self.assertEqual(self.get("/users").status_code,403)
        h=self.auth("analyst")
        self.assertEqual(self.client.post("/api/assessment/run",headers=h).status_code,200)
        self.assertEqual(self.get("/users").status_code,403)
    def test_csrf_origin_and_security_headers(self):
        h=self.auth()
        self.assertEqual(self.client.post("/api/assessment/run").status_code,403)
        self.assertEqual(self.client.post("/api/assessment/run",headers={**h,"Origin":"https://untrusted.example"}).status_code,403)
        self.assertEqual(self.client.post("/api/assessment/run",headers={**h,"Origin":"http://localhost:8000"}).status_code,200)
        r=self.get("/dashboard")
        for header in ("x-content-type-options","x-frame-options","content-security-policy","referrer-policy","cache-control"):
            self.assertIn(header,r.headers)
    def test_session_expiration_and_hashes(self):
        self.auth()
        with session() as db, db:
            row=one(db,"SELECT token_hash,csrf_hash FROM sessions")
            self.assertNotEqual(row["token_hash"],self.client.cookies["sentinel_session"])
            self.assertNotEqual(row["csrf_hash"],self.client.cookies["sentinel_csrf"])
            db.execute("UPDATE sessions SET last_seen=?",((datetime.now(timezone.utc)-timedelta(minutes=31)).isoformat(),))
        self.assertEqual(self.get("/auth/me").status_code,401)
    def test_assessment_reproducibility_and_remediation(self):
        h=self.auth()
        prior=self.get("/assessment").json()
        r=self.client.post("/api/assessment/run",headers=h).json()
        self.assertEqual(prior["live_score"],r["score"])
        findings=self.get("/findings").json()
        f=next(x for x in findings if x["rule_key"]=="ID-MFA:2")
        self.assertEqual(self.client.put(f"/api/findings/{f['id']}",headers=h,json={"status":"resolved","owner":"Team","notes":"claimed"}).status_code,409)
        identity=next(i for i in self.get("/identities").json() if i["id"]==2)
        fields={k:identity[k] for k in ("name","email","department","account_type","privileged","mfa","legacy_auth","active","source")}
        fields["mfa"]=True
        self.assertEqual(self.client.put("/api/identities/2",headers=h,json=fields).status_code,200)
        result=self.client.post("/api/assessment/run",headers=h).json()
        self.assertGreater(result["score"],r["score"])
        f2=next(x for x in self.get("/findings").json() if x["id"]==f["id"])
        self.assertEqual(f2["status"],"resolved")
        self.assertIsNotNone(f2["verified_at"])
        # regression reopens same finding rather than creating a duplicate
        fields["mfa"]=False
        self.client.put("/api/identities/2",headers=h,json=fields)
        self.client.post("/api/assessment/run",headers=h)
        f3=next(x for x in self.get("/findings").json() if x["id"]==f["id"])
        self.assertEqual(f3["status"],"open")
    def test_inventory_validation_duplicate_and_parameterization(self):
        h=self.auth()
        asset={"name":"O'Neil; DROP TABLE assets;--","kind":"Laptop","owner":"IT","criticality":3,"segment":"Guest","managed":True,"encrypted":True,"patched":True,"compliant":True,"internet_exposed":False}
        bad={**asset,"criticality":9}
        self.assertEqual(self.client.post("/api/assets",json=bad,headers=h).status_code,422)
        self.assertEqual(self.client.post("/api/assets",json={**asset,"unexpected":1},headers=h).status_code,422)
        self.assertEqual(self.client.post("/api/assets",json=asset,headers=h).status_code,201)
        self.assertEqual(self.client.post("/api/assets",json=asset,headers=h).status_code,409)
        self.assertTrue(any(a["name"]==asset["name"] for a in self.get("/assets").json()))
    def test_access_review(self):
        h=self.auth("analyst")
        r=self.client.post("/api/identities/7/review",json={"decision":"revoke","note":"Lab contract ended"},headers=h)
        self.assertEqual(r.status_code,201)
        self.assertFalse(next(i for i in self.get("/identities").json() if i["id"]==7)["active"])
        self.assertEqual(self.get("/reviews").json()[0]["decision"],"revoke")
    def test_import_and_live_assessment(self):
        h=self.auth("analyst")
        p={"name":"Validated baseline","scope":"all","enabled":True,"mfa_required":True,"compliant_device":True,"block_legacy":True,"session_reauth":True,"exclude_privileged":False}
        before=self.get("/assessment").json()["live_score"]
        r=self.client.post("/api/cloud/import",headers=h,json={"policies":[p]})
        self.assertEqual(r.status_code,200,r.text)
        self.assertEqual(r.json()["imported"],1)
        self.assertGreater(self.get("/assessment").json()["live_score"],before)
        self.assertEqual(next(x for x in self.get("/policies").json() if x["name"]==p["name"])["source"],"imported")
        self.assertEqual(self.client.post("/api/cloud/import",headers=h,json={"policies":[p,p]}).status_code,422)
    def test_event_alert_incident_workflow(self):
        h=self.auth("analyst")
        body={"category":"authentication","actor":"lab-user@example.test","target":"Lab portal","outcome":"failure","location":"Lab","detail":"Synthetic sign-in"}
        for i in range(3):
            r=self.client.post("/api/events/simulate",json=body,headers=h)
            self.assertEqual(r.status_code,201)
        self.assertEqual(r.json()["alerts_created"],1)
        self.assertEqual(self.client.post("/api/events/simulate",json=body,headers=h).json()["alerts_created"],0)
        a=next(a for a in self.get("/alerts").json() if a["identity"]==body["actor"])
        r=self.client.post("/api/incidents",headers=h,json={"alert_id":a["id"],"title":"Lab investigation","severity":"high","owner":"SOC","summary":"Investigate synthetic sign-ins"})
        self.assertEqual(r.status_code,201,r.text)
        iid=r.json()["id"]
        self.assertEqual(self.client.post(f"/api/incidents/{iid}/notes",headers=h,json={"note":"Reviewed the local events"}).status_code,201)
        self.assertEqual(self.get(f"/incidents/{iid}/notes").json()[0]["note"],"Reviewed the local events")
        self.assertEqual(self.client.put(f"/api/incidents/{iid}",headers=h,json={"status":"contained","owner":"SOC","summary":"Synthetic containment complete"}).status_code,200)
    def test_reports(self):
        self.auth("viewer")
        r=self.get("/reports/risk-register.csv")
        self.assertEqual(r.status_code,200);self.assertIn(b"recommendation",r.content)
        r=self.get("/reports/executive.pdf")
        self.assertEqual(r.status_code,200,r.text);self.assertTrue(r.content.startswith(b"%PDF"))
        self.assertEqual(self.get("/reports/nope.csv").status_code,404)
        self.assertEqual(csv_value("=1+1"),"'=1+1")
    def test_audit_chain_tamper_detection(self):
        h=self.auth()
        self.assertTrue(self.get("/audit/verify").json()["valid"])
        with session() as db, db:
            db.execute("UPDATE audit_logs SET detail='tampered' WHERE id=(SELECT min(id) FROM audit_logs)")
        self.assertFalse(self.get("/audit/verify").json()["valid"])
    def test_manual_finding_and_closure(self):
        h=self.auth("analyst")
        f={"title":"Local finding","domain":"Vulnerability","target":"Owned lab","severity":"medium","likelihood":3,"impact":4,"evidence":"Lab evidence","recommendation":"Apply configuration","owner":"IT"}
        r=self.client.post("/api/findings",headers=h,json=f)
        self.assertEqual(r.status_code,201)
        fid=r.json()["id"]
        row=next(i for i in self.get("/findings").json() if i["id"]==fid)
        self.assertEqual(row["risk"],48)
        self.assertEqual(self.client.put(f"/api/findings/{fid}",headers=h,json={"status":"resolved","owner":"IT","notes":""}).status_code,422)
        self.assertEqual(self.client.put(f"/api/findings/{fid}",headers=h,json={"status":"resolved","owner":"IT","notes":"Retested owned lab"}).status_code,200)
    def test_user_management_and_revocation(self):
        h=self.auth()
        person={"email":"new@local.test","display_name":"New Viewer","role":"viewer","password":"NewViewer-Test-0002"}
        r=self.client.post("/api/users",headers=h,json=person)
        self.assertEqual(r.status_code,201)
        uid=r.json()["id"]
        self.assertNotIn("password_hash",self.get("/users").json()[0])
        self.assertEqual(self.client.put("/api/users/1",headers=h,json={"role":"viewer","active":False}).status_code,400)
        with TestClient(app) as other:
            self.assertEqual(other.post("/api/auth/login",headers=CLIENT,json={k:person[k] for k in ("email","password")}).status_code,200)
            self.assertEqual(self.client.put(f"/api/users/{uid}",headers=h,json={"role":"viewer","active":False}).status_code,200)
            self.assertEqual(other.get("/api/auth/me").status_code,401)
    def test_database_migration_and_seed_idempotency(self):
        migrate()
        with session() as db,db:
            self.assertFalse(seed(db))
            self.assertEqual(one(db,"SELECT count(*) n FROM schema_migrations")["n"],1)
            self.assertEqual(db.execute("PRAGMA quick_check").fetchone()[0],"ok")
    def test_password_change_revokes_session_and_sanitizes_validation(self):
        h=self.auth()
        r=self.client.post("/api/auth/password",headers=h,json={"old_password":PASSWORD,"new_password":"SecretTooShort"})
        self.assertEqual(r.status_code,200)
        self.assertEqual(self.get("/auth/me").status_code,401)
        r=self.client.post("/api/auth/login",headers=CLIENT,json={"email":"admin@local.test","password":"SecretTooShort"})
        self.assertEqual(r.status_code,200)
        h={"X-CSRF-Token":self.client.cookies["sentinel_csrf"],**CLIENT}
        r=self.client.post("/api/users",headers=h,json={"email":"new@local.test","display_name":"Test","role":"viewer","password":"secret"})
        self.assertEqual(r.status_code,422)
        self.assertNotIn('"input"',r.text)
        self.assertNotIn('"secret"',r.text)
    def test_pdf_literal_escape_and_header(self):
        from app.pdf import Report
        from app.pdf import literal
        self.assertEqual(literal("text (x)"),b"text \\(x\\)")
        pdf=Report("Test","Local test")
        pdf.paragraph("Test content")
        data=pdf.build().read()
        self.assertIn(b"/Type /Catalog",data)
        self.assertTrue(data.rstrip().endswith(b"%%EOF"))
    def test_password_and_scores(self):
        ph=password_hash("example-test")
        self.assertTrue(verify_password("example-test",ph))
        self.assertFalse(verify_password("wrong",ph))
        self.assertNotEqual(ph,password_hash("example-test"))
        self.assertEqual(risk_score(5,5),100)
        self.assertEqual(maturity(60),"Defined")

if __name__=="__main__": unittest.main()

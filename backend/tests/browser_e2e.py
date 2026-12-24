"""End-to-end browser test against a temporary local database and real built frontend.
Run from backend: python tests/browser_e2e.py [--screenshots]
No external target. Port 8000 must be free.
"""
import os, sys, tempfile, subprocess, time, secrets, shutil
from pathlib import Path
from urllib.request import urlopen
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"backend"))
from playwright.sync_api import sync_playwright, expect
from app import config
from app.database import migrate,session,insert,now
from app.security import password_hash
from app.seed import seed

def main():
    screenshots="--screenshots" in sys.argv
    target=ROOT/"docs"/"screenshots"
    if screenshots: target.mkdir(parents=True,exist_ok=True)
    if not (ROOT/"frontend"/"dist"/"index.html").is_file(): raise RuntimeError("Build the frontend first")
    with tempfile.TemporaryDirectory() as td:
        dbpath=Path(td)/"browser.sqlite3"
        config.DB_PATH=dbpath
        password=secrets.token_urlsafe(20)
        viewer_password=secrets.token_urlsafe(20)
        migrate()
        with session() as db,db:
            for role,pw in [("admin",password),("viewer",viewer_password)]:
                insert(db,"users",dict(email=f"{role}@local.test",display_name="Local Administrator" if role=="admin" else "Lab Viewer",role=role,password_hash=password_hash(pw),active=1,created_at=now()))
            seed(db)
        env={**os.environ,"SENTINEL_DB":str(dbpath),"SENTINEL_COOKIE_SECURE":"0"}
        log=Path(td)/"server.log"
        with log.open("w") as fp:
            server=subprocess.Popen([sys.executable,"-m","uvicorn","app.main:app","--host","127.0.0.1","--port","8000","--no-proxy-headers"],cwd=ROOT/"backend",env=env,stdout=fp,stderr=subprocess.STDOUT)
            try:
                for _ in range(60):
                    if server.poll() is not None: raise RuntimeError("Server exited; port 8000 may be occupied")
                    try:
                        with urlopen("http://127.0.0.1:8000/api/health",timeout=1) as response:
                            if response.status==200: break
                    except OSError: time.sleep(.25)
                else: raise RuntimeError("Server failed health check")
                with sync_playwright() as p:
                    binary=os.environ.get("SENTINEL_CHROMIUM")
                    browser=p.chromium.launch(headless=True,executable_path=binary or None,args=["--disable-dev-shm-usage"] if binary else [])
                    context=browser.new_context(viewport={"width":1440,"height":1000},accept_downloads=True)
                    page=context.new_page()
                    errors=[]
                    page.on("pageerror",lambda err:errors.append(str(err)))
                    def shot(name):
                        if screenshots: page.screenshot(path=str(target/(name+".png")),full_page=True)
                    def nav(name,heading=None):
                        page.get_by_role("button",name=name,exact=True).click()
                        expect(page.get_by_role("heading",name=name,exact=True).first).to_be_visible()
                        if heading: expect(page.get_by_role("heading",name=heading,exact=True).last).to_be_visible()
                    page.goto("http://127.0.0.1:8000/")
                    expect(page.get_by_role("heading",name="Sign in to Sentinel")).to_be_visible()
                    shot("01-login")
                    page.get_by_label("Password",exact=True).fill(password)
                    page.get_by_role("button",name="Sign in securely").click()
                    expect(page.get_by_role("heading",name="Executive dashboard")).to_be_visible()
                    expect(page.get_by_role("heading",name="Security posture",exact=True)).to_be_visible()
                    shot("02-dashboard")
                    nav("Zero Trust assessment","Control evaluation")
                    shot("03-assessment")
                    page.get_by_role("button",name="Run assessment",exact=True).click()
                    expect(page.get_by_role("status")).to_contain_text("Assessment")
                    nav("Identity & access","Identity inventory")
                    shot("04-identities")
                    nav("Asset inventory","Asset inventory")
                    page.get_by_role("button",name="Add record",exact=True).click()
                    page.get_by_label("Asset name").fill("E2E lab endpoint")
                    page.get_by_label("Device / asset type").fill("Laptop")
                    page.get_by_label("Owner",exact=True).fill("Lab IT")
                    page.get_by_label("Network segment").fill("Guest")
                    page.get_by_role("button",name="Save changes").click()
                    expect(page.get_by_text("E2E lab endpoint",exact=True)).to_be_visible()
                    nav("Security findings","Risk register")
                    page.get_by_role("button",name="Investigate",exact=True).first.click()
                    expect(page.get_by_role("dialog")).to_be_visible()
                    expect(page.get_by_text("Observed evidence",exact=True)).to_be_visible()
                    page.get_by_role("button",name="Close dialog").click()
                    shot("05-findings")
                    nav("Vulnerability management","Vulnerability and patch findings")
                    nav("Cloud security","Cloud resource posture")
                    shot("06-cloud")
                    nav("Security monitoring","Security events")
                    shot("07-monitoring")
                    nav("Incident management","Incident investigation")
                    page.get_by_role("button",name="Investigate",exact=True).first.click()
                    page.get_by_role("button",name="Add note").click()
                    page.get_by_label("Investigation evidence or action").fill("E2E: verified simulated alert context.")
                    page.get_by_role("button",name="Save changes").click()
                    expect(page.get_by_role("status")).to_contain_text("Note recorded")
                    shot("08-incidents")
                    nav("Compliance & reports","Compliance control mapping")
                    with page.expect_download() as dl: page.get_by_role("link",name="Download PDF",exact=True).click()
                    assert dl.value.suggested_filename=="sentinel-executive.pdf"
                    pdf=Path(dl.value.path()).read_bytes()
                    assert pdf.startswith(b"%PDF-1.4") and pdf.rstrip().endswith(b"%%EOF")
                    if screenshots:
                        (ROOT/"docs"/"samples").mkdir(exist_ok=True)
                        dl.value.save_as(ROOT/"docs"/"samples"/"executive-demo.pdf")
                    with page.expect_download() as dl: page.get_by_role("link",name="Download CSV",exact=True).first.click()
                    assert dl.value.suggested_filename=="risk-register.csv"
                    if screenshots: dl.value.save_as(ROOT/"docs"/"samples"/"risk-register-demo.csv")
                    shot("09-reports")
                    nav("Administration","Platform users and roles")
                    shot("10-administration")
                    page.get_by_role("button",name="Sign out").click()
                    expect(page.get_by_role("heading",name="Sign in to Sentinel")).to_be_visible()
                    page.get_by_label("Work email").fill("viewer@local.test")
                    page.get_by_label("Password",exact=True).fill(viewer_password)
                    page.get_by_role("button",name="Sign in securely").click()
                    expect(page.get_by_role("heading",name="Executive dashboard")).to_be_visible()
                    expect(page.get_by_role("button",name="Run assessment",exact=True)).to_have_count(0)
                    nav("Asset inventory","Asset inventory")
                    expect(page.get_by_role("button",name="Add record",exact=True)).to_have_count(0)
                    nav("Administration","Account security")
                    expect(page.get_by_role("heading",name="Platform users and roles")).to_have_count(0)
                    nav("Executive dashboard","Security posture")
                    page.set_viewport_size({"width":390,"height":844})
                    expect(page.get_by_role("button",name="Toggle sidebar")).to_be_visible()
                    page.get_by_role("button",name="Toggle sidebar").click()
                    expect(page.get_by_role("button",name="Asset inventory",exact=True)).to_be_visible()
                    page.get_by_role("button",name="Asset inventory",exact=True).click()
                    expect(page.get_by_role("heading",name="Asset inventory",exact=True).first).to_be_visible()
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 2"),"Mobile horizontal overflow"
                    page.wait_for_timeout(350)
                    expect(page.locator(".sidebar")).not_to_have_class("sidebar mobile-open")
                    shot("11-mobile")
                    assert not errors,errors
                    browser.close()
                    print("PASS: login, all 11 screens, assessment, asset creation, finding details, incident notes, PDF/CSV downloads, viewer restrictions, mobile layout; no uncaught browser errors.")
            finally:
                server.terminate()
                try: server.wait(timeout=10)
                except subprocess.TimeoutExpired: server.kill();server.wait()
                if sys.exc_info()[0]: print(log.read_text(),file=sys.stderr)
if __name__=="__main__": main()

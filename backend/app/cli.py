import argparse, secrets, getpass
from .database import migrate, session, one, insert, now
from .security import password_hash
from .seed import seed
from .assessment import run_assessment
from .audit import record, verify

def init():
    migrate()
    with session() as db, db:
        if not one(db,"SELECT id FROM users LIMIT 1"):
            password=secrets.token_urlsafe(20)
            insert(db,"users",dict(email="admin@local.test",display_name="Local Administrator",password_hash=password_hash(password),role="admin",active=1,created_at=now()))
            record(db,"system","user.bootstrap","admin@local.test","Local administrator created")
            print("FIRST-RUN ADMIN CREDENTIALS (shown once):")
            print("Email: admin@local.test")
            print("Password:",password)
            print("Store this password securely; change it in Administration.")
        else:
            print("Existing administrator and database preserved.")
        if seed(db): print("Simulated enterprise lab seeded.")

def main():
    parser=argparse.ArgumentParser(description="Sentinel ZT local maintenance")
    parser.add_argument("command",choices=["init","assess","verify-audit","reset-password"])
    parser.add_argument("--email",help="Platform account email for local password reset")
    args=parser.parse_args()
    if args.command=="init": init()
    else:
        migrate()
        with session() as db, db:
            if args.command=="reset-password":
                if not args.email: parser.error("reset-password requires --email")
                user=one(db,"SELECT id,email FROM users WHERE email=?",(args.email.strip().lower(),))
                if not user: parser.error("Account not found")
                pw=getpass.getpass("New password (12+ characters): ")
                if len(pw)<12 or len(pw)>256: parser.error("Password must contain 12 to 256 characters")
                if getpass.getpass("Confirm new password: ")!=pw: parser.error("Passwords do not match")
                db.execute("UPDATE users SET password_hash=? WHERE id=?",(password_hash(pw),user["id"]))
                db.execute("DELETE FROM sessions WHERE user_id=?",(user["id"],))
                record(db,"local-cli","auth.password_reset",user["id"],"Local OS-authorized reset; sessions revoked")
                print("Password reset; sessions revoked.")
            elif args.command=="assess":
                r=run_assessment(db,"local-cli")
                print(f"Assessment {r['id']}: {r['score']}/100 ({r['findings_count']} failures)")
            else:
                print(verify(db))
if __name__=="__main__": main()

"""Create an explicitly labeled browser QA fixture in a new SQLite database."""
import argparse
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("database", type=Path)
args = parser.parse_args()
database = args.database.resolve()
if database.exists():
    parser.error("The QA database must be a new file")

import os
os.environ["DATABASE_URL"] = f"sqlite:///{database}"
os.environ["NEXVARY_ADMIN_PASSWORD"] = "ChangeMe123!"
os.environ["VSCAN_PRODUCTION"] = "0"

from app.main import SessionLocal
from app.models import AuditLog, Finding, ScanRequest, SurfaceItem, Target, User
from app.security import hash_password

with SessionLocal.begin() as db:
    portal = Target(name="QA · Customer Portal", url="https://portal.example.test", owner="QA", verified=True)
    api = Target(name="QA · API", url="https://api.example.test", owner="QA", verified=True)
    www = Target(name="QA · Public Website", url="https://www.example.test", owner="QA")
    db.add_all([
        portal, api, www,
        User(username="qa-analyst", role="analyst", password_hash=hash_password("Only-for-isolated-browser-QA")),
    ])
    db.flush()
    previous = ScanRequest(target=portal, status="completed", requested_by="qa-analyst", approved_by="admin",
                           security_score=78, requests_made=15, pages_crawled=9)
    latest = ScanRequest(target=portal, status="completed", requested_by="qa-analyst", approved_by="admin",
                         security_score=52, requests_made=18, pages_crawled=10)
    db.add_all([
        previous, latest,
        ScanRequest(target=api, status="failed", requested_by="qa-analyst", approved_by="admin"),
        ScanRequest(target=api, status="pending", requested_by="qa-analyst"),
        AuditLog(actor="admin", action="scan.approved", detail="Visual QA fixture"),
    ])
    db.flush()
    assert latest.id == 2
    for severity in ("Critical", "High", "Medium", "Low", "Info"):
        latest.findings.append(Finding(
            severity=severity, title=f"QA fixture · {severity}",
            detail="Synthetic QA record for presentation validation only.",
            remediation="Review the QA fixture configuration.",
            evidence="An isolated synthetic fixture. No external systems were assessed.",
            endpoint="https://portal.example.test/session",
        ))
    previous.findings.append(Finding(
        severity="Medium", title="QA fixture · Medium",
        detail="Synthetic historical sample.", remediation="Review the QA fixture configuration.",
    ))
    latest.surface_items.append(SurfaceItem(category="endpoint", value=portal.url, method="GET"))

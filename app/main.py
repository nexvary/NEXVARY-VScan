from __future__ import annotations
from collections import Counter
from datetime import datetime
import hmac
from urllib.parse import quote
from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session
from starlette.middleware.sessions import SessionMiddleware
from . import outbound
from .asset_intelligence import compare_findings, surface_summary, technology_inventory
from .browser_security import (
    SESSION_SECONDS, csrf_token, login_session, revoke_session, start_session, validate_csrf,
)
from .config import (
    VERSION, ADMIN_PASSWORD, SESSION_SECRET, ALLOW_PRIVATE_TEST_TARGETS,
    PRODUCTION_MODE, SECURE_COOKIES,
)
from .db import Base, SessionLocal, db_session, engine
from .models import AuditLog, Finding, LoginSession, ScanRequest, Target, User
from .portfolio_intelligence import portfolio_summary, score_band
from .presentation import language, theme, translate
from .quality_intelligence import assessment_quality, remediation_queue
from .release_guard import assert_production_ready, release_guard
from .risk_engine import SEVERITY_WEIGHT, risk_summary
from .sarif_export import build_sarif
from .scanner import AssessmentDenied, safe_scan
from .security import hash_password, normalize_target, verify_password, visible_finding_evidence

RELEASE_STATUS = release_guard(
    production_mode=PRODUCTION_MODE,
    admin_password=ADMIN_PASSWORD,
    session_secret=SESSION_SECRET,
    secure_cookies=SECURE_COOKIES,
    allow_private_test_targets=ALLOW_PRIVATE_TEST_TARGETS,
)
assert_production_ready(RELEASE_STATUS)
Base.metadata.create_all(engine)

app=FastAPI(title="NEXVARY VScan",version=VERSION,dependencies=[Depends(validate_csrf)])
app.add_middleware(SessionMiddleware,secret_key=SESSION_SECRET,https_only=SECURE_COOKIES,same_site="lax",max_age=SESSION_SECONDS,
                   session_cookie="__Host-vscan-session" if SECURE_COOKIES else "session")
app.mount("/static",StaticFiles(directory="app/static"),name="static")
templates=Jinja2Templates(directory="app/templates")
templates.env.globals.update(csrf_token=csrf_token, language=language, theme=theme, tr=translate, finding_evidence=visible_finding_evidence)
DUMMY_PASSWORD_HASH = hash_password("dummy", salt="unknown-account")

def ensure_admin():
    with SessionLocal.begin() as db:
        admin = db.scalar(select(User).where(User.username == "admin"))
        if admin is None:
            db.add(User(username="admin", password_hash=hash_password(ADMIN_PASSWORD), role="admin"))
        elif PRODUCTION_MODE and verify_password("ChangeMe123!", admin.password_hash):
            # Replace the historical development password during a production upgrade.
            admin.password_hash = hash_password(ADMIN_PASSWORD)
            db.execute(delete(LoginSession).where(LoginSession.user_id == admin.id))
            db.add(AuditLog(actor="system", action="admin.legacy_password_rotated"))

ensure_admin()

def current_user(request:Request,db:Session=Depends(db_session)):
    record = login_session(request, db)
    user = db.get(User, record.user_id) if record else None
    if not user or not user.active: raise HTTPException(401,"Authentication required")
    return user

def require_admin(user:User=Depends(current_user)):
    if user.role!="admin": raise HTTPException(403,"NEXVARY admin access required")
    return user

def audit(db,actor,action,detail=""): db.add(AuditLog(actor=actor,action=action,detail=detail))

def _previous_completed_scan(db:Session,scan:ScanRequest):
    return db.scalar(select(ScanRequest).where(ScanRequest.target_id==scan.target_id,ScanRequest.status=="completed",ScanRequest.id<scan.id).order_by(ScanRequest.id.desc()).limit(1))

def _assessment_context(db:Session,scan:ScanRequest)->dict:
    order={"Critical":0,"High":1,"Medium":2,"Low":3,"Info":4}
    findings=sorted(scan.findings,key=lambda f:(order.get(f.severity,9),f.title,f.endpoint or ""))
    surfaces=sorted(scan.surface_items,key=lambda s:(s.category,s.value))
    previous=_previous_completed_scan(db,scan)
    trend=compare_findings(findings,previous.findings) if previous else {"new":[],"resolved":[],"persistent":[],"new_count":0,"resolved_count":0,"persistent_count":0}
    return {
        "findings":findings,"surfaces":surfaces,
        "surface_counts":Counter(s.category for s in surfaces),
        "severity_counts":Counter(f.severity for f in findings),
        "confirmed_count":sum(1 for f in findings if f.confirmed),
        "potential_count":sum(1 for f in findings if not f.confirmed),
        "risk":risk_summary(findings),
        "asset_intelligence":surface_summary(surfaces),
        "technology_inventory":technology_inventory(surfaces),
        "trend":trend,"previous_scan":previous,
        "quality":assessment_quality(scan,findings,surfaces),
        "remediation_queue":remediation_queue(findings),
    }

def _portfolio_context(db:Session):
    targets=db.scalars(select(Target).order_by(Target.created_at.desc())).all()
    scans=db.scalars(select(ScanRequest).order_by(ScanRequest.id.desc())).all()
    latest_by_target={}
    for scan in scans:
        if scan.status=="completed" and scan.target_id not in latest_by_target:
            latest_by_target[scan.target_id]=scan
    return targets,scans,portfolio_summary(targets,scans),latest_by_target

@app.exception_handler(HTTPException)
async def http_error(request:Request,exc:HTTPException):
    if exc.status_code==401 and request.url.path not in {"/login","/health"}: return RedirectResponse("/login",303)
    return JSONResponse({"detail": translate(request, exc.detail) if isinstance(exc.detail, str) else exc.detail}, status_code=exc.status_code)

@app.post("/appearance")
def appearance(language_choice: str = Form(...), theme_choice: str = Form(...),
               return_to: str = Form("/")):
    path = return_to if return_to.startswith("/") and not return_to.startswith("//") else "/"
    if any(character in path for character in "\\?%#") or any(ord(c) < 32 for c in path):
        path = "/"
    response = RedirectResponse(path, 303)
    options = dict(max_age=365 * 24 * 60 * 60, secure=SECURE_COOKIES, httponly=True, samesite="lax")
    response.set_cookie("vscan_language", "ar" if language_choice == "ar" else "en", **options)
    response.set_cookie("vscan_theme", "light" if theme_choice == "light" else "dark", **options)
    return response


@app.get("/about-system",response_class=HTMLResponse)
def about_system(request:Request,user:User=Depends(current_user)):
    return templates.TemplateResponse(request, "about_system.html", {"request":request,"user":user,"version":VERSION})

@app.get("/about-developer",response_class=HTMLResponse)
def about_developer(request:Request,user:User=Depends(current_user)):
    return templates.TemplateResponse(request, "about_developer.html", {"request":request,"user":user,"version":VERSION})

@app.get("/login",response_class=HTMLResponse)
def login_page(request: Request, db: Session = Depends(db_session)):
    record = login_session(request, db)
    user = db.get(User, record.user_id) if record else None
    if user and user.active:
        return RedirectResponse("/", 303)
    if request.session.get("login_token"):
        revoke_session(request, db)
        db.commit()
    return templates.TemplateResponse(request, "login.html", {"request":request,"error":None,"version":VERSION})

@app.post("/login")
def login(request:Request,username:str=Form(...),password:str=Form(...),db:Session=Depends(db_session)):
    user = db.scalar(select(User).where(User.username == username.strip()))
    candidate = user.password_hash if user else DUMMY_PASSWORD_HASH
    valid = len(password) <= 1024 and verify_password(password, candidate)
    if not valid or not user or not user.active:
        return templates.TemplateResponse(request, "login.html", {
            "request": request, "error": "Invalid username or password", "version": VERSION,
        }, status_code=401)
    start_session(request, db, user.id)
    audit(db, user.username, "login")
    db.commit()
    return RedirectResponse("/", 303)

@app.post("/logout")
def logout(request: Request, db: Session = Depends(db_session)):
    revoke_session(request, db)
    db.commit()
    return RedirectResponse("/login", 303)

@app.get("/",response_class=HTMLResponse)
def dashboard(request:Request,db:Session=Depends(db_session),user:User=Depends(current_user)):
    targets,scans,portfolio,latest_by_target=_portfolio_context(db)
    latest_scan_ids = [scan.id for scan in latest_by_target.values()]
    severity_counts = dict(db.execute(
        select(Finding.severity, func.count())
        .where(Finding.scan_request_id.in_(latest_scan_ids), Finding.confirmed.is_(True))
        .group_by(Finding.severity)
    ).all())
    statuses = ("completed", "approved", "running", "pending", "rejected", "failed")
    counts = {status: portfolio["status_counts"].get(status, 0) for status in statuses}
    other = portfolio["assessments_total"] - sum(counts.values())
    if other:
        counts["other"] = other
    return templates.TemplateResponse(request, "dashboard.html", {
        "request":request,"targets":targets,
        "scans":sorted(scans, key=lambda scan: (scan.created_at, scan.id), reverse=True),
        "counts":counts,
        "severity_counts": {name: severity_counts.get(name, 0) for name in SEVERITY_WEIGHT},
        "portfolio":portfolio,"portfolio_band":score_band(portfolio["current_portfolio_score"]),
        "latest_by_target":latest_by_target,"release_status":RELEASE_STATUS,
        "user":user,"version":VERSION,"notice":request.query_params.get("notice"),"error":request.query_params.get("error")
    })

@app.get("/targets",response_class=HTMLResponse)
def targets_page(request:Request,db:Session=Depends(db_session),user:User=Depends(current_user)):
    targets,scans,portfolio,latest_by_target=_portfolio_context(db)
    return templates.TemplateResponse(request, "targets.html", {"request":request,"targets":targets,"portfolio":portfolio,"latest_by_target":latest_by_target,"user":user,"version":VERSION})

@app.get("/scan-center",response_class=HTMLResponse)
def scan_center(request:Request,db:Session=Depends(db_session),user:User=Depends(current_user)):
    scans=db.scalars(select(ScanRequest).order_by(ScanRequest.created_at.desc())).all()
    counts={k:0 for k in ["pending","approved","running","completed","rejected"]}
    for s in scans: counts[s.status]=counts.get(s.status,0)+1
    return templates.TemplateResponse(request, "scan_center.html", {"request":request,"scans":scans,"counts":counts,"user":user,"version":VERSION})

@app.get("/reports",response_class=HTMLResponse)
def reports_page(request:Request,db:Session=Depends(db_session),user:User=Depends(current_user)):
    scans=db.scalars(select(ScanRequest).where(ScanRequest.status=="completed").order_by(ScanRequest.created_at.desc())).all()
    return templates.TemplateResponse(request, "reports.html", {"request":request,"scans":scans,"user":user,"version":VERSION})

@app.get("/portfolio.json")
def portfolio_export(db:Session=Depends(db_session),user:User=Depends(current_user)):
    targets,scans,portfolio,latest_by_target=_portfolio_context(db)
    assets=[]
    for target in targets:
        latest=latest_by_target.get(target.id)
        assets.append({"id":target.id,"name":target.name,"url":target.url,"owner":target.owner,"verified":target.verified,"latest_scan_id":latest.id if latest else None,"latest_score":latest.security_score if latest else None})
    return JSONResponse({"product":"NEXVARY VScan","version":VERSION,"stage":1750,"portfolio":portfolio,"assets":assets})

@app.post("/targets")
def create_target(name:str=Form(...),url:str=Form(...),owner:str=Form(...),db:Session=Depends(db_session),user:User=Depends(current_user)):
    try: normalized=normalize_target(url)
    except ValueError as exc: raise HTTPException(400,str(exc))
    if not outbound.in_scope(normalized, normalized):
        raise HTTPException(400, "Invalid target origin or path")
    target=Target(name=name.strip(),url=normalized,owner=owner.strip()); db.add(target); audit(db,user.username,"target.created",normalized); db.commit(); return RedirectResponse("/targets",303)

@app.post("/targets/{target_id}/verify")
def verify_target(target_id:int,db:Session=Depends(db_session),user:User=Depends(current_user)):
    target=db.get(Target,target_id)
    if not target: raise HTTPException(404,"Target not found")
    verification_url = target.url + "/.well-known/nexvary-verification.txt"
    ok = False
    try:
        response = outbound.get(
            verification_url, target.url, user_agent=f"NEXVARY-VScan/{VERSION} Ownership-Verification",
            allow_loopback=ALLOW_PRIVATE_TEST_TARGETS,
        )
        ok = response.status_code == 200 and hmac.compare_digest(
            response.content.strip(), target.verification_token.encode("ascii")
        )
    except Exception:
        pass
    if not ok: return RedirectResponse(f"/targets?error={quote('Ownership verification failed')}",303)
    target.verified=True; target.verified_at=datetime.utcnow(); audit(db,user.username,"target.verified",target.url); db.commit(); return RedirectResponse(f"/targets?notice={quote('Ownership verified successfully.')}",303)

@app.post("/targets/{target_id}/request-scan")
def request_scan(target_id:int,db:Session=Depends(db_session),user:User=Depends(current_user)):
    target=db.get(Target,target_id)
    if not target: raise HTTPException(404,"Target not found")
    if not target.verified: raise HTTPException(403,"Target ownership must be verified before scan request")
    db.add(ScanRequest(target_id=target_id,requested_by=user.username,status="pending")); audit(db,user.username,"scan.requested",target.url); db.commit(); return RedirectResponse("/scan-center",303)

@app.get("/admin",response_class=HTMLResponse)
def admin(request:Request,db:Session=Depends(db_session),user:User=Depends(require_admin)):
    scans=db.scalars(select(ScanRequest).order_by(ScanRequest.created_at.desc())).all(); logs=db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(40)).all(); return templates.TemplateResponse(request, "admin.html", {"request":request,"scans":scans,"logs":logs,"user":user,"version":VERSION})

def _decide_scan(db: Session, scan_id: int, status: str, actor: str, note: str) -> RedirectResponse:
    filters = [ScanRequest.id == scan_id, ScanRequest.status == "pending"]
    if status == "approved":
        filters.append(ScanRequest.target.has(Target.verified.is_(True)))
    result = db.execute(update(ScanRequest).where(*filters).values(
        status=status, approved_by=actor, approval_note=note.strip(), approved_at=datetime.utcnow(),
    ))
    if result.rowcount != 1:
        scan = db.get(ScanRequest, scan_id)
        if status == "approved" and scan and scan.status == "pending" and not scan.target.verified:
            raise HTTPException(403, "Target verification required")
        message = "Only pending requests can be approved" if status == "approved" else "Only pending requests can be rejected"
        raise HTTPException(409, message)
    audit(db, actor, f"scan.{status}", f"scan #{scan_id}")
    db.commit()
    return RedirectResponse("/admin", 303)


@app.post("/admin/scans/{scan_id}/approve")
def approve(scan_id: int, note: str = Form(""), db: Session = Depends(db_session), user: User = Depends(require_admin)):
    return _decide_scan(db, scan_id, "approved", user.username, note)


@app.post("/admin/scans/{scan_id}/reject")
def reject(scan_id: int, note: str = Form(""), db: Session = Depends(db_session), user: User = Depends(require_admin)):
    return _decide_scan(db, scan_id, "rejected", user.username, note)


@app.post("/admin/scans/{scan_id}/run")
def run(scan_id:int,db:Session=Depends(db_session),user:User=Depends(require_admin)):
    scan=db.get(ScanRequest,scan_id)
    if not scan or scan.status!="approved" or not scan.approved_by: raise HTTPException(403,"NEXVARY team approval is required before scanning")
    if not scan.target.verified: raise HTTPException(403,"Verified ownership is required")
    try:
        safe_scan(db, scan, actor=user.username)
    except AssessmentDenied:
        raise HTTPException(403, "NEXVARY team approval is required before scanning")
    return RedirectResponse(f"/scans/{scan.id}", 303)

@app.get("/scans/{scan_id}",response_class=HTMLResponse)
def scan_detail(scan_id:int,request:Request,db:Session=Depends(db_session),user:User=Depends(current_user)):
    scan=db.get(ScanRequest,scan_id)
    if not scan: raise HTTPException(404,"Scan not found")
    context=_assessment_context(db,scan); context.update({"request":request,"scan":scan,"user":user,"version":VERSION})
    return templates.TemplateResponse(request, "scan.html", context)

@app.get("/scans/{scan_id}/report",response_class=HTMLResponse)
def report(scan_id:int,request:Request,db:Session=Depends(db_session),user:User=Depends(current_user)):
    scan=db.get(ScanRequest,scan_id)
    if not scan: raise HTTPException(404,"Scan not found")
    context=_assessment_context(db,scan); context.update({"request":request,"scan":scan,"user":user,"version":VERSION})
    return templates.TemplateResponse(request, "report.html", context)

@app.get("/scans/{scan_id}/export.json")
def export(scan_id:int,db:Session=Depends(db_session),user:User=Depends(current_user)):
    scan=db.get(ScanRequest,scan_id)
    if not scan: raise HTTPException(404,"Scan not found")
    context=_assessment_context(db,scan); previous=context["previous_scan"]
    payload={"product":"NEXVARY VScan","version":VERSION,"stage":1750,"mode":"authorized-defensive","scan_id":scan.id,"status":scan.status,"target":{"name":scan.target.name,"url":scan.target.url,"owner":scan.target.owner,"verified":scan.target.verified},"approval":{"requested_by":scan.requested_by,"approved_by":scan.approved_by,"note":scan.approval_note},"metrics":{"security_score":scan.security_score,"pages_crawled":scan.pages_crawled,"requests_made":scan.requests_made,"duration_ms":scan.duration_ms},"risk_intelligence":context["risk"],"quality_intelligence":context["quality"],"remediation_queue":context["remediation_queue"],"asset_intelligence":context["asset_intelligence"],"technology_inventory":context["technology_inventory"],"trend":{"baseline_scan_id":previous.id if previous else None,"baseline_score":previous.security_score if previous else None,**context["trend"]},"findings":[{"severity":f.severity,"title":f.title,"category":f.category,"confidence":f.confidence,"confirmed":f.confirmed,"endpoint":f.endpoint,"detail":f.detail,"evidence":visible_finding_evidence(f),"remediation":f.remediation,"cwe":f.cwe,"owasp":f.owasp} for f in context["findings"]],"attack_surface":[{"category":i.category,"value":i.value,"source":i.source_endpoint,"method":i.method,"detail":i.detail} for i in context["surfaces"]]}
    return JSONResponse(payload,headers={"Content-Disposition":f'attachment; filename="nexvary-vscan-{scan.id}.json"'})

@app.get("/scans/{scan_id}/export.sarif")
def export_sarif(scan_id:int,db:Session=Depends(db_session),user:User=Depends(current_user)):
    scan=db.get(ScanRequest,scan_id)
    if not scan: raise HTTPException(404,"Scan not found")
    payload=build_sarif(scan,scan.findings,VERSION)
    return JSONResponse(payload,media_type="application/sarif+json",headers={"Content-Disposition":f'attachment; filename="nexvary-vscan-{scan.id}.sarif"'})

@app.get("/health")
def health():
    return {"status":"ok","version":VERSION,"stage":1750,"mode":"authorized-defensive","release_ready":RELEASE_STATUS["ready"],"release_status":RELEASE_STATUS["status"]}

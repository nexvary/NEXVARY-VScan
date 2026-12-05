import os, re, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("NEXVARY_ADMIN_PASSWORD","ChangeMe123!")
from fastapi.testclient import TestClient
from app.main import app
from app.scanner import SurfaceParser, calculate_score
from app.models import Finding
from app.security import hash_password, verify_password, normalize_target, same_scope
from app.intelligence import fingerprint_technologies, extract_js_routes, source_map_hint, secret_indicators, mixed_content_urls

client=TestClient(app)

def login_with_csrf(browser, *, follow_redirects=True):
    html = browser.get("/login").text
    token = re.search(r'name="csrf_token" value="([^"]+)"', html)[1]
    return browser.post(
        "/login", data={"username": "admin", "password": "ChangeMe123!", "csrf_token": token},
        follow_redirects=follow_redirects,
    )


def test_health():
    r=client.get('/health'); data=r.json(); assert r.status_code==200 and data['version']=='1.7.5' and data['stage']==1750 and data['mode']=='authorized-defensive'

def test_password_hash_roundtrip():
    h=hash_password('secret'); assert verify_password('secret',h) and not verify_password('wrong',h)

def test_dashboard_requires_login():
    r=client.get('/',follow_redirects=False); assert r.status_code==303 and r.headers['location']=='/login'

def test_admin_login():
    r=login_with_csrf(client, follow_redirects=False); assert r.status_code==303

def test_dedicated_workspaces_require_authentication():
    with TestClient(app) as c:
        for path in ['/targets','/scan-center','/reports','/portfolio.json']:
            r=c.get(path,follow_redirects=False); assert r.status_code==303 and r.headers['location']=='/login'

def test_dedicated_workspaces_render_after_login():
    with TestClient(app) as c:
        login_with_csrf(c)
        expected={'/targets':'Targets','/scan-center':'Scan Center','/reports':'Reports','/':'Security Operations Center'}
        for path,text in expected.items():
            r=c.get(path); assert r.status_code==200 and text in r.text
        p=c.get('/portfolio.json'); assert p.status_code==200 and p.json()['stage']==1750

def test_reference_dashboard_layout_is_loaded():
    with TestClient(app) as c:
        login_with_csrf(c)
        r=c.get('/')
        assert 'reference-dashboard.css' in r.text
        for marker in ['kpi-grid','analytics-grid','tables-grid','action-grid','DEFENSIVE MODE','Portfolio Score']:
            assert marker in r.text
        assert 'hero-state' not in r.text

def test_target_normalization_and_scope():
    assert normalize_target('example.com')=='https://example.com'; assert same_scope('https://example.com/a','example.com'); assert not same_scope('https://sub.example.com/a','example.com')

def test_surface_parser():
    p=SurfaceParser('https://example.com/account'); p.feed('<a href="/api/u?id=7">U</a><script src="/app.js"></script><form method="post" action="/login"><input name="email"><input type="password" name="password"></form>'); assert 'https://example.com/api/u?id=7' in p.links and p.scripts[0]=='https://example.com/app.js' and p.forms[0]['method']=='POST' and p.forms[0]['inputs'][1]['type']=='password'

def test_score_ignores_potential_and_deduplicates():
    fs=[Finding(severity='Medium',title='HSTS header missing',detail='',remediation='',endpoint='https://a'),Finding(severity='Medium',title='HSTS header missing',detail='',remediation='',endpoint='https://b'),Finding(severity='High',title='Potential',detail='',remediation='',endpoint='https://a',confirmed=False)]; assert calculate_score(fs)==92

def test_dashboard_flash_render():
    with TestClient(app) as c:
        login_with_csrf(c); r=c.get('/?notice=Verified&error=Retry'); assert 'Verified' in r.text and 'Retry' in r.text

def test_passive_technology_fingerprint():
    found=dict(fingerprint_technologies({'server':'nginx'},'<html><script src="/_next/static/chunks/app.js"></script></html>',['https://example.com/jquery-3.7.1.min.js']))
    assert 'nginx' in found and 'Next.js' in found and 'jQuery' in found

def test_js_route_intelligence_is_same_source_only():
    text='fetch("/api/v2/users"); axios.post("/graphql"); const x="/oauth/token";'
    routes=extract_js_routes('https://example.com/static/app.js',text)
    assert 'https://example.com/api/v2/users' in routes and 'https://example.com/graphql' in routes

def test_source_map_hint():
    assert source_map_hint('https://example.com/app.js','console.log(1);\n//# sourceMappingURL=app.js.map')=='https://example.com/app.js.map'

def test_secret_indicators_redact_values():
    hits=secret_indicators('const apiKey="1234567890abcdef1234567890abcdef";')
    assert hits and '1234567890abcdef1234567890abcdef' not in hits[0][1]

def test_mixed_content_detection():
    urls=mixed_content_urls('https://example.com','<script src="http://cdn.example.net/a.js"></script>')
    assert urls==['http://cdn.example.net/a.js']


def test_dashboard_risk_uses_latest_confirmed_findings():
    from app.db import db_session, engine, SessionLocal
    from app.models import ScanRequest, Target

    with engine.connect() as connection:
        transaction = connection.begin()
        with SessionLocal(bind=connection) as db, TestClient(app) as browser:
            target = Target(name="Risk regression", url="https://example.com", owner="QA")
            older = ScanRequest(target=target, status="completed", requested_by="admin")
            latest = ScanRequest(target=target, status="completed", requested_by="admin")
            failed = ScanRequest(target=target, status="failed", requested_by="admin")
            for scan, severity, confirmed in (
                (older, "Critical", True),
                (latest, "High", True),
                (latest, "Medium", False),
                (failed, "Low", True),
            ):
                scan.findings.append(Finding(
                    severity=severity, title=severity, detail="Evidence",
                    remediation="Review", confirmed=confirmed,
                ))
            latest.findings.append(Finding(
                severity="Info", title="Cookie missing SameSite attribute", detail="Cookie QA",
                remediation="Review SameSite", category="Session", confirmed=False,
                evidence="session=legacy-fixture-value; Path=/",
            ))
            db.add_all([older, latest, failed])
            db.commit()

            app.dependency_overrides[db_session] = lambda: db
            try:
                login_with_csrf(browser)
                html = browser.get("/").text
                assert 'aria-label="High" min="0" max="1" value="1"' in html
                for severity in ("Critical", "Medium", "Low"):
                    assert f'aria-label="{severity}" min="0" max="1" value="0"' in html
                assert 'aria-label="Failed" min="0" max="3" value="1"' in html
                for suffix in ("", "/report", "/export.json"):
                    rendered = browser.get(f"/scans/{latest.id}{suffix}")
                    assert rendered.status_code == 200
                    assert "legacy-fixture-value" not in rendered.text
                    assert "Set-Cookie attributes: path" in rendered.text
            finally:
                del app.dependency_overrides[db_session]
                transaction.rollback()


def test_csrf_required_for_login_and_authenticated_writes():
    with TestClient(app) as browser:
        credentials = {"username": "admin", "password": "ChangeMe123!"}
        assert browser.post("/login", data=credentials).status_code == 403
        assert browser.post("/login", data={**credentials, "csrf_token": "wrong"}).status_code == 403
        login_with_csrf(browser)
        assert browser.post("/logout").status_code == 403
        assert browser.post("/targets", data={
            "name": "QA", "url": "https://example.com", "owner": "QA",
        }).status_code == 403
        assert browser.get("/", follow_redirects=False).status_code == 200


def test_logout_revokes_copied_session_cookie():
    with TestClient(app) as browser, TestClient(app) as replay:
        login_with_csrf(browser)
        replay.cookies.set("session", browser.cookies["session"])
        assert replay.get("/", follow_redirects=False).status_code == 200
        token = re.search(r'name="csrf_token" value="([^"]+)"', browser.get("/").text)[1]
        assert browser.post("/logout", data={"csrf_token": token}, follow_redirects=False).status_code == 303
        assert replay.get("/", follow_redirects=False).headers["location"] == "/login"


def test_appearance_prefers_local_destinations_and_persists_across_pages():
    with TestClient(app) as browser:
        token = re.search(r'name="csrf_token" value="([^"]+)"', browser.get("/login").text)[1]
        result = browser.post("/appearance", data={
            "csrf_token": token, "language_choice": "ar", "theme_choice": "light",
            "return_to": "//outside.example",
        }, follow_redirects=False)
        assert result.status_code == 303
        assert result.headers["location"] == "/"
        assert 'lang="ar" dir="rtl" data-theme="light"' in browser.get("/login").text
        assert "اسم المستخدم" in browser.get("/login").text

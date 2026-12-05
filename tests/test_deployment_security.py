import sqlite3

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.backup import copy_database
from app.db import Base
from app.models import ScanRequest, Target
from app.scanner import AssessmentDenied, safe_scan


def test_engine_requires_verified_ownership_and_claims_once(monkeypatch):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    observed = []

    def run_assessment(db, scan, started):
        observed.append(scan.id)

    monkeypatch.setattr("app.scanner._perform_assessment", run_assessment)
    with Session(engine) as db:
        target = Target(name="QA", owner="QA", url="https://example.test")
        scan = ScanRequest(target=target, status="approved", approved_by="admin", requested_by="qa")
        db.add(scan)
        db.commit()
        with pytest.raises(AssessmentDenied):
            safe_scan(db, scan, actor="admin")
        target.verified = True
        db.commit()
        safe_scan(db, scan, actor="admin")
        with pytest.raises(AssessmentDenied):
            safe_scan(db, scan, actor="admin")
        assert observed == [scan.id]
        assert db.scalar(select(ScanRequest)).status == "running"


def test_backup_round_trip_and_invalid_restore_preserve_data(tmp_path):
    database = tmp_path / "live.sqlite"
    backup = tmp_path / "backup.sqlite"
    broken = tmp_path / "broken.sqlite"
    with sqlite3.connect(database) as conn:
        conn.execute("CREATE TABLE scan_requests (id INTEGER NOT NULL)")
        conn.execute("INSERT INTO scan_requests VALUES (1)")
    copy_database(database, backup)
    with sqlite3.connect(database) as conn:
        conn.execute("DELETE FROM scan_requests")
    copy_database(backup, database)
    broken.write_text("this is not a database")
    with pytest.raises(sqlite3.DatabaseError):
        copy_database(broken, database)
    with sqlite3.connect(database) as conn:
        assert conn.execute("SELECT id FROM scan_requests").fetchall() == [(1,)]


def test_restore_does_not_reactivate_revoked_sessions(tmp_path):
    backup = tmp_path / "backup.sqlite"
    restored = tmp_path / "restored.sqlite"
    with sqlite3.connect(backup) as database:
        database.execute("CREATE TABLE scan_requests (id INTEGER NOT NULL)")
        database.execute("CREATE TABLE login_sessions (token_hash TEXT NOT NULL)")
        database.execute("INSERT INTO login_sessions VALUES ('historical-session')")
    copy_database(backup, restored, revoke_sessions=True)
    with sqlite3.connect(restored) as database:
        assert database.execute("SELECT count(*) FROM login_sessions").fetchone() == (0,)
    with sqlite3.connect(backup) as database:
        assert database.execute("SELECT count(*) FROM login_sessions").fetchone() == (1,)


def test_cookie_evidence_never_exposes_cookie_or_attribute_values():
    from types import SimpleNamespace

    from app.security import cookie_attributes, cookie_evidence, visible_finding_evidence

    header = "session=qa-sensitive-value; Path=/metadata/qa-token; HttpOnly; SameSite=Lax"
    assert cookie_attributes(header) == {"path", "httponly", "samesite"}
    expected = "Set-Cookie attributes: httponly, path, samesite"
    assert cookie_evidence(cookie_attributes(header)) == expected
    finding = SimpleNamespace(category="Session", title="Cookie missing Secure attribute", evidence=header)
    assert visible_finding_evidence(finding) == expected
    finding.evidence = expected
    assert visible_finding_evidence(finding) == expected


def test_sanitized_copy_drops_historical_values_and_preserves_source(tmp_path):
    source = tmp_path / "original.db"
    destination = tmp_path / "sanitized.db"
    with sqlite3.connect(source) as database:
        database.execute("CREATE TABLE scan_requests (id INTEGER PRIMARY KEY)")
        database.execute("CREATE TABLE login_sessions (token_hash TEXT)")
        database.execute("CREATE TABLE findings (id INTEGER PRIMARY KEY, title TEXT, category TEXT, evidence TEXT)")
        database.executemany("INSERT INTO findings VALUES (?, ?, ?, ?)", [
            (1, "Cookie missing Secure attribute", "Session", "cookie=historical-cookie-value; HttpOnly"),
            (2, "Potential client-side secret indicator", "Client-Side Exposure", "historical-secret-value"),
            (3, "Other", "Web Security", "Retain ordinary evidence"),
        ])
        database.execute("INSERT INTO login_sessions VALUES ('historical-session-value')")
    original = source.read_bytes()
    copy_database(source, destination, sanitize_history=True, revoke_sessions=True)
    assert source.read_bytes() == original
    assert b"historical-cookie-value" not in destination.read_bytes()
    assert b"historical-secret-value" not in destination.read_bytes()
    assert b"historical-session-value" not in destination.read_bytes()
    with sqlite3.connect(destination) as database:
        assert database.execute("SELECT evidence FROM findings ORDER BY id").fetchall() == [
            ("Set-Cookie attributes: httponly",),
            ("Historical secret evidence removed",),
            ("Retain ordinary evidence",),
        ]
    with pytest.raises(FileExistsError):
        copy_database(source, destination, sanitize_history=True)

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

"""SQLite backups for the single-instance deployment."""
import argparse
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace

from .security import visible_finding_evidence


def copy_database(source: Path, destination: Path, *, revoke_sessions: bool = False, sanitize_history: bool = False) -> None:
    if source.resolve() == destination.resolve():
        raise ValueError("Source and destination must be separate files")
    if sanitize_history and destination.exists():
        raise FileExistsError("Sanitized copy requires a new destination")
    with tempfile.TemporaryDirectory(dir=destination.parent) as temporary:
        snapshot = Path(temporary) / "snapshot.sqlite"
        with closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)) as existing:
            with closing(sqlite3.connect(snapshot)) as backup:
                existing.backup(backup)
                integrity = backup.execute("PRAGMA quick_check").fetchall()
                if integrity != [("ok",)]:
                    raise ValueError("Invalid SQLite database")
                identity = backup.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='scan_requests'"
                ).fetchone()
                if not identity:
                    raise ValueError("This backup does not contain a VScan database")
                if (revoke_sessions or sanitize_history) and backup.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='login_sessions'"
                ).fetchone():
                    backup.execute("DELETE FROM login_sessions")
                    backup.commit()
                if sanitize_history:
                    backup.execute("PRAGMA journal_mode = DELETE")
                    backup.execute("PRAGMA secure_delete = ON")
                    records = backup.execute(
                        "SELECT id, title, category, evidence FROM findings "
                        "WHERE (category = 'Session' AND title LIKE 'Cookie missing %') "
                        "OR title = 'Potential client-side secret indicator'"
                    )
                    for row_id, title, category, evidence in records:
                        finding = SimpleNamespace(title=title, category=category, evidence=evidence)
                        sanitized = (visible_finding_evidence(finding) if category == "Session"
                                     else "Historical secret evidence removed")
                        if sanitized != evidence:
                            backup.execute("UPDATE findings SET evidence = ? WHERE id = ?", (sanitized, row_id))
                    backup.commit()
                    backup.execute("VACUUM")
                    if backup.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                        raise ValueError("Sanitized copy failed SQLite integrity check")
        # A restored database must be offline and free of legacy journal files.
        for suffix in ("-wal", "-shm", "-journal"):
            if Path(f"{destination}{suffix}").exists():
                raise ValueError("Destination has a SQLite journal. Stop the application and checkpoint first.")
        os.chmod(snapshot, 0o600)
        if sanitize_history:
            os.link(snapshot, destination)
        else:
            os.replace(snapshot, destination)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--revoke-sessions", action="store_true")
    parser.add_argument("--sanitize-history", action="store_true", help="Write an exclusive sanitized history copy")
    arguments = parser.parse_args()
    copy_database(arguments.source, arguments.destination,
                  revoke_sessions=arguments.revoke_sessions,
                  sanitize_history=arguments.sanitize_history)


if __name__ == "__main__":
    main()

"""SQLite backups for the single-instance deployment."""
import argparse
import os
from pathlib import Path
import sqlite3
import tempfile


def copy_database(source: Path, destination: Path) -> None:
    if source.resolve() == destination.resolve():
        raise ValueError("Source and destination must be separate files")
    with tempfile.TemporaryDirectory(dir=destination.parent) as temporary:
        snapshot = Path(temporary) / "snapshot.sqlite"
        with sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True) as existing:
            with sqlite3.connect(snapshot) as backup:
                existing.backup(backup)
                integrity = backup.execute("PRAGMA quick_check").fetchall()
                if integrity != [("ok",)]:
                    raise ValueError("Invalid SQLite database")
                identity = backup.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='scan_requests'"
                ).fetchone()
                if not identity:
                    raise ValueError("This backup does not contain a VScan database")
        # A restored database must be offline and free of legacy journal files.
        for suffix in ("-wal", "-shm", "-journal"):
            if Path(f"{destination}{suffix}").exists():
                raise ValueError("Destination has a SQLite journal. Stop the application and checkpoint first.")
        os.chmod(snapshot, 0o600)
        os.replace(snapshot, destination)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    arguments = parser.parse_args()
    copy_database(arguments.source, arguments.destination)


if __name__ == "__main__":
    main()

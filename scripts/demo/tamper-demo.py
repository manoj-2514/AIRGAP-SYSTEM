"""Demonstrate audit tamper detection using only a temporary copy of a SQLite DB."""
from __future__ import annotations

import argparse
import re
import sqlite3
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_ROOT = PROJECT_ROOT / "clarix-backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from clarix.audit import AuditLog  # noqa: E402
from clarix.db import Database  # noqa: E402


def verify_tampered_copy(source_path: Path | str) -> int:
    """Back up source_path, alter one event in the temp copy, and return its sequence number."""
    source = Path(source_path).expanduser().resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="clarix-audit-demo-") as temp_dir:
        copied_path = Path(temp_dir) / "clarix-copy.db"
        source_uri = source.as_uri() + "?mode=ro"
        source_db = sqlite3.connect(source_uri, uri=True, timeout=15)
        copied_db = sqlite3.connect(copied_path)
        try:
            source_db.backup(copied_db)
        finally:
            copied_db.close()
            source_db.close()

        db = Database(copied_path)
        try:
            row = db.one("SELECT seq FROM audit_events ORDER BY seq LIMIT 1")
            if row is None:
                raise ValueError("The database copy has no audit events to demonstrate.")
            seq = int(row["seq"])
            with db.tx() as connection:
                connection.execute("DROP TRIGGER IF EXISTS audit_no_update")
                connection.execute("UPDATE audit_events SET action=action || ? WHERE seq=?", (" [demo edit]", seq))
            result = AuditLog(db).verify()
            if result["ok"]:
                raise RuntimeError("Audit verification unexpectedly accepted the edited copy.")
            first = result["problems"][0]["id"]
            match = re.fullmatch(r"EVT-(\d+)", first)
            if not match:
                raise RuntimeError("Audit verification reported an event with an unexpected ID.")
            return int(match.group(1))
        finally:
            db.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Edit a temporary copy and verify its audit hash chain.")
    parser.add_argument(
        "database",
        nargs="?",
        type=Path,
        default=PROJECT_ROOT / "clarix-backend" / "data" / "clarix.db",
        help="source database to read and copy (the source is never edited)",
    )
    args = parser.parse_args()
    event_number = verify_tampered_copy(args.database)
    print(f"chain BROKEN at event {event_number}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

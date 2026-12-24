"""SQLite schema and write-once evidence files."""

import contextlib
import os
import sqlite3
import stat
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    sender TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new',
    priority TEXT NOT NULL DEFAULT 'medium',
    tags TEXT NOT NULL DEFAULT '[]',
    filename TEXT NOT NULL,
    sha256 TEXT NOT NULL UNIQUE,
    analysis TEXT NOT NULL,
    override TEXT,
    score INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id),
    author TEXT NOT NULL,
    text TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS timeline (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id),
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    event TEXT NOT NULL,
    detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS enrichments (
    ioc_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    result TEXT NOT NULL,
    PRIMARY KEY (ioc_id, provider)
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS timeline_no_update BEFORE UPDATE ON timeline
    BEGIN SELECT RAISE(ABORT, 'timeline is append-only'); END;
CREATE TRIGGER IF NOT EXISTS timeline_no_delete BEFORE DELETE ON timeline
    BEGIN SELECT RAISE(ABORT, 'timeline is append-only'); END;
CREATE TRIGGER IF NOT EXISTS notes_no_update BEFORE UPDATE ON notes
    BEGIN SELECT RAISE(ABORT, 'notes are append-only'); END;
CREATE TRIGGER IF NOT EXISTS notes_no_delete BEFORE DELETE ON notes
    BEGIN SELECT RAISE(ABORT, 'notes are append-only'); END;
"""
SCHEMA_VERSION = 2

# Version 2 is additive: new columns and tables only. Nothing is dropped or rewritten.
_V2 = """
ALTER TABLE cases ADD COLUMN assignee TEXT NOT NULL DEFAULT '';
ALTER TABLE cases ADD COLUMN category TEXT NOT NULL DEFAULT 'unclassified';
ALTER TABLE cases ADD COLUMN assessment TEXT;
ALTER TABLE cases ADD COLUMN checklist TEXT NOT NULL DEFAULT '[]';
CREATE TABLE assessment_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT, case_id INTEGER NOT NULL REFERENCES cases(id),
    at TEXT NOT NULL, rule_version TEXT NOT NULL, assessment TEXT NOT NULL);
CREATE TABLE indicators (
    ioc_id TEXT NOT NULL, case_id INTEGER NOT NULL REFERENCES cases(id), type TEXT NOT NULL,
    value TEXT NOT NULL, original TEXT NOT NULL, public INTEGER NOT NULL, sources TEXT NOT NULL,
    seen_at TEXT NOT NULL, PRIMARY KEY (ioc_id, case_id));
CREATE INDEX indicators_case ON indicators(case_id);
CREATE INDEX indicators_type ON indicators(type);
CREATE INDEX cases_created ON cases(created_at);
CREATE TABLE enrichment_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ioc_id TEXT NOT NULL, provider TEXT NOT NULL,
    result TEXT NOT NULL);
CREATE TABLE splunk_exports (
    case_id INTEGER NOT NULL REFERENCES cases(id), digest TEXT NOT NULL, status TEXT NOT NULL,
    detail TEXT NOT NULL, at TEXT NOT NULL, PRIMARY KEY (case_id, digest));
CREATE TABLE audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, actor TEXT NOT NULL,
    event TEXT NOT NULL, detail TEXT NOT NULL);
CREATE TABLE purging (case_id INTEGER PRIMARY KEY);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit
    BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit
    BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
DROP TRIGGER timeline_no_delete;
CREATE TRIGGER timeline_no_delete BEFORE DELETE ON timeline
    WHEN NOT EXISTS (SELECT 1 FROM purging WHERE case_id = OLD.case_id)
    BEGIN SELECT RAISE(ABORT, 'timeline is append-only'); END;
DROP TRIGGER notes_no_delete;
CREATE TRIGGER notes_no_delete BEFORE DELETE ON notes
    WHEN NOT EXISTS (SELECT 1 FROM purging WHERE case_id = OLD.case_id)
    BEGIN SELECT RAISE(ABORT, 'notes are append-only'); END
"""


def _statements(script: str) -> Iterator[str]:
    buffer = ""
    for part in script.split(";"):
        buffer += part + ";"
        if sqlite3.complete_statement(buffer):
            if buffer.strip() != ";":
                yield buffer
            buffer = ""


class Storage:
    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self.evidence_dir = data_dir / "evidence"
        self.database = data_dir / "phishtrace.db"

    def initialize(self) -> bool:
        """Create or upgrade the database. Returns True if an upgrade needs backfilling."""
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            self.data_dir.chmod(0o700)  # advisory on Windows
        existed = self.database.exists()
        with self.connect() as db:
            version = int(db.execute("PRAGMA user_version").fetchone()[0])
            if version > SCHEMA_VERSION:
                raise RuntimeError("The database was written by a newer PhishTrace.")
            if version == 0:
                db.executescript(_SCHEMA)
        if version == SCHEMA_VERSION:
            return False
        if existed and version:
            self._backup(version)
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            for statement in _statements(_V2):
                db.execute(statement)
            db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        return True

    def _backup(self, version: int) -> None:
        target = self.data_dir / f"phishtrace.v{version}.backup.db"
        if target.exists():
            return
        with (
            contextlib.closing(sqlite3.connect(self.database)) as source,
            contextlib.closing(sqlite3.connect(target)) as copy,
        ):
            source.backup(copy)

    def delete_evidence(self, sha256: str) -> None:
        path = self.evidence_path(sha256)
        if path.exists():
            path.chmod(stat.S_IREAD | stat.S_IWRITE)
            path.unlink()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """One transaction per block. The connection is always closed (needed on Windows)."""
        db = sqlite3.connect(self.database, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        # Overwrite deleted content, so a removed case cannot be read back from the file.
        db.execute("PRAGMA secure_delete = ON")
        try:
            with db:
                yield db
        finally:
            db.close()

    def evidence_path(self, sha256: str) -> Path:
        # The name comes only from a hash we computed, never from the upload.
        if len(sha256) != 64 or not set(sha256) <= set("0123456789abcdef"):
            raise ValueError("invalid evidence identifier")
        return self.evidence_dir / f"{sha256}.eml"

    def write_evidence(self, sha256: str, data: bytes) -> None:
        target = self.evidence_path(sha256)
        if target.exists():
            return
        handle, temporary = tempfile.mkstemp(dir=self.evidence_dir, suffix=".part")
        try:
            with os.fdopen(handle, "wb") as file:
                file.write(data)
            os.replace(temporary, target)
            target.chmod(stat.S_IREAD)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

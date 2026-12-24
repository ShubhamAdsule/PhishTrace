"""Case management: the only layer that combines analysis, storage and scoring."""

import hashlib
import json
import sqlite3
from datetime import UTC, datetime, timedelta

from phishtrace import enrichment, ingestion, iocs, playbooks, scoring, splunk
from phishtrace.config import Settings
from phishtrace.models import (
    Analysis,
    AssessmentRecord,
    CaseDetail,
    CasePage,
    CaseStatus,
    CaseSummary,
    Enrichment,
    Ioc,
    Note,
    Override,
    Priority,
    ProviderName,
    RelatedCase,
    Score,
    TimelineEvent,
    VerdictCode,
    analysis_coverage,
)
from phishtrace.storage import Storage
from phishtrace.textutil import clean, defang

TRANSITIONS: dict[str, frozenset[str]] = {
    "new": frozenset({"in_progress", "escalated", "closed"}),
    "in_progress": frozenset({"pending_review", "escalated", "resolved", "closed"}),
    "pending_review": frozenset({"in_progress", "escalated", "resolved"}),
    "escalated": frozenset({"in_progress", "pending_review", "resolved", "closed"}),
    "resolved": frozenset({"closed", "reopened"}),
    "closed": frozenset({"reopened"}),
    "reopened": frozenset({"in_progress", "pending_review", "escalated", "resolved", "closed"}),
}
SORTS = {
    "created": "created_at",
    "updated": "updated_at",
    "score": "score",
    "title": "title COLLATE NOCASE",
    "status": "status",
    "priority": "CASE priority WHEN 'critical' THEN 3 WHEN 'high' THEN 2 "
    "WHEN 'medium' THEN 1 ELSE 0 END",
}
MAX_RELATED = 25
_RUNS_CODE = frozenset({"executable", "risky_archive_member", "macro_enabled", "html_content"})


def initial_priority(analysis: Analysis, result: Score) -> Priority:
    """Starting priority for a new case only. An analyst's choice is never overwritten."""
    if result.total >= scoring.LIKELY_PHISHING or any(
        _RUNS_CODE.intersection(a.flags) for a in analysis.attachments
    ):
        return "high"
    return "low" if result.verdict == "no_strong_indicators" else "medium"


class CaseNotFound(LookupError):
    pass


class InvalidChange(ValueError):
    pass


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class CaseService:
    def __init__(self, storage: Storage, settings: Settings) -> None:
        self.storage = storage
        self.settings = settings

    # --- settings ----------------------------------------------------------

    def preferences(self) -> tuple[str, set[str]]:
        with self.storage.connect() as db:
            rows = dict(db.execute("SELECT key, value FROM settings").fetchall())
        return (
            rows.get("analyst_name", "Analyst"),
            set(json.loads(rows.get("disabled_providers", "[]"))),
        )

    def save_preferences(self, analyst_name: str, disabled: list[ProviderName]) -> None:
        values = {
            "analyst_name": clean(analyst_name.strip(), 80) or "Analyst",
            "disabled_providers": json.dumps(sorted(set(disabled))),
        }
        with self.storage.connect() as db:
            for key, value in values.items():
                db.execute("INSERT OR REPLACE INTO settings VALUES (?, ?)", (key, value))

    # --- helpers -----------------------------------------------------------

    def _event(self, db: sqlite3.Connection, case_id: int, event: str, detail: str) -> None:
        row = db.execute("SELECT value FROM settings WHERE key = 'analyst_name'").fetchone()
        now = _now()
        db.execute(
            "INSERT INTO timeline (case_id, at, actor, event, detail) VALUES (?, ?, ?, ?, ?)",
            (case_id, now, row[0] if row else "Analyst", event, clean(detail, 1000)),
        )
        db.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now, case_id))

    def _row(self, db: sqlite3.Connection, case_id: int) -> sqlite3.Row:
        row = db.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        if row is None:
            raise CaseNotFound(f"Case {case_id} does not exist.")
        return row  # type: ignore[no-any-return]

    def _enrichments(self, db: sqlite3.Connection, analysis: Analysis) -> list[Enrichment]:
        wanted = [i.id for i in analysis.iocs]
        rows = db.execute(
            "SELECT result FROM enrichments WHERE ioc_id IN (SELECT value FROM json_each(?))",
            (json.dumps(wanted),),
        ).fetchall()
        return [Enrichment.model_validate_json(r["result"]) for r in rows]

    def _store(self, db: sqlite3.Connection, case_id: int, result: Score) -> None:
        """Persist an assessment. Earlier ones stay in assessment_history."""
        row = self._row(db, case_id)
        payload = result.model_dump_json()
        verdict: str = result.verdict
        if row["override"]:
            verdict = Override.model_validate_json(row["override"]).verdict
        if payload != row["assessment"]:
            db.execute(
                "INSERT INTO assessment_history (case_id, at, rule_version, assessment)"
                " VALUES (?, ?, ?, ?)",
                (case_id, _now(), result.rule_version, payload),
            )
        db.execute(
            "UPDATE cases SET score = ?, verdict = ?, assessment = ? WHERE id = ?",
            (result.total, verdict, payload, case_id),
        )

    def _rescore(self, db: sqlite3.Connection, case_id: int) -> None:
        analysis = Analysis.model_validate_json(self._row(db, case_id)["analysis"])
        self._store(db, case_id, scoring.score(analysis, self._enrichments(db, analysis)))

    def _index(
        self, db: sqlite3.Connection, case_id: int, analysis: Analysis, seen_at: str
    ) -> None:
        for ioc in analysis.iocs:
            db.execute(
                "INSERT OR REPLACE INTO indicators VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    ioc.id,
                    case_id,
                    ioc.type,
                    ioc.value,
                    ioc.original or ioc.value,
                    int(ioc.public),
                    json.dumps(ioc.sources),
                    seen_at,
                ),
            )

    def backfill(self) -> None:
        """Snapshot pre-2.0 cases with the rules that produced their stored scores."""
        with self.storage.connect() as db:
            rows = db.execute(
                "SELECT id, analysis, created_at FROM cases WHERE assessment IS NULL"
            ).fetchall()
            for row in rows:
                analysis = Analysis.model_validate_json(row["analysis"])
                if not any(i.type == "message_id" for i in analysis.iocs):
                    identifier = analysis.metadata.message_id
                    if identifier:
                        extra = iocs.extract_iocs(
                            analysis.metadata.model_copy(
                                update={"sender": None, "reply_to": [], "return_path": None}
                            ),
                            [],
                            [],
                            [],
                            "",
                        )
                        analysis.iocs.extend(extra)
                        db.execute(
                            "UPDATE cases SET analysis = ? WHERE id = ?",
                            (analysis.model_dump_json(), row["id"]),
                        )
                old = scoring.score(
                    analysis, self._enrichments(db, analysis), scoring.LEGACY_VERSION
                )
                self._store(db, row["id"], old)
                self._index(db, row["id"], analysis, row["created_at"])

    @staticmethod
    def _summary(row: sqlite3.Row) -> CaseSummary:
        assessment = json.loads(row["assessment"] or "{}")
        return CaseSummary(
            assignee=row["assignee"],
            category=row["category"],
            confidence=assessment.get("confidence"),
            coverage=analysis_coverage(
                [(a["name"], a["state"]) for a in assessment.get("coverage_areas", [])]
            ),
            id=row["id"],
            title=row["title"],
            sender=row["sender"],
            status=row["status"],
            priority=row["priority"],
            tags=json.loads(row["tags"]),
            score=row["score"],
            verdict=row["verdict"],
            overridden=row["override"] is not None,
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    # --- cases -------------------------------------------------------------

    def create(self, data: bytes, filename: str) -> CaseDetail:
        digest = hashlib.sha256(data).hexdigest()
        filename = clean(filename, 255) or "message.eml"
        with self.storage.connect() as db:
            existing = db.execute("SELECT id FROM cases WHERE sha256 = ?", (digest,)).fetchone()
            if existing:
                self._event(db, existing["id"], "duplicate_upload", f"Same message: {filename}")
        if existing:
            detail = self.get(existing["id"])
            detail.duplicate = True
            return detail

        analysis = ingestion.analyze_isolated(data)
        self.storage.write_evidence(digest, data)
        result = scoring.score(analysis, [])
        sender = analysis.metadata.sender
        now = _now()
        try:
            with self.storage.connect() as db:
                cursor = db.execute(
                    "INSERT INTO cases (title, sender, priority, filename, sha256, analysis, score,"
                    " verdict, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        analysis.metadata.subject[:200] or "(no subject)",
                        (sender.address or sender.name) if sender else "",
                        initial_priority(analysis, result),
                        filename,
                        digest,
                        analysis.model_dump_json(),
                        result.total,
                        result.verdict,
                        now,
                        now,
                    ),
                )
                case_id = int(cursor.lastrowid or 0)
                self._index(db, case_id, analysis, now)
                self._event(db, case_id, "case_created", f"{filename}, SHA-256 {digest}")
                self._event(
                    db,
                    case_id,
                    "analysis_completed",
                    f"Parsing {analysis.parse_status}. Score {result.total}, rules "
                    f"{result.rule_version}.",
                )
                self._rescore(db, case_id)
        except sqlite3.IntegrityError:
            # The same message was uploaded twice at once; the other request won.
            return self.create(data, filename)
        return self.get(case_id)

    def search(
        self,
        query: str = "",
        status: str | None = None,
        verdict: str | None = None,
        priority: str | None = None,
        category: str | None = None,
        assignee: str | None = None,
        created_from: str | None = None,
        created_to: str | None = None,
        sort: str = "created",
        descending: bool = True,
        page: int = 1,
        page_size: int = 25,
    ) -> CasePage:
        pattern = "%" + query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where = (
            "(title LIKE :q ESCAPE '\\' OR sender LIKE :q ESCAPE '\\'"
            " OR tags LIKE :q ESCAPE '\\' OR sha256 LIKE :q ESCAPE '\\'"
            " OR CAST(id AS TEXT) = :raw)"
            " AND (:status IS NULL OR status = :status"
            "  OR (:status = 'open' AND status NOT IN ('resolved', 'closed')))"
            " AND (:verdict IS NULL OR verdict = :verdict)"
            " AND (:priority IS NULL OR priority = :priority)"
            " AND (:category IS NULL OR category = :category)"
            " AND (:assignee IS NULL OR assignee = :assignee)"
            " AND (:from IS NULL OR substr(created_at, 1, 10) >= :from)"
            " AND (:to IS NULL OR substr(created_at, 1, 10) <= :to)"
        )
        values = {
            "q": pattern,
            "raw": query,
            "status": status,
            "verdict": verdict,
            "priority": priority,
            "category": category,
            "assignee": assignee,
            "from": created_from,
            "to": created_to,
            "limit": page_size,
            "offset": (page - 1) * page_size,
        }
        # Only fixed fragments are interpolated; every value is a bound parameter.
        direction = "DESC" if descending else "ASC"
        order = f"{SORTS[sort]} {direction}, id {direction}"
        with self.storage.connect() as db:
            total = db.execute(f"SELECT COUNT(*) FROM cases WHERE {where}", values).fetchone()[0]  # noqa: S608
            rows = db.execute(
                f"SELECT * FROM cases WHERE {where} ORDER BY {order} LIMIT :limit OFFSET :offset",  # noqa: S608
                values,
            ).fetchall()
        return CasePage(
            items=[self._summary(r) for r in rows], total=total, page=page, page_size=page_size
        )

    def _related(self, db: sqlite3.Connection, case_id: int) -> list[RelatedCase]:
        rows = db.execute(
            "SELECT c.id, c.title, c.verdict, c.status, c.created_at, other.value"
            " FROM indicators mine JOIN indicators other"
            " ON other.ioc_id = mine.ioc_id AND other.case_id != mine.case_id"
            " JOIN cases c ON c.id = other.case_id WHERE mine.case_id = ? ORDER BY c.id DESC",
            (case_id,),
        ).fetchall()
        found: dict[int, RelatedCase] = {}
        for row in rows:
            entry = found.get(row["id"])
            if entry is None:
                if len(found) >= MAX_RELATED:
                    continue
                entry = found[row["id"]] = RelatedCase(
                    id=row["id"],
                    title=row["title"],
                    verdict=row["verdict"],
                    status=row["status"],
                    created_at=row["created_at"],
                    shared=[],
                )
            entry.shared.append(defang(row["value"]))
        return sorted(found.values(), key=lambda r: (-len(r.shared), -r.id))

    def get(self, case_id: int) -> CaseDetail:
        with self.storage.connect() as db:
            row = self._row(db, case_id)
            analysis = Analysis.model_validate_json(row["analysis"])
            enrichments = self._enrichments(db, analysis)
            notes = db.execute("SELECT * FROM notes WHERE case_id = ? ORDER BY id", (case_id,))
            note_list = [Note(**{k: n[k] for k in Note.model_fields}) for n in notes.fetchall()]
            events = db.execute("SELECT * FROM timeline WHERE case_id = ? ORDER BY id", (case_id,))
            timeline = [
                TimelineEvent(**{k: e[k] for k in TimelineEvent.model_fields})
                for e in events.fetchall()
            ]
            related = self._related(db, case_id)
            history = []
            for h in db.execute(
                "SELECT * FROM assessment_history WHERE case_id = ? ORDER BY id", (case_id,)
            ).fetchall():
                past = Score.model_validate_json(h["assessment"])
                history.append(
                    AssessmentRecord(
                        at=h["at"],
                        rule_version=h["rule_version"],
                        score=past.total,
                        verdict=past.verdict,
                    )
                )
        return CaseDetail(
            **self._summary(row).model_dump(),
            filename=row["filename"],
            analysis=analysis,
            assessment=Score.model_validate_json(row["assessment"]),
            override=Override.model_validate_json(row["override"]) if row["override"] else None,
            enrichments=enrichments,
            enrichment_coverage=scoring.enrichment_coverage(analysis, enrichments),
            notes=note_list,
            timeline=timeline,
            related=related,
            history=history,
            checklist=json.loads(row["checklist"]),
        )

    def reassess(self, case_id: int) -> CaseDetail:
        """Re-parse the preserved evidence and score it with the current rules."""
        with self.storage.connect() as db:
            digest = self._row(db, case_id)["sha256"]
        path = self.storage.evidence_path(digest)
        if not path.is_file():
            raise InvalidChange("The stored evidence file is missing.")
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise InvalidChange("Stored evidence does not match its SHA-256. Not re-analyzed.")
        analysis = ingestion.analyze_isolated(data)
        with self.storage.connect() as db:
            created = self._row(db, case_id)["created_at"]
            db.execute(
                "UPDATE cases SET analysis = ? WHERE id = ?",
                (analysis.model_dump_json(), case_id),
            )
            db.execute("DELETE FROM indicators WHERE case_id = ?", (case_id,))
            self._index(db, case_id, analysis, created)
            self._rescore(db, case_id)
            self._event(db, case_id, "reassessed", f"Rules {scoring.RULE_VERSION}")
        return self.get(case_id)

    def update(
        self,
        case_id: int,
        status: CaseStatus | None = None,
        priority: Priority | None = None,
        tags: list[str] | None = None,
        assignee: str | None = None,
        category: str | None = None,
        checklist: list[str] | None = None,
    ) -> CaseDetail:
        with self.storage.connect() as db:
            row = self._row(db, case_id)
            if status and status != row["status"]:
                if status not in TRANSITIONS[row["status"]]:
                    raise InvalidChange(f"A {row['status']} case cannot change to {status}.")
                db.execute("UPDATE cases SET status = ? WHERE id = ?", (status, case_id))
                self._event(db, case_id, "status_changed", f"{row['status']} to {status}")
            if priority and priority != row["priority"]:
                db.execute("UPDATE cases SET priority = ? WHERE id = ?", (priority, case_id))
                self._event(db, case_id, "priority_changed", f"{row['priority']} to {priority}")
            if tags is not None:
                unique = list(dict.fromkeys(t for t in (clean(x.strip(), 40) for x in tags) if t))
                db.execute(
                    "UPDATE cases SET tags = ? WHERE id = ?", (json.dumps(unique[:20]), case_id)
                )
                self._event(db, case_id, "tags_changed", ", ".join(unique[:20]) or "cleared")
            if assignee is not None:
                name = clean(assignee.strip(), 80)
                if name != row["assignee"]:
                    db.execute("UPDATE cases SET assignee = ? WHERE id = ?", (name, case_id))
                    self._event(db, case_id, "assigned", name or "unassigned")
            if category and category != row["category"]:
                db.execute("UPDATE cases SET category = ? WHERE id = ?", (category, case_id))
                self._event(db, case_id, "category_changed", f"{row['category']} to {category}")
            if checklist is not None:
                done = sorted({c for c in checklist if c in playbooks.STEP_IDS})
                before = set(json.loads(row["checklist"]))
                if before != set(done):
                    db.execute(
                        "UPDATE cases SET checklist = ? WHERE id = ?", (json.dumps(done), case_id)
                    )
                    changed = [f"done {c}" for c in done if c not in before]
                    changed += [f"reopened {c}" for c in sorted(before - set(done))]
                    self._event(db, case_id, "checklist_changed", ", ".join(changed))
        return self.get(case_id)

    def delete(self, case_id: int, reason: str) -> None:
        """Irreversibly remove a case. The audit log keeps the id and hash, not the content."""
        author, _ = self.preferences()
        reason = clean(reason.strip(), 500)
        if len(reason) < 5:
            raise InvalidChange("Give a reason of at least 5 characters.")
        with self.storage.connect() as db:
            digest = self._row(db, case_id)["sha256"]
            owned = [
                r[0]
                for r in db.execute(
                    "SELECT ioc_id FROM indicators WHERE case_id = ?", (case_id,)
                ).fetchall()
            ]
            db.execute("INSERT INTO purging VALUES (?)", (case_id,))
            for table in (
                "indicators",
                "assessment_history",
                "splunk_exports",
                "notes",
                "timeline",
            ):
                db.execute(f"DELETE FROM {table} WHERE case_id = ?", (case_id,))  # noqa: S608
            db.execute("DELETE FROM cases WHERE id = ?", (case_id,))
            db.execute("DELETE FROM purging")
            for ioc_id in owned:
                if not db.execute(
                    "SELECT 1 FROM indicators WHERE ioc_id = ?", (ioc_id,)
                ).fetchone():
                    db.execute("DELETE FROM enrichments WHERE ioc_id = ?", (ioc_id,))
                    db.execute("DELETE FROM enrichment_history WHERE ioc_id = ?", (ioc_id,))
            db.execute(
                "INSERT INTO audit (at, actor, event, detail) VALUES (?, ?, ?, ?)",
                (_now(), author, "case_deleted", f"Case {case_id}, SHA-256 {digest}: {reason}"),
            )
        self.storage.delete_evidence(digest)

    def audit_log(self) -> list[dict[str, str]]:
        with self.storage.connect() as db:
            rows = db.execute(
                "SELECT at, actor, event, detail FROM audit ORDER BY id DESC LIMIT 200"
            ).fetchall()
        return [dict(r) for r in rows]

    def retention_days(self) -> int:
        with self.storage.connect() as db:
            row = db.execute("SELECT value FROM settings WHERE key = 'retention_days'").fetchone()
        return int(row[0]) if row else 0

    def set_retention(self, days: int) -> None:
        with self.storage.connect() as db:
            db.execute("INSERT OR REPLACE INTO settings VALUES ('retention_days', ?)", (str(days),))

    def expired(self) -> list[CaseSummary]:
        """Closed cases past the retention period. Nothing is deleted automatically."""
        days = self.retention_days()
        if not days:
            return []
        cutoff = (datetime.now(UTC) - timedelta(days=days)).isoformat(timespec="seconds")
        with self.storage.connect() as db:
            rows = db.execute(
                "SELECT * FROM cases WHERE status IN ('resolved', 'closed') AND updated_at < ?"
                " ORDER BY id",
                (cutoff,),
            ).fetchall()
        return [self._summary(r) for r in rows]

    def add_note(self, case_id: int, text: str) -> CaseDetail:
        author, _ = self.preferences()
        with self.storage.connect() as db:
            self._row(db, case_id)
            db.execute(
                "INSERT INTO notes (case_id, author, text, created_at) VALUES (?, ?, ?, ?)",
                (case_id, author, clean(text, 5000), _now()),
            )
            self._event(db, case_id, "note_added", text[:120])
        return self.get(case_id)

    def set_override(self, case_id: int, verdict: VerdictCode | None, reason: str) -> CaseDetail:
        author, _ = self.preferences()
        reason = clean(reason.strip(), 1000)
        if len(reason) < 5:
            raise InvalidChange("Give a reason of at least 5 characters.")
        with self.storage.connect() as db:
            self._row(db, case_id)
            value = None
            if verdict:
                value = Override(
                    verdict=verdict, reason=reason, analyst=author, created_at=_now()
                ).model_dump_json()
            db.execute("UPDATE cases SET override = ? WHERE id = ?", (value, case_id))
            self._rescore(db, case_id)
            event = "override_set" if verdict else "override_removed"
            self._event(db, case_id, event, f"{verdict or 'calculated verdict'}: {reason}")
        return self.get(case_id)

    def enrich(
        self, case_id: int, ioc_id: str, providers: list[ProviderName], force: bool = False
    ) -> CaseDetail:
        return self.enrich_many(case_id, [ioc_id], providers, force)

    def enrich_many(
        self,
        case_id: int,
        ioc_ids: list[str],
        providers: list[ProviderName],
        force: bool = False,
    ) -> CaseDetail:
        detail = self.get(case_id)
        by_id = {i.id: i for i in detail.analysis.iocs}
        wanted = list(dict.fromkeys(ioc_ids))
        if any(i not in by_id for i in wanted):
            raise InvalidChange("That indicator is not part of this case.")
        cached = {(e.ioc_id, e.provider): e for e in detail.enrichments}
        _, disabled = self.preferences()
        results: list[tuple[Ioc, Enrichment]] = []
        for ioc_id in wanted:
            ioc = by_id[ioc_id]
            for provider in dict.fromkeys(providers):
                # In bulk runs, skip providers that do not apply to this indicator type.
                if len(wanted) > 1 and ioc.type not in enrichment.SUPPORTED[provider]:
                    continue
                previous = cached.get((ioc_id, provider))
                if previous and not force and enrichment.is_fresh(previous):
                    continue
                results.append((ioc, enrichment.lookup(ioc, provider, self.settings, disabled)))
        with self.storage.connect() as db:
            for ioc, result in results:
                # A skipped or failed lookup must not overwrite an earlier real answer.
                existing = db.execute(
                    "SELECT result FROM enrichments WHERE ioc_id = ? AND provider = ?",
                    (result.ioc_id, result.provider),
                ).fetchone()
                keep = (
                    existing is not None
                    and result.status not in ("completed", "unknown")
                    and Enrichment.model_validate_json(existing["result"]).status == "completed"
                )
                if not keep:
                    db.execute(
                        "INSERT OR REPLACE INTO enrichments VALUES (?, ?, ?)",
                        (result.ioc_id, result.provider, result.model_dump_json()),
                    )
                db.execute(
                    "INSERT INTO enrichment_history (ioc_id, provider, result) VALUES (?, ?, ?)",
                    (result.ioc_id, result.provider, result.model_dump_json()),
                )
                self._event(
                    db,
                    case_id,
                    "enrichment_run",
                    f"{result.provider}, {ioc.defanged}: {result.status}. {result.summary}",
                )
            # Indicators are shared, so every case that holds one is rescored.
            for row in db.execute(
                "SELECT DISTINCT case_id FROM indicators"
                " WHERE ioc_id IN (SELECT value FROM json_each(?))",
                (json.dumps([i.id for i, _ in results]),),
            ).fetchall():
                self._rescore(db, row["case_id"])
        return self.get(case_id)

    def verify_evidence(self, case_id: int) -> bool:
        with self.storage.connect() as db:
            expected = self._row(db, case_id)["sha256"]
        path = self.storage.evidence_path(expected)
        ok = path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == expected
        with self.storage.connect() as db:
            self._event(
                db,
                case_id,
                "integrity_checked",
                "Stored evidence matches its SHA-256." if ok else "EVIDENCE DOES NOT MATCH.",
            )
        return ok

    def record_export(self, case_id: int, kind: str) -> None:
        with self.storage.connect() as db:
            self._row(db, case_id)
            self._event(db, case_id, "report_exported", kind.upper())

    def export_splunk(self, case_id: int) -> str:
        """Send one summary event. The same content is never delivered twice."""
        payload = splunk.event(self.get(case_id))
        key = splunk.digest(payload)
        with self.storage.connect() as db:
            sent = db.execute(
                "SELECT 1 FROM splunk_exports WHERE case_id = ? AND digest = ?"
                " AND status = 'delivered'",
                (case_id, key),
            ).fetchone()
        if sent:
            return "already_delivered"
        status, detail = "delivered", "Accepted by Splunk"
        try:
            splunk.post(self.settings, payload)
        except splunk.SplunkError as error:
            status, detail = "failed", str(error)
        with self.storage.connect() as db:
            db.execute(
                "INSERT OR REPLACE INTO splunk_exports VALUES (?, ?, ?, ?, ?)",
                (case_id, key, status, detail, _now()),
            )
            self._event(db, case_id, "splunk_export", f"{status}: {detail}")
        if status == "failed":
            raise InvalidChange(detail)
        return status

    # --- aggregates --------------------------------------------------------

    def indicators(
        self, query: str = "", kind: str | None = None, page: int = 1, page_size: int = 50
    ) -> dict[str, object]:
        pattern = "%" + query.replace("%", "").replace("_", "\\_") + "%"
        values = {
            "q": pattern,
            "kind": kind,
            "limit": page_size,
            "offset": (page - 1) * page_size,
        }
        where = "value LIKE :q ESCAPE '\\' AND (:kind IS NULL OR type = :kind)"
        with self.storage.connect() as db:
            total = db.execute(
                f"SELECT COUNT(DISTINCT ioc_id) FROM indicators WHERE {where}",  # noqa: S608
                values,
            ).fetchone()[0]
            rows = db.execute(
                "SELECT ioc_id, type, value, public, COUNT(*) AS count,"  # noqa: S608
                " MIN(seen_at) AS first_seen, MAX(seen_at) AS last_seen"
                f" FROM indicators WHERE {where} GROUP BY ioc_id"
                " ORDER BY count DESC, last_seen DESC, ioc_id LIMIT :limit OFFSET :offset",
                values,
            ).fetchall()
            items = []
            for row in rows:
                cases = db.execute(
                    "SELECT c.id, c.title, c.verdict, i.original, i.sources FROM indicators i"
                    " JOIN cases c ON c.id = i.case_id WHERE i.ioc_id = ?"
                    " ORDER BY c.id DESC LIMIT 20",
                    (row["ioc_id"],),
                ).fetchall()
                results = db.execute(
                    "SELECT result FROM enrichments WHERE ioc_id = ?", (row["ioc_id"],)
                ).fetchall()
                items.append(
                    {
                        "id": row["ioc_id"],
                        "type": row["type"],
                        "value": row["value"],
                        "defanged": defang(row["value"]),
                        "public": bool(row["public"]),
                        "count": row["count"],
                        "first_seen": row["first_seen"],
                        "last_seen": row["last_seen"],
                        "originals": list(dict.fromkeys(c["original"] for c in cases))[:5],
                        "sources": sorted({s for c in cases for s in json.loads(c["sources"])})[
                            :10
                        ],
                        "cases": [
                            {"id": c["id"], "title": c["title"], "verdict": c["verdict"]}
                            for c in cases
                        ],
                        "enrichments": [
                            Enrichment.model_validate_json(r["result"]).model_dump()
                            for r in results
                        ],
                    }
                )
        return {"items": items, "total": total, "page": page, "page_size": page_size}

    def stats(self, created_from: str | None, created_to: str | None) -> dict[str, object]:
        """Dashboard figures, all counted from stored cases."""
        where = (
            "(:from IS NULL OR substr(created_at, 1, 10) >= :from)"
            " AND (:to IS NULL OR substr(created_at, 1, 10) <= :to)"
        )
        values = {"from": created_from, "to": created_to}
        with self.storage.connect() as db:

            def group(column: str) -> dict[str, int]:
                sql = f"SELECT {column}, COUNT(*) FROM cases WHERE {where} GROUP BY 1"  # noqa: S608
                return {str(r[0]): r[1] for r in db.execute(sql, values).fetchall()}

            verdicts, statuses, priorities = group("verdict"), group("status"), group("priority")
            days = group("substr(created_at, 1, 10)")
            top = db.execute(
                "SELECT i.ioc_id, i.type, i.value, COUNT(*) AS count FROM indicators i"  # noqa: S608
                f" JOIN cases ON cases.id = i.case_id WHERE {where} AND i.type != 'message_id'"
                " GROUP BY i.ioc_id HAVING count > 1 ORDER BY count DESC, i.value LIMIT 8",
                values,
            ).fetchall()
        return {
            "total": sum(statuses.values()),
            "verdicts": verdicts,
            "statuses": statuses,
            "priorities": priorities,
            "by_day": [{"day": d, "count": n} for d, n in sorted(days.items())][-60:],
            "top_indicators": [
                {"type": r["type"], "value": defang(r["value"]), "count": r["count"]} for r in top
            ],
            "recent": [
                c.model_dump()
                for c in self.search(
                    created_from=created_from, created_to=created_to, page_size=6
                ).items
            ],
        }

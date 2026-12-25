"""The case database: one SQLite file, upgraded in place when DeadDuck needs a newer layout."""

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from importlib.resources import files
from pathlib import Path
from typing import Self

from deadduck.core.model import (
    Appearance,
    Artefact,
    Case,
    Confidence,
    Evidence,
    EvidenceKind,
    Finding,
    How,
    Indicator,
    Origin,
    Outcome,
    Result,
    Run,
    Severity,
    Verdict,
    now,
)


class DatabaseError(Exception):
    pass


def load_migrations() -> list[str]:
    """SQL scripts in order. Script N upgrades version N-1. Never edit a released one."""
    folder = files("deadduck.core") / "migrations"
    scripts = sorted((item for item in folder.iterdir() if item.name.endswith(".sql")), key=str)
    return [script.read_text(encoding="utf-8") for script in scripts]


class Database:
    def __init__(self, path: Path, migrations: list[str] | None = None) -> None:
        self.path = path
        path.touch(mode=0o600, exist_ok=True)
        self._db = sqlite3.connect(path, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        try:
            self._db.execute("PRAGMA foreign_keys = ON")
            self._db.execute("PRAGMA journal_mode = WAL")
            self._upgrade(load_migrations() if migrations is None else migrations)
        except BaseException:
            self._db.close()
            raise

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @contextmanager
    def _change(self) -> Iterator[None]:
        """Save everything inside the block, or nothing."""
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    # Layout versions

    @property
    def version(self) -> int:
        return int(self._db.execute("PRAGMA user_version").fetchone()[0])

    def _upgrade(self, migrations: list[str]) -> None:
        current, newest = self.version, len(migrations)
        if current > newest:
            raise DatabaseError(
                f"{self.path} was made by a newer DeadDuck (layout {current}, this one knows "
                f"{newest}). Update DeadDuck to open it."
            )
        if current == newest:
            return
        if current > 0:
            self._back_up(current)
        for number in range(current + 1, newest + 1):
            script = f"BEGIN IMMEDIATE;\n{migrations[number - 1]}\nPRAGMA user_version = {number};"
            try:
                self._db.executescript(script + "\nCOMMIT;")
            except sqlite3.Error as error:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise DatabaseError(f"Upgrade to layout {number} failed: {error}") from error

    def _back_up(self, version: int) -> None:
        target = self.path.with_name(f"{self.path.name}.v{version}.bak")
        target.unlink(missing_ok=True)
        target.touch(mode=0o600)
        copy = sqlite3.connect(target)
        try:
            self._db.backup(copy)
        finally:
            copy.close()

    # Cases and artefacts

    def create_case(self, title: str) -> Case:
        created = now()
        with self._change():
            row = self._db.execute(
                "INSERT INTO cases (title, created) VALUES (?, ?)", (title, created.isoformat())
            )
        assert row.lastrowid is not None  # noqa: S101 - always set after an insert
        return Case(row.lastrowid, title, created)

    def case(self, case_id: int) -> Case | None:
        row = self._db.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        return _case(row) if row else None

    def cases(self) -> list[Case]:
        return [_case(row) for row in self._db.execute("SELECT * FROM cases ORDER BY id")]

    def add_artefact(self, case_id: int, artefact: Artefact, appearance: Appearance) -> bool:
        """Record an artefact in a case. Returns False if this exact appearance was known."""
        if appearance.artefact != artefact.sha256:
            raise ValueError("the appearance describes a different artefact")
        with self._change():
            self._db.execute(
                "INSERT INTO artefacts (sha256, size, type) VALUES (?, ?, ?)"
                " ON CONFLICT (sha256) DO UPDATE SET type = coalesce(excluded.type, type)",
                (artefact.sha256, artefact.size, artefact.type),
            )
            added = self._db.execute(
                "INSERT INTO appearances (case_id, artefact, name, parent, how)"
                " VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                (case_id, artefact.sha256, appearance.name, appearance.parent, appearance.how),
            )
        return added.rowcount == 1

    def set_type(self, sha256: str, kind: str) -> None:
        with self._change():
            self._db.execute("UPDATE artefacts SET type = ? WHERE sha256 = ?", (kind, sha256))

    def artefact(self, sha256: str) -> Artefact | None:
        row = self._db.execute("SELECT * FROM artefacts WHERE sha256 = ?", (sha256,)).fetchone()
        return Artefact(row["sha256"], row["size"], row["type"]) if row else None

    def appearances(self, case_id: int) -> list[Appearance]:
        rows = self._db.execute(
            "SELECT * FROM appearances WHERE case_id = ? ORDER BY id", (case_id,)
        )
        return [
            Appearance(
                row["artefact"], row["name"], row["parent"], How(row["how"]) if row["how"] else None
            )
            for row in rows
        ]

    # Runs, findings and indicators

    def save_run(self, run: Run) -> Run:
        """Save a run with its findings, and return it with every ID filled in."""
        with self._change():
            run_id = self._insert(
                "INSERT INTO runs (artefact, plugin, plugin_version, settings, outcome, message,"
                " started, seconds, facts) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                run.artefact,
                run.plugin,
                run.plugin_version,
                run.settings,
                run.outcome,
                run.message,
                run.started.isoformat(),
                run.seconds,
                json.dumps(run.facts),
            )
            for finding in run.findings:
                finding_id = self._insert(
                    "INSERT INTO findings (run_id, claim, severity, confidence, origin, attack)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    run_id,
                    finding.claim,
                    finding.severity,
                    finding.confidence,
                    finding.origin,
                    json.dumps(finding.attack),
                )
                for item in finding.evidence:
                    self._insert(
                        "INSERT INTO evidence (finding_id, artefact, kind, start, length)"
                        " VALUES (?, ?, ?, ?, ?)",
                        finding_id,
                        item.artefact,
                        item.kind,
                        item.start,
                        item.length,
                    )
            for indicator in run.indicators:
                self._insert(
                    "INSERT INTO indicators (run_id, kind, value, context) VALUES (?, ?, ?, ?)",
                    run_id,
                    indicator.kind,
                    indicator.value,
                    indicator.context,
                )
        return self._run(self._db.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone())

    def runs(self, sha256: str) -> list[Run]:
        rows = self._db.execute("SELECT * FROM runs WHERE artefact = ? ORDER BY id", (sha256,))
        return [self._run(row) for row in rows.fetchall()]

    def finding(self, finding_id: int) -> Finding | None:
        row = self._db.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        return self._finding(row) if row else None

    # Verdicts

    def save_verdict(self, case_id: int, verdict: Verdict) -> None:
        """Add a verdict. Earlier ones are kept, so a changed conclusion can be explained."""
        with self._change():
            verdict_id = self._insert(
                "INSERT INTO verdicts (case_id, result, confidence, rules_version, not_checked,"
                " created) VALUES (?, ?, ?, ?, ?, ?)",
                case_id,
                verdict.result,
                verdict.confidence,
                verdict.rules_version,
                json.dumps(verdict.not_checked),
                verdict.created.isoformat(),
            )
            for supports, reasons in ((1, verdict.reasons_for), (0, verdict.reasons_against)):
                for finding_id in reasons:
                    self._insert(
                        "INSERT INTO reasons (verdict_id, finding_id, supports) VALUES (?, ?, ?)",
                        verdict_id,
                        finding_id,
                        supports,
                    )

    def verdicts(self, case_id: int) -> list[Verdict]:
        """Every verdict for a case, oldest first."""
        rows = self._db.execute("SELECT * FROM verdicts WHERE case_id = ? ORDER BY id", (case_id,))
        return [self._verdict(row) for row in rows.fetchall()]

    # Rows to records

    def _insert(self, sql: str, *values: object) -> int:
        row_id = self._db.execute(sql, values).lastrowid
        assert row_id is not None  # noqa: S101 - always set after an insert
        return row_id

    def _finding(self, row: sqlite3.Row) -> Finding:
        evidence = self._db.execute(
            "SELECT * FROM evidence WHERE finding_id = ? ORDER BY id", (row["id"],)
        )
        return Finding(
            id=row["id"],
            claim=row["claim"],
            severity=Severity(row["severity"]),
            confidence=Confidence(row["confidence"]),
            origin=Origin(row["origin"]),
            attack=tuple(json.loads(row["attack"])),
            evidence=tuple(
                Evidence(e["artefact"], EvidenceKind(e["kind"]), e["start"], e["length"])
                for e in evidence
            ),
        )

    def _run(self, row: sqlite3.Row) -> Run:
        findings = self._db.execute(
            "SELECT * FROM findings WHERE run_id = ? ORDER BY id", (row["id"],)
        ).fetchall()
        indicators = self._db.execute(
            "SELECT * FROM indicators WHERE run_id = ? ORDER BY id", (row["id"],)
        )
        return Run(
            id=row["id"],
            artefact=row["artefact"],
            plugin=row["plugin"],
            plugin_version=row["plugin_version"],
            settings=row["settings"],
            outcome=Outcome(row["outcome"]),
            message=row["message"],
            started=datetime.fromisoformat(row["started"]),
            seconds=row["seconds"],
            facts=json.loads(row["facts"]),
            findings=tuple(self._finding(finding) for finding in findings),
            indicators=tuple(Indicator(i["kind"], i["value"], i["context"]) for i in indicators),
        )

    def _verdict(self, row: sqlite3.Row) -> Verdict:
        reasons = self._db.execute(
            "SELECT * FROM reasons WHERE verdict_id = ? ORDER BY id", (row["id"],)
        ).fetchall()
        return Verdict(
            result=Result(row["result"]),
            confidence=Confidence(row["confidence"]),
            rules_version=row["rules_version"],
            reasons_for=tuple(r["finding_id"] for r in reasons if r["supports"]),
            reasons_against=tuple(r["finding_id"] for r in reasons if not r["supports"]),
            not_checked=tuple(json.loads(row["not_checked"])),
            created=datetime.fromisoformat(row["created"]),
        )


def _case(row: sqlite3.Row) -> Case:
    return Case(row["id"], row["title"], datetime.fromisoformat(row["created"]))

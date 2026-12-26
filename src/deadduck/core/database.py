"""The case database: one SQLite file, upgraded in place when DeadDuck needs a newer layout."""

import fcntl
import json
import re
import sqlite3
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime
from importlib.resources import files
from pathlib import Path
from typing import Self

from deadduck.core.model import (
    Access,
    Answer,
    Appearance,
    Artefact,
    Case,
    Child,
    Confidence,
    Detonation,
    DetonationState,
    Entry,
    Event,
    EventKind,
    Evidence,
    EvidenceKind,
    Finding,
    How,
    Indicator,
    Job,
    JobState,
    Notes,
    Origin,
    Outcome,
    Pass,
    PassKind,
    Request,
    Result,
    Role,
    Run,
    Severity,
    Step,
    Suggestion,
    User,
    Verdict,
    now,
)
from deadduck.core.traits import traits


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
            self._db.execute("PRAGMA secure_delete = ON")  # a purged case leaves no traces
            # One at a time, because two that create or upgrade it at once get in each other's way.
            with path.with_name(f"{path.name}.lock").open("w") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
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

    def count_files(self, case_id: int) -> int:
        row = self._db.execute(
            "SELECT count(DISTINCT artefact) FROM appearances WHERE case_id = ?", (case_id,)
        )
        return int(row.fetchone()[0])

    def delete_case(self, case_id: int) -> None:
        """Forget a case, and every file and result that no other case needs."""
        going = self.only_in(case_id)
        with self._change():
            # Runs, findings and children point at each other, so check only at the end.
            self._db.execute("PRAGMA defer_foreign_keys = ON")
            self._db.execute("DELETE FROM cases WHERE id = ?", (case_id,))
            self._db.executemany("DELETE FROM artefacts WHERE sha256 = ?", [(s,) for s in going])
        self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def only_in(self, case_id: int) -> set[str]:
        """The files of a case that no other case has or can still reach."""
        going = {
            row[0]
            for row in self._db.execute(
                "SELECT artefact FROM appearances WHERE case_id = ? EXCEPT"
                " SELECT artefact FROM appearances WHERE case_id != ?",
                (case_id, case_id),
            )
        }
        # Another case may reuse a run on a file it has, and that run's children with it.
        links = self._db.execute(
            "SELECT DISTINCT runs.artefact AS parent, children.artefact AS child"
            " FROM children JOIN runs ON runs.id = run_id"
        ).fetchall()
        while kept := {r["child"] for r in links if r["parent"] not in going} & going:
            going -= kept
        return going

    def find_artefacts(self, start: str) -> list[str]:
        """Hashes that begin with ``start``."""
        rows = self._db.execute(
            "SELECT sha256 FROM artefacts WHERE substr(sha256, 1, ?) = ? LIMIT 10",
            (len(start), start.lower()),
        )
        return [row[0] for row in rows]

    def cases_with(self, sha256: str) -> list[int]:
        rows = self._db.execute(
            "SELECT DISTINCT case_id FROM appearances WHERE artefact = ? ORDER BY case_id",
            (sha256,),
        )
        return [row[0] for row in rows]

    def add_artefact(self, case_id: int, artefact: Artefact, appearance: Appearance) -> bool:
        """Record an artefact in a case. Returns False if this exact appearance was known."""
        if appearance.artefact != artefact.sha256:
            raise ValueError("the appearance describes a different artefact")
        with self._change():
            self._insert_artefact(artefact)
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
        return [appearance for _, appearance in self.new_appearances(case_id, 0)]

    def new_appearances(self, case_id: int, after: int) -> list[tuple[int, Appearance]]:
        """Appearances recorded after number ``after``, each with its own number."""
        rows = self._db.execute(
            "SELECT * FROM appearances WHERE case_id = ? AND id > ? ORDER BY id", (case_id, after)
        )
        return [(row["id"], _appearance(row)) for row in rows]

    # What the analyst wants in the report

    def notes(self, case_id: int) -> Notes:
        row = self._db.execute("SELECT * FROM notes WHERE case_id = ?", (case_id,)).fetchone()
        return Notes(row["text"], tuple(json.loads(row["left_out"]))) if row else Notes()

    def save_notes(self, case_id: int, notes: Notes) -> None:
        with self._change():
            self._db.execute(
                "INSERT INTO notes (case_id, text, left_out) VALUES (?, ?, ?) ON CONFLICT (case_id)"
                " DO UPDATE SET text = excluded.text, left_out = excluded.left_out",
                (case_id, notes.text, json.dumps(notes.left_out)),
            )

    # What cases have in common

    def shared_files(self, case_id: int) -> list[tuple[str, int, int]]:
        """Files of a case that other cases have too: hash, size and the other case."""
        rows = self._db.execute(
            "SELECT DISTINCT mine.artefact, artefacts.size, other.case_id"
            " FROM appearances AS mine JOIN appearances AS other USING (artefact)"
            " JOIN artefacts ON artefacts.sha256 = mine.artefact"
            " WHERE mine.case_id = ? AND other.case_id <> ?",
            (case_id, case_id),
        )
        return [(row[0], row[1], row[2]) for row in rows]

    def shared_traits(
        self, case_id: int, kinds: Sequence[str]
    ) -> list[tuple[str, str, str, str, int]]:
        """Kind, value, the file here, the file there, and the other case."""
        return self._shared("traits", case_id, kinds)

    def shared_indicators(
        self, case_id: int, kinds: Sequence[str]
    ) -> list[tuple[str, str, str, str, int]]:
        """Kind, value, the file here, the file there, and the other case."""
        joined = "(SELECT kind, value, artefact FROM indicators JOIN runs ON runs.id = run_id)"
        return self._shared(joined, case_id, kinds)

    def _shared(
        self, table: str, case_id: int, kinds: Sequence[str]
    ) -> list[tuple[str, str, str, str, int]]:
        marks = ", ".join("?" * len(kinds))
        rows = self._db.execute(
            # Only names from this file and question marks are put in.
            f"SELECT one.kind, one.value, min(one.artefact), min(two.artefact), there.case_id"  # noqa: S608
            f" FROM appearances AS here JOIN {table} AS one ON one.artefact = here.artefact"
            f" JOIN {table} AS two ON two.value = one.value AND two.kind = one.kind"
            f" JOIN appearances AS there ON there.artefact = two.artefact"
            f" WHERE here.case_id = ? AND there.case_id <> ? AND one.kind IN ({marks})"
            " GROUP BY one.kind, one.value, there.case_id",
            (case_id, case_id, *kinds),
        )
        return [(row[0], row[1], row[2], row[3], row[4]) for row in rows]

    def fingerprints(self, kind: str) -> list[tuple[str, str, int, str | None, int]]:
        """Every file with such a trait: its hash, the value, its size, its type and its case."""
        rows = self._db.execute(
            "SELECT DISTINCT artefacts.sha256, traits.value, size, type, case_id FROM traits"
            " JOIN artefacts ON artefacts.sha256 = traits.artefact"
            " JOIN appearances ON appearances.artefact = traits.artefact WHERE kind = ?",
            (kind,),
        )
        return [(row[0], row[1], row[2], row[3], row[4]) for row in rows]

    def search(
        self, text: str, limit: int, cases: Sequence[int] | None = None
    ) -> list[tuple[str, str, str, int]]:
        """Where a text turns up: what kind of place, the text, the file, the case.

        ``cases`` are the only ones to look in, or None for all.
        """
        pattern = "%" + re.sub(r"([\\%_])", r"\\\1", text) + "%"
        parts = [
            "SELECT 'title', title, '', id FROM cases WHERE title LIKE :like ESCAPE '\\'",
            "SELECT 'name', name, artefact, case_id FROM appearances"
            " WHERE name LIKE :like ESCAPE '\\'",
            "SELECT 'sha256', artefact, artefact, case_id FROM appearances"
            " WHERE length(:text) >= 6 AND substr(artefact, 1, length(:text)) = lower(:text)",
            "SELECT kind, value, artefact, case_id FROM indicators JOIN runs ON runs.id = run_id"
            " JOIN appearances USING (artefact) WHERE value LIKE :like ESCAPE '\\'",
            "SELECT kind, value, artefact, case_id FROM traits JOIN appearances USING (artefact)"
            " WHERE value LIKE :like ESCAPE '\\'",
            "SELECT 'finding', claim, artefact, case_id FROM findings"
            " JOIN runs ON runs.id = run_id JOIN appearances USING (artefact)"
            " WHERE claim LIKE :like ESCAPE '\\'",
            "SELECT 'attack', attack, artefact, case_id FROM findings"
            " JOIN runs ON runs.id = run_id JOIN appearances USING (artefact)"
            " WHERE :text GLOB 'T[0-9][0-9][0-9][0-9]*' AND attack LIKE :like ESCAPE '\\'",
        ]
        chosen = None if cases is None else json.dumps(list(cases))
        rows = self._db.execute(
            f"SELECT * FROM ({' UNION '.join(parts)})"  # noqa: S608 - fixed texts only
            " WHERE :cases IS NULL OR id IN (SELECT value FROM json_each(:cases))"
            " ORDER BY id DESC, 1, 2 LIMIT :limit",
            {"like": pattern, "text": text, "limit": limit, "cases": chosen},
        )
        return [(row[0], row[1], row[2], row[3]) for row in rows]

    # Requests for risky actions

    def add_request(
        self,
        case_id: int,
        artefact: str,
        action: str,
        plan: dict[str, str],
        who: str,
        at: datetime,
    ) -> Request:
        with self._change():
            number = self._insert(
                "INSERT INTO requests (case_id, artefact, action, plan) VALUES (?, ?, ?, ?)",
                case_id,
                artefact,
                action,
                json.dumps(plan),
            )
            self._insert_step(number, Step("asked", who, at))
        return Request(number, case_id, artefact, action, plan, (Step("asked", who, at),))

    def add_step(self, request_id: int, step: Step) -> bool:
        """Record a step. Returns False if it, or its opposite, happened already."""
        opposite = {"approved": "refused", "refused": "approved"}.get(step.name, "")
        with self._change():
            taken = self._db.execute(
                "SELECT 1 FROM steps WHERE request_id = ? AND step IN (?, ?)",
                (request_id, step.name, opposite),
            ).fetchone()
            if not taken:
                self._insert_step(request_id, step)
        return not taken

    def _insert_step(self, request_id: int, step: Step) -> None:
        self._db.execute(
            "INSERT INTO steps (request_id, step, who, at) VALUES (?, ?, ?, ?)",
            (request_id, step.name, step.who, step.at.isoformat()),
        )

    def request(self, number: int) -> Request | None:
        row = self._db.execute("SELECT * FROM requests WHERE id = ?", (number,)).fetchone()
        return self._request(row) if row else None

    def requests(self) -> list[Request]:
        """Every request there ever was, the newest first."""
        rows = self._db.execute("SELECT * FROM requests ORDER BY id DESC").fetchall()
        return [self._request(row) for row in rows]

    def save_detonation(self, detonation: Detonation) -> None:
        with self._change():
            self._db.execute(
                "INSERT INTO detonations (request_id, case_id, artefact, tasks, plan, state,"
                " message) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (request_id) DO UPDATE SET"
                " state = excluded.state, message = excluded.message",
                (
                    detonation.request_id,
                    detonation.case_id,
                    detonation.artefact,
                    json.dumps(detonation.tasks),
                    json.dumps(detonation.plan),
                    detonation.state,
                    detonation.message,
                ),
            )

    def detonations(self, case_id: int) -> list[Detonation]:
        rows = self._db.execute(
            "SELECT * FROM detonations WHERE case_id = ? ORDER BY request_id", (case_id,)
        )
        return [
            Detonation(
                request_id=row["request_id"],
                case_id=row["case_id"],
                artefact=row["artefact"],
                tasks=tuple(json.loads(row["tasks"])),
                plan=json.loads(row["plan"]),
                state=DetonationState(row["state"]),
                message=row["message"],
            )
            for row in rows
        ]

    # AI programs

    def share(self, case_id: int, who: str) -> None:
        """Let AI programs read a case."""
        with self._change():
            self._db.execute(
                "INSERT OR REPLACE INTO shares (case_id, who, at) VALUES (?, ?, ?)",
                (case_id, who, now().isoformat()),
            )

    def unshare(self, case_id: int) -> None:
        with self._change():
            self._db.execute("DELETE FROM shares WHERE case_id = ?", (case_id,))

    def shared_cases(self) -> list[int]:
        return [row[0] for row in self._db.execute("SELECT case_id FROM shares ORDER BY case_id")]

    def add_suggestion(
        self, case_id: int, claim: str, cites: Sequence[str], source: str
    ) -> Suggestion:
        made = now()
        with self._change():
            number = self._insert(
                "INSERT INTO suggestions (case_id, claim, cites, source, created)"
                " VALUES (?, ?, ?, ?, ?)",
                case_id,
                claim,
                json.dumps(list(cites)),
                source,
                made.isoformat(),
            )
        return Suggestion(number, case_id, claim, tuple(cites), source, made)

    def suggestions(self, case_id: int) -> list[Suggestion]:
        rows = self._db.execute(
            "SELECT * FROM suggestions WHERE case_id = ? ORDER BY id", (case_id,)
        )
        return [
            Suggestion(
                row["id"],
                row["case_id"],
                row["claim"],
                tuple(json.loads(row["cites"])),
                row["source"],
                datetime.fromisoformat(row["created"]),
                Answer(row["state"]),
                row["decided_by"],
            )
            for row in rows
        ]

    def decide_suggestion(self, number: int, answer: Answer, who: str) -> None:
        with self._change():
            self._db.execute(
                "UPDATE suggestions SET state = ?, decided_by = ? WHERE id = ?",
                (answer, who, number),
            )

    # Teams, see deadduck.core.team

    def add_user(self, name: str, role: Role) -> User:
        made = now()
        with self._change():
            number = self._insert(
                "INSERT INTO users (name, role, created) VALUES (?, ?, ?)",
                name,
                role,
                made.isoformat(),
            )
        return User(number, name, role, True, made, "")

    def user(self, name: str) -> User | None:
        row = self._db.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchone()
        return self._user(row) if row else None

    def users(self) -> list[User]:
        return [self._user(row) for row in self._db.execute("SELECT * FROM users ORDER BY name")]

    @staticmethod
    def _user(row: sqlite3.Row) -> User:
        return User(
            row["id"],
            row["name"],
            Role(row["role"]),
            bool(row["active"]),
            datetime.fromisoformat(row["created"]),
            row["password"],
        )

    def set_password(self, user_id: int, password: str) -> None:
        """Save the hash of a new password, and end everything that the old one let in."""
        with self._change():
            self._db.execute("UPDATE users SET password = ? WHERE id = ?", (password, user_id))
            self._db.execute("DELETE FROM passes WHERE user_id = ?", (user_id,))

    def set_active(self, user_id: int, active: bool) -> None:
        with self._change():
            self._db.execute("UPDATE users SET active = ? WHERE id = ?", (active, user_id))
            self._db.execute("DELETE FROM passes WHERE user_id = ?", (user_id,))

    def add_pass(self, hashed: str, user_id: int, kind: PassKind, at: datetime) -> None:
        """Save a session or a code. A new code replaces the earlier one."""
        with self._change():
            if kind is PassKind.CODE:
                self._db.execute(
                    "DELETE FROM passes WHERE user_id = ? AND kind = ?", (user_id, kind)
                )
            self._db.execute(
                "INSERT INTO passes (hash, user_id, kind, created, used) VALUES (?, ?, ?, ?, ?)",
                (hashed, user_id, kind, at.isoformat(), at.isoformat()),
            )

    def find_pass(self, hashed: str, kind: PassKind) -> Pass | None:
        row = self._db.execute(
            "SELECT users.*, passes.created AS began, passes.used AS used FROM passes"
            " JOIN users ON users.id = passes.user_id WHERE hash = ? AND kind = ?",
            (hashed, kind),
        ).fetchone()
        if row is None:
            return None
        began, used = (datetime.fromisoformat(row[name]) for name in ("began", "used"))
        return Pass(self._user(row), began, used)

    def touch_pass(self, hashed: str, at: datetime) -> None:
        with self._change():
            self._db.execute("UPDATE passes SET used = ? WHERE hash = ?", (at.isoformat(), hashed))

    def drop_pass(self, hashed: str) -> bool:
        """Returns whether it was there, so that a code works only once."""
        with self._change():
            return self._db.execute("DELETE FROM passes WHERE hash = ?", (hashed,)).rowcount == 1

    def drop_old_passes(self, kind: PassKind, before: datetime) -> None:
        with self._change():
            self._db.execute(
                "DELETE FROM passes WHERE kind = ? AND created < ?", (kind, before.isoformat())
            )

    def set_access(self, case_id: int, user_id: int, access: Access | None) -> None:
        """Give somebody rights for a case, or take them away."""
        with self._change():
            self._db.execute(
                "DELETE FROM members WHERE case_id = ? AND user_id = ?", (case_id, user_id)
            )
            if access:
                self._db.execute(
                    "INSERT INTO members (case_id, user_id, access) VALUES (?, ?, ?)",
                    (case_id, user_id, access),
                )

    def members(self, case_id: int) -> list[tuple[User, Access]]:
        rows = self._db.execute(
            "SELECT users.*, access FROM members JOIN users ON users.id = user_id"
            " WHERE case_id = ? ORDER BY name",
            (case_id,),
        )
        return [(self._user(row), Access(row["access"])) for row in rows]

    def cases_of(self, user_id: int) -> dict[int, Access]:
        rows = self._db.execute(
            "SELECT case_id, access FROM members WHERE user_id = ? ORDER BY case_id", (user_id,)
        )
        return {row["case_id"]: Access(row["access"]) for row in rows}

    def note(self, who: str, what: str, case_id: int | None = None) -> None:
        """Add a line to the journal."""
        with self._change():
            self._db.execute(
                "INSERT INTO journal (at, who, what, case_id) VALUES (?, ?, ?, ?)",
                (now().isoformat(), who, what, case_id),
            )

    def journal(self, limit: int) -> list[Entry]:
        """The last lines, oldest first."""
        rows = self._db.execute("SELECT * FROM journal ORDER BY id DESC LIMIT ?", (limit,))
        return [
            Entry(datetime.fromisoformat(row["at"]), row["who"], row["what"], row["case_id"])
            for row in reversed(rows.fetchall())
        ]

    def _request(self, row: sqlite3.Row) -> Request:
        steps = self._db.execute(
            "SELECT * FROM steps WHERE request_id = ? ORDER BY at, rowid", (row["id"],)
        )
        return Request(
            id=row["id"],
            case_id=row["case_id"],
            artefact=row["artefact"],
            action=row["action"],
            plan=json.loads(row["plan"]),
            steps=tuple(
                Step(step["step"], step["who"], datetime.fromisoformat(step["at"]))
                for step in steps
            ),
        )

    # Runs, findings and indicators

    def save_run(self, run: Run) -> Run:
        """Save a run with its findings, and return it with every ID filled in."""
        with self._change():
            run_id = self._insert_run(run)
        return self.run(run_id)

    def _insert_artefact(self, artefact: Artefact) -> None:
        self._db.execute(
            "INSERT INTO artefacts (sha256, size, type) VALUES (?, ?, ?)"
            " ON CONFLICT (sha256) DO UPDATE SET type = coalesce(excluded.type, type)",
            (artefact.sha256, artefact.size, artefact.type),
        )

    def _insert_run(self, run: Run) -> int:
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
                "INSERT INTO findings (run_id, claim, severity, confidence, origin, attack,"
                " reassuring) VALUES (?, ?, ?, ?, ?, ?, ?)",
                run_id,
                finding.claim,
                finding.severity,
                finding.confidence,
                finding.origin,
                json.dumps(finding.attack),
                finding.reassuring,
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
        self._db.executemany(
            "INSERT INTO events (run_id, number, kind, action, target, time, process, parent,"
            " detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                (
                    run_id,
                    e.number,
                    e.kind,
                    e.action,
                    e.target,
                    e.time,
                    e.process,
                    e.parent,
                    json.dumps(e.detail),
                )
                for e in run.events
            ),
        )
        for kind, value in sorted(set(traits(run))):
            if value:
                self._insert(
                    "INSERT INTO traits (run_id, artefact, kind, value) VALUES (?, ?, ?, ?)",
                    run_id,
                    run.artefact,
                    kind,
                    value[:2000],
                )
        return run_id

    def run(self, run_id: int) -> Run:
        return self._run(self._db.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone())

    def runs(self, sha256: str) -> list[Run]:
        rows = self._db.execute("SELECT * FROM runs WHERE artefact = ? ORDER BY id", (sha256,))
        return [self._run(row) for row in rows.fetchall()]

    def finding(self, finding_id: int) -> Finding | None:
        row = self._db.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        return self._finding(row) if row else None

    def run_of(self, finding_id: int) -> Run | None:
        """The run that made a finding."""
        row = self._db.execute("SELECT run_id FROM findings WHERE id = ?", (finding_id,)).fetchone()
        return self.run(row[0]) if row else None

    # Jobs

    def add_jobs(self, jobs: Iterable[Job]) -> None:
        """Add jobs that are new to their case. A job that is already known is left as it is."""
        with self._change():
            self._db.executemany(
                "INSERT INTO jobs (case_id, artefact, plugin, plugin_version, settings, state,"
                " reason) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                [
                    (
                        job.case_id,
                        job.artefact,
                        job.plugin,
                        job.plugin_version,
                        job.settings,
                        job.state,
                        job.reason,
                    )
                    for job in jobs
                ],
            )

    def jobs(self, case_id: int, *states: JobState) -> list[Job]:
        rows = self._db.execute("SELECT * FROM jobs WHERE case_id = ? ORDER BY id", (case_id,))
        return [_job(row) for row in rows if not states or row["state"] in states]

    def files_only(self, case_id: int, how: How) -> set[str]:
        """The files that came into a case in this way and in no other."""
        rows = self._db.execute(
            "SELECT artefact FROM appearances WHERE case_id = ? GROUP BY artefact"
            " HAVING min(how IS ?) = 1",
            (case_id, how),
        )
        return {row["artefact"] for row in rows}

    def next_job(self, case_id: int, plugins: Iterable[str]) -> Job | None:
        names = json.dumps(list(plugins))
        row = self._db.execute(
            "SELECT * FROM jobs WHERE case_id = ? AND state = 'waiting'"
            " AND plugin IN (SELECT value FROM json_each(?)) ORDER BY id LIMIT 1",
            (case_id, names),
        ).fetchone()
        return _job(row) if row else None

    def count_jobs(self, case_id: int, *states: JobState) -> int:
        row = self._db.execute(
            "SELECT count(*) FROM jobs WHERE case_id = ?"
            " AND state IN (SELECT value FROM json_each(?))",
            (case_id, json.dumps(states)),
        ).fetchone()
        return int(row[0])

    def drop_outdated_jobs(self, case_id: int, current: Iterable[tuple[str, str, str]]) -> None:
        """Forget unfinished jobs, except those for these plugins, versions and settings."""
        with self._change():
            self._db.execute(
                "DELETE FROM jobs WHERE case_id = ? AND state != 'done' AND NOT EXISTS ("
                " SELECT 1 FROM json_each(?) WHERE plugin = value ->> 0"
                " AND plugin_version = value ->> 1 AND settings = value ->> 2)",
                (case_id, json.dumps(list(current))),
            )

    def requeue_job(self, job: Job, *, attempts: int) -> None:
        with self._change():
            self._db.execute(
                "UPDATE jobs SET state = 'waiting', attempts = ? WHERE id = ?", (attempts, job.id)
            )

    def start_job(self, job: Job) -> None:
        with self._change():
            self._db.execute(
                "UPDATE jobs SET state = 'running', attempts = attempts + 1 WHERE id = ?",
                (job.id,),
            )

    def move_jobs(self, case_id: int, old: JobState, new: JobState) -> None:
        with self._change():
            self._db.execute(
                "UPDATE jobs SET state = ?, reason = '' WHERE case_id = ? AND state = ?",
                (new, case_id, old),
            )

    def hold_job(self, job: Job, reason: str) -> None:
        with self._change():
            self._db.execute(
                "UPDATE jobs SET state = 'held', reason = ? WHERE id = ?", (reason, job.id)
            )

    def finish_job(self, job: Job, run: Run, kind: str | None, children: Iterable[Child]) -> int:
        """Save all a job produced and mark it done, in one step that a crash cannot split."""
        with self._change():
            run_id = self._insert_run(run)
            if kind is not None:
                self._db.execute(
                    "UPDATE artefacts SET type = ? WHERE sha256 = ?", (kind, job.artefact)
                )
            for child in children:
                self._insert_artefact(child.artefact)
                self._insert(
                    "INSERT INTO children (run_id, artefact, name, how) VALUES (?, ?, ?, ?)",
                    run_id,
                    child.artefact.sha256,
                    child.name,
                    child.how,
                )
            self._complete(job, run_id)
        return run_id

    def reuse_run(self, job: Job) -> int | None:
        """Finish a job with an earlier run of the same plugin and settings, if there is one."""
        with self._change():
            row = self._db.execute(
                "SELECT id FROM runs WHERE artefact = ? AND plugin = ? AND plugin_version = ?"
                " AND settings = ? AND outcome IN ('ok', 'incomplete') ORDER BY id DESC LIMIT 1",
                (job.artefact, job.plugin, job.plugin_version, job.settings),
            ).fetchone()
            if row is None:
                return None
            self._complete(job, row["id"])
        return int(row["id"])

    def _complete(self, job: Job, run_id: int) -> None:
        """Mark a job done, and show the files its run produced in the job's case."""
        self._db.execute(
            "UPDATE jobs SET state = 'done', run_id = ? WHERE id = ?", (run_id, job.id)
        )
        self._db.execute(
            "INSERT INTO appearances (case_id, artefact, name, parent, how)"
            " SELECT ?, artefact, name, ?, how FROM children WHERE run_id = ? ORDER BY id"
            " ON CONFLICT DO NOTHING",
            (job.case_id, job.artefact, run_id),
        )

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
            reassuring=bool(row["reassuring"]),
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
        events = self._db.execute(
            "SELECT * FROM events WHERE run_id = ? ORDER BY number", (row["id"],)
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
            events=tuple(_event(event) for event in events),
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


def _appearance(row: sqlite3.Row) -> Appearance:
    how = How(row["how"]) if row["how"] else None
    return Appearance(row["artefact"], row["name"], row["parent"], how)


def _event(row: sqlite3.Row) -> Event:
    return Event(
        number=row["number"],
        kind=EventKind(row["kind"]),
        action=row["action"],
        target=row["target"],
        time=row["time"],
        process=row["process"],
        parent=row["parent"],
        detail=json.loads(row["detail"]),
    )


def _job(row: sqlite3.Row) -> Job:
    return Job(
        id=row["id"],
        case_id=row["case_id"],
        artefact=row["artefact"],
        plugin=row["plugin"],
        plugin_version=row["plugin_version"],
        settings=row["settings"],
        state=JobState(row["state"]),
        reason=row["reason"],
        attempts=row["attempts"],
        run_id=row["run_id"],
    )


def _case(row: sqlite3.Row) -> Case:
    return Case(row["id"], row["title"], datetime.fromisoformat(row["created"]))

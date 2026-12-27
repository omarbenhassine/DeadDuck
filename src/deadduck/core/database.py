"""The case database: every statement about cases, files, results and people.

The statements must work in SQLite and in PostgreSQL. See deadduck.core.connection.
"""

import json
import re
from collections.abc import Callable, Collection, Iterable, Iterator, Sequence
from contextlib import AbstractContextManager, contextmanager, suppress
from datetime import datetime
from pathlib import Path
from typing import Self

from deadduck.core.connection import Connection, DatabaseError, Row, connect_sqlite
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

__all__ = ["Database", "DatabaseError"]


def _marks(values: Collection[object]) -> str:
    """Question marks for a list, which must not be empty in every database."""
    return ", ".join("?" * len(values)) or "NULL"


class Database:
    def __init__(
        self,
        path: Path,
        migrations: list[str] | None = None,
        connect: Callable[[Path, list[str] | None], Connection] | None = None,
    ) -> None:
        self.path = path
        self._db = (connect or connect_sqlite)(path, migrations)

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @contextmanager
    def _change(self) -> Iterator[None]:
        """Save everything inside the block, or nothing. Only one can do this at a time."""
        self._db.begin()
        try:
            yield
            self._db.execute("COMMIT")
        except BaseException:
            # On a full disk, SQLite may have done this already. The first error is what matters.
            with suppress(Exception):
                self._db.execute("ROLLBACK")
            raise

    @property
    def version(self) -> int:
        return self._db.version

    def only_one(self, case_id: int) -> AbstractContextManager[bool]:
        """Hold a case for as long as the block runs. False if somebody else has it.

        The hold goes away with this process, however that ends.
        """
        return self._db.hold(case_id)

    # Cases and artefacts

    def create_case(self, title: str, files: Iterable[tuple[str, Artefact]] = ()) -> Case:
        """Add a case with these named files, all or nothing."""
        created = now()
        with self._change():
            number = self._insert(
                "INSERT INTO cases (title, created) VALUES (?, ?)", title, created.isoformat()
            )
            for name, artefact in files:
                self._add_artefact(number, artefact, Appearance(artefact.sha256, name))
        return Case(number, title, created)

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
            self._db.check_links_last()
            self._db.execute("DELETE FROM cases WHERE id = ?", (case_id,))
            self._db.executemany("DELETE FROM artefacts WHERE sha256 = ?", [(s,) for s in going])
        self._db.clean()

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
            return self._add_artefact(case_id, artefact, appearance)

    def _add_artefact(self, case_id: int, artefact: Artefact, appearance: Appearance) -> bool:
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
        like = "%" + re.sub(r"([\\%_])", r"\\\1", text) + "%"
        fits = f"{self._db.like} ? ESCAPE '\\'"  # in capitals or not
        runs = "JOIN runs ON runs.id = run_id JOIN appearances USING (artefact)"
        # What to show as kind, text and file, where it is, the condition, and what that compares.
        places = [
            ("'title'", "title", "''", "id", "cases", f"title {fits}", like),
            ("'name'", "name", "artefact", "case_id", "appearances", f"name {fits}", like),
            ("kind", "value", "artefact", "case_id", f"indicators {runs}", f"value {fits}", like),
            (
                *("kind", "value", "artefact", "case_id"),
                "traits JOIN appearances USING (artefact)",
                f"value {fits}",
                like,
            ),
            (
                "'finding'",
                "claim",
                "artefact",
                "case_id",
                f"findings {runs}",
                f"claim {fits}",
                like,
            ),
        ]
        if len(text) >= 6:
            begins = f"substr(artefact, 1, {len(text)}) = ?"
            places.append(
                ("'sha256'", "artefact", "artefact", "case_id", "appearances", begins, text.lower())
            )
        if re.match(r"T[0-9]{4}", text):
            source = f"findings {runs}"
            places.append(
                ("'attack'", "attack", "artefact", "case_id", source, f"attack {fits}", like)
            )
        # Only the fixed texts above and question marks are put into the statement.
        parts = " UNION ".join(
            f"SELECT {kind} AS kind, {shown} AS value, {file} AS file, {case} AS number"  # noqa: S608
            f" FROM {table} WHERE {condition}"
            for kind, shown, file, case, table, condition, _ in places
        )
        among = "" if cases is None else f" WHERE number IN ({_marks(cases)})"
        rows = self._db.execute(
            f"SELECT * FROM ({parts}) AS found{among} ORDER BY number DESC, 1, 2 LIMIT ?",  # noqa: S608
            (*(place[-1] for place in places), *(cases or ()), limit),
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
                "INSERT INTO shares (case_id, who, at) VALUES (?, ?, ?) ON CONFLICT (case_id)"
                " DO UPDATE SET who = excluded.who, at = excluded.at",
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
    def _user(row: Row) -> User:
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

    def _request(self, row: Row) -> Request:
        steps = self._db.execute(
            "SELECT * FROM steps WHERE request_id = ? ORDER BY at,"
            " CASE step WHEN 'asked' THEN 0 WHEN 'used' THEN 2 ELSE 1 END",
            (row["id"],),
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
            " ON CONFLICT (sha256) DO UPDATE SET type = coalesce(excluded.type, artefacts.type)",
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
            " HAVING count(*) = sum(CASE WHEN how = ? THEN 1 ELSE 0 END)",
            (case_id, how),
        )
        return {row["artefact"] for row in rows}

    def next_job(self, case_id: int, plugins: Iterable[str]) -> Job | None:
        names = list(plugins)
        row = self._db.execute(
            f"SELECT * FROM jobs WHERE case_id = ? AND state = 'waiting'"  # noqa: S608
            f" AND plugin IN ({_marks(names)}) ORDER BY id LIMIT 1",
            (case_id, *names),
        ).fetchone()
        return _job(row) if row else None

    def count_jobs(self, case_id: int, *states: JobState) -> int:
        row = self._db.execute(
            f"SELECT count(*) FROM jobs WHERE case_id = ? AND state IN ({_marks(states)})",  # noqa: S608
            (case_id, *states),
        ).fetchone()
        return int(row[0])

    def drop_outdated_jobs(self, case_id: int, current: Iterable[tuple[str, str, str]]) -> None:
        """Forget unfinished jobs, except those for these plugins, versions and settings."""
        wanted = set(current)
        with self._change():
            rows = self._db.execute(
                "SELECT * FROM jobs WHERE case_id = ? AND state != 'done'", (case_id,)
            ).fetchall()
            going = [
                (row["id"],)
                for row in rows
                if (row["plugin"], row["plugin_version"], row["settings"]) not in wanted
            ]
            self._db.executemany("DELETE FROM jobs WHERE id = ?", going)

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

    def retry_jobs(self, case_id: int, plugins: Iterable[str]) -> None:
        """Put the jobs of these plugins that failed or ran out of time back on the list."""
        names = list(plugins)
        with self._change():
            self._db.execute(
                "UPDATE jobs SET state = 'waiting', attempts = 0, run_id = NULL"  # noqa: S608
                " WHERE case_id = ? AND state = 'done'"
                f" AND plugin IN ({_marks(names)})"
                " AND run_id IN (SELECT id FROM runs WHERE outcome IN ('failed', 'timed-out'))",
                (case_id, *names),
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
        """Insert into a table that numbers its rows, and return the number."""
        return int(self._db.execute(f"{sql} RETURNING id", values).fetchone()[0])

    def _finding(self, row: Row) -> Finding:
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

    def _run(self, row: Row) -> Run:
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

    def _verdict(self, row: Row) -> Verdict:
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


def _appearance(row: Row) -> Appearance:
    how = How(row["how"]) if row["how"] else None
    return Appearance(row["artefact"], row["name"], row["parent"], how)


def _event(row: Row) -> Event:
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


def _job(row: Row) -> Job:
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


def _case(row: Row) -> Case:
    return Case(row["id"], row["title"], datetime.fromisoformat(row["created"]))

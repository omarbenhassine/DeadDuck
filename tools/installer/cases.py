"""What the installer's scripts need to know about the case database.

It uses nothing of DeadDuck, so it also works if DeadDuck itself is broken. An update can change
the layout of the database, and then DeadDuck first copies it to cases.db.vN.bak. "restore" puts
that copy back, and keeps the newer database under a name that a purge deletes as well.
"""

import argparse
import fcntl
import os
import sqlite3
import sys
from contextlib import closing
from datetime import datetime
from pathlib import Path

SHOWN = 20  # cases
UNKNOWN = 9  # what cannot be read


class Refused(Exception):
    pass


def step(_: str) -> None:
    """Marks where a test stops the script."""


def read(path: Path, *, unused: bool = False) -> tuple[int, dict[tuple[int, str], str]]:
    """The layout, and the title of every case by its number and date."""
    # A copy is not in use, and must not get files next to it.
    how = "immutable=1" if unused else "mode=ro"
    with closing(sqlite3.connect(f"{path.absolute().as_uri()}?{how}", uri=True)) as db:
        layout = int(db.execute("PRAGMA user_version").fetchone()[0])
        if not layout:
            return 0, {}
        if unused and db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise Refused(f"{path} is damaged. Nothing was changed")
        rows = db.execute("SELECT id, created, title FROM cases ORDER BY id")
        return layout, {(number, created): title for number, created, title in rows}


def copy_for(home: Path, layout: int) -> Path | None:
    """The newest copy that an update left behind and that this layout can open."""
    found = {}
    for path in home.glob("cases.db.v*.bak"):
        number = path.name.removeprefix("cases.db.v").removesuffix(".bak")
        if number.isdecimal() and int(number) <= layout:
            found[int(number)] = path
    return found[max(found)] if found else None


def plan(home: Path, layout: int) -> tuple[Path, list[tuple[int, str]]] | None:
    """The copy to put back, and the cases that are not in it. None if the database fits."""
    path = home / "cases.db"
    if (home / "database.toml").exists():
        raise Refused(
            f"{home} keeps its cases in PostgreSQL. Going back cannot restore that database. "
            "Nothing was changed"
        )
    if not path.exists():
        return None
    now, cases = read(path)
    if now <= layout:
        return None
    copy = copy_for(home, layout)
    if copy is None:
        raise Refused(
            f"the earlier version cannot open the cases in {home}, and there is no copy from "
            "before the update. DeadDuck deletes that copy when a case is purged, so that the "
            "case is really gone. Nothing was changed. Keep the version that you have"
        )
    before, earlier = read(copy, unused=True)
    if before > layout:
        raise Refused(f"{copy} is not what its name says. Nothing was changed")
    if set(earlier) - set(cases):
        raise Refused(f"{copy} holds a case that was purged since. Nothing was changed")
    return copy, [(key[0], title) for key, title in cases.items() if key not in earlier]


def printable(text: str) -> str:
    """A title comes from the name of a file, so it can be hostile."""
    shown = "".join(sign if sign.isprintable() else "?" for sign in text[:80])
    encoding = sys.stdout.encoding or "utf-8"
    return shown.encode(encoding, "replace").decode(encoding)


def explain(home: Path, layout: int) -> None:
    found = plan(home, layout)
    if found is None:
        print(f"The cases in {home} stay as they are.")
        return
    set_free(home / "cases.db")  # so that nobody is asked for nothing
    _, lost = found
    print(f"The earlier version cannot open the case database in {home}.")
    print("So the copy from just before the update is put back.")
    if lost:
        count = "1 case" if len(lost) == 1 else f"{len(lost)} cases"
        print(f"{count} made since then will not be visible:")
        for number, title in lost[:SHOWN]:
            print(f"  {number:04}  {printable(title)}")
        if len(lost) > SHOWN:
            print(f"  and {len(lost) - SHOWN} more")
    else:
        print("No case was made since then.")
    print("Results and notes added since then to older cases will not be visible either.")
    print("The newer database is kept next to it. Purging any case later deletes it too.")


def set_free(path: Path) -> None:
    """Bring everything into the one file, and be sure that nobody else has it open."""
    with closing(sqlite3.connect(path, isolation_level=None, timeout=5)) as db:
        try:
            [mode] = db.execute("PRAGMA journal_mode = DELETE").fetchone()
        except sqlite3.OperationalError:
            mode = "in use"
    if mode != "delete":
        raise Refused(f"another DeadDuck uses {path}. Stop it. Nothing was changed")


def sync(folder: Path) -> None:
    handle = os.open(folder, os.O_RDONLY)
    try:
        os.fsync(handle)
    finally:
        os.close(handle)


def restore(home: Path, layout: int) -> None:
    path = home / "cases.db"
    if not path.exists():
        return
    with (home / "cases.db.lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)  # nobody can open the database now
        found = plan(home, layout)
        if found is None:
            return
        set_free(path)
        now, _ = read(path, unused=True)
        # A second name for the same file, and then one step that gives the first name to the
        # copy. So cases.db is always there and whole, whenever this is stopped.
        for twin in home.glob("cases.db.v*.bak"):
            if twin.samefile(path):
                twin.unlink()  # left over from an attempt that was stopped here
        time = datetime.now().strftime("%Y%m%d-%H%M%S")
        aside = home / f"cases.db.v{now}.set-aside-{time}.bak"
        aside.hardlink_to(path)
        sync(home)
        step("database set aside")
        found[0].replace(path)
        sync(home)
        step("database restored")
        print(f"The newer database is now {aside}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["count", "free", "opens", "explain", "restore"])
    parser.add_argument("home", type=Path)
    parser.add_argument("layout", type=int, nargs="?", default=0)
    asked = parser.parse_args()
    path = asked.home / "cases.db"
    try:
        if asked.action == "count":
            print(len(read(path)[1]) if path.exists() else 0)
        elif asked.action == "free":
            if path.exists():
                set_free(path)
        elif asked.action == "opens":
            if path.exists() and (now := read(path)[0]) > asked.layout:
                raise Refused(
                    f"the cases in {asked.home} were made by a newer DeadDuck (layout {now}, this "
                    f"one knows {asked.layout}). Get a newer installer. Nothing was changed"
                )
        elif asked.action == "explain":
            explain(asked.home, asked.layout)
        else:
            restore(asked.home, asked.layout)
    except Refused as answer:
        print(answer, file=sys.stderr)
        return 1
    except (OSError, sqlite3.Error) as error:
        print(f"{path} cannot be read: {error}", file=sys.stderr)
        return UNKNOWN
    return 0


if __name__ == "__main__":
    sys.exit(main())

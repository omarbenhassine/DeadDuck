"""Accounts of a team: who somebody is, and what lets them in.

Accounts are made and switched off only in a terminal of the computer that holds the cases, whose
user can read everything there anyway. So no account of the web server can make another one.
"""

import hashlib
import re
import secrets
import threading
import time
from collections import deque
from collections.abc import Callable
from datetime import datetime, timedelta

from deadduck.core.database import Database
from deadduck.core.model import Access, PassKind, Role, User, now

NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,31}")
SHORTEST, LONGEST = 15, 200  # characters of a password
CODE_LASTS = timedelta(days=1)
SESSION_LASTS = timedelta(hours=12)
IDLE = timedelta(hours=1)
USED_EVERY = timedelta(minutes=1)  # how often the last use of a session is written down

# What OWASP advises for scrypt with 64 MB. Few run at once, or they would use up the memory.
COST, BLOCK, PARALLEL = 2**16, 8, 2
_HASHING = threading.Semaphore(2)

WINDOW = 15 * 60  # seconds in which wrong passwords are counted
PER_ADDRESS, PER_NAME = 20, 50
MAX_TRACKED = 10_000


class TeamError(Exception):
    """Something about an account that cannot be done, and why."""


class DeniedError(TeamError):
    """A wrong name, password, code or session. It does not say which."""


class BusyError(TeamError):
    """Too many wrong passwords."""


def _scrypt(password: str, salt: bytes) -> bytes:
    with _HASHING:
        return hashlib.scrypt(
            password.encode(), salt=salt, n=COST, r=BLOCK, p=PARALLEL, maxmem=2**27, dklen=32
        )


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return f"scrypt-{COST}-{BLOCK}-{PARALLEL}${salt.hex()}${_scrypt(password, salt).hex()}"


def is_password(password: str, hashed: str) -> bool:
    """Takes as long for an account that is not there, so that nobody learns which names are."""
    kind, salt, wanted = (hashed or f"${'00' * 16}$").split("$")
    made = _scrypt(password, bytes.fromhex(salt)).hex()
    return kind == f"scrypt-{COST}-{BLOCK}-{PARALLEL}" and secrets.compare_digest(made, wanted)


def check_password(name: str, password: object) -> str:
    """Raises TeamError if this is too weak to be a password."""
    if not isinstance(password, str) or not SHORTEST <= len(password) <= LONGEST:
        raise TeamError(f"a password needs between {SHORTEST} and {LONGEST} characters")
    try:
        password.encode()
    except UnicodeEncodeError:
        raise TeamError("the password has a character that is none") from None
    if len(set(password)) < 6 or name in password.lower() or "deadduck" in password.lower():
        raise TeamError(
            "that password is easy to guess. Take several words that have nothing to do with you"
        )
    return password


class Throttle:
    """Counts wrong passwords for each name and address, in the memory of one server."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._failed: dict[tuple[str, str], deque[float]] = {}
        self._lock = threading.Lock()

    def begin(self, name: str, address: str) -> None:
        """Count an attempt as wrong until ``succeeded`` is called.

        Counting comes first, or many attempts at the same moment would all still be allowed.
        Raises BusyError if there were too many already.
        """
        with self._lock:
            keys = self._keys(name, address)
            if any(len(self._recent(key)) >= most for key, most in keys):
                raise BusyError("too many wrong passwords. Try again in 15 minutes")
            for key, _ in keys:
                self._recent(key).append(self._clock())
            for key in list(self._failed)[: max(0, len(self._failed) - MAX_TRACKED)]:
                del self._failed[key]  # the oldest

    def succeeded(self, name: str, address: str) -> None:
        with self._lock:
            for key, _ in self._keys(name, address):
                if times := self._recent(key):
                    times.pop()

    @staticmethod
    def _keys(name: str, address: str) -> tuple[tuple[tuple[str, str], int], ...]:
        """What an attempt counts for, and how many of each are allowed."""
        by_address = (("address", address), PER_ADDRESS)
        return (by_address, (("name", name[:100]), PER_NAME)) if name else (by_address,)

    def _recent(self, key: tuple[str, str]) -> deque[float]:
        times = self._failed.setdefault(key, deque())
        while times and times[0] < self._clock() - WINDOW:
            times.popleft()
        return times


class Team:
    def __init__(
        self,
        db: Database,
        throttle: Throttle | None = None,
        clock: Callable[[], datetime] = now,
    ) -> None:
        self._db = db
        self._throttle = throttle or Throttle()
        self._clock = clock

    # Accounts

    def user(self, name: str) -> User:
        user = self._db.user(name.lower())
        if user is None:
            raise TeamError(f"there is no user {name}. To list them: deadduck team list")
        return user

    def add(self, name: str, role: Role) -> tuple[User, str]:
        """A new account, and the code to choose its password with."""
        name = name.lower()
        if not NAME.fullmatch(name):
            raise TeamError("a name has up to 32 letters from a to z, digits, dots, - and _")
        if self._db.user(name):
            raise TeamError(f"there is a user {name} already")
        user = self._db.add_user(name, role)
        return user, self.new_code(user)

    def new_code(self, user: User) -> str:
        """A code to choose a new password with. The old password and its sessions end now."""
        if not user.active:
            raise TeamError(f"{user.name} is switched off")
        self._db.set_password(user.id, "")
        code = secrets.token_urlsafe(24)
        self._db.add_pass(_hashed(code), user.id, PassKind.CODE, self._clock())
        return code

    def switch(self, user: User, *, on: bool) -> None:
        """Let somebody in or not. What they did, and the rights they had, stay as they are."""
        self._db.set_active(user.id, on)

    # Signing in

    def join(self, code: str, password: object, address: str) -> tuple[User, str]:
        """Choose a password with a code, and sign in."""
        self._throttle.begin("", address)
        found = self._db.find_pass(_hashed(code), PassKind.CODE)
        if found is None or not self._lasts(found.created, CODE_LASTS):
            raise DeniedError("this code is wrong, used or too old. Ask for a new one")
        self._throttle.succeeded("", address)
        hashed = hash_password(check_password(found.user.name, password))
        if not self._db.drop_pass(_hashed(code)):
            raise DeniedError("this code was used at the same moment")
        self._db.set_password(found.user.id, hashed)
        return found.user, self._begin(found.user)

    def sign_in(self, name: str, password: str, address: str) -> tuple[User, str]:
        name = name.lower()
        self._throttle.begin(name, address)
        user = self._db.user(name)
        password = password[:LONGEST].encode(errors="replace").decode()
        right = is_password(password, user.password if user else "")
        if user is None or not right or not user.active:
            raise DeniedError("the name or the password is wrong")
        self._throttle.succeeded(name, address)
        return user, self._begin(user)

    def _begin(self, user: User) -> str:
        self._db.drop_old_passes(PassKind.SESSION, self._clock() - SESSION_LASTS)
        token = secrets.token_urlsafe(32)
        self._db.add_pass(_hashed(token), user.id, PassKind.SESSION, self._clock())
        return token

    def who(self, token: str) -> User:
        """Whose session this is. Raises DeniedError if it is over."""
        found = self._db.find_pass(_hashed(token), PassKind.SESSION)
        if (
            found is None
            or not found.user.active
            or not self._lasts(found.created, SESSION_LASTS)
            or not self._lasts(found.used, IDLE)
        ):
            raise DeniedError("Sign in again.")
        if self._clock() - found.used > USED_EVERY:
            self._db.touch_pass(_hashed(token), self._clock())
        return found.user

    def change_password(self, name: str, old: str, new: object, address: str) -> tuple[User, str]:
        """Take a new password, and sign in again. Every other session ends."""
        user, token = self.sign_in(name, old, address)  # Raises an error if the old one is wrong.
        self.sign_out(token)
        hashed = hash_password(check_password(user.name, new))
        self._db.set_password(user.id, hashed)
        return user, self._begin(user)

    def sign_out(self, token: str) -> None:
        self._db.drop_pass(_hashed(token))

    def _lasts(self, since: datetime, long: timedelta) -> bool:
        # A clock that was set back must not make anything last longer.
        return -USED_EVERY <= self._clock() - since <= long

    # Rights

    def rights(self, user: User) -> dict[int, Access]:
        """What this user may do with which case. Others do not exist for them."""
        cases = self._db.cases_of(user.id)
        return dict.fromkeys(cases, Access.READER) if user.role is Role.READER else cases

    def give(self, case_id: int, user: User, access: Access | None) -> None:
        """Change what somebody may do. A case always keeps an owner who can still sign in."""
        owners = {
            member.id
            for member, held in self._db.members(case_id)
            if held is Access.OWNER and member.active and member.role is Role.ANALYST
        }
        if owners == {user.id} and access is not Access.OWNER:
            raise TeamError(f"{user.name} is the only owner. Make somebody else an owner first")
        if access and access is not Access.READER and user.role is Role.READER:
            raise TeamError(f"{user.name} is a reader, and can only read cases")
        if access and not user.active:
            raise TeamError(f"{user.name} is switched off")
        self._db.set_access(case_id, user.id, access)


def given(user: User, access: Access | None) -> str:
    """What changed for somebody, for the journal and the screen."""
    return f"{user.name} is now {access}" if access else f"{user.name} no longer sees it"


def _hashed(secret: str) -> str:
    # These are long and random, so a fast hash is enough.
    return hashlib.sha256(secret.encode(errors="replace")).hexdigest()

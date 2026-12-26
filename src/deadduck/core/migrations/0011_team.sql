-- People who sign in to a team server. A user is switched off and not deleted, so that a name in
-- the journal always means the same person.
CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL CHECK (role IN ('analyst', 'reader')),
    password TEXT NOT NULL DEFAULT '',  -- a slow hash, or empty until one is chosen
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    created TEXT NOT NULL
) STRICT;

-- What lets somebody in: a session after signing in, or a code to choose a password with. Only a
-- hash is kept, so that a copy of this file lets nobody in.
CREATE TABLE passes (
    hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('session', 'code')),
    created TEXT NOT NULL,
    used TEXT NOT NULL
) STRICT;
CREATE INDEX passes_of_user ON passes (user_id);

-- Who may do what with a case. A case that is not in here is seen by nobody on a team server.
CREATE TABLE members (
    case_id INTEGER NOT NULL REFERENCES cases (id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    access TEXT NOT NULL CHECK (access IN ('reader', 'editor', 'owner')),
    PRIMARY KEY (case_id, user_id)
) STRICT;
CREATE INDEX members_by_user ON members (user_id);

-- Who did what. Entries outlive their case, so they hold its number and never a name from it.
CREATE TABLE journal (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    who TEXT NOT NULL,
    what TEXT NOT NULL,
    case_id INTEGER
) STRICT;

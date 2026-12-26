-- Cases that the analyst lets AI programs read.
CREATE TABLE shares (
    case_id INTEGER PRIMARY KEY REFERENCES cases (id) ON DELETE CASCADE,
    who TEXT NOT NULL,
    at TEXT NOT NULL
) STRICT;

-- What an AI claims about a case. This is kept apart from findings, so that it can never count in
-- a verdict. "cites" holds what the claim rests on, which was checked before it was saved.
CREATE TABLE suggestions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases (id) ON DELETE CASCADE,
    claim TEXT NOT NULL,
    cites TEXT NOT NULL,
    source TEXT NOT NULL,
    created TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'waiting' CHECK (state IN ('waiting', 'accepted', 'dismissed')),
    decided_by TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX suggestions_of_case ON suggestions (case_id);

-- What a sample did while it ran, as one sandbox report or network capture tells it.
CREATE TABLE events (
    run_id INTEGER NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    number INTEGER NOT NULL CHECK (number >= 0),  -- what evidence of kind "event" points to
    kind TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    time INTEGER,  -- milliseconds since the sample started
    process INTEGER,
    parent INTEGER,
    detail TEXT NOT NULL,
    PRIMARY KEY (run_id, number)
) STRICT, WITHOUT ROWID;

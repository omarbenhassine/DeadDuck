-- Risky actions that somebody asked for. These stay when their case is deleted, as the record of
-- what was run, when, and with whose approval. They hold hashes, and never a file's name.
CREATE TABLE requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL,
    artefact TEXT NOT NULL,
    action TEXT NOT NULL,
    plan TEXT NOT NULL
) STRICT;

-- What happened to each request. Each step can happen once, so an approval cannot be used twice.
CREATE TABLE steps (
    request_id INTEGER NOT NULL REFERENCES requests (id),
    step TEXT NOT NULL CHECK (step IN ('asked', 'approved', 'refused', 'used')),
    who TEXT NOT NULL,
    at TEXT NOT NULL,
    PRIMARY KEY (request_id, step)
) STRICT;

CREATE TRIGGER requests_stay BEFORE DELETE ON requests
    BEGIN SELECT raise(ABORT, 'the record of requests cannot be changed'); END;
CREATE TRIGGER requests_do_not_change BEFORE UPDATE ON requests
    BEGIN SELECT raise(ABORT, 'the record of requests cannot be changed'); END;
CREATE TRIGGER steps_stay BEFORE DELETE ON steps
    BEGIN SELECT raise(ABORT, 'the record of requests cannot be changed'); END;
CREATE TRIGGER steps_do_not_change BEFORE UPDATE ON steps
    BEGIN SELECT raise(ABORT, 'the record of requests cannot be changed'); END;

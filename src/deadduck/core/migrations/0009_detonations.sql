-- Files that were sent to a sandbox. A run takes minutes, and DeadDuck can be closed meanwhile.
CREATE TABLE detonations (
    request_id INTEGER PRIMARY KEY REFERENCES requests (id),
    case_id INTEGER NOT NULL REFERENCES cases (id) ON DELETE CASCADE,
    artefact TEXT NOT NULL REFERENCES artefacts (sha256) ON DELETE CASCADE,
    tasks TEXT NOT NULL,  -- the sandbox's own numbers, as JSON
    plan TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('running', 'finished', 'failed')),
    message TEXT NOT NULL
) STRICT;

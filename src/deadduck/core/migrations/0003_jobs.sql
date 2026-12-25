-- Work to do in each case. A job is one plugin, with exact settings, on one artefact.
CREATE TABLE jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases (id) ON DELETE CASCADE,
    artefact TEXT NOT NULL REFERENCES artefacts (sha256),
    plugin TEXT NOT NULL,
    plugin_version TEXT NOT NULL,
    settings TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('waiting', 'running', 'held', 'done', 'cancelled')),
    reason TEXT NOT NULL DEFAULT '',  -- why it is held
    attempts INTEGER NOT NULL DEFAULT 0,
    run_id INTEGER REFERENCES runs (id),
    UNIQUE (case_id, artefact, plugin, plugin_version, settings),
    CHECK ((state = 'done') = (run_id IS NOT NULL))
) STRICT;

CREATE INDEX jobs_by_state ON jobs (case_id, state);

-- Files a run produced, so that a repeated file can reuse the run and still get its children.
CREATE TABLE children (
    id INTEGER PRIMARY KEY,
    run_id INTEGER NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    artefact TEXT NOT NULL REFERENCES artefacts (sha256),
    name TEXT NOT NULL,
    how TEXT NOT NULL
) STRICT;

CREATE INDEX children_by_run ON children (run_id);
CREATE INDEX runs_to_reuse ON runs (artefact, plugin, plugin_version, settings);

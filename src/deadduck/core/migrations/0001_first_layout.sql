CREATE TABLE cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    created TEXT NOT NULL
) STRICT;

CREATE TABLE artefacts (
    sha256 TEXT PRIMARY KEY CHECK (length(sha256) = 64),
    size INTEGER NOT NULL CHECK (size >= 0),
    type TEXT
) STRICT;

CREATE TABLE appearances (
    id INTEGER PRIMARY KEY,
    case_id INTEGER NOT NULL REFERENCES cases (id) ON DELETE CASCADE,
    artefact TEXT NOT NULL REFERENCES artefacts (sha256),
    name TEXT NOT NULL,
    parent TEXT REFERENCES artefacts (sha256),
    how TEXT,
    CHECK ((parent IS NULL) = (how IS NULL))
) STRICT;

-- NULLs never count as equal in a plain unique constraint, so the parent is replaced by ''.
CREATE UNIQUE INDEX one_appearance
    ON appearances (case_id, artefact, name, ifnull(parent, ''), ifnull(how, ''));
CREATE INDEX appearances_by_artefact ON appearances (artefact);

CREATE TABLE runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    artefact TEXT NOT NULL REFERENCES artefacts (sha256) ON DELETE CASCADE,
    plugin TEXT NOT NULL,
    plugin_version TEXT NOT NULL,
    settings TEXT NOT NULL,
    outcome TEXT NOT NULL,
    message TEXT NOT NULL,
    started TEXT NOT NULL,
    seconds REAL NOT NULL
) STRICT;

CREATE INDEX runs_by_artefact ON runs (artefact, plugin);

CREATE TABLE findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    claim TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    origin TEXT NOT NULL,
    attack TEXT NOT NULL
) STRICT;

CREATE INDEX findings_by_run ON findings (run_id);

CREATE TABLE evidence (
    id INTEGER PRIMARY KEY,
    finding_id INTEGER NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    artefact TEXT NOT NULL REFERENCES artefacts (sha256),
    kind TEXT NOT NULL,
    start INTEGER NOT NULL CHECK (start >= 0),
    length INTEGER CHECK (length > 0)
) STRICT;

CREATE INDEX evidence_by_finding ON evidence (finding_id);

CREATE TABLE indicators (
    id INTEGER PRIMARY KEY,
    run_id INTEGER NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    context TEXT NOT NULL
) STRICT;

CREATE INDEX indicators_by_run ON indicators (run_id);
CREATE INDEX indicators_by_value ON indicators (value);

CREATE TABLE verdicts (
    id INTEGER PRIMARY KEY,
    case_id INTEGER NOT NULL REFERENCES cases (id) ON DELETE CASCADE,
    result TEXT NOT NULL,
    confidence TEXT NOT NULL,
    rules_version TEXT NOT NULL,
    not_checked TEXT NOT NULL,
    created TEXT NOT NULL
) STRICT;

CREATE INDEX verdicts_by_case ON verdicts (case_id);

CREATE TABLE reasons (
    id INTEGER PRIMARY KEY,
    verdict_id INTEGER NOT NULL REFERENCES verdicts (id) ON DELETE CASCADE,
    finding_id INTEGER NOT NULL REFERENCES findings (id),
    supports INTEGER NOT NULL CHECK (supports IN (0, 1))
) STRICT;

CREATE INDEX reasons_by_verdict ON reasons (verdict_id);

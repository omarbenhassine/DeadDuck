-- What makes a file recognisable, so that similar files in other cases can be found.
CREATE TABLE traits (
    id INTEGER PRIMARY KEY,
    run_id INTEGER NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    artefact TEXT NOT NULL REFERENCES artefacts (sha256) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    value TEXT NOT NULL
) STRICT;

CREATE INDEX traits_by_value ON traits (kind, value);
CREATE INDEX traits_by_artefact ON traits (artefact);
CREATE INDEX traits_by_run ON traits (run_id);

-- The same for runs from before this table. TLSH is new, so those files get it when checked again.
INSERT INTO traits (run_id, artefact, kind, value)
    SELECT id, artefact, 'import-hash', json_extract(facts, '$.import_hash') FROM runs
    WHERE plugin = 'windows-program' AND json_extract(facts, '$.import_hash') <> ''
        AND NOT json_extract(facts, '$.dotnet');
INSERT INTO traits (run_id, artefact, kind, value)
    SELECT id, artefact, 'debug-path', json_extract(facts, '$.debug_path') FROM runs
    WHERE plugin = 'windows-program' AND json_extract(facts, '$.debug_path') <> '';
INSERT INTO traits (run_id, artefact, kind, value)
    SELECT DISTINCT runs.id, runs.artefact, 'signer', json_extract(item.value, '$.subject')
    FROM runs, json_each(runs.facts, '$.signature.signers') AS item
    WHERE plugin = 'windows-program' AND json_extract(item.value, '$.subject') <> '';
INSERT INTO traits (run_id, artefact, kind, value)
    SELECT DISTINCT runs.id, runs.artefact, 'capability', json_extract(item.value, '$.name')
    FROM runs, json_each(runs.facts, '$.capabilities') AS item
    WHERE plugin = 'capa' AND json_extract(item.value, '$.name') <> '';

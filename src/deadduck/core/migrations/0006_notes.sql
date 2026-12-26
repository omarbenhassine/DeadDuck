-- What the analyst wrote about a case, and the findings to leave out of its report.
CREATE TABLE notes (
    case_id INTEGER PRIMARY KEY REFERENCES cases (id) ON DELETE CASCADE,
    text TEXT NOT NULL,
    left_out TEXT NOT NULL
) STRICT;

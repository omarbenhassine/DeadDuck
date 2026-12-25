-- Findings that speak against a file being malicious, such as a valid signature.
ALTER TABLE findings ADD COLUMN reassuring INTEGER NOT NULL DEFAULT 0 CHECK (reassuring IN (0, 1));

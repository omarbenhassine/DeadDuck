-- What a plugin learned that is neither a finding nor an indicator, as a JSON object.
ALTER TABLE runs ADD COLUMN facts TEXT NOT NULL DEFAULT '{}';

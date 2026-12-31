-- Who may use a client: everyone, or only the members of some groups. The mark is apart from
-- the groups, so a client whose last group is deleted stays closed and does not open to
-- everyone.
ALTER TABLE clients ADD COLUMN restricted INTEGER NOT NULL DEFAULT 0 CHECK (restricted IN (0, 1));

CREATE TABLE client_groups (
    client_id TEXT NOT NULL REFERENCES clients (id) ON DELETE CASCADE,
    group_id TEXT NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    PRIMARY KEY (client_id, group_id)
) STRICT, WITHOUT ROWID;

CREATE INDEX client_groups_group ON client_groups (group_id);

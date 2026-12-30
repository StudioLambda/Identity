-- The people who sign in, and the groups they belong to.
CREATE TABLE users (
    -- A UUID version 7, made by the instance that creates the user.
    id TEXT NOT NULL PRIMARY KEY,
    -- Trimmed and lowercased by the application, so the unique index compares what
    -- people mean. SQLite's own `lower()` only knows ASCII.
    email TEXT NOT NULL UNIQUE,
    email_verified INTEGER NOT NULL DEFAULT 0 CHECK (email_verified IN (0, 1)),
    name TEXT NOT NULL DEFAULT '',
    -- A PHC string, or NULL for a user who has not set a password yet.
    password_hash TEXT,
    -- When the user was disabled, in Unix seconds. NULL while the user may sign in.
    disabled_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE groups (
    id TEXT NOT NULL PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE group_members (
    group_id TEXT NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (group_id, user_id)
) STRICT, WITHOUT ROWID;

CREATE INDEX group_members_user ON group_members (user_id);

-- The one built-in group. Its members may use the management API. A migration cannot
-- make a UUID, so this id is fixed, and its time is the epoch.
INSERT INTO groups (id, name, created_at)
VALUES ('00000000-0000-7000-8000-000000000001', 'admins', 0);

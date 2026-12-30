-- One-time links that let a user set a password. The API hands them out, and whoever
-- called it delivers them: Identity sends no email.
CREATE TABLE links (
    -- The SHA-256 of the token in the link, in hexadecimal. The token is never stored.
    token_digest TEXT NOT NULL PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    purpose TEXT NOT NULL CHECK (purpose IN ('invite', 'recovery')),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    -- When the link set a password, in Unix seconds. NULL while it can still be used.
    used_at INTEGER
) STRICT, WITHOUT ROWID;

CREATE INDEX links_user ON links (user_id);
CREATE INDEX links_expiry ON links (expires_at);

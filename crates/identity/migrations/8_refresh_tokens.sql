-- The refresh tokens. Each one is used once: a use marks it rotated and inserts its
-- successor. A row stays after its rotation, so that a second use can be told apart from
-- a token that never existed.
CREATE TABLE refresh_tokens (
    -- The SHA-256 of the token, in hexadecimal. The token itself is never stored.
    token_digest TEXT NOT NULL PRIMARY KEY,
    -- The grant every token of one login descends from: the id of its authorization code.
    -- A token that is used twice ends the whole family.
    family_id TEXT NOT NULL,
    client_id TEXT NOT NULL REFERENCES clients (id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    -- A family dies with the session it came from.
    session_id TEXT NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    -- The scopes of the login. A use may ask for fewer, never for more.
    scope TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    -- When the token was used, in Unix seconds. NULL while it can still be.
    rotated_at INTEGER,
    -- The digest of the token that replaced this one. It names the request that won the
    -- rotation, so the insert of the successor can depend on it.
    successor TEXT
) STRICT, WITHOUT ROWID;

CREATE INDEX refresh_tokens_family ON refresh_tokens (family_id);
CREATE INDEX refresh_tokens_expiry ON refresh_tokens (expires_at);

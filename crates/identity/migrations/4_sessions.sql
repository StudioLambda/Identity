-- The browser sessions. A row exists from a login until the session is revoked or the
-- cleanup removes it after its expiry.
CREATE TABLE sessions (
    -- A UUID version 7. It names the session in tokens (`sid`) and in the API, and is no
    -- secret.
    id TEXT NOT NULL PRIMARY KEY,
    -- The SHA-256 of the cookie value, in hexadecimal. The value itself is never stored.
    token_digest TEXT NOT NULL UNIQUE,
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    -- When the user signed in, in Unix seconds. This is the `auth_time` of ID tokens.
    created_at INTEGER NOT NULL,
    -- How the user signed in: RFC 8176 values separated by a space, such as `pwd otp`.
    amr TEXT NOT NULL,
    -- The absolute end of the session.
    expires_at INTEGER NOT NULL,
    -- Written at most once a minute, because every write is replicated.
    last_seen_at INTEGER NOT NULL,
    user_agent TEXT NOT NULL DEFAULT '',
    address TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE INDEX sessions_user ON sessions (user_id);
CREATE INDEX sessions_expiry ON sessions (expires_at);

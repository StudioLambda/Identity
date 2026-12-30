-- The authenticator apps, at most one per user, and the codes that replace a lost one.
CREATE TABLE totp_factors (
    user_id TEXT NOT NULL PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    -- A UUID version 7 that names the factor in the API.
    id TEXT NOT NULL UNIQUE,
    -- The key the app and Identity share, sealed with the master key under the context
    -- `totp:<user_id>`.
    sealed_secret BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    -- When the user proved that the app works, in Unix seconds. A login asks for the factor
    -- only after that.
    confirmed_at INTEGER,
    -- The time step of the last code that was accepted. Only a later one is accepted, so a
    -- code works once.
    last_step INTEGER NOT NULL DEFAULT 0,
    -- When a code of the app last signed the user in, in Unix seconds.
    last_used_at INTEGER
) STRICT, WITHOUT ROWID;

CREATE TABLE recovery_codes (
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    -- The SHA-256 of the user id and the code, in hexadecimal. The code is never stored.
    code_digest TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    -- When the code was used, in Unix seconds. NULL while it can still be.
    used_at INTEGER,
    PRIMARY KEY (user_id, code_digest)
) STRICT, WITHOUT ROWID;

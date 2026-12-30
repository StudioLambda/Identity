-- The passkeys users sign in with instead of a password.
CREATE TABLE passkeys (
    -- A UUID version 7 that names the passkey in the API.
    id TEXT NOT NULL PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    -- What the authenticator calls it, in base64url. One passkey belongs to one user.
    credential_id TEXT NOT NULL UNIQUE,
    -- The public key, the signature counter and the backup flags, as `webauthn-rs` writes
    -- them in JSON. Nothing in it is secret.
    credential TEXT NOT NULL,
    -- What the user calls it.
    name TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER
) STRICT;

CREATE INDEX passkeys_user ON passkeys (user_id);

-- The challenges that wait for the answer of an authenticator. Each row is removed by the
-- request that brings the answer, so an answer works once.
CREATE TABLE passkey_ceremonies (
    -- A UUID version 7.
    id TEXT NOT NULL PRIMARY KEY,
    -- The user who adds a passkey, or NULL for a login, which starts with nobody.
    user_id TEXT REFERENCES users (id) ON DELETE CASCADE,
    -- The challenge and what the answer must fulfil, as `webauthn-rs` writes it in JSON.
    state TEXT NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE INDEX passkey_ceremonies_expiry ON passkey_ceremonies (expires_at);

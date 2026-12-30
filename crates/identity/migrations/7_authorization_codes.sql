-- The codes a login hands to a client, which trades each one for tokens, once.
CREATE TABLE authorization_codes (
    -- The SHA-256 of the code, in hexadecimal. The code itself is never stored.
    code_digest TEXT NOT NULL PRIMARY KEY,
    -- A UUID version 7 that names this grant. The refresh tokens that come from the code
    -- carry it as their family, so a second use of the code can end them all.
    grant_id TEXT NOT NULL UNIQUE,
    client_id TEXT NOT NULL REFERENCES clients (id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    -- A code dies with the session it came from.
    session_id TEXT NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    -- What the token request must repeat, and what the tokens will carry.
    redirect_uri TEXT NOT NULL,
    scope TEXT NOT NULL,
    nonce TEXT,
    -- The PKCE challenge: the SHA-256 of a secret only the client that started the login
    -- knows, in base64url.
    code_challenge TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    -- When the code was traded, in Unix seconds. NULL while it can still be used.
    used_at INTEGER
) STRICT, WITHOUT ROWID;

CREATE INDEX authorization_codes_expiry ON authorization_codes (expires_at);

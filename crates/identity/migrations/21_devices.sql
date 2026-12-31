-- The logins that a device without a browser asked for (RFC 8628). A person approves each one on
-- another device.
CREATE TABLE device_codes (
    -- The SHA-256 of the code that the device waits with, in hexadecimal.
    device_digest TEXT NOT NULL PRIMARY KEY,
    -- A UUID version 7. The refresh tokens of the login descend from it: it is their family.
    id TEXT NOT NULL UNIQUE,
    -- The SHA-256 of the code that the person types, in hexadecimal.
    user_digest TEXT NOT NULL UNIQUE,
    client_id TEXT NOT NULL REFERENCES clients (id) ON DELETE CASCADE,
    -- The scopes the device asked for, and after the approval the ones it got.
    scope TEXT NOT NULL,
    -- The API the tokens are for. NULL is Identity itself.
    api_id TEXT REFERENCES apis (id) ON DELETE CASCADE,
    -- Where the device asked from, and what it said it is.
    address TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    -- Who approved it, and the session that was opened for the device. NULL until then.
    user_id TEXT REFERENCES users (id) ON DELETE CASCADE,
    session_id TEXT REFERENCES sessions (id) ON DELETE CASCADE,
    refused_at INTEGER,
    -- When the device got its tokens. It gets them once.
    used_at INTEGER
) STRICT, WITHOUT ROWID;

CREATE INDEX device_codes_expiry ON device_codes (expires_at);
CREATE INDEX device_codes_session ON device_codes (session_id);

-- The client that a session was opened for on a device. NULL for the session of a browser.
ALTER TABLE sessions ADD COLUMN client_id TEXT REFERENCES clients (id) ON DELETE CASCADE;

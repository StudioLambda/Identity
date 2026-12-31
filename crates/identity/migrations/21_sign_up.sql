-- Who can make an account without an invitation. There is one row, and what is in the
-- settings wins over it.
CREATE TABLE sign_up_policy (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    mode TEXT NOT NULL CHECK (mode IN ('closed', 'domains', 'open')),
    -- The domains, one on each line. They stay when the mode changes.
    domains TEXT NOT NULL
) STRICT;

INSERT INTO sign_up_policy (id, mode, domains) VALUES (1, 'closed', '');

-- People who asked for an account and have not proven their address yet. A user is made only
-- when they do.
CREATE TABLE sign_ups (
    -- The SHA-256 of the token in the link, in hexadecimal. The token is never stored.
    token_digest TEXT NOT NULL PRIMARY KEY,
    -- The address it was sent to.
    email TEXT NOT NULL,
    -- Where the browser goes with the new account: a path on this server, or nothing.
    return_to TEXT NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE INDEX sign_ups_email ON sign_ups (email);
CREATE INDEX sign_ups_expiry ON sign_ups (expires_at);

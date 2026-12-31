-- The links that prove who reads an address. They are sent to that address and to nobody
-- else, and using one makes it the verified address of the user.
CREATE TABLE mailbox_links (
    -- The SHA-256 of the token in the link, in hexadecimal. The token is never stored.
    token_digest TEXT NOT NULL PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    -- The address it was sent to.
    email TEXT NOT NULL,
    -- The address of the user when it was sent. The link ends with it.
    replaces TEXT NOT NULL,
    -- The session that asked, which stays signed in.
    session_id TEXT NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE INDEX mailbox_links_user ON mailbox_links (user_id);
CREATE INDEX mailbox_links_expiry ON mailbox_links (expires_at);

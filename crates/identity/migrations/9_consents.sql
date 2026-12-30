-- What each user has allowed each client to see. A client that is not trusted asks once,
-- and again only when it wants more.
CREATE TABLE consents (
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client_id TEXT NOT NULL REFERENCES clients (id) ON DELETE CASCADE,
    -- Every scope the user has approved for the client, separated by a space.
    scopes TEXT NOT NULL,
    -- When the user last approved, in Unix seconds.
    granted_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, client_id)
) STRICT, WITHOUT ROWID;

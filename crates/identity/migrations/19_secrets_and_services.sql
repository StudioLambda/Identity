-- The secret before the current one, which can go on working for a while so that every copy of
-- a service has time to get the new one. Both are NULL when there is none.
ALTER TABLE clients ADD COLUMN old_secret_digest TEXT;
ALTER TABLE clients ADD COLUMN old_secret_expires_at INTEGER;

-- The client that an API calls other APIs with. It alone can trade a token for the API for one
-- for another API. NULL when the API calls none.
ALTER TABLE apis ADD COLUMN client_id TEXT REFERENCES clients (id) ON DELETE SET NULL;

-- A client that nobody gets into with a password alone.
ALTER TABLE clients ADD COLUMN requires_second_factor INTEGER NOT NULL DEFAULT 0
    CHECK (requires_second_factor IN (0, 1));

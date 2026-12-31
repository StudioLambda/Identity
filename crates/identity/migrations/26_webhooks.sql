-- The servers that hear what happens here.
CREATE TABLE webhooks (
    -- A UUID version 7.
    id TEXT NOT NULL PRIMARY KEY,
    name TEXT NOT NULL,
    -- Where the calls go.
    address TEXT NOT NULL,
    -- The kinds of events it hears of, as a JSON list, or NULL for all of them, also those that
    -- are added later.
    events TEXT,
    is_enabled INTEGER NOT NULL DEFAULT 1 CHECK (is_enabled IN (0, 1)),
    -- What its calls are signed with, sealed with the master key under the context
    -- `webhook:<id>`.
    sealed_secret BLOB NOT NULL,
    -- The secret before that one, sealed the same way. Calls are signed with both until its time,
    -- in Unix seconds.
    sealed_old_secret BLOB,
    old_secret_expires_at INTEGER,
    -- When it was called last, and the status it answered with, or NULL without an answer.
    last_call_at INTEGER,
    last_call_status INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

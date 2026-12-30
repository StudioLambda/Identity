-- The audit log: who did what, and when. A row never holds a secret.
CREATE TABLE events (
    -- A UUID version 7, so the order of the ids is the order of the events.
    id TEXT NOT NULL PRIMARY KEY,
    kind TEXT NOT NULL,
    -- The id of the user or the client who did it. No foreign key: an event outlives them.
    actor TEXT,
    -- The id of the user, client, group or key it was done to.
    subject TEXT,
    -- The IP address of the request, or an empty text.
    address TEXT NOT NULL DEFAULT '',
    -- A JSON object with what else is known.
    details TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL
) STRICT;

-- For the cleanup of old events, and for reading a span of time.
CREATE INDEX events_created_at ON events (created_at);

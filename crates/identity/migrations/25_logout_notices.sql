-- Where a client hears that a session it had a login in has ended, or NULL when it does not
-- want to.
ALTER TABLE clients ADD COLUMN backchannel_logout_uri TEXT;

-- Which clients had a login in a session. It is written with the authorization code, because
-- not every client gets a refresh token that would tell.
CREATE TABLE session_clients (
    session_id TEXT NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    client_id TEXT NOT NULL REFERENCES clients (id) ON DELETE CASCADE,
    PRIMARY KEY (session_id, client_id)
) STRICT, WITHOUT ROWID;

CREATE INDEX session_clients_client ON session_clients (client_id);

-- The calls to other servers that are still to be made. A row goes when its call succeeded or
-- is given up. It holds no secret and no finished request: that is made when it is sent.
CREATE TABLE deliveries (
    -- Made of what the call is about, so that the same call is never there twice.
    id TEXT NOT NULL PRIMARY KEY,
    -- What kind of call it is. An instance leaves a kind that it does not know to those that do,
    -- so there is no list of them here.
    kind TEXT NOT NULL,
    -- Who is called: the id of a client.
    receiver TEXT NOT NULL,
    -- What it is about: the id of the session that ended.
    subject TEXT NOT NULL,
    -- The user it is about. No reference, because the user can be gone.
    user_id TEXT,
    tries INTEGER NOT NULL DEFAULT 0,
    -- When it was tried first, in Unix seconds, or NULL when it was not yet.
    first_try_at INTEGER,
    -- When it is tried next. A new one is due at once.
    next_try_at INTEGER NOT NULL DEFAULT 0
) STRICT;

-- For finding the next calls of each receiver without reading the others, and for counting.
CREATE INDEX deliveries_receiver ON deliveries (receiver, next_try_at, id);
CREATE INDEX deliveries_kind ON deliveries (kind, first_try_at);

-- However a session ends, every client that had a login in it is told. The trigger runs before
-- the rows of session_clients go with the session, also when the session goes with its user. It
-- reads no clock and no random value, so every instance writes the same rows.
--
-- The cleanup removes the rows of session_clients first, so nobody is told about a session that
-- expired.
CREATE TRIGGER sessions_ended BEFORE DELETE ON sessions
BEGIN
    INSERT OR IGNORE INTO deliveries (id, kind, receiver, subject, user_id)
    SELECT 'logout:' || OLD.id || ':' || clients.id, 'logout', clients.id, OLD.id, OLD.user_id
    FROM session_clients
    JOIN clients ON clients.id = session_clients.client_id
    WHERE session_clients.session_id = OLD.id AND clients.backchannel_logout_uri IS NOT NULL;
END;

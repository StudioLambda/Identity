-- The APIs that accept the access tokens of this deployment, and the scopes each one defines.
CREATE TABLE apis (
    -- A UUID version 7.
    id TEXT NOT NULL PRIMARY KEY,
    -- An absolute URI. It is the audience of the tokens, so it never changes.
    identifier TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE api_scopes (
    -- Unique in the deployment, so a scope alone says which API it belongs to.
    name TEXT NOT NULL PRIMARY KEY,
    api_id TEXT NOT NULL REFERENCES apis (id) ON DELETE CASCADE,
    -- What it lets an app do, in words for the person who is asked.
    description TEXT NOT NULL,
    -- Whether only the members of its groups may hold it, as for a client.
    restricted INTEGER NOT NULL DEFAULT 0 CHECK (restricted IN (0, 1))
) STRICT, WITHOUT ROWID;

CREATE INDEX api_scopes_api ON api_scopes (api_id);

CREATE TABLE api_scope_groups (
    scope TEXT NOT NULL REFERENCES api_scopes (name) ON DELETE CASCADE,
    group_id TEXT NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    PRIMARY KEY (scope, group_id)
) STRICT, WITHOUT ROWID;

CREATE INDEX api_scope_groups_group ON api_scope_groups (group_id);

-- A scope that is gone is also gone from the clients that may ask for it and from what people
-- approved, so a new one with its name starts with nobody.
CREATE TRIGGER api_scopes_gone AFTER DELETE ON api_scopes
BEGIN
    UPDATE clients
    SET scopes = trim(replace(' ' || scopes || ' ', ' ' || old.name || ' ', ' '))
    WHERE instr(' ' || scopes || ' ', ' ' || old.name || ' ') > 0;

    UPDATE consents
    SET scopes = trim(replace(' ' || scopes || ' ', ' ' || old.name || ' ', ' '))
    WHERE instr(' ' || scopes || ' ', ' ' || old.name || ' ') > 0;
END;

-- The API the tokens of a login are for. NULL is Identity itself. A login ends with its API.
ALTER TABLE authorization_codes ADD COLUMN api_id TEXT REFERENCES apis (id) ON DELETE CASCADE;
ALTER TABLE refresh_tokens ADD COLUMN api_id TEXT REFERENCES apis (id) ON DELETE CASCADE;

-- What the deployment keeps about its users besides a name and an address, such as a department.
CREATE TABLE attributes (
    -- The claim that carries it, and the scope that asks for it when it does not go with `profile`.
    name TEXT NOT NULL PRIMARY KEY,
    -- What an app learns, in words for the person who is asked.
    description TEXT NOT NULL,
    -- Whether an app gets it with the scope `profile`. It never changes.
    with_profile INTEGER NOT NULL CHECK (with_profile IN (0, 1)),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE user_attributes (
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    attribute TEXT NOT NULL REFERENCES attributes (name) ON DELETE CASCADE,
    value TEXT NOT NULL,
    PRIMARY KEY (user_id, attribute)
) STRICT, WITHOUT ROWID;

CREATE INDEX user_attributes_attribute ON user_attributes (attribute);

-- Its scope goes with it, as the one of an API does, so a new one with its name starts with nobody.
CREATE TRIGGER attributes_gone AFTER DELETE ON attributes
BEGIN
    UPDATE clients
    SET scopes = trim(replace(' ' || scopes || ' ', ' ' || old.name || ' ', ' '))
    WHERE instr(' ' || scopes || ' ', ' ' || old.name || ' ') > 0;

    UPDATE consents
    SET scopes = trim(replace(' ' || scopes || ' ', ' ' || old.name || ' ', ' '))
    WHERE instr(' ' || scopes || ' ', ' ' || old.name || ' ') > 0;
END;

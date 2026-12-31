-- The APIs that a user let a client get tokens for, by id and separated by a space. The scopes
-- alone do not say it: a token can be for an API and have none of its scopes.
ALTER TABLE consents ADD COLUMN api_ids TEXT NOT NULL DEFAULT '';

-- Whoever approved a scope of an API approved the API.
UPDATE consents SET api_ids = coalesce((
    SELECT group_concat(id, ' ') FROM (
        SELECT DISTINCT api_id AS id FROM api_scopes
        WHERE instr(' ' || consents.scopes || ' ', ' ' || name || ' ') > 0
        ORDER BY api_id
    )
), '');

-- Whether only a provider that is not trusted with addresses says that this one is theirs. What
-- such a user signs in with ends when somebody proves the address: see `link::redeem`.
ALTER TABLE users ADD COLUMN is_claimed INTEGER NOT NULL DEFAULT 0 CHECK (is_claimed IN (0, 1));

CREATE INDEX consents_client ON consents (client_id);
CREATE INDEX refresh_tokens_client ON refresh_tokens (client_id);

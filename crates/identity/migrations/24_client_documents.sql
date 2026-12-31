-- Clients that nobody registered: the `client_id` is the address of a document that says what
-- the client is (draft-ietf-oauth-client-id-metadata-document).

-- When the document has to be read again, in Unix seconds. NULL for a registered client.
ALTER TABLE clients ADD COLUMN document_expires_at INTEGER;
-- When such a client was last used, to a day. NULL for a registered client.
ALTER TABLE clients ADD COLUMN last_used_at INTEGER;

CREATE INDEX clients_unregistered ON clients (last_used_at) WHERE document_expires_at IS NOT NULL;

-- Whether clients that nobody registered may ask for tokens for the API.
ALTER TABLE apis ADD COLUMN allows_unregistered INTEGER NOT NULL DEFAULT 0
    CHECK (allows_unregistered IN (0, 1));

-- Every client with the ids of its groups and the scopes it may ask for now. Those of a client
-- that nobody registered follow the APIs that are open to it.
CREATE VIEW known_clients AS
SELECT clients.*,
    (SELECT group_concat(group_id, ' ') FROM client_groups WHERE client_id = clients.id) AS group_ids,
    CASE WHEN document_expires_at IS NULL THEN scopes ELSE scopes || coalesce((
        SELECT ' ' || group_concat(api_scopes.name, ' ') FROM api_scopes
        JOIN apis ON apis.id = api_scopes.api_id
        WHERE allows_unregistered = 1
    ), '') END AS held_scopes
FROM clients;

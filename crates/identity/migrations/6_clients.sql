-- The applications that ask Identity to sign people in, and the machines that call APIs.
CREATE TABLE clients (
    -- The `client_id`: a UUID version 7, or a name the administrator chose.
    id TEXT NOT NULL PRIMARY KEY,
    name TEXT NOT NULL,
    -- A confidential client keeps a secret. A public one, such as an app in a browser or
    -- on a phone, cannot, and relies on PKCE alone.
    kind TEXT NOT NULL CHECK (kind IN ('confidential', 'public')),
    -- The SHA-256 of the secret, in hexadecimal. NULL for a public client.
    secret_digest TEXT,
    -- One address per line. No valid address holds a line break.
    redirect_uris TEXT NOT NULL DEFAULT '',
    post_logout_redirect_uris TEXT NOT NULL DEFAULT '',
    -- The scopes the client may ask for, separated by a space, as a token carries them.
    scopes TEXT NOT NULL DEFAULT '',
    -- `authorization_code`, `refresh_token` and `client_credentials`, separated by a space.
    grant_types TEXT NOT NULL,
    -- The algorithm that signs the tokens of this client: `ES256` or `RS256`.
    signing_algorithm TEXT NOT NULL DEFAULT 'ES256',
    -- A trusted client skips the consent page.
    trusted INTEGER NOT NULL DEFAULT 0 CHECK (trusted IN (0, 1)),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

-- Other places that know who somebody is, such as Google, a company directory or GitHub.
CREATE TABLE providers (
    -- A UUID version 7. It is in the address the provider sends people back to.
    id TEXT NOT NULL PRIMARY KEY,
    -- What the button on the login page says.
    name TEXT NOT NULL,
    -- How it is spoken to: `openid` for OpenID Connect, or `github`.
    kind TEXT NOT NULL CHECK (kind IN ('openid', 'github')),
    -- Its issuer, or for GitHub the address of the site. It never changes, because the
    -- subjects of `connections` mean nothing at another one.
    issuer TEXT NOT NULL,
    -- Who Identity is there.
    client_id TEXT NOT NULL,
    -- The secret of that client, sealed with the master key under the context `provider:<id>`.
    sealed_client_secret BLOB NOT NULL,
    -- What it is asked for, separated by a space.
    scopes TEXT NOT NULL,
    -- Whether somebody who has no account here gets one.
    creates_users INTEGER NOT NULL DEFAULT 0 CHECK (creates_users IN (0, 1)),
    -- The domains whose addresses get an account, one on each line, or an empty text for all.
    domains TEXT NOT NULL DEFAULT '',
    -- Whether an address it has verified finds the user who has that address here.
    trusts_email INTEGER NOT NULL DEFAULT 0 CHECK (trusts_email IN (0, 1)),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

-- The accounts at providers that sign a user in.
CREATE TABLE connections (
    -- A UUID version 7.
    id TEXT NOT NULL PRIMARY KEY,
    provider_id TEXT NOT NULL REFERENCES providers (id) ON DELETE CASCADE,
    -- What the provider calls the person. It never changes, unlike a name or an address.
    subject TEXT NOT NULL,
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    -- The address or the name of the account there, so that people recognize it.
    label TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER,
    UNIQUE (provider_id, subject)
) STRICT;

CREATE INDEX connections_user ON connections (user_id);

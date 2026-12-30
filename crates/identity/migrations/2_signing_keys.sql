-- The keys that sign ID and access tokens. Every instance reads them, and any instance may
-- write them, so the indexes below are what keeps two writers from both winning.
CREATE TABLE signing_keys (
    -- The `kid` of the key: the RFC 7638 thumbprint of its public JWK.
    id TEXT NOT NULL PRIMARY KEY,
    algorithm TEXT NOT NULL CHECK (algorithm IN ('ES256', 'RS256')),
    -- The public key as a JWK, exactly as JWKS publishes it.
    public_jwk TEXT NOT NULL,
    -- The private key, sealed with the master key under the context `signing_key:<id>`.
    sealed_private_key BLOB NOT NULL,
    -- `next` is published and does not sign yet, `active` signs, `retired` only verifies.
    state TEXT NOT NULL CHECK (state IN ('next', 'active', 'retired')),
    -- Unix seconds, as every time in this schema.
    created_at INTEGER NOT NULL,
    activated_at INTEGER,
    retired_at INTEGER
) STRICT;

-- One key signs for an algorithm, and one waits to.
CREATE UNIQUE INDEX signing_keys_one_active ON signing_keys (algorithm) WHERE state = 'active';
CREATE UNIQUE INDEX signing_keys_one_next ON signing_keys (algorithm) WHERE state = 'next';

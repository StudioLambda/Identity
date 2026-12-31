-- What sending email needs: which links went out by email, and how much was sent.

-- The address that Identity sent the link to, or NULL when somebody else delivers it.
-- Whoever sets a password with a link that was sent has read the mail of that address.
ALTER TABLE links ADD COLUMN emailed_to TEXT;

-- How often something was done in a span of time, counted for the whole cluster.
CREATE TABLE quotas (
    -- What is counted, and for whom, such as `email:<user id>`.
    key TEXT NOT NULL PRIMARY KEY,
    used INTEGER NOT NULL,
    -- When the count starts again, in Unix seconds.
    resets_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE INDEX quotas_reset ON quotas (resets_at);

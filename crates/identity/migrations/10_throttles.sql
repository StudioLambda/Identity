-- The failed logins of each account, counted for the whole cluster. A row exists from
-- the first failure until a login succeeds or the cleanup removes it.
CREATE TABLE throttles (
    -- What is throttled: the address an account signs in with, as the user table holds it.
    -- The account need not exist, so that guessing does not tell which ones do.
    key TEXT NOT NULL PRIMARY KEY,
    -- How many logins failed in a row.
    failures INTEGER NOT NULL,
    -- When the last of them failed, in Unix seconds. The wait before the next try is
    -- counted from here.
    last_failure_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE INDEX throttles_last_failure ON throttles (last_failure_at);

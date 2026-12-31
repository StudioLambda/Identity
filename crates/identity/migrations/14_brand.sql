-- How the public pages and the console look. There is one row, and a value that is missing is
-- the one Identity ships with. A value from the settings wins over the one here.
CREATE TABLE brand (
    id INTEGER PRIMARY KEY CHECK (id = 1),

    -- The primary color, as `#rrggbb`.
    primary_color TEXT,

    -- The bytes of an SVG or a PNG, and the digest that is in their address.
    logo BLOB,
    logo_digest TEXT
) STRICT;

INSERT INTO brand (id) VALUES (1);

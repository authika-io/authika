CREATE TABLE realms (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    slug text COLLATE "C" NOT NULL UNIQUE,
    state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'disabled')),
    version bigint NOT NULL DEFAULT 0 CHECK (version >= 0),
    CONSTRAINT realm_slug_canonical CHECK (
        char_length(slug) BETWEEN 1 AND 63
        AND slug ~ '^[a-z0-9]([a-z0-9-]*[a-z0-9])?$'
        AND slug !~ '[^a-z0-9-]'
    )
);

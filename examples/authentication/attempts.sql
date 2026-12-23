-- Disposable fixture after migrations 0001-0003. Only operators allocate buckets.
CREATE TABLE demo_attempt_budgets (
    realm_id uuid NOT NULL,
    client_id text COLLATE "C" NOT NULL,
    source_id uuid NOT NULL CHECK (source_id <> '00000000-0000-0000-0000-000000000000'),
    opened_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    reservations uuid[] NOT NULL DEFAULT '{}' CHECK (cardinality(reservations) <= 8),
    PRIMARY KEY (realm_id,client_id,source_id),
    FOREIGN KEY (realm_id,client_id) REFERENCES public_clients(realm_id,client_id)
);

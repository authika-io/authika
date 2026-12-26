-- Disposable contract fixture only. Remove unused and spent codes at expiry.
CREATE TABLE demo_grants (
    realm_id uuid NOT NULL,
    code_digest bytea NOT NULL CHECK (octet_length(code_digest)=32),
    session_id uuid NOT NULL,
    client_id text COLLATE "C" NOT NULL,
    redirect_uri text COLLATE "C" NOT NULL,
    challenge bytea NOT NULL CHECK (octet_length(challenge)=32),
    issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    redeemed boolean NOT NULL DEFAULT false,
    PRIMARY KEY (realm_id,code_digest),
    FOREIGN KEY (realm_id,session_id) REFERENCES auth_sessions(realm_id,session_id),
    FOREIGN KEY (realm_id,client_id,redirect_uri)
        REFERENCES client_redirects(realm_id,client_id,redirect_uri)
);
REVOKE ALL ON demo_grants FROM PUBLIC;

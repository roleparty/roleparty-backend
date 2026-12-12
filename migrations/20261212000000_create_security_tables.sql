CREATE TABLE accounts (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    email_address text NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sign_in_codes (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    email_address text NOT NULL,
    hash bytea NOT NULL,
    sent_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    failed_attempts smallint NOT NULL DEFAULT 0
);

CREATE INDEX sign_in_codes_email_address_sent_at ON sign_in_codes (email_address, sent_at DESC);

CREATE TABLE sessions (
    id_hash bytea PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    device_public_key bytea NOT NULL,
    device_name text NOT NULL,
    created_at timestamptz NOT NULL,
    last_active_at timestamptz NOT NULL
);

CREATE INDEX sessions_account_id ON sessions (account_id);

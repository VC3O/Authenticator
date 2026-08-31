-- Riftweld Authentication Capability Gateway v2 initial schema.
-- Migration files are applied in lexical version order by PostgresStore.

CREATE TABLE IF NOT EXISTS authenticator_gateway_state (
    singleton_id smallint PRIMARY KEY CHECK (singleton_id = 1),
    version bigint NOT NULL,
    state jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO authenticator_gateway_state(singleton_id, version, state)
VALUES (1, 1, '{}'::jsonb)
ON CONFLICT (singleton_id) DO NOTHING;

CREATE TABLE IF NOT EXISTS authenticator_event_outbox (
    event_id text PRIMARY KEY,
    run_id text NOT NULL,
    event_cursor bigint NOT NULL,
    payload jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (run_id, event_cursor)
);
CREATE INDEX IF NOT EXISTS authenticator_event_outbox_run_cursor
    ON authenticator_event_outbox(run_id, event_cursor);

CREATE TABLE IF NOT EXISTS authenticator_devices (
    device_id text PRIMARY KEY,
    token_fingerprint text,
    public_key_base64 text,
    revoked boolean NOT NULL,
    ready boolean NOT NULL,
    certificate_serial text,
    certificate_fingerprint_sha256 text,
    certificate_expires_at timestamptz,
    last_heartbeat jsonb
);

CREATE TABLE IF NOT EXISTS authenticator_workspaces (
    workspace_id text PRIMARY KEY,
    enabled boolean NOT NULL
);

CREATE TABLE IF NOT EXISTS authenticator_identities (
    identity_id text PRIMARY KEY,
    workspace_id text NOT NULL,
    enabled boolean NOT NULL DEFAULT true
);

CREATE TABLE IF NOT EXISTS authenticator_physical_bindings (
    physical_binding_id text PRIMARY KEY,
    device_id text NOT NULL,
    channel text NOT NULL,
    source_kind text NOT NULL,
    revision integer NOT NULL,
    enabled boolean NOT NULL
);

CREATE TABLE IF NOT EXISTS authenticator_source_profiles (
    source_profile_id text PRIMARY KEY,
    workspace_id text NOT NULL,
    identity_id text NOT NULL,
    physical_binding_id text NOT NULL,
    collision_domain_id text NOT NULL,
    routing_mode text NOT NULL,
    revision integer NOT NULL,
    enabled boolean NOT NULL,
    profile jsonb NOT NULL
);

CREATE TABLE IF NOT EXISTS authenticator_profile_assignments (
    source_profile_id text PRIMARY KEY,
    assignment_id text NOT NULL,
    device_id text NOT NULL,
    revision integer NOT NULL,
    expires_at timestamptz NOT NULL,
    signature text NOT NULL
);

CREATE TABLE IF NOT EXISTS authenticator_challenges (
    challenge_id text PRIMARY KEY,
    workspace_id text NOT NULL,
    run_id text NOT NULL,
    source_profile_id text NOT NULL,
    device_id text,
    collision_domain_id text NOT NULL,
    state text NOT NULL,
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    request jsonb NOT NULL,
    source_metadata jsonb NOT NULL
);

CREATE TABLE IF NOT EXISTS authenticator_delivery_attempts (
    attempt_id text PRIMARY KEY,
    challenge_id text NOT NULL,
    attempt_number integer NOT NULL,
    state text NOT NULL,
    requested_at timestamptz NOT NULL,
    delivery_deadline timestamptz NOT NULL,
    source_baseline jsonb NOT NULL,
    supersedes_attempt_id text,
    candidate_count integer NOT NULL,
    selected_source_event_id text,
    UNIQUE (challenge_id, attempt_number)
);

CREATE TABLE IF NOT EXISTS authenticator_source_events (
    source_event_id text PRIMARY KEY,
    event_fingerprint text NOT NULL,
    channel text NOT NULL,
    source_profile_id text NOT NULL,
    physical_binding_id text NOT NULL,
    received_at timestamptz NOT NULL,
    source_cursor jsonb
);

CREATE TABLE IF NOT EXISTS authenticator_source_event_routes (
    source_event_id text NOT NULL,
    challenge_id text NOT NULL,
    PRIMARY KEY (source_event_id, challenge_id)
);

CREATE TABLE IF NOT EXISTS authenticator_source_cursors (
    physical_binding_id text PRIMARY KEY,
    cursor_kind text NOT NULL,
    cursor_value text NOT NULL,
    reliable boolean NOT NULL
);

CREATE TABLE IF NOT EXISTS authenticator_capabilities (
    capability_id text PRIMARY KEY,
    challenge_id text NOT NULL,
    source_profile_id text NOT NULL,
    device_id text NOT NULL,
    state text NOT NULL,
    received_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    encrypted_secret bytea NOT NULL,
    source_metadata jsonb NOT NULL,
    claim_owner text,
    claim_expires_at timestamptz
);

CREATE TABLE IF NOT EXISTS authenticator_claim_ownership (
    capability_id text PRIMARY KEY,
    worker_id text NOT NULL,
    run_id text NOT NULL,
    claim_expires_at timestamptz NOT NULL
);

CREATE TABLE IF NOT EXISTS authenticator_active_domain_slots (
    slot_key text PRIMARY KEY,
    challenge_id text NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS authenticator_idempotency (
    operation text NOT NULL,
    idempotency_key text NOT NULL,
    request_fingerprint text NOT NULL,
    result_reference text,
    PRIMARY KEY (operation, idempotency_key)
);

CREATE TABLE IF NOT EXISTS authenticator_audit (
    audit_reference text PRIMARY KEY,
    challenge_id text NOT NULL,
    state text NOT NULL,
    details jsonb NOT NULL
);

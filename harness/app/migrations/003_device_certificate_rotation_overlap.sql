-- Persist the bounded previous device credential used during certificate
-- rotation.  Only fingerprints and public certificate metadata are stored;
-- bearer tokens and private keys remain outside the relational projection.

ALTER TABLE authenticator_devices
    ADD COLUMN IF NOT EXISTS previous_token_fingerprint text,
    ADD COLUMN IF NOT EXISTS previous_certificate_serial text,
    ADD COLUMN IF NOT EXISTS previous_certificate_fingerprint_sha256 text,
    ADD COLUMN IF NOT EXISTS previous_certificate_expires_at timestamptz,
    ADD COLUMN IF NOT EXISTS previous_credential_expires_at timestamptz,
    ADD COLUMN IF NOT EXISTS previous_certificate_revoked_at timestamptz;

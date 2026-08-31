-- Keep direct SMS and SMS-notification cursors independently orderable.
-- Existing deployments may have the original one-row-per-binding primary key.

ALTER TABLE authenticator_delivery_attempts
    ADD COLUMN IF NOT EXISTS source_baselines jsonb NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE authenticator_source_cursors
    DROP CONSTRAINT IF EXISTS authenticator_source_cursors_pkey;

ALTER TABLE authenticator_source_cursors
    ADD CONSTRAINT authenticator_source_cursors_v2_pkey
    PRIMARY KEY (physical_binding_id, cursor_kind);

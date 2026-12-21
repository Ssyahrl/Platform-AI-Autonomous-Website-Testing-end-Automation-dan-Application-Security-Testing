-- +goose Up
-- +goose StatementBegin
ALTER TABLE test_email_providers
    ADD COLUMN credentials_masked VARCHAR(32) NULL,
    ADD COLUMN is_private_lab BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN private_lab_endpoints JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN connection_status VARCHAR(30) NOT NULL DEFAULT 'not_tested'
        CHECK (connection_status IN ('not_tested', 'connected', 'auth_failed', 'timeout', 'unavailable', 'invalid')),
    ADD COLUMN last_latency_ms INTEGER NULL
        CHECK (last_latency_ms IS NULL OR last_latency_ms >= 0),
    ADD COLUMN last_error TEXT NULL,
    ADD COLUMN last_tested_at TIMESTAMPTZ NULL,
    ADD CONSTRAINT chk_test_email_providers_private_lab CHECK (
        jsonb_typeof(private_lab_endpoints) = 'array'
        AND (NOT is_private_lab OR jsonb_array_length(private_lab_endpoints) > 0)
    ),
    ADD CONSTRAINT chk_test_email_providers_masked_consistency CHECK (
        credentials_encrypted IS NOT NULL OR credentials_masked IS NULL
    );

CREATE INDEX idx_test_email_providers_project_id ON test_email_providers (project_id);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS idx_test_email_providers_project_id;

ALTER TABLE test_email_providers
    DROP CONSTRAINT IF EXISTS chk_test_email_providers_masked_consistency,
    DROP CONSTRAINT IF EXISTS chk_test_email_providers_private_lab,
    DROP COLUMN IF EXISTS last_tested_at,
    DROP COLUMN IF EXISTS last_error,
    DROP COLUMN IF EXISTS last_latency_ms,
    DROP COLUMN IF EXISTS connection_status,
    DROP COLUMN IF EXISTS private_lab_endpoints,
    DROP COLUMN IF EXISTS is_private_lab,
    DROP COLUMN IF EXISTS credentials_masked;
-- +goose StatementEnd

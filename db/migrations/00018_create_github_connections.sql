-- +goose Up
-- +goose StatementBegin
CREATE TABLE github_connections (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    auth_type VARCHAR(30) NOT NULL CHECK (auth_type IN ('fine_grained_pat', 'github_app_installation')),
    label VARCHAR(120) NOT NULL CHECK (BTRIM(label) <> ''),
    api_base_url TEXT NOT NULL DEFAULT 'https://api.github.com' CHECK (BTRIM(api_base_url) <> ''),
    github_account_login VARCHAR(150) NOT NULL DEFAULT '',
    github_account_id BIGINT NULL,
    github_account_type VARCHAR(40) NOT NULL DEFAULT '',
    installation_id BIGINT NULL,
    app_id BIGINT NULL,
    credential_encrypted BYTEA NULL,
    credential_nonce BYTEA NULL,
    token_fingerprint VARCHAR(32) NOT NULL DEFAULT '',
    granted_scopes JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(granted_scopes) = 'array'),
    permission_warning TEXT NOT NULL DEFAULT '',
    read_only_enforced BOOLEAN NOT NULL DEFAULT TRUE CHECK (read_only_enforced = TRUE),
    status VARCHAR(24) NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'invalid', 'revoked', 'disconnected')),
    last_error_code VARCHAR(64) NULL,
    last_validated_at TIMESTAMPTZ NULL,
    rate_limit_remaining INTEGER NULL,
    rate_limit_reset_at TIMESTAMPTZ NULL,
    revoked_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_github_connections_user_label UNIQUE (user_id, label),
    CONSTRAINT chk_github_connections_cred_pair CHECK (
        (credential_encrypted IS NULL AND credential_nonce IS NULL)
        OR (
            credential_encrypted IS NOT NULL
            AND octet_length(credential_encrypted) > 0
            AND credential_nonce IS NOT NULL
            AND octet_length(credential_nonce) = 12
        )
    ),
    CONSTRAINT chk_github_connections_revoked_wipe CHECK (
        (status IN ('revoked', 'disconnected') AND revoked_at IS NOT NULL AND credential_encrypted IS NULL AND credential_nonce IS NULL)
        OR (status NOT IN ('revoked', 'disconnected'))
    ),
    CONSTRAINT chk_github_connections_active_has_cred CHECK (
        status <> 'active' OR (credential_encrypted IS NOT NULL AND credential_nonce IS NOT NULL)
    ),
    CONSTRAINT chk_github_connections_app_fields CHECK (
        (auth_type = 'github_app_installation' AND installation_id IS NOT NULL AND installation_id > 0 AND app_id IS NOT NULL AND app_id > 0)
        OR (auth_type = 'fine_grained_pat')
    )
);

CREATE INDEX idx_github_connections_user_status ON github_connections (user_id, status);

ALTER TABLE project_targets
    ADD COLUMN github_connection_id UUID NULL REFERENCES github_connections(id) ON DELETE SET NULL;

CREATE INDEX idx_targets_github_connection_id
    ON project_targets (github_connection_id)
    WHERE github_connection_id IS NOT NULL;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS idx_targets_github_connection_id;
ALTER TABLE project_targets DROP COLUMN IF EXISTS github_connection_id;
DROP INDEX IF EXISTS idx_github_connections_user_status;
DROP TABLE IF EXISTS github_connections;
-- +goose StatementEnd

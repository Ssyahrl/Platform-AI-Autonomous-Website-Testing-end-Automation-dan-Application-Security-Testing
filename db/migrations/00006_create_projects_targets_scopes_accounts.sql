-- +goose Up
-- +goose StatementBegin
CREATE TABLE projects (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    created_by UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    name VARCHAR(150) NOT NULL CHECK (BTRIM(name) <> ''),
    description TEXT NOT NULL DEFAULT '',
    status VARCHAR(20) NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'archived')),
    archived_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_projects_created_by_name UNIQUE (created_by, name),
    CONSTRAINT chk_projects_archive_consistency CHECK (
        (status = 'active' AND archived_at IS NULL)
        OR (status = 'archived' AND archived_at IS NOT NULL)
    )
);

CREATE INDEX idx_projects_created_by_status ON projects (created_by, status);

CREATE TABLE project_targets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    target_type VARCHAR(20) NOT NULL CHECK (target_type IN ('web_url', 'github_repo')),
    name VARCHAR(150) NOT NULL CHECK (BTRIM(name) <> ''),
    web_url TEXT NULL,
    repo_url TEXT NULL,
    default_branch VARCHAR(120) NULL,
    authorization_status VARCHAR(30) NOT NULL DEFAULT 'pending_verification'
        CHECK (authorization_status IN ('declared_authorized', 'pending_verification', 'revoked')),
    authorization_note TEXT NOT NULL DEFAULT '',
    auth_config_encrypted BYTEA NULL,
    auth_config_nonce BYTEA NULL,
    is_private_lab BOOLEAN NOT NULL DEFAULT FALSE,
    private_lab_endpoints JSONB NOT NULL DEFAULT '[]'::jsonb,
    validation_status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (validation_status IN ('pending', 'valid', 'invalid')),
    last_validated_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_project_targets_id_project UNIQUE (id, project_id),
    CONSTRAINT chk_project_targets_type_url CHECK (
        (target_type = 'web_url' AND web_url IS NOT NULL AND BTRIM(web_url) <> '' AND repo_url IS NULL)
        OR (target_type = 'github_repo' AND repo_url IS NOT NULL AND BTRIM(repo_url) <> '' AND web_url IS NULL)
    ),
    CONSTRAINT chk_project_targets_auth_pair CHECK (
        (auth_config_encrypted IS NULL AND auth_config_nonce IS NULL)
        OR (
            auth_config_encrypted IS NOT NULL
            AND octet_length(auth_config_encrypted) > 0
            AND auth_config_nonce IS NOT NULL
            AND octet_length(auth_config_nonce) = 12
        )
    ),
    CONSTRAINT chk_project_targets_private_lab CHECK (
        jsonb_typeof(private_lab_endpoints) = 'array'
        AND (NOT is_private_lab OR jsonb_array_length(private_lab_endpoints) > 0)
    )
);

CREATE INDEX idx_targets_project_id ON project_targets (project_id);

CREATE TABLE target_scopes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id UUID NOT NULL UNIQUE REFERENCES project_targets(id) ON DELETE CASCADE,
    allowed_hosts JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(allowed_hosts) = 'array'),
    include_paths JSONB NOT NULL DEFAULT '["/*"]'::jsonb CHECK (jsonb_typeof(include_paths) = 'array'),
    exclude_paths JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(exclude_paths) = 'array'),
    allowed_methods JSONB NOT NULL DEFAULT '["GET","POST"]'::jsonb CHECK (jsonb_typeof(allowed_methods) = 'array'),
    allow_active_scan BOOLEAN NOT NULL DEFAULT FALSE,
    max_requests_per_sec INTEGER NOT NULL DEFAULT 10 CHECK (max_requests_per_sec BETWEEN 1 AND 100),
    max_crawl_depth INTEGER NOT NULL DEFAULT 3 CHECK (max_crawl_depth BETWEEN 1 AND 10),
    repo_max_size_mb INTEGER NOT NULL DEFAULT 100 CHECK (repo_max_size_mb BETWEEN 1 AND 100),
    repo_max_extracted_mb INTEGER NOT NULL DEFAULT 250 CHECK (repo_max_extracted_mb BETWEEN 1 AND 250),
    repo_max_file_count INTEGER NOT NULL DEFAULT 15000 CHECK (repo_max_file_count BETWEEN 1 AND 15000),
    repo_max_single_file_kb INTEGER NOT NULL DEFAULT 2048 CHECK (repo_max_single_file_kb BETWEEN 1 AND 2048),
    repo_exclude_globs JSONB NOT NULL DEFAULT '["node_modules/**","vendor/**",".venv/**","dist/**","build/**",".git/**"]'::jsonb
        CHECK (jsonb_typeof(repo_exclude_globs) = 'array'),
    privacy_level VARCHAR(20) NOT NULL DEFAULT 'standard' CHECK (privacy_level IN ('standard', 'confidential')),
    allow_auto_register BOOLEAN NOT NULL DEFAULT FALSE,
    consent_policy VARCHAR(30) NOT NULL DEFAULT 'reject_all'
        CHECK (consent_policy IN ('reject_all', 'explicit_required_only')),
    updated_by UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE test_email_providers (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name VARCHAR(120) NOT NULL CHECK (BTRIM(name) <> ''),
    provider_kind VARCHAR(30) NOT NULL CHECK (provider_kind IN ('mailpit', 'mailhog', 'sandbox_webhook')),
    endpoint_url TEXT NOT NULL CHECK (BTRIM(endpoint_url) <> ''),
    credentials_encrypted BYTEA NULL,
    credentials_nonce BYTEA NULL,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_by UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_test_email_providers_id_project UNIQUE (id, project_id),
    CONSTRAINT uq_test_email_providers_project_name UNIQUE (project_id, name),
    CONSTRAINT chk_test_email_providers_cred_pair CHECK (
        (credentials_encrypted IS NULL AND credentials_nonce IS NULL)
        OR (
            credentials_encrypted IS NOT NULL
            AND octet_length(credentials_encrypted) > 0
            AND credentials_nonce IS NOT NULL
            AND octet_length(credentials_nonce) = 12
        )
    )
);

CREATE TABLE target_accounts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    target_id UUID NOT NULL,
    email_provider_id UUID NULL,
    created_by_execution_id UUID NULL,
    account_label VARCHAR(120) NOT NULL CHECK (BTRIM(account_label) <> ''),
    username VARCHAR(150) NULL,
    email VARCHAR(255) NOT NULL CHECK (BTRIM(email) <> ''),
    password_encrypted BYTEA NOT NULL CHECK (octet_length(password_encrypted) > 0),
    password_nonce BYTEA NOT NULL CHECK (octet_length(password_nonce) = 12),
    profile_data_encrypted BYTEA NULL,
    profile_data_nonce BYTEA NULL,
    account_origin VARCHAR(24) NOT NULL CHECK (account_origin IN ('manual', 'auto_registered')),
    registration_status VARCHAR(24) NOT NULL DEFAULT 'pending'
        CHECK (registration_status IN ('pending', 'verified', 'login_verified', 'blocked', 'revoked')),
    blocked_reason TEXT NULL,
    created_by UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    revoked_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_target_accounts_target_same_project
        FOREIGN KEY (target_id, project_id) REFERENCES project_targets(id, project_id) ON DELETE CASCADE,
    CONSTRAINT fk_target_accounts_provider_same_project
        FOREIGN KEY (email_provider_id, project_id) REFERENCES test_email_providers(id, project_id)
        ON DELETE SET NULL (email_provider_id),
    CONSTRAINT chk_target_accounts_profile_pair CHECK (
        (profile_data_encrypted IS NULL AND profile_data_nonce IS NULL)
        OR (
            profile_data_encrypted IS NOT NULL
            AND octet_length(profile_data_encrypted) > 0
            AND profile_data_nonce IS NOT NULL
            AND octet_length(profile_data_nonce) = 12
        )
    ),
    CONSTRAINT chk_target_accounts_revoke_consistency CHECK (
        registration_status <> 'revoked' OR revoked_at IS NOT NULL
    ),
    CONSTRAINT uq_target_accounts_target_label UNIQUE (target_id, account_label)
);

CREATE INDEX idx_target_accounts_target_status ON target_accounts (target_id, registration_status);
CREATE INDEX idx_target_accounts_project_id ON target_accounts (project_id);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS idx_target_accounts_project_id;
DROP INDEX IF EXISTS idx_target_accounts_target_status;
DROP TABLE IF EXISTS target_accounts;
DROP TABLE IF EXISTS test_email_providers;
DROP TABLE IF EXISTS target_scopes;
DROP INDEX IF EXISTS idx_targets_project_id;
DROP TABLE IF EXISTS project_targets;
DROP INDEX IF EXISTS idx_projects_created_by_status;
DROP TABLE IF EXISTS projects;
-- +goose StatementEnd

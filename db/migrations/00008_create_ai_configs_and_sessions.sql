-- +goose Up
-- +goose StatementBegin

-- Owner flag (NOT a new role): the single deployment Owner is the CLI-seeded first account.
ALTER TABLE users ADD COLUMN is_owner BOOLEAN NOT NULL DEFAULT FALSE;
CREATE UNIQUE INDEX uq_users_single_owner ON users (is_owner) WHERE is_owner = TRUE;
UPDATE users SET is_owner = TRUE
WHERE id = (SELECT id FROM users ORDER BY created_at ASC, id ASC LIMIT 1);

CREATE TABLE ai_model_configs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    name VARCHAR(100) NOT NULL CHECK (BTRIM(name) <> ''),
    provider_type VARCHAR(20) NOT NULL CHECK (provider_type IN ('cloud', 'local')),
    adapter_kind VARCHAR(40) NOT NULL CHECK (adapter_kind IN (
        'gemini', 'openai', 'anthropic', 'deepseek', 'nvidia_build', 'openai_compat',
        'ollama', 'lmstudio', 'vllm')),
    base_url TEXT NOT NULL CHECK (BTRIM(base_url) <> ''),
    model_id VARCHAR(120) NOT NULL CHECK (BTRIM(model_id) <> ''),
    api_key_encrypted BYTEA NULL,
    api_key_nonce BYTEA NULL,
    api_key_masked VARCHAR(32) NULL,
    max_context_tokens INTEGER NOT NULL DEFAULT 8192 CHECK (max_context_tokens BETWEEN 512 AND 2000000),
    temperature NUMERIC(3,2) NULL CHECK (temperature IS NULL OR (temperature >= 0 AND temperature <= 2)),
    routing_tasks JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(routing_tasks) = 'array'),
    connection_status VARCHAR(30) NOT NULL DEFAULT 'not_tested' CHECK (connection_status IN (
        'not_tested', 'connected', 'auth_failed', 'invalid_model', 'timeout', 'unavailable', 'config_invalid')),
    last_latency_ms INTEGER NULL CHECK (last_latency_ms IS NULL OR last_latency_ms >= 0),
    last_error TEXT NULL,
    last_tested_at TIMESTAMPTZ NULL,
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_ai_model_configs_id_owner UNIQUE (id, owner_user_id),
    CONSTRAINT uq_ai_model_configs_owner_name UNIQUE (owner_user_id, name),
    CONSTRAINT chk_ai_model_configs_key_triplet CHECK (
        (api_key_encrypted IS NULL AND api_key_nonce IS NULL AND api_key_masked IS NULL)
        OR (api_key_encrypted IS NOT NULL AND octet_length(api_key_encrypted) > 0
            AND api_key_nonce IS NOT NULL AND octet_length(api_key_nonce) = 12
            AND api_key_masked IS NOT NULL)
    ),
    CONSTRAINT chk_ai_model_configs_kind_type CHECK (
        (adapter_kind IN ('ollama', 'lmstudio', 'vllm')) = (provider_type = 'local')
    )
);

CREATE UNIQUE INDEX uq_ai_model_configs_owner_default
    ON ai_model_configs (owner_user_id) WHERE is_default = TRUE;
CREATE INDEX idx_ai_model_configs_owner_enabled
    ON ai_model_configs (owner_user_id, is_enabled, is_default);

-- Defense in depth: Local AI configurations may only belong to the deployment Owner.
CREATE FUNCTION enforce_local_ai_owner_only() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.provider_type = 'local' AND NOT EXISTS (
        SELECT 1 FROM users WHERE id = NEW.owner_user_id AND is_owner = TRUE
    ) THEN
        RAISE EXCEPTION 'local AI configurations are restricted to the deployment owner'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_ai_model_configs_local_owner_only
    BEFORE INSERT OR UPDATE ON ai_model_configs
    FOR EACH ROW EXECUTE FUNCTION enforce_local_ai_owner_only();

CREATE TABLE ai_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NULL REFERENCES projects(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    model_config_id UUID NULL,
    session_purpose VARCHAR(40) NOT NULL CHECK (session_purpose IN (
        'assistant_chat', 'test_planning', 'result_analysis', 'source_audit', 'report_generation')),
    title VARCHAR(200) NOT NULL CHECK (BTRIM(title) <> ''),
    privacy_mode VARCHAR(20) NOT NULL DEFAULT 'standard' CHECK (privacy_mode IN ('standard', 'local_only')),
    total_tokens_in BIGINT NOT NULL DEFAULT 0 CHECK (total_tokens_in >= 0),
    total_tokens_out BIGINT NOT NULL DEFAULT 0 CHECK (total_tokens_out >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_ai_sessions_model_same_owner
        FOREIGN KEY (model_config_id, user_id) REFERENCES ai_model_configs(id, owner_user_id)
        ON DELETE SET NULL (model_config_id)
);
CREATE INDEX idx_ai_sessions_user_project ON ai_sessions (user_id, project_id);

CREATE TABLE ai_messages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id UUID NOT NULL REFERENCES ai_sessions(id) ON DELETE CASCADE,
    role VARCHAR(20) NOT NULL CHECK (role IN ('user', 'assistant', 'system', 'agent')),
    agent_name VARCHAR(40) NULL,
    provider_used VARCHAR(40) NULL,
    model_used VARCHAR(100) NULL,
    content TEXT NOT NULL,
    structured_payload JSONB NULL,
    referenced_evidence_ids JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(referenced_evidence_ids) = 'array'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_ai_messages_session_time ON ai_messages (session_id, created_at);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS ai_messages;
DROP TABLE IF EXISTS ai_sessions;
DROP TRIGGER IF EXISTS trg_ai_model_configs_local_owner_only ON ai_model_configs;
DROP FUNCTION IF EXISTS enforce_local_ai_owner_only();
DROP TABLE IF EXISTS ai_model_configs;
DROP INDEX IF EXISTS uq_users_single_owner;
ALTER TABLE users DROP COLUMN IF EXISTS is_owner;
-- +goose StatementEnd

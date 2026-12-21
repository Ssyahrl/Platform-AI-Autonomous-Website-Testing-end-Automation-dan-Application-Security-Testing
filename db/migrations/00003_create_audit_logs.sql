-- +goose Up
-- +goose StatementBegin
CREATE UNIQUE INDEX uq_users_invitation_token_hash
    ON users (invitation_token_hash)
    WHERE invitation_token_hash IS NOT NULL;

CREATE TABLE audit_logs (
    id BIGSERIAL PRIMARY KEY,
    actor_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    actor_ip INET NULL,
    event_type VARCHAR(80) NOT NULL,
    entity_type VARCHAR(40) NOT NULL,
    entity_id VARCHAR(64) NOT NULL,
    project_id UUID NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash CHAR(64) NULL,
    entry_hash CHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_audit_logs_event_type_nonempty CHECK (BTRIM(event_type) <> ''),
    CONSTRAINT chk_audit_logs_entity_type_nonempty CHECK (BTRIM(entity_type) <> ''),
    CONSTRAINT chk_audit_logs_entity_id_nonempty CHECK (BTRIM(entity_id) <> ''),
    CONSTRAINT chk_audit_logs_metadata_object CHECK (jsonb_typeof(metadata) = 'object'),
    CONSTRAINT chk_audit_logs_prev_hash_hex CHECK (prev_hash IS NULL OR prev_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_audit_logs_entry_hash_hex CHECK (entry_hash ~ '^[0-9a-f]{64}$')
);

CREATE INDEX idx_audit_project_time ON audit_logs (project_id, created_at DESC);
CREATE INDEX idx_audit_event_time ON audit_logs (event_type, created_at DESC);
CREATE INDEX idx_audit_actor_time ON audit_logs (actor_id, created_at DESC);

CREATE OR REPLACE FUNCTION prevent_audit_logs_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs is append-only: % operation is prohibited', TG_OP
        USING ERRCODE = '55000';
END;
$$;

CREATE TRIGGER trg_audit_logs_no_row_mutation
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW
    EXECUTE FUNCTION prevent_audit_logs_mutation();

CREATE TRIGGER trg_audit_logs_no_stmt_mutation
    BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_logs
    FOR EACH STATEMENT
    EXECUTE FUNCTION prevent_audit_logs_mutation();
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TRIGGER IF EXISTS trg_audit_logs_no_stmt_mutation ON audit_logs;
DROP TRIGGER IF EXISTS trg_audit_logs_no_row_mutation ON audit_logs;
DROP FUNCTION IF EXISTS prevent_audit_logs_mutation();
DROP INDEX IF EXISTS idx_audit_actor_time;
DROP INDEX IF EXISTS idx_audit_event_time;
DROP INDEX IF EXISTS idx_audit_project_time;
DROP TABLE IF EXISTS audit_logs;
DROP INDEX IF EXISTS uq_users_invitation_token_hash;
-- +goose StatementEnd

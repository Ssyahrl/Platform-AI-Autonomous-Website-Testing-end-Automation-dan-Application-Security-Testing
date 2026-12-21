-- +goose Up
-- +goose StatementBegin
-- Preserve append-only immutability and sentriq.audit.v1 SHA-256 hash-chain
-- integrity on audit_logs: replacing ON DELETE SET NULL with ON DELETE RESTRICT
-- prevents PostgreSQL referential integrity from attempting an implicit UPDATE
-- on audit_logs.actor_id when a referenced user row is deleted. Users with
-- historical audit records must be deactivated (account_status = 'disabled',
-- is_active = FALSE) rather than hard-deleted.
ALTER TABLE audit_logs
    DROP CONSTRAINT audit_logs_actor_id_fkey,
    ADD CONSTRAINT audit_logs_actor_id_fkey
        FOREIGN KEY (actor_id) REFERENCES users(id) ON DELETE RESTRICT;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE audit_logs
    DROP CONSTRAINT audit_logs_actor_id_fkey,
    ADD CONSTRAINT audit_logs_actor_id_fkey
        FOREIGN KEY (actor_id) REFERENCES users(id) ON DELETE SET NULL;
-- +goose StatementEnd

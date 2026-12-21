-- +goose Up
-- +goose StatementBegin
ALTER TABLE users
    ADD COLUMN refresh_token_expires_at TIMESTAMPTZ NULL,
    ADD CONSTRAINT chk_users_refresh_token_hash_hex
        CHECK (refresh_token_hash IS NULL OR refresh_token_hash ~ '^[0-9a-f]{64}$');

CREATE UNIQUE INDEX uq_users_refresh_token_hash
    ON users (refresh_token_hash)
    WHERE refresh_token_hash IS NOT NULL;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS uq_users_refresh_token_hash;

ALTER TABLE users
    DROP CONSTRAINT IF EXISTS chk_users_refresh_token_hash_hex,
    DROP COLUMN IF EXISTS refresh_token_expires_at;
-- +goose StatementEnd

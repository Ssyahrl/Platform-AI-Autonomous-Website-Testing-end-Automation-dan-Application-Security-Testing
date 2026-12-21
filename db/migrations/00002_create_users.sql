-- +goose Up
-- +goose StatementBegin
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email VARCHAR(255) NOT NULL UNIQUE,
    full_name VARCHAR(150) NOT NULL,
    password_hash TEXT NULL,
    role VARCHAR(32) NOT NULL CHECK (role = 'qa_engineer'),
    account_status VARCHAR(20) NOT NULL DEFAULT 'active' CHECK (account_status IN ('invited', 'active', 'disabled')),
    invited_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    invitation_token_hash CHAR(64) NULL,
    invitation_expires_at TIMESTAMPTZ NULL,
    refresh_token_hash CHAR(64) NULL,
    token_version INTEGER NOT NULL DEFAULT 1,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    last_login_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX uq_users_email_lower ON users (LOWER(email));
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS uq_users_email_lower;
DROP TABLE IF EXISTS users;
-- +goose StatementEnd

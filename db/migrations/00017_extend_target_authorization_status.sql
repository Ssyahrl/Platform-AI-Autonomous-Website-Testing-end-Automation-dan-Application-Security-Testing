-- +goose Up
-- Wave 2B (E7-T04-4-D02): Additively extend project_targets.authorization_status
-- to allow explicit 'verified' state without modifying historical migration 00006.
-- Existing 'declared_authorized' rows remain valid and intact.
ALTER TABLE project_targets
    DROP CONSTRAINT IF EXISTS project_targets_authorization_status_check;

ALTER TABLE project_targets
    ADD CONSTRAINT project_targets_authorization_status_check
        CHECK (authorization_status IN ('declared_authorized', 'verified', 'pending_verification', 'revoked'));

-- +goose Down
-- Safely revert constraint only if no rows currently hold 'verified' (or downgrade explicitly).
UPDATE project_targets
   SET authorization_status = 'declared_authorized'
 WHERE authorization_status = 'verified';

ALTER TABLE project_targets
    DROP CONSTRAINT IF EXISTS project_targets_authorization_status_check;

ALTER TABLE project_targets
    ADD CONSTRAINT project_targets_authorization_status_check
        CHECK (authorization_status IN ('declared_authorized', 'pending_verification', 'revoked'));

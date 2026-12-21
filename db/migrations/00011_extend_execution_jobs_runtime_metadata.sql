-- +goose Up
-- +goose StatementBegin

ALTER TABLE execution_jobs
    ADD COLUMN frozen_test_cases JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN worker_id VARCHAR(128) NULL,
    ADD COLUMN last_heartbeat_at TIMESTAMPTZ NULL,
    ADD COLUMN failure_classification VARCHAR(40) NULL,
    ADD CONSTRAINT chk_exec_jobs_frozen_test_cases_array CHECK (
        jsonb_typeof(frozen_test_cases) = 'array'
    ),
    ADD CONSTRAINT chk_exec_jobs_worker_id_nonempty CHECK (
        worker_id IS NULL OR BTRIM(worker_id) <> ''
    ),
    ADD CONSTRAINT chk_exec_jobs_failure_classification CHECK (
        failure_classification IS NULL
        OR failure_classification IN (
            'infra_startup_failure',
            'scope_violation',
            'timeout',
            'assertion_failure',
            'target_unreachable',
            'cancelled',
            'worker_crash'
        )
    );

CREATE INDEX idx_exec_jobs_active_heartbeat
    ON execution_jobs (last_heartbeat_at ASC NULLS FIRST, queued_at ASC)
    WHERE status IN ('Validating', 'Running', 'Collecting', 'Analyzing');

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP INDEX IF EXISTS idx_exec_jobs_active_heartbeat;

ALTER TABLE execution_jobs
    DROP CONSTRAINT IF EXISTS chk_exec_jobs_failure_classification,
    DROP CONSTRAINT IF EXISTS chk_exec_jobs_worker_id_nonempty,
    DROP CONSTRAINT IF EXISTS chk_exec_jobs_frozen_test_cases_array,
    DROP COLUMN IF EXISTS failure_classification,
    DROP COLUMN IF EXISTS last_heartbeat_at,
    DROP COLUMN IF EXISTS worker_id,
    DROP COLUMN IF EXISTS frozen_test_cases;

-- +goose StatementEnd

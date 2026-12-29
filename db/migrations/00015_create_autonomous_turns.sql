-- +goose Up
-- +goose StatementBegin

-- Additive composite uniqueness keys so autonomous_turns can enforce attempt_number
-- and same-project session integrity declaratively without modifying migrations 00001-00014.
ALTER TABLE execution_jobs
    ADD CONSTRAINT uq_exec_jobs_id_project_attempt UNIQUE (id, project_id, attempt_number);

ALTER TABLE ai_sessions
    ADD CONSTRAINT uq_ai_sessions_id_project UNIQUE (id, project_id);

-- Optional session token budget ceiling for autonomous/AI sessions (additive, preserves existing rows).
ALTER TABLE ai_sessions
    ADD COLUMN IF NOT EXISTS max_tokens_budget BIGINT NOT NULL DEFAULT 200000
        CHECK (max_tokens_budget >= 1000);

-- Execution-only durable turn ledger (ADR-017).
-- Planning, test-case generation, and failure analysis turns persist in ai_sessions + ai_messages (00008).
-- PostgreSQL is the sole authoritative record; turn_ledger.json on host disk is only a recoverable mirror.
CREATE TABLE autonomous_turns (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    execution_job_id UUID NOT NULL,
    attempt_number INTEGER NOT NULL CHECK (attempt_number BETWEEN 1 AND 2),
    seq BIGINT NOT NULL CHECK (seq >= 1),
    session_id UUID NULL,
    agent_name VARCHAR(40) NOT NULL DEFAULT 'orchestrator'
        CHECK (agent_name IN ('orchestrator', 'qa_agent', 'automation_agent')),

    state VARCHAR(24) NOT NULL
        CHECK (state IN ('OBSERVED', 'CMD_ISSUED', 'APPLIED', 'BLOCKED', 'ENVELOPE_STOP', 'FAILED')),
    termination_reason VARCHAR(64) NULL,
    replay_blocked BOOLEAN NOT NULL DEFAULT FALSE,

    -- Observation binding (IPC obs_<seq>.json)
    obs_seq BIGINT NULL CHECK (obs_seq IS NULL OR obs_seq >= 1),
    obs_sha256 CHAR(64) NULL CHECK (obs_sha256 IS NULL OR obs_sha256 ~ '^[0-9a-f]{64}$'),
    observed_url_redacted TEXT NOT NULL DEFAULT '',
    turn_state_hash CHAR(64) NULL CHECK (turn_state_hash IS NULL OR turn_state_hash ~ '^[0-9a-f]{64}$'),

    -- Command binding (IPC cmd_<seq>.json)
    cmd_seq BIGINT NULL CHECK (cmd_seq IS NULL OR cmd_seq >= 1),
    cmd_action VARCHAR(32) NULL CHECK (cmd_action IS NULL OR cmd_action IN (
        'goto', 'click', 'fill', 'select', 'press', 'expand_ui', 'assert', 'capture_state', 'authenticate', 'stop'
    )),
    cmd_target_redacted TEXT NOT NULL DEFAULT '',
    cmd_is_mutating BOOLEAN NOT NULL DEFAULT FALSE,

    -- Separated retry / replan / budget accounting (never overload attempt_number!)
    reasoning_step INTEGER NOT NULL DEFAULT 0 CHECK (reasoning_step >= 0),
    replan_count INTEGER NOT NULL DEFAULT 0 CHECK (replan_count >= 0),
    repeat_state_count INTEGER NOT NULL DEFAULT 0 CHECK (repeat_state_count >= 0),
    llm_attempts INTEGER NOT NULL DEFAULT 0 CHECK (llm_attempts BETWEEN 0 AND 3),
    tool_retry_count INTEGER NOT NULL DEFAULT 0 CHECK (tool_retry_count BETWEEN 0 AND 1),
    retry_of_seq BIGINT NULL CHECK (retry_of_seq IS NULL OR (retry_of_seq >= 1 AND retry_of_seq < seq)),

    thought_summary_redacted TEXT NOT NULL DEFAULT '',
    verification_status VARCHAR(24) NULL CHECK (verification_status IS NULL OR verification_status IN (
        'VERIFIED', 'RETRYABLE_MISMATCH', 'ENVELOPE_REJECTED', 'BARRIER_BLOCKED', 'FAILED'
    )),
    provider_used VARCHAR(40) NULL,
    model_used VARCHAR(100) NULL,
    tokens_in INTEGER NOT NULL DEFAULT 0 CHECK (tokens_in >= 0),
    tokens_out INTEGER NOT NULL DEFAULT 0 CHECK (tokens_out >= 0),

    observed_at TIMESTAMPTZ NULL,
    cmd_issued_at TIMESTAMPTZ NULL,
    completed_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    -- Enforces tenant isolation AND exact attempt_number parity with execution_jobs.
    CONSTRAINT fk_auto_turns_job_project_attempt
        FOREIGN KEY (execution_job_id, project_id, attempt_number)
        REFERENCES execution_jobs(id, project_id, attempt_number)
        ON DELETE CASCADE,
    -- Enforces same-project session reference (rejects cross-project and global project_id IS NULL sessions).
    CONSTRAINT fk_auto_turns_session_same_project
        FOREIGN KEY (session_id, project_id)
        REFERENCES ai_sessions(id, project_id)
        ON DELETE SET NULL (session_id),
    CONSTRAINT uq_auto_turns_exec_attempt_seq
        UNIQUE (execution_job_id, attempt_number, seq),
    CONSTRAINT chk_auto_turns_cmd_requires_obs
        CHECK (
            state <> 'CMD_ISSUED'
            OR (obs_seq IS NOT NULL AND cmd_seq IS NOT NULL AND cmd_seq = seq AND cmd_action IS NOT NULL AND cmd_issued_at IS NOT NULL)
        ),
    CONSTRAINT chk_auto_turns_replay_on_incomplete
        CHECK (termination_reason IS DISTINCT FROM 'INCOMPLETE_TURN' OR replay_blocked = TRUE),
    CONSTRAINT chk_auto_turns_envelope_stop_locked
        CHECK (state <> 'ENVELOPE_STOP' OR (termination_reason IS NOT NULL AND replay_blocked = TRUE)),
    CONSTRAINT chk_auto_turns_no_mutating_tool_retry
        CHECK (cmd_is_mutating = FALSE OR (tool_retry_count = 0 AND retry_of_seq IS NULL)),
    CONSTRAINT chk_auto_turns_retry_lineage
        CHECK (tool_retry_count = 0 OR retry_of_seq IS NOT NULL),
    CONSTRAINT chk_auto_turns_terminal_ts
        CHECK (state NOT IN ('APPLIED', 'BLOCKED', 'ENVELOPE_STOP', 'FAILED') OR completed_at IS NOT NULL)
);

CREATE INDEX idx_auto_turns_project_job_seq
    ON autonomous_turns (project_id, execution_job_id, attempt_number, seq ASC);

CREATE INDEX idx_auto_turns_recovery_cmd_issued
    ON autonomous_turns (state, cmd_issued_at)
    WHERE state = 'CMD_ISSUED';

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP INDEX IF EXISTS idx_auto_turns_recovery_cmd_issued;
DROP INDEX IF EXISTS idx_auto_turns_project_job_seq;
DROP TABLE IF EXISTS autonomous_turns;
ALTER TABLE ai_sessions DROP COLUMN IF EXISTS max_tokens_budget;
ALTER TABLE ai_sessions DROP CONSTRAINT IF EXISTS uq_ai_sessions_id_project;
ALTER TABLE execution_jobs DROP CONSTRAINT IF EXISTS uq_exec_jobs_id_project_attempt;

-- +goose StatementEnd

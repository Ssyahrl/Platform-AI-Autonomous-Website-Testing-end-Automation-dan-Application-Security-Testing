-- +goose Up
-- +goose StatementBegin

CREATE TABLE test_plans (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    target_id UUID NOT NULL,
    ai_session_id UUID NULL REFERENCES ai_sessions(id) ON DELETE SET NULL,
    title VARCHAR(200) NOT NULL CHECK (BTRIM(title) <> ''),
    module VARCHAR(20) NOT NULL
        CHECK (module IN ('exploration', 'automation', 'security', 'source_audit')),
    scan_mode VARCHAR(30) NOT NULL
        CHECK (scan_mode IN ('exploration', 'functional', 'auto_registration', 'passive', 'active', 'static_ai')),
    tools JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(tools) = 'array'),
    parameters JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(parameters) = 'object'),
    plan_hash CHAR(64) NOT NULL
        CHECK (plan_hash ~ '^[0-9a-f]{64}$'),
    version INTEGER NOT NULL DEFAULT 1
        CHECK (version >= 1),
    status VARCHAR(20) NOT NULL DEFAULT 'draft'
        CHECK (status IN ('draft', 'ready', 'archived')),
    created_by UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_test_plans_target_same_project
        FOREIGN KEY (target_id, project_id) REFERENCES project_targets(id, project_id) ON DELETE CASCADE,
    CONSTRAINT uq_test_plans_id_project UNIQUE (id, project_id),
    CONSTRAINT uq_test_plans_id_project_module UNIQUE (id, project_id, module),
    CONSTRAINT chk_test_plans_module_scan_mode CHECK (
        (module = 'exploration' AND scan_mode = 'exploration')
        OR (module = 'automation' AND scan_mode IN ('functional', 'auto_registration'))
        OR (module = 'security' AND scan_mode IN ('passive', 'active'))
        OR (module = 'source_audit' AND scan_mode = 'static_ai')
    )
);

CREATE INDEX idx_test_plans_project_module ON test_plans (project_id, module, created_at DESC);
CREATE INDEX idx_test_plans_target ON test_plans (target_id);
CREATE INDEX idx_test_plans_plan_hash ON test_plans (plan_hash);

CREATE TABLE approvals (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    test_plan_id UUID NOT NULL,
    plan_version INTEGER NOT NULL CHECK (plan_version >= 1),
    plan_hash CHAR(64) NOT NULL CHECK (plan_hash ~ '^[0-9a-f]{64}$'),
    plan_snapshot JSONB NOT NULL CHECK (jsonb_typeof(plan_snapshot) = 'object'),
    status VARCHAR(24) NOT NULL DEFAULT 'Pending Approval'
        CHECK (status IN ('Draft', 'Pending Approval', 'Approved', 'Rejected', 'Invalidated', 'Expired')),
    requested_by UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    decided_by UUID NULL REFERENCES users(id) ON DELETE RESTRICT,
    decision_note TEXT NOT NULL DEFAULT '',
    max_executions INTEGER NOT NULL DEFAULT 1 CHECK (max_executions = 1),
    executions_used INTEGER NOT NULL DEFAULT 0 CHECK (executions_used BETWEEN 0 AND 1),
    requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    decided_at TIMESTAMPTZ NULL,
    expires_at TIMESTAMPTZ NULL,
    invalidated_at TIMESTAMPTZ NULL,
    CONSTRAINT fk_approvals_plan_same_project
        FOREIGN KEY (test_plan_id, project_id) REFERENCES test_plans(id, project_id) ON DELETE CASCADE,
    CONSTRAINT uq_approvals_id_project_plan UNIQUE (id, project_id, test_plan_id),
    CONSTRAINT chk_approvals_decided_pair CHECK (
        (decided_by IS NULL AND decided_at IS NULL)
        OR (decided_by IS NOT NULL AND decided_at IS NOT NULL)
    ),
    CONSTRAINT chk_approvals_executions_status CHECK (
        executions_used = 0 OR status IN ('Approved', 'Expired', 'Invalidated')
    ),
    CONSTRAINT chk_approvals_pending_fields CHECK (
        status NOT IN ('Draft', 'Pending Approval')
        OR (executions_used = 0 AND decided_at IS NULL AND expires_at IS NULL AND invalidated_at IS NULL)
    ),
    CONSTRAINT chk_approvals_approved_fields CHECK (
        status <> 'Approved'
        OR (
            decided_by IS NOT NULL
            AND decided_at IS NOT NULL
            AND expires_at IS NOT NULL
            AND expires_at > decided_at
            AND invalidated_at IS NULL
        )
    ),
    CONSTRAINT chk_approvals_rejected_fields CHECK (
        status <> 'Rejected'
        OR (decided_by IS NOT NULL AND decided_at IS NOT NULL AND executions_used = 0)
    ),
    CONSTRAINT chk_approvals_expired_fields CHECK (
        status <> 'Expired' OR expires_at IS NOT NULL
    ),
    CONSTRAINT chk_approvals_invalidated_fields CHECK (
        status <> 'Invalidated' OR invalidated_at IS NOT NULL
    )
);

CREATE INDEX idx_approvals_plan_status ON approvals (test_plan_id, status, requested_at DESC);
CREATE INDEX idx_approvals_project_status ON approvals (project_id, status, requested_at DESC);
CREATE INDEX idx_approvals_expires ON approvals (status, expires_at) WHERE status = 'Approved';

CREATE TABLE execution_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    parent_execution_id UUID NULL REFERENCES execution_jobs(id) ON DELETE SET NULL,
    attempt_number INTEGER NOT NULL DEFAULT 1 CHECK (attempt_number BETWEEN 1 AND 2),
    idempotency_key UUID NULL,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    test_plan_id UUID NOT NULL,
    approval_id UUID NOT NULL,
    verified_plan_hash CHAR(64) NOT NULL CHECK (verified_plan_hash ~ '^[0-9a-f]{64}$'),
    target_contacted BOOLEAN NOT NULL DEFAULT FALSE,
    module VARCHAR(20) NOT NULL
        CHECK (module IN ('exploration', 'automation', 'security', 'source_audit')),
    worker_type VARCHAR(30) NOT NULL
        CHECK (worker_type IN ('playwright', 'zap', 'nuclei', 'source_audit')),
    status VARCHAR(20) NOT NULL DEFAULT 'Queued'
        CHECK (status IN ('Queued', 'Validating', 'Running', 'Collecting', 'Analyzing', 'Completed', 'Failed', 'TimedOut', 'Cancelled')),
    container_id VARCHAR(128) NULL,
    timeout_seconds INTEGER NOT NULL DEFAULT 600 CHECK (timeout_seconds BETWEEN 30 AND 3600),
    resource_limits JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(resource_limits) = 'object'),
    error_message TEXT NULL,
    triggered_by UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    queued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at TIMESTAMPTZ NULL,
    finished_at TIMESTAMPTZ NULL,
    -- Deferred NO ACTION prevents direct deletion of referenced plans/approvals while
    -- allowing project-level ON DELETE CASCADE to clean up all child rows in one TX.
    CONSTRAINT fk_exec_jobs_plan_same_project_module
        FOREIGN KEY (test_plan_id, project_id, module)
        REFERENCES test_plans(id, project_id, module)
        ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT fk_exec_jobs_approval_same_project_plan
        FOREIGN KEY (approval_id, project_id, test_plan_id)
        REFERENCES approvals(id, project_id, test_plan_id)
        ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT uq_exec_jobs_id_project UNIQUE (id, project_id),
    CONSTRAINT chk_exec_jobs_attempt_parent CHECK (
        (attempt_number = 1 AND parent_execution_id IS NULL)
        OR (attempt_number = 2 AND parent_execution_id IS NOT NULL AND parent_execution_id <> id)
    ),
    CONSTRAINT chk_exec_jobs_module_worker CHECK (
        (module IN ('exploration', 'automation') AND worker_type = 'playwright')
        OR (module = 'security' AND worker_type IN ('zap', 'nuclei'))
        OR (module = 'source_audit' AND worker_type = 'source_audit')
    ),
    CONSTRAINT chk_exec_jobs_timestamps CHECK (
        finished_at IS NULL OR started_at IS NULL OR finished_at >= started_at
    )
);

CREATE UNIQUE INDEX uq_exec_jobs_single_primary_per_approval
    ON execution_jobs (approval_id) WHERE attempt_number = 1;
CREATE UNIQUE INDEX uq_exec_jobs_parent_retry
    ON execution_jobs (parent_execution_id) WHERE parent_execution_id IS NOT NULL;
CREATE UNIQUE INDEX uq_exec_jobs_approval_idempotency
    ON execution_jobs (approval_id, idempotency_key) WHERE idempotency_key IS NOT NULL;

CREATE INDEX idx_exec_jobs_queued ON execution_jobs (queued_at ASC) WHERE status = 'Queued';
CREATE INDEX idx_exec_jobs_project_queued ON execution_jobs (project_id, queued_at DESC);
CREATE INDEX idx_exec_jobs_approval_attempt ON execution_jobs (approval_id, attempt_number);
CREATE INDEX idx_exec_jobs_active_worker ON execution_jobs (worker_type, status)
    WHERE status IN ('Validating', 'Running', 'Collecting', 'Analyzing');

-- Defense in depth: execution_jobs can NEVER bypass an Approved, unexpired, hash-matching approval
-- or retry an execution after target contact occurred.
CREATE FUNCTION enforce_execution_job_approval_gate() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
DECLARE
    v_status VARCHAR(24);
    v_hash CHAR(64);
    v_expires TIMESTAMPTZ;
    v_parent_approval UUID;
    v_parent_attempt INTEGER;
    v_parent_status VARCHAR(20);
    v_parent_contacted BOOLEAN;
BEGIN
    SELECT status, plan_hash, expires_at
    INTO v_status, v_hash, v_expires
    FROM approvals
    WHERE id = NEW.approval_id
    FOR SHARE;

    IF NOT FOUND OR v_status <> 'Approved' THEN
        RAISE EXCEPTION 'execution_jobs requires an Approved approval (current status: %)', COALESCE(v_status, 'missing')
            USING ERRCODE = '42501';
    END IF;

    IF v_expires IS NULL OR v_expires <= NOW() THEN
        RAISE EXCEPTION 'approval % is expired or missing expires_at', NEW.approval_id
            USING ERRCODE = '42501';
    END IF;

    IF NEW.verified_plan_hash <> v_hash THEN
        RAISE EXCEPTION 'verified_plan_hash does not match approved plan_hash'
            USING ERRCODE = '42501';
    END IF;

    IF NEW.attempt_number = 2 THEN
        SELECT approval_id, attempt_number, status, target_contacted
        INTO v_parent_approval, v_parent_attempt, v_parent_status, v_parent_contacted
        FROM execution_jobs
        WHERE id = NEW.parent_execution_id;

        IF NOT FOUND THEN
            RAISE EXCEPTION 'retry requires a valid parent_execution_id'
                USING ERRCODE = '23503';
        END IF;
        IF v_parent_approval <> NEW.approval_id OR v_parent_attempt <> 1 THEN
            RAISE EXCEPTION 'retry must reference attempt 1 under the same approval'
                USING ERRCODE = '42501';
        END IF;
        IF v_parent_status <> 'Failed' THEN
            RAISE EXCEPTION 'zero-contact retry requires parent status Failed (current status: %)', v_parent_status
                USING ERRCODE = '42501';
        END IF;
        IF v_parent_contacted THEN
            RAISE EXCEPTION 'retry blocked: target was already contacted by parent execution %', NEW.parent_execution_id
                USING ERRCODE = '42501';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_exec_jobs_approval_gate
    BEFORE INSERT ON execution_jobs
    FOR EACH ROW EXECUTE FUNCTION enforce_execution_job_approval_gate();

CREATE FUNCTION enforce_execution_job_target_contacted_monotonic() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.target_contacted AND NOT NEW.target_contacted THEN
        RAISE EXCEPTION 'target_contacted cannot transition back from true to false'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_exec_jobs_target_contacted_monotonic
    BEFORE UPDATE OF target_contacted ON execution_jobs
    FOR EACH ROW EXECUTE FUNCTION enforce_execution_job_target_contacted_monotonic();

-- Wire deferred FK from 00006 target_accounts.created_by_execution_id -> execution_jobs(id).
ALTER TABLE target_accounts
    ADD CONSTRAINT fk_target_accounts_execution_job
        FOREIGN KEY (created_by_execution_id) REFERENCES execution_jobs(id) ON DELETE SET NULL;

CREATE TABLE browser_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    execution_job_id UUID NOT NULL UNIQUE REFERENCES execution_jobs(id) ON DELETE CASCADE,
    browser_name VARCHAR(40) NOT NULL DEFAULT 'chromium' CHECK (BTRIM(browser_name) <> ''),
    browser_version VARCHAR(80) NOT NULL DEFAULT '',
    viewport VARCHAR(32) NOT NULL DEFAULT '1280x720' CHECK (viewport ~ '^[0-9]+x[0-9]+$'),
    stream_status VARCHAR(20) NOT NULL DEFAULT 'inactive'
        CHECK (stream_status IN ('inactive', 'streaming', 'closed')),
    frames_emitted BIGINT NOT NULL DEFAULT 0 CHECK (frames_emitted >= 0),
    last_frame_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    closed_at TIMESTAMPTZ NULL,
    CONSTRAINT chk_browser_sessions_closed CHECK (
        stream_status <> 'closed' OR closed_at IS NOT NULL
    )
);

CREATE TABLE execution_results (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    execution_job_id UUID NOT NULL UNIQUE,
    outcome VARCHAR(20) NOT NULL CHECK (outcome IN ('Passed', 'Failed', 'Skipped', 'Error')),
    summary_metrics JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(summary_metrics) = 'object'),
    raw_output_ref TEXT NULL,
    ai_analysis_session_id UUID NULL REFERENCES ai_sessions(id) ON DELETE SET NULL,
    ai_summary TEXT NOT NULL DEFAULT '',
    duration_ms BIGINT NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_exec_results_job_same_project
        FOREIGN KEY (execution_job_id, project_id) REFERENCES execution_jobs(id, project_id) ON DELETE CASCADE,
    CONSTRAINT uq_execution_results_id_project UNIQUE (id, project_id)
);

CREATE INDEX idx_exec_results_project_created ON execution_results (project_id, created_at DESC);

CREATE TABLE evidence (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    execution_result_id UUID NOT NULL,
    evidence_type VARCHAR(30) NOT NULL CHECK (evidence_type IN (
        'screenshot', 'video', 'console_log', 'network_har', 'execution_log',
        'playwright_trace', 'dom_snapshot', 'exploration_log',
        'zap_report', 'nuclei_jsonl', 'static_scan_json', 'audit_ledger'
    )),
    file_name VARCHAR(255) NOT NULL CHECK (
        BTRIM(file_name) <> ''
        AND file_name NOT LIKE '%/%'
        AND file_name NOT LIKE '%\%'
        AND file_name <> '..'
        AND file_name <> '.'
    ),
    storage_path TEXT NOT NULL CHECK (
        BTRIM(storage_path) <> ''
        AND storage_path NOT LIKE '/%'
        AND position('..' IN storage_path) = 0
    ),
    mime_type VARCHAR(120) NOT NULL CHECK (BTRIM(mime_type) <> ''),
    size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
    sha256_digest CHAR(64) NOT NULL CHECK (sha256_digest ~ '^[0-9a-f]{64}$'),
    related_finding_type VARCHAR(30) NULL
        CHECK (related_finding_type IS NULL OR related_finding_type IN ('defect', 'security_finding', 'source_audit_finding')),
    related_finding_id UUID NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_evidence_exec_result_same_project
        FOREIGN KEY (execution_result_id, project_id) REFERENCES execution_results(id, project_id) ON DELETE CASCADE,
    CONSTRAINT uq_evidence_id_project UNIQUE (id, project_id),
    CONSTRAINT chk_evidence_related_finding_pair CHECK (
        (related_finding_type IS NULL AND related_finding_id IS NULL)
        OR (related_finding_type IS NOT NULL AND related_finding_id IS NOT NULL)
    )
);

CREATE INDEX idx_evidence_result ON evidence (execution_result_id);
CREATE INDEX idx_evidence_project_created ON evidence (project_id, created_at DESC);
CREATE INDEX idx_evidence_finding ON evidence (related_finding_type, related_finding_id)
    WHERE related_finding_id IS NOT NULL;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS idx_evidence_finding;
DROP INDEX IF EXISTS idx_evidence_project_created;
DROP INDEX IF EXISTS idx_evidence_result;
DROP TABLE IF EXISTS evidence;

DROP INDEX IF EXISTS idx_exec_results_project_created;
DROP TABLE IF EXISTS execution_results;

DROP TABLE IF EXISTS browser_sessions;

ALTER TABLE target_accounts DROP CONSTRAINT IF EXISTS fk_target_accounts_execution_job;

DROP TRIGGER IF EXISTS trg_exec_jobs_target_contacted_monotonic ON execution_jobs;
DROP FUNCTION IF EXISTS enforce_execution_job_target_contacted_monotonic();
DROP TRIGGER IF EXISTS trg_exec_jobs_approval_gate ON execution_jobs;
DROP FUNCTION IF EXISTS enforce_execution_job_approval_gate();

DROP INDEX IF EXISTS idx_exec_jobs_active_worker;
DROP INDEX IF EXISTS idx_exec_jobs_approval_attempt;
DROP INDEX IF EXISTS idx_exec_jobs_project_queued;
DROP INDEX IF EXISTS idx_exec_jobs_queued;
DROP INDEX IF EXISTS uq_exec_jobs_approval_idempotency;
DROP INDEX IF EXISTS uq_exec_jobs_parent_retry;
DROP INDEX IF EXISTS uq_exec_jobs_single_primary_per_approval;
DROP TABLE IF EXISTS execution_jobs;

DROP INDEX IF EXISTS idx_approvals_expires;
DROP INDEX IF EXISTS idx_approvals_project_status;
DROP INDEX IF EXISTS idx_approvals_plan_status;
DROP TABLE IF EXISTS approvals;

DROP INDEX IF EXISTS idx_test_plans_plan_hash;
DROP INDEX IF EXISTS idx_test_plans_target;
DROP INDEX IF EXISTS idx_test_plans_project_module;
DROP TABLE IF EXISTS test_plans;
-- +goose StatementEnd

-- +goose Up
-- +goose StatementBegin

CREATE TABLE explorations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    target_id UUID NOT NULL,
    execution_job_id UUID NOT NULL UNIQUE,
    status VARCHAR(20) NOT NULL DEFAULT 'QUEUED'
        CHECK (status IN ('QUEUED', 'RUNNING', 'COMPLETED', 'BLOCKED', 'FAILED')),
    pages_visited INTEGER NOT NULL DEFAULT 0 CHECK (pages_visited >= 0),
    forms_detected INTEGER NOT NULL DEFAULT 0 CHECK (forms_detected >= 0),
    summary TEXT NOT NULL DEFAULT '',
    blocked_reason TEXT NULL,
    created_by UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    started_at TIMESTAMPTZ NULL,
    finished_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_explorations_target_same_project
        FOREIGN KEY (target_id, project_id) REFERENCES project_targets(id, project_id) ON DELETE CASCADE,
    CONSTRAINT fk_explorations_job_same_project
        FOREIGN KEY (execution_job_id, project_id) REFERENCES execution_jobs(id, project_id) ON DELETE CASCADE,
    CONSTRAINT uq_explorations_id_project UNIQUE (id, project_id),
    CONSTRAINT chk_explorations_blocked_reason CHECK (
        status <> 'BLOCKED' OR (blocked_reason IS NOT NULL AND BTRIM(blocked_reason) <> '')
    ),
    CONSTRAINT chk_explorations_timestamps CHECK (
        finished_at IS NULL OR started_at IS NULL OR finished_at >= started_at
    )
);

CREATE INDEX idx_explorations_project_target ON explorations (project_id, target_id, created_at DESC);

CREATE TABLE exploration_observations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    exploration_id UUID NOT NULL,
    observation_type VARCHAR(30) NOT NULL
        CHECK (observation_type IN ('route', 'nav', 'form', 'auth_flow', 'register_flow', 'validation', 'interactive_element', 'barrier')),
    observed_url TEXT NOT NULL CHECK (BTRIM(observed_url) <> ''),
    page_title VARCHAR(250) NOT NULL DEFAULT '',
    dom_selector_candidates JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(dom_selector_candidates) = 'array'),
    form_fields JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(form_fields) = 'array'),
    observation_notes TEXT NOT NULL DEFAULT '',
    screenshot_evidence_id UUID NULL,
    dom_snapshot_evidence_id UUID NULL,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_observations_exploration_same_project
        FOREIGN KEY (exploration_id, project_id) REFERENCES explorations(id, project_id) ON DELETE CASCADE,
    CONSTRAINT fk_observations_screenshot_evidence_same_project
        FOREIGN KEY (screenshot_evidence_id, project_id) REFERENCES evidence(id, project_id)
        ON DELETE SET NULL (screenshot_evidence_id),
    CONSTRAINT fk_observations_dom_evidence_same_project
        FOREIGN KEY (dom_snapshot_evidence_id, project_id) REFERENCES evidence(id, project_id)
        ON DELETE SET NULL (dom_snapshot_evidence_id),
    CONSTRAINT uq_exploration_observations_id_project UNIQUE (id, project_id)
);

CREATE INDEX idx_observations_exploration_type ON exploration_observations (exploration_id, observation_type);
CREATE INDEX idx_observations_project ON exploration_observations (project_id, observed_at DESC);

CREATE TABLE features (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    exploration_id UUID NULL,
    source_observation_id UUID NULL,
    name VARCHAR(150) NOT NULL CHECK (BTRIM(name) <> ''),
    description TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_features_exploration_same_project
        FOREIGN KEY (exploration_id, project_id) REFERENCES explorations(id, project_id)
        ON DELETE SET NULL (exploration_id),
    CONSTRAINT fk_features_observation_same_project
        FOREIGN KEY (source_observation_id, project_id) REFERENCES exploration_observations(id, project_id)
        ON DELETE SET NULL (source_observation_id),
    CONSTRAINT uq_features_project_name UNIQUE (project_id, name),
    CONSTRAINT uq_features_id_project UNIQUE (id, project_id)
);

CREATE TABLE test_cases (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    target_id UUID NOT NULL,
    feature_id UUID NULL,
    test_plan_id UUID NULL,
    observation_id UUID NULL,
    test_case_code VARCHAR(40) NOT NULL CHECK (BTRIM(test_case_code) <> ''),
    classification VARCHAR(20) NOT NULL
        CHECK (classification IN ('Positive', 'Negative', 'Boundary')),
    title VARCHAR(250) NOT NULL CHECK (BTRIM(title) <> ''),
    objective TEXT NOT NULL DEFAULT '',
    source_type VARCHAR(24) NOT NULL
        CHECK (source_type IN ('observed', 'ai_recommended', 'manual')),
    review_status VARCHAR(20) NOT NULL DEFAULT 'ai_suggested'
        CHECK (review_status IN ('ai_suggested', 'approved', 'rejected')),
    priority VARCHAR(20) NOT NULL DEFAULT 'Medium'
        CHECK (priority IN ('Critical', 'High', 'Medium', 'Low')),
    preconditions TEXT NOT NULL DEFAULT '',
    test_data JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(test_data) = 'object'),
    steps JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(steps) = 'array'),
    expected_result TEXT NOT NULL CHECK (BTRIM(expected_result) <> ''),
    assertions JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(assertions) = 'array'),
    dependencies JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(dependencies) = 'array'),
    assignee_1 VARCHAR(120) NOT NULL DEFAULT '',
    assignee_2 VARCHAR(120) NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    order_index INTEGER NOT NULL DEFAULT 0 CHECK (order_index >= 0),
    latest_execution_status VARCHAR(20) NOT NULL DEFAULT 'NOT EXECUTED'
        CHECK (latest_execution_status IN ('NOT EXECUTED', 'QUEUED', 'RUNNING', 'PASS', 'FAIL', 'BLOCKED', 'SKIPPED', 'ERROR')),
    latest_execution_case_id UUID NULL,
    created_by UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_test_cases_target_same_project
        FOREIGN KEY (target_id, project_id) REFERENCES project_targets(id, project_id) ON DELETE CASCADE,
    CONSTRAINT fk_test_cases_feature_same_project
        FOREIGN KEY (feature_id, project_id) REFERENCES features(id, project_id)
        ON DELETE SET NULL (feature_id),
    CONSTRAINT fk_test_cases_plan_same_project
        FOREIGN KEY (test_plan_id, project_id) REFERENCES test_plans(id, project_id)
        ON DELETE SET NULL (test_plan_id),
    -- Deferred NO ACTION preserves observed provenance against accidental observation deletion
    -- while allowing full project ON DELETE CASCADE to clean up all child rows in one TX.
    CONSTRAINT fk_test_cases_observation_same_project
        FOREIGN KEY (observation_id, project_id) REFERENCES exploration_observations(id, project_id)
        ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT uq_test_cases_project_code UNIQUE (project_id, test_case_code),
    CONSTRAINT uq_test_cases_id_project UNIQUE (id, project_id),
    CONSTRAINT chk_test_cases_observed_provenance CHECK (
        source_type <> 'observed' OR observation_id IS NOT NULL
    )
);

CREATE INDEX idx_test_cases_project_cls_status
    ON test_cases (project_id, classification, latest_execution_status);
CREATE INDEX idx_test_cases_plan_order
    ON test_cases (test_plan_id, order_index) WHERE test_plan_id IS NOT NULL;
CREATE INDEX idx_test_cases_target_review
    ON test_cases (target_id, review_status) WHERE is_enabled = TRUE;

CREATE TABLE test_case_executions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    execution_job_id UUID NOT NULL,
    test_case_id UUID NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'QUEUED'
        CHECK (status IN ('QUEUED', 'RUNNING', 'PASS', 'FAIL', 'BLOCKED', 'SKIPPED', 'ERROR')),
    actual_result TEXT NOT NULL DEFAULT '',
    expected_result TEXT NOT NULL CHECK (BTRIM(expected_result) <> ''),
    assertion_summary JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(assertion_summary) = 'object'),
    browser_version VARCHAR(120) NOT NULL DEFAULT '',
    os_environment VARCHAR(120) NOT NULL DEFAULT '',
    duration_ms BIGINT NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
    triggered_by UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    started_at TIMESTAMPTZ NULL,
    finished_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_tc_exec_job_same_project
        FOREIGN KEY (execution_job_id, project_id) REFERENCES execution_jobs(id, project_id) ON DELETE CASCADE,
    CONSTRAINT fk_tc_exec_case_same_project
        FOREIGN KEY (test_case_id, project_id) REFERENCES test_cases(id, project_id) ON DELETE CASCADE,
    CONSTRAINT uq_tc_exec_job_case UNIQUE (execution_job_id, test_case_id),
    CONSTRAINT uq_tc_exec_id_project UNIQUE (id, project_id),
    CONSTRAINT chk_tc_exec_timestamps CHECK (
        finished_at IS NULL OR started_at IS NULL OR finished_at >= started_at
    )
);

CREATE INDEX idx_tc_exec_case_time ON test_case_executions (test_case_id, created_at DESC);
CREATE INDEX idx_tc_exec_job ON test_case_executions (execution_job_id);
CREATE INDEX idx_tc_exec_project_status ON test_case_executions (project_id, status, created_at DESC);

-- Wire test_cases.latest_execution_case_id cleanly now that test_case_executions exists.
ALTER TABLE test_cases
    ADD CONSTRAINT fk_test_cases_latest_execution
        FOREIGN KEY (latest_execution_case_id, project_id)
        REFERENCES test_case_executions(id, project_id)
        ON DELETE SET NULL (latest_execution_case_id);

-- Enforce that only approved and enabled test_cases may receive a test_case_execution row.
CREATE FUNCTION enforce_test_case_execution_approved() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
DECLARE
    v_review_status VARCHAR(20);
    v_enabled BOOLEAN;
BEGIN
    SELECT review_status, is_enabled
    INTO v_review_status, v_enabled
    FROM test_cases
    WHERE id = NEW.test_case_id AND project_id = NEW.project_id;

    IF NOT FOUND OR v_review_status <> 'approved' OR NOT v_enabled THEN
        RAISE EXCEPTION 'test_case % must be approved and enabled before execution (review_status=%, enabled=%)',
            NEW.test_case_id, COALESCE(v_review_status, 'missing'), COALESCE(v_enabled, FALSE)
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_tc_exec_require_approved
    BEFORE INSERT ON test_case_executions
    FOR EACH ROW EXECUTE FUNCTION enforce_test_case_execution_approved();

CREATE TABLE execution_step_results (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    test_case_execution_id UUID NOT NULL,
    step_index INTEGER NOT NULL CHECK (step_index >= 1),
    action VARCHAR(40) NOT NULL CHECK (BTRIM(action) <> ''),
    target_locator TEXT NOT NULL DEFAULT '',
    status VARCHAR(20) NOT NULL
        CHECK (status IN ('PASS', 'FAIL', 'BLOCKED', 'SKIPPED', 'ERROR')),
    actual_output TEXT NOT NULL DEFAULT '',
    error_message TEXT NULL,
    screenshot_evidence_id UUID NULL,
    duration_ms BIGINT NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
    executed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_exec_step_results_tc_exec_same_project
        FOREIGN KEY (test_case_execution_id, project_id)
        REFERENCES test_case_executions(id, project_id) ON DELETE CASCADE,
    CONSTRAINT fk_exec_step_results_evidence_same_project
        FOREIGN KEY (screenshot_evidence_id, project_id)
        REFERENCES evidence(id, project_id) ON DELETE SET NULL (screenshot_evidence_id),
    CONSTRAINT uq_execution_step_results_exec_step UNIQUE (test_case_execution_id, step_index)
);

CREATE INDEX idx_exec_step_results_evidence
    ON execution_step_results (screenshot_evidence_id) WHERE screenshot_evidence_id IS NOT NULL;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS idx_exec_step_results_evidence;
DROP TABLE IF EXISTS execution_step_results;

DROP TRIGGER IF EXISTS trg_tc_exec_require_approved ON test_case_executions;
DROP FUNCTION IF EXISTS enforce_test_case_execution_approved();

ALTER TABLE test_cases DROP CONSTRAINT IF EXISTS fk_test_cases_latest_execution;

DROP INDEX IF EXISTS idx_tc_exec_project_status;
DROP INDEX IF EXISTS idx_tc_exec_job;
DROP INDEX IF EXISTS idx_tc_exec_case_time;
DROP TABLE IF EXISTS test_case_executions;

DROP INDEX IF EXISTS idx_test_cases_target_review;
DROP INDEX IF EXISTS idx_test_cases_plan_order;
DROP INDEX IF EXISTS idx_test_cases_project_cls_status;
DROP TABLE IF EXISTS test_cases;

DROP TABLE IF EXISTS features;

DROP INDEX IF EXISTS idx_observations_project;
DROP INDEX IF EXISTS idx_observations_exploration_type;
DROP TABLE IF EXISTS exploration_observations;

DROP INDEX IF EXISTS idx_explorations_project_target;
DROP TABLE IF EXISTS explorations;
-- +goose StatementEnd

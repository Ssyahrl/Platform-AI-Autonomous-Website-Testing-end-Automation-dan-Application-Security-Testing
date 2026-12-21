-- +goose Up
-- +goose StatementBegin

CREATE TABLE defects (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    execution_result_id UUID NULL,
    test_case_id UUID NULL,
    test_case_execution_id UUID NULL,
    source_type VARCHAR(20) NOT NULL DEFAULT 'manual'
        CHECK (source_type IN ('automated', 'manual')),
    title VARCHAR(250) NOT NULL CHECK (BTRIM(title) <> ''),
    description TEXT NOT NULL DEFAULT '',
    defect_type VARCHAR(30) NOT NULL
        CHECK (defect_type IN ('ui', 'navigation', 'form', 'validation', 'api', 'assertion', 'runtime_error')),
    priority VARCHAR(20) NOT NULL DEFAULT 'High'
        CHECK (priority IN ('Blocker', 'High', 'Medium', 'Low')),
    expected_behavior TEXT NOT NULL DEFAULT '',
    actual_behavior TEXT NOT NULL DEFAULT '',
    step_index INTEGER NULL CHECK (step_index IS NULL OR step_index >= 1),
    status VARCHAR(24) NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'triaged', 'resolved', 'false_positive')),
    triage_note TEXT NOT NULL DEFAULT '',
    ai_recommendation TEXT NOT NULL DEFAULT '',
    created_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    updated_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    triaged_at TIMESTAMPTZ NULL,
    resolved_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_defects_exec_result_same_project
        FOREIGN KEY (execution_result_id, project_id) REFERENCES execution_results(id, project_id) ON DELETE CASCADE,
    CONSTRAINT fk_defects_test_case_same_project
        FOREIGN KEY (test_case_id, project_id) REFERENCES test_cases(id, project_id) ON DELETE SET NULL (test_case_id),
    CONSTRAINT fk_defects_tc_exec_same_project
        FOREIGN KEY (test_case_execution_id, project_id) REFERENCES test_case_executions(id, project_id) ON DELETE CASCADE,
    CONSTRAINT uq_defects_id_project UNIQUE (id, project_id),
    CONSTRAINT chk_defects_automated_refs CHECK (
        source_type <> 'automated'
        OR (execution_result_id IS NOT NULL AND test_case_id IS NOT NULL AND test_case_execution_id IS NOT NULL)
    ),
    CONSTRAINT chk_defects_resolved_timestamp CHECK (
        status <> 'resolved' OR resolved_at IS NOT NULL
    )
);

CREATE UNIQUE INDEX uq_defects_auto_tc_execution
    ON defects (test_case_execution_id)
    WHERE source_type = 'automated' AND test_case_execution_id IS NOT NULL;
CREATE INDEX idx_defects_project_filters
    ON defects (project_id, status, priority, defect_type, created_at DESC);
CREATE INDEX idx_defects_exec_result
    ON defects (execution_result_id) WHERE execution_result_id IS NOT NULL;
CREATE INDEX idx_defects_test_case
    ON defects (test_case_id) WHERE test_case_id IS NOT NULL;
CREATE INDEX idx_defects_tc_execution
    ON defects (test_case_execution_id) WHERE test_case_execution_id IS NOT NULL;

CREATE TABLE security_findings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    execution_result_id UUID NOT NULL,
    tool_source VARCHAR(20) NOT NULL CHECK (tool_source IN ('zap', 'nuclei')),
    rule_or_template_id VARCHAR(200) NOT NULL CHECK (BTRIM(rule_or_template_id) <> ''),
    title VARCHAR(250) NOT NULL CHECK (BTRIM(title) <> ''),
    description TEXT NOT NULL DEFAULT '',
    severity VARCHAR(20) NOT NULL
        CHECK (severity IN ('Critical', 'High', 'Medium', 'Low', 'Informational')),
    confidence VARCHAR(20) NOT NULL
        CHECK (confidence IN ('Confirmed', 'High', 'Medium', 'Low', 'FalsePositive')),
    cwe_id VARCHAR(40) NULL,
    owasp_category VARCHAR(120) NULL,
    affected_url TEXT NOT NULL CHECK (BTRIM(affected_url) <> ''),
    http_method VARCHAR(16) NULL,
    affected_parameter VARCHAR(255) NULL,
    evidence_snippet TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    status VARCHAR(24) NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'confirmed', 'mitigated', 'accepted_risk', 'false_positive')),
    triage_note TEXT NOT NULL DEFAULT '',
    fingerprint CHAR(64) NULL CHECK (fingerprint IS NULL OR fingerprint ~ '^[0-9a-f]{64}$'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_sec_findings_exec_result_same_project
        FOREIGN KEY (execution_result_id, project_id) REFERENCES execution_results(id, project_id) ON DELETE CASCADE,
    CONSTRAINT uq_sec_findings_id_project UNIQUE (id, project_id)
);

CREATE UNIQUE INDEX uq_sec_findings_result_fingerprint
    ON security_findings (execution_result_id, fingerprint)
    WHERE fingerprint IS NOT NULL;
CREATE INDEX idx_sec_findings_project_filters
    ON security_findings (project_id, status, severity, tool_source, created_at DESC);
CREATE INDEX idx_sec_findings_exec_result
    ON security_findings (execution_result_id);

CREATE TABLE source_audit_findings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    execution_result_id UUID NOT NULL,
    target_id UUID NULL,
    commit_sha CHAR(40) NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
    analyzer_source VARCHAR(60) NOT NULL CHECK (BTRIM(analyzer_source) <> ''),
    finding_category VARCHAR(30) NOT NULL
        CHECK (finding_category IN ('risky_pattern', 'security_config', 'hardcoded_secret', 'dependency_risk', 'boundary_violation')),
    verdict VARCHAR(24) NOT NULL
        CHECK (verdict IN ('confirmed', 'needs_validation', 'rejected')),
    severity VARCHAR(20) NULL
        CHECK (severity IS NULL OR severity IN ('Critical', 'High', 'Medium', 'Low', 'Informational')),
    title VARCHAR(250) NOT NULL CHECK (BTRIM(title) <> ''),
    rationale TEXT NOT NULL DEFAULT '',
    file_path TEXT NOT NULL CHECK (
        BTRIM(file_path) <> ''
        AND file_path NOT LIKE '/%'
        AND position('..' IN file_path) = 0
    ),
    line_start INTEGER NULL CHECK (line_start IS NULL OR line_start >= 1),
    line_end INTEGER NULL CHECK (line_end IS NULL OR line_end >= 1),
    code_snippet_redacted TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    status VARCHAR(24) NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'triaged', 'resolved', 'false_positive')),
    triage_note TEXT NOT NULL DEFAULT '',
    fingerprint CHAR(64) NULL CHECK (fingerprint IS NULL OR fingerprint ~ '^[0-9a-f]{64}$'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_src_audit_findings_exec_result_same_project
        FOREIGN KEY (execution_result_id, project_id) REFERENCES execution_results(id, project_id) ON DELETE CASCADE,
    CONSTRAINT fk_src_audit_findings_target_same_project
        FOREIGN KEY (target_id, project_id) REFERENCES project_targets(id, project_id) ON DELETE SET NULL (target_id),
    CONSTRAINT uq_src_audit_findings_id_project UNIQUE (id, project_id),
    CONSTRAINT chk_src_audit_verdict_severity CHECK (
        verdict <> 'needs_validation' OR severity IS NULL
    ),
    CONSTRAINT chk_src_audit_line_range CHECK (
        line_end IS NULL OR (line_start IS NOT NULL AND line_end >= line_start)
    )
);

CREATE UNIQUE INDEX uq_src_audit_findings_result_fingerprint
    ON source_audit_findings (execution_result_id, fingerprint)
    WHERE fingerprint IS NOT NULL;
CREATE INDEX idx_src_audit_findings_project_filters
    ON source_audit_findings (project_id, status, verdict, severity, created_at DESC);
CREATE INDEX idx_src_audit_findings_exec_result
    ON source_audit_findings (execution_result_id);
CREATE INDEX idx_src_audit_findings_target_file
    ON source_audit_findings (target_id, file_path) WHERE target_id IS NOT NULL;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP INDEX IF EXISTS idx_src_audit_findings_target_file;
DROP INDEX IF EXISTS idx_src_audit_findings_exec_result;
DROP INDEX IF EXISTS idx_src_audit_findings_project_filters;
DROP INDEX IF EXISTS uq_src_audit_findings_result_fingerprint;
DROP TABLE IF EXISTS source_audit_findings;

DROP INDEX IF EXISTS idx_sec_findings_exec_result;
DROP INDEX IF EXISTS idx_sec_findings_project_filters;
DROP INDEX IF EXISTS uq_sec_findings_result_fingerprint;
DROP TABLE IF EXISTS security_findings;

DROP INDEX IF EXISTS idx_defects_tc_execution;
DROP INDEX IF EXISTS idx_defects_test_case;
DROP INDEX IF EXISTS idx_defects_exec_result;
DROP INDEX IF EXISTS idx_defects_project_filters;
DROP INDEX IF EXISTS uq_defects_auto_tc_execution;
DROP TABLE IF EXISTS defects;

-- +goose StatementEnd

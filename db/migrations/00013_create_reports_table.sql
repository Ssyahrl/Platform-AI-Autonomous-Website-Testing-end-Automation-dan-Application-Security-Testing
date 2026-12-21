-- +goose Up
-- +goose StatementBegin

CREATE TABLE reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    title VARCHAR(200) NOT NULL CHECK (BTRIM(title) <> ''),
    included_execution_ids JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(included_execution_ids) = 'array'),
    summary_stats JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(summary_stats) = 'object'),
    executive_summary TEXT NOT NULL DEFAULT '',
    report_body_markdown TEXT NOT NULL,
    ai_session_id UUID NULL REFERENCES ai_sessions(id) ON DELETE SET NULL,
    generated_by UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_reports_id_project UNIQUE (id, project_id)
);

CREATE INDEX idx_reports_project_time ON reports (project_id, created_at DESC);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP INDEX IF EXISTS idx_reports_project_time;
DROP TABLE IF EXISTS reports;

-- +goose StatementEnd

package execution

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/project"
)

// StepResultRecord models a single deterministic row from execution_step_results.
type StepResultRecord struct {
	ID                   string
	ProjectID            string
	TestCaseExecutionID  string
	StepIndex            int
	Action               string
	TargetLocator        string
	Status               string
	ActualOutput         string
	ErrorMessage         *string
	ScreenshotEvidenceID *string
	DurationMS           int64
	ExecutedAt           time.Time
}

// TestCaseExecutionStepsRecord models a test_case_executions record with its persisted steps.
type TestCaseExecutionStepsRecord struct {
	ID               string
	ProjectID        string
	ExecutionJobID   string
	TestCaseID       string
	TestCaseCode     *string
	TestCaseTitle    *string
	Status           string
	ActualResult     string
	ExpectedResult   string
	AssertionSummary json.RawMessage
	BrowserVersion   string
	OSEnvironment    string
	DurationMS       int64
	TriggeredBy      string
	StartedAt        *time.Time
	FinishedAt       *time.Time
	CreatedAt        time.Time
	Steps            []StepResultRecord
}

// StepsResult holds the persisted steps snapshot for an execution job.
type StepsResult struct {
	ExecutionID    string
	Status         string
	BrowserSession *BrowserSession
	Items          []TestCaseExecutionStepsRecord
}

// GetStepsForOwner enforces execution ownership and returns persisted browser session metadata,
// test case executions, and deterministically ordered step results from PostgreSQL.
func (r *Repository) GetStepsForOwner(
	ctx context.Context,
	ownerID string,
	executionID string,
	testCaseIDFilter string,
) (StepsResult, error) {
	ownerNorm, ok := project.NormalizeUUID(ownerID)
	if !ok {
		return StepsResult{}, ErrValidation
	}
	execNorm, ok := project.NormalizeUUID(executionID)
	if !ok {
		return StepsResult{}, ErrValidation
	}

	var filterTestCaseID string
	if trimmed := strings.TrimSpace(testCaseIDFilter); trimmed != "" {
		norm, ok := project.NormalizeUUID(trimmed)
		if !ok {
			return StepsResult{}, fmt.Errorf("%w: invalid test_case_id", ErrValidation)
		}
		filterTestCaseID = norm
	}

	const jobOwnerQ = `
SELECT ej.id::text, ej.status, p.created_by::text
FROM execution_jobs ej
JOIN projects p ON p.id = ej.project_id
WHERE ej.id = $1::uuid`

	var resolvedExecID string
	var statusRaw string
	var actualOwner string
	if err := r.db.QueryRowContext(ctx, jobOwnerQ, execNorm).Scan(&resolvedExecID, &statusRaw, &actualOwner); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return StepsResult{}, ErrNotFound
		}
		return StepsResult{}, fmt.Errorf("lookup execution owner for steps: %w", err)
	}
	if actualOwner != ownerNorm {
		return StepsResult{}, ErrForbidden
	}

	out := StepsResult{
		ExecutionID: resolvedExecID,
		Status:      statusRaw,
		Items:       make([]TestCaseExecutionStepsRecord, 0),
	}

	bsRepo, err := NewBrowserSessionRepository(r.db)
	if err != nil {
		return StepsResult{}, err
	}
	sess, found, err := bsRepo.getByExecutionID(ctx, resolvedExecID)
	if err != nil {
		return StepsResult{}, err
	}
	if found {
		out.BrowserSession = &sess
	}

	tcExecs, err := r.listTestCaseExecutionsForJob(ctx, resolvedExecID, filterTestCaseID)
	if err != nil {
		return StepsResult{}, err
	}
	if len(tcExecs) == 0 {
		return out, nil
	}

	stepsByExecID, err := r.listExecutionStepsForJob(ctx, resolvedExecID, filterTestCaseID)
	if err != nil {
		return StepsResult{}, err
	}
	for i := range tcExecs {
		if steps, exists := stepsByExecID[tcExecs[i].ID]; exists {
			tcExecs[i].Steps = steps
		} else {
			tcExecs[i].Steps = make([]StepResultRecord, 0)
		}
	}
	out.Items = tcExecs
	return out, nil
}

func (r *Repository) listTestCaseExecutionsForJob(
	ctx context.Context,
	executionID string,
	testCaseIDFilter string,
) ([]TestCaseExecutionStepsRecord, error) {
	const baseQ = `
SELECT
	tce.id::text,
	tce.project_id::text,
	tce.execution_job_id::text,
	tce.test_case_id::text,
	tc.test_case_code,
	tc.title,
	tce.status,
	tce.actual_result,
	tce.expected_result,
	tce.assertion_summary,
	tce.browser_version,
	tce.os_environment,
	tce.duration_ms,
	tce.triggered_by::text,
	tce.started_at,
	tce.finished_at,
	tce.created_at
FROM test_case_executions tce
LEFT JOIN test_cases tc ON tc.id = tce.test_case_id AND tc.project_id = tce.project_id
WHERE tce.execution_job_id = $1::uuid`

	query := baseQ
	args := []any{executionID}
	if testCaseIDFilter != "" {
		query += ` AND tce.test_case_id = $2::uuid`
		args = append(args, testCaseIDFilter)
	}
	query += ` ORDER BY tce.created_at ASC, tce.id ASC`

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list test_case_executions for job: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]TestCaseExecutionStepsRecord, 0)
	for rows.Next() {
		var rec TestCaseExecutionStepsRecord
		var tcCode sql.NullString
		var tcTitle sql.NullString
		var assertionRaw []byte
		var startedAt sql.NullTime
		var finishedAt sql.NullTime

		if err := rows.Scan(
			&rec.ID,
			&rec.ProjectID,
			&rec.ExecutionJobID,
			&rec.TestCaseID,
			&tcCode,
			&tcTitle,
			&rec.Status,
			&rec.ActualResult,
			&rec.ExpectedResult,
			&assertionRaw,
			&rec.BrowserVersion,
			&rec.OSEnvironment,
			&rec.DurationMS,
			&rec.TriggeredBy,
			&startedAt,
			&finishedAt,
			&rec.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan test_case_executions row: %w", err)
		}
		if tcCode.Valid {
			v := tcCode.String
			rec.TestCaseCode = &v
		}
		if tcTitle.Valid {
			v := tcTitle.String
			rec.TestCaseTitle = &v
		}
		if len(assertionRaw) > 0 {
			rec.AssertionSummary = json.RawMessage(append([]byte(nil), assertionRaw...))
		} else {
			rec.AssertionSummary = json.RawMessage(`{}`)
		}
		if startedAt.Valid {
			t := startedAt.Time.UTC()
			rec.StartedAt = &t
		}
		if finishedAt.Valid {
			t := finishedAt.Time.UTC()
			rec.FinishedAt = &t
		}
		rec.CreatedAt = rec.CreatedAt.UTC()
		rec.Steps = make([]StepResultRecord, 0)
		items = append(items, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate test_case_executions: %w", err)
	}
	return items, nil
}

func (r *Repository) listExecutionStepsForJob(
	ctx context.Context,
	executionID string,
	testCaseIDFilter string,
) (map[string][]StepResultRecord, error) {
	const baseQ = `
SELECT
	sr.id::text,
	sr.project_id::text,
	sr.test_case_execution_id::text,
	sr.step_index,
	sr.action,
	sr.target_locator,
	sr.status,
	sr.actual_output,
	sr.error_message,
	sr.screenshot_evidence_id::text,
	sr.duration_ms,
	sr.executed_at
FROM execution_step_results sr
JOIN test_case_executions tce ON tce.id = sr.test_case_execution_id AND tce.project_id = sr.project_id
WHERE tce.execution_job_id = $1::uuid`

	query := baseQ
	args := []any{executionID}
	if testCaseIDFilter != "" {
		query += ` AND tce.test_case_id = $2::uuid`
		args = append(args, testCaseIDFilter)
	}
	query += ` ORDER BY sr.test_case_execution_id ASC, sr.step_index ASC, sr.id ASC`

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list execution_step_results for job: %w", err)
	}
	defer func() { _ = rows.Close() }()

	byExecID := make(map[string][]StepResultRecord)
	for rows.Next() {
		var step StepResultRecord
		var errMsg sql.NullString
		var screenshotID sql.NullString

		if err := rows.Scan(
			&step.ID,
			&step.ProjectID,
			&step.TestCaseExecutionID,
			&step.StepIndex,
			&step.Action,
			&step.TargetLocator,
			&step.Status,
			&step.ActualOutput,
			&errMsg,
			&screenshotID,
			&step.DurationMS,
			&step.ExecutedAt,
		); err != nil {
			return nil, fmt.Errorf("scan execution_step_results row: %w", err)
		}
		if errMsg.Valid {
			v := errMsg.String
			step.ErrorMessage = &v
		}
		if screenshotID.Valid {
			v := screenshotID.String
			step.ScreenshotEvidenceID = &v
		}
		step.ExecutedAt = step.ExecutedAt.UTC()
		byExecID[step.TestCaseExecutionID] = append(byExecID[step.TestCaseExecutionID], step)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate execution_step_results: %w", err)
	}
	return byExecID, nil
}

// GetSteps returns persisted browser session metadata, test case executions, and ordered step results
// for an execution owned by ownerID.
func (s *Service) GetSteps(
	ctx context.Context,
	ownerID string,
	executionID string,
	testCaseIDFilter string,
) (StepsResult, error) {
	return s.repo.GetStepsForOwner(ctx, ownerID, executionID, testCaseIDFilter)
}

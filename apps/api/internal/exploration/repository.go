package exploration

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sentriq/sentriq/apps/api/internal/project"
)

const explorationSelectColumns = `
    e.id::text,
    e.project_id::text,
    e.target_id::text,
    e.execution_job_id::text,
    e.status,
    e.pages_visited,
    e.forms_detected,
    e.summary,
    e.blocked_reason,
    e.created_by::text,
    e.started_at,
    e.finished_at,
    e.created_at
`

// Repository manages PostgreSQL persistence and read queries for explorations and exploration_observations.
type Repository struct {
	db *sql.DB
}

// NewRepository constructs a PostgreSQL-backed exploration Repository.
func NewRepository(db *sql.DB) (*Repository, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	return &Repository{db: db}, nil
}

// CreateQueuedTx inserts an initial QUEUED exploration record inside the enqueue transaction.
// It is idempotent on execution_job_id so retries/replays inside the same job do not duplicate rows.
func CreateQueuedTx(ctx context.Context, tx *sql.Tx, in CreateQueuedInput) (Exploration, error) {
	if tx == nil {
		return Exploration{}, ErrNilTx
	}
	projID, ok := project.NormalizeUUID(in.ProjectID)
	if !ok {
		return Exploration{}, fmt.Errorf("%w: invalid project_id", ErrValidation)
	}
	tgtID, ok := project.NormalizeUUID(in.TargetID)
	if !ok {
		return Exploration{}, fmt.Errorf("%w: invalid target_id", ErrValidation)
	}
	jobID, ok := project.NormalizeUUID(in.ExecutionJobID)
	if !ok {
		return Exploration{}, fmt.Errorf("%w: invalid execution_job_id", ErrValidation)
	}
	userID, ok := project.NormalizeUUID(in.CreatedBy)
	if !ok {
		return Exploration{}, fmt.Errorf("%w: invalid created_by", ErrValidation)
	}

	const upsertSQL = `
INSERT INTO explorations (
    project_id, target_id, execution_job_id, status, created_by
)
VALUES ($1::uuid, $2::uuid, $3::uuid, 'QUEUED', $4::uuid)
ON CONFLICT (execution_job_id) DO UPDATE
SET execution_job_id = EXCLUDED.execution_job_id
RETURNING
    id::text, project_id::text, target_id::text, execution_job_id::text,
    status, pages_visited, forms_detected, summary, blocked_reason,
    created_by::text, started_at, finished_at, created_at`

	return scanExploration(tx.QueryRowContext(ctx, upsertSQL, projID, tgtID, jobID, userID))
}

// EnsureForJobTx guarantees an explorations row exists for an exploration execution_job inside tx,
// deriving target_id and created_by from (execution_jobs, test_plans) if not pre-created.
func EnsureForJobTx(ctx context.Context, tx *sql.Tx, projectID, executionJobID string) (Exploration, error) {
	if tx == nil {
		return Exploration{}, ErrNilTx
	}
	projID, ok := project.NormalizeUUID(projectID)
	if !ok {
		return Exploration{}, fmt.Errorf("%w: invalid project_id", ErrValidation)
	}
	jobID, ok := project.NormalizeUUID(executionJobID)
	if !ok {
		return Exploration{}, fmt.Errorf("%w: invalid execution_job_id", ErrValidation)
	}

	const ensureSQL = `
INSERT INTO explorations (project_id, target_id, execution_job_id, status, created_by)
SELECT ej.project_id, tp.target_id, ej.id, 'QUEUED', ej.triggered_by
FROM execution_jobs ej
JOIN test_plans tp ON tp.id = ej.test_plan_id AND tp.project_id = ej.project_id
WHERE ej.id = $1::uuid
  AND ej.project_id = $2::uuid
  AND ej.module = 'exploration'
ON CONFLICT (execution_job_id) DO UPDATE
SET execution_job_id = EXCLUDED.execution_job_id
RETURNING
    id::text, project_id::text, target_id::text, execution_job_id::text,
    status, pages_visited, forms_detected, summary, blocked_reason,
    created_by::text, started_at, finished_at, created_at`

	exp, err := scanExploration(tx.QueryRowContext(ctx, ensureSQL, jobID, projID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Exploration{}, ErrNotFound
		}
		return Exploration{}, err
	}
	return exp, nil
}

// MarkRunningTx transitions an exploration from QUEUED to RUNNING inside the dispatch transaction.
func MarkRunningTx(ctx context.Context, tx *sql.Tx, projectID, executionJobID string, startedAt time.Time) error {
	if tx == nil {
		return ErrNilTx
	}
	if _, err := EnsureForJobTx(ctx, tx, projectID, executionJobID); err != nil {
		return err
	}
	ts := startedAt.UTC()
	_, err := tx.ExecContext(ctx, `
UPDATE explorations
SET status = 'RUNNING',
    started_at = COALESCE(started_at, $3)
WHERE project_id = $1::uuid
  AND execution_job_id = $2::uuid
  AND status = 'QUEUED'`,
		projectID, executionJobID, ts,
	)
	if err != nil {
		return fmt.Errorf("mark exploration running: %w", err)
	}
	return nil
}

// MarkFailedTx marks an exploration as FAILED inside tx on timeout, cancel, crash, or reap,
// never turning a failed/cancelled/timed-out job into COMPLETED and preserving any non-empty summary.
func MarkFailedTx(ctx context.Context, tx *sql.Tx, projectID, executionJobID, summary string, finishedAt time.Time) error {
	if tx == nil {
		return ErrNilTx
	}
	if _, err := EnsureForJobTx(ctx, tx, projectID, executionJobID); err != nil {
		return err
	}
	ts := finishedAt.UTC()
	cleanSummary := strings.TrimSpace(summary)
	_, err := tx.ExecContext(ctx, `
UPDATE explorations
SET status = 'FAILED',
    blocked_reason = NULL,
    summary = CASE WHEN BTRIM(summary) = '' THEN $3 ELSE summary END,
    started_at = COALESCE(started_at, $4),
    finished_at = GREATEST(COALESCE(started_at, $4), $4)
WHERE project_id = $1::uuid
  AND execution_job_id = $2::uuid
  AND status IN ('QUEUED', 'RUNNING')`,
		projectID, executionJobID, cleanSummary, ts,
	)
	if err != nil {
		return fmt.Errorf("mark exploration failed: %w", err)
	}
	return nil
}

// CompleteFromIngestionTx atomically updates explorations and optionally replaces its
// exploration_observations inside tx (idempotent within a transaction, rolling back cleanly on error).
func CompleteFromIngestionTx(ctx context.Context, tx *sql.Tx, in CompleteInput) (Exploration, int, error) {
	if tx == nil {
		return Exploration{}, 0, ErrNilTx
	}
	if in.Status != StatusCompleted && in.Status != StatusBlocked && in.Status != StatusFailed {
		return Exploration{}, 0, fmt.Errorf("%w: invalid terminal exploration status %q", ErrValidation, in.Status)
	}
	if in.PagesVisited < 0 || in.FormsDetected < 0 {
		return Exploration{}, 0, fmt.Errorf("%w: pages_visited and forms_detected must be >= 0", ErrValidation)
	}

	var blockedArg *string
	if in.Status == StatusBlocked {
		if in.BlockedReason == nil || strings.TrimSpace(*in.BlockedReason) == "" {
			return Exploration{}, 0, fmt.Errorf("%w: blocked_reason is required when status is BLOCKED", ErrValidation)
		}
		trimmed := strings.TrimSpace(*in.BlockedReason)
		blockedArg = &trimmed
	}

	exp, err := EnsureForJobTx(ctx, tx, in.ProjectID, in.ExecutionJobID)
	if err != nil {
		return Exploration{}, 0, err
	}

	// Lock the exploration row for deterministic serialization inside tx.
	const lockSQL = `
SELECT` + explorationSelectColumns + `
FROM explorations e
WHERE e.id = $1::uuid
  AND e.project_id = $2::uuid
FOR UPDATE`
	exp, err = scanExploration(tx.QueryRowContext(ctx, lockSQL, exp.ID, exp.ProjectID))
	if err != nil {
		return Exploration{}, 0, fmt.Errorf("lock exploration for ingestion: %w", err)
	}

	finishedAt := in.FinishedAt.UTC()
	var startedAt time.Time
	switch {
	case exp.StartedAt != nil:
		startedAt = exp.StartedAt.UTC()
	case in.StartedAt != nil:
		startedAt = in.StartedAt.UTC()
	default:
		startedAt = finishedAt
	}
	if finishedAt.Before(startedAt) {
		finishedAt = startedAt
	}

	summaryVal := strings.TrimSpace(in.Summary)
	if summaryVal == "" && exp.Summary != "" {
		summaryVal = exp.Summary
	}

	const updateSQL = `
UPDATE explorations
SET status = $3,
    pages_visited = $4,
    forms_detected = $5,
    summary = $6,
    blocked_reason = $7,
    started_at = $8,
    finished_at = $9
WHERE id = $1::uuid
  AND project_id = $2::uuid
RETURNING
    id::text, project_id::text, target_id::text, execution_job_id::text,
    status, pages_visited, forms_detected, summary, blocked_reason,
    created_by::text, started_at, finished_at, created_at`

	updated, err := scanExploration(tx.QueryRowContext(
		ctx, updateSQL,
		exp.ID, exp.ProjectID, in.Status, in.PagesVisited, in.FormsDetected,
		summaryVal, blockedArg, startedAt, finishedAt,
	))
	if err != nil {
		return Exploration{}, 0, fmt.Errorf("update exploration from ingestion: %w", err)
	}

	obsCount := 0
	if in.ReplaceObservations {
		if _, err := tx.ExecContext(ctx, `
DELETE FROM exploration_observations
WHERE project_id = $1::uuid
  AND exploration_id = $2::uuid`,
			updated.ProjectID, updated.ID,
		); err != nil {
			return Exploration{}, 0, fmt.Errorf("clear prior exploration_observations: %w", err)
		}

		for idx, obs := range in.Observations {
			if !IsValidObservationType(obs.ObservationType) {
				return Exploration{}, 0, fmt.Errorf("%w: observation[%d] invalid type %q", ErrValidation, idx, obs.ObservationType)
			}
			obsURL := strings.TrimSpace(obs.ObservedURL)
			if obsURL == "" || !utf8.ValidString(obsURL) || len(obsURL) > MaxObservedURLLength {
				return Exploration{}, 0, fmt.Errorf("%w: observation[%d] invalid observed_url", ErrValidation, idx)
			}
			title := strings.TrimSpace(obs.PageTitle)
			if !utf8.ValidString(title) {
				return Exploration{}, 0, fmt.Errorf("%w: observation[%d] invalid page_title UTF-8", ErrValidation, idx)
			}
			if utf8.RuneCountInString(title) > MaxPageTitleRunes {
				runes := []rune(title)
				title = string(runes[:MaxPageTitleRunes])
			}

			selectors := obs.DOMSelectorCandidates
			if selectors == nil {
				selectors = []any{}
			}
			selJSON, err := json.Marshal(selectors)
			if err != nil {
				return Exploration{}, 0, fmt.Errorf("marshal dom_selector_candidates: %w", err)
			}

			fields := obs.FormFields
			if fields == nil {
				fields = []any{}
			}
			fieldsJSON, err := json.Marshal(fields)
			if err != nil {
				return Exploration{}, 0, fmt.Errorf("marshal form_fields: %w", err)
			}

			observedAt := obs.ObservedAt.UTC()
			if observedAt.IsZero() {
				observedAt = finishedAt
			}

			if _, err := tx.ExecContext(ctx, `
INSERT INTO exploration_observations (
    project_id, exploration_id, observation_type, observed_url, page_title,
    dom_selector_candidates, form_fields, observation_notes,
    screenshot_evidence_id, dom_snapshot_evidence_id, observed_at
)
VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6::jsonb, $7::jsonb, $8, $9::uuid, $10::uuid, $11)`,
				updated.ProjectID, updated.ID, obs.ObservationType, obsURL, title,
				string(selJSON), string(fieldsJSON), obs.ObservationNotes,
				obs.ScreenshotEvidenceID, obs.DOMSnapshotEvidenceID, observedAt,
			); err != nil {
				return Exploration{}, 0, fmt.Errorf("insert exploration_observations[%d]: %w", idx, err)
			}
			obsCount++
		}
	} else {
		_ = tx.QueryRowContext(ctx, `
SELECT COUNT(*) FROM exploration_observations WHERE project_id = $1::uuid AND exploration_id = $2::uuid`,
			updated.ProjectID, updated.ID,
		).Scan(&obsCount)
	}

	return updated, obsCount, nil
}

// GetProjectOwnerID returns the created_by owner UUID of projectID.
func (r *Repository) GetProjectOwnerID(ctx context.Context, projectID string) (string, error) {
	var ownerID string
	err := r.db.QueryRowContext(ctx, `SELECT created_by::text FROM projects WHERE id = $1::uuid`, projectID).Scan(&ownerID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("lookup project owner: %w", err)
	}
	return ownerID, nil
}

// GetExplorationOwnerID returns the owning project's created_by user UUID for explorationID.
func (r *Repository) GetExplorationOwnerID(ctx context.Context, explorationID string) (string, error) {
	normID, ok := project.NormalizeUUID(explorationID)
	if !ok {
		return "", ErrValidation
	}
	var ownerID string
	err := r.db.QueryRowContext(ctx, `
SELECT p.created_by::text
FROM explorations e
JOIN projects p ON p.id = e.project_id
WHERE e.id = $1::uuid`, normID).Scan(&ownerID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("lookup exploration owner: %w", err)
	}
	return ownerID, nil
}

// ListByProject returns paginated explorations scoped strictly to projectID.
func (r *Repository) ListByProject(ctx context.Context, projectID string, filter ListFilter) (ListResult, error) {
	normFilter, err := NormalizeListFilter(filter)
	if err != nil {
		return ListResult{}, err
	}
	filter = normFilter

	var targetArg, jobArg, statusArg any
	if filter.TargetID != nil {
		targetArg = *filter.TargetID
	}
	if filter.ExecutionJobID != nil {
		jobArg = *filter.ExecutionJobID
	}
	if filter.Status != nil {
		statusArg = *filter.Status
	}

	const filterWhere = `
WHERE e.project_id = $1::uuid
  AND ($2::uuid IS NULL OR e.target_id = $2::uuid)
  AND ($3::uuid IS NULL OR e.execution_job_id = $3::uuid)
  AND ($4::text IS NULL OR e.status = $4)`

	var totalItems int
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM explorations e `+filterWhere, projectID, targetArg, jobArg, statusArg).Scan(&totalItems); err != nil {
		return ListResult{}, fmt.Errorf("count explorations: %w", err)
	}

	totalPages := 0
	if totalItems > 0 {
		totalPages = (totalItems + filter.Limit - 1) / filter.Limit
	}
	offset := (filter.Page - 1) * filter.Limit

	const selectSQL = `
SELECT` + explorationSelectColumns + `
FROM explorations e
` + filterWhere + `
ORDER BY e.created_at DESC, e.id DESC
LIMIT $5 OFFSET $6`

	rows, err := r.db.QueryContext(ctx, selectSQL, projectID, targetArg, jobArg, statusArg, filter.Limit, offset)
	if err != nil {
		return ListResult{}, fmt.Errorf("list explorations: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	items := make([]Exploration, 0)
	for rows.Next() {
		exp, scanErr := scanExploration(rows)
		if scanErr != nil {
			return ListResult{}, fmt.Errorf("scan exploration row: %w", scanErr)
		}
		items = append(items, exp)
	}
	if err := rows.Err(); err != nil {
		return ListResult{}, fmt.Errorf("iterate exploration rows: %w", err)
	}

	return ListResult{
		Items: items,
		Pagination: Pagination{
			Page:       filter.Page,
			Limit:      filter.Limit,
			TotalItems: totalItems,
			TotalPages: totalPages,
		},
	}, nil
}

// GetDetailWithOwner loads Exploration Detail, observation summary counts, and owning user ID.
func (r *Repository) GetDetailWithOwner(ctx context.Context, explorationID string) (Detail, string, error) {
	const querySQL = `
SELECT` + explorationSelectColumns + `,
    p.created_by::text
FROM explorations e
JOIN projects p ON p.id = e.project_id
WHERE e.id = $1::uuid`

	var exp Exploration
	var blockedReason sql.NullString
	var startedAt, finishedAt sql.NullTime
	var ownerID string

	err := r.db.QueryRowContext(ctx, querySQL, explorationID).Scan(
		&exp.ID,
		&exp.ProjectID,
		&exp.TargetID,
		&exp.ExecutionJobID,
		&exp.Status,
		&exp.PagesVisited,
		&exp.FormsDetected,
		&exp.Summary,
		&blockedReason,
		&exp.CreatedBy,
		&startedAt,
		&finishedAt,
		&exp.CreatedAt,
		&ownerID,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Detail{}, "", ErrNotFound
		}
		return Detail{}, "", fmt.Errorf("query exploration detail: %w", err)
	}
	finalizeExploration(&exp, blockedReason, startedAt, finishedAt)

	summary := NewEmptyObservationSummary()
	obsCount := 0
	rows, err := r.db.QueryContext(ctx, `
SELECT observation_type, COUNT(*)
FROM exploration_observations
WHERE project_id = $1::uuid
  AND exploration_id = $2::uuid
GROUP BY observation_type`, exp.ProjectID, exp.ID)
	if err != nil {
		return Detail{}, "", fmt.Errorf("count observation types: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	for rows.Next() {
		var obsType string
		var cnt int
		if scanErr := rows.Scan(&obsType, &cnt); scanErr != nil {
			return Detail{}, "", fmt.Errorf("scan observation type summary: %w", scanErr)
		}
		summary[obsType] = cnt
		obsCount += cnt
	}
	if err := rows.Err(); err != nil {
		return Detail{}, "", fmt.Errorf("iterate observation type summary: %w", err)
	}

	return Detail{
		Exploration:        exp,
		ObservationsCount:  obsCount,
		ObservationSummary: summary,
	}, ownerID, nil
}

// ListObservationsByExploration returns paginated exploration_observations scoped to (projectID, explorationID).
func (r *Repository) ListObservationsByExploration(ctx context.Context, projectID, explorationID string, filter ObservationFilter) (ObservationListResult, error) {
	normFilter, err := NormalizeObservationFilter(filter)
	if err != nil {
		return ObservationListResult{}, err
	}
	filter = normFilter

	var typeArg, searchPat any
	if filter.ObservationType != nil {
		typeArg = *filter.ObservationType
	}
	if filter.Search != nil {
		pat := EscapeLikePattern(*filter.Search)
		searchPat = pat
	}

	const filterWhere = `
WHERE eo.project_id = $1::uuid
  AND eo.exploration_id = $2::uuid
  AND ($3::text IS NULL OR eo.observation_type = $3)
  AND (
      $4::text IS NULL
      OR eo.observed_url ILIKE $4 ESCAPE '\'
      OR eo.page_title ILIKE $4 ESCAPE '\'
      OR eo.observation_notes ILIKE $4 ESCAPE '\'
  )`

	var totalItems int
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM exploration_observations eo `+filterWhere, projectID, explorationID, typeArg, searchPat).Scan(&totalItems); err != nil {
		return ObservationListResult{}, fmt.Errorf("count exploration observations: %w", err)
	}

	totalPages := 0
	if totalItems > 0 {
		totalPages = (totalItems + filter.Limit - 1) / filter.Limit
	}
	offset := (filter.Page - 1) * filter.Limit

	const selectSQL = `
SELECT
    eo.id::text,
    eo.project_id::text,
    eo.exploration_id::text,
    eo.observation_type,
    eo.observed_url,
    eo.page_title,
    eo.dom_selector_candidates,
    eo.form_fields,
    eo.observation_notes,
    eo.screenshot_evidence_id::text,
    eo.dom_snapshot_evidence_id::text,
    eo.observed_at
FROM exploration_observations eo
` + filterWhere + `
ORDER BY eo.observed_at ASC, eo.id ASC
LIMIT $5 OFFSET $6`

	rows, err := r.db.QueryContext(ctx, selectSQL, projectID, explorationID, typeArg, searchPat, filter.Limit, offset)
	if err != nil {
		return ObservationListResult{}, fmt.Errorf("list exploration observations: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	items := make([]Observation, 0)
	for rows.Next() {
		obs, scanErr := scanObservation(rows)
		if scanErr != nil {
			return ObservationListResult{}, fmt.Errorf("scan exploration observation row: %w", scanErr)
		}
		items = append(items, obs)
	}
	if err := rows.Err(); err != nil {
		return ObservationListResult{}, fmt.Errorf("iterate exploration observation rows: %w", err)
	}

	return ObservationListResult{
		Items: items,
		Pagination: Pagination{
			Page:       filter.Page,
			Limit:      filter.Limit,
			TotalItems: totalItems,
			TotalPages: totalPages,
		},
	}, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanExploration(s rowScanner) (Exploration, error) {
	var exp Exploration
	var blockedReason sql.NullString
	var startedAt, finishedAt sql.NullTime

	err := s.Scan(
		&exp.ID,
		&exp.ProjectID,
		&exp.TargetID,
		&exp.ExecutionJobID,
		&exp.Status,
		&exp.PagesVisited,
		&exp.FormsDetected,
		&exp.Summary,
		&blockedReason,
		&exp.CreatedBy,
		&startedAt,
		&finishedAt,
		&exp.CreatedAt,
	)
	if err != nil {
		return Exploration{}, err
	}
	finalizeExploration(&exp, blockedReason, startedAt, finishedAt)
	return exp, nil
}

func finalizeExploration(exp *Exploration, blockedReason sql.NullString, startedAt, finishedAt sql.NullTime) {
	if blockedReason.Valid {
		s := blockedReason.String
		exp.BlockedReason = &s
	}
	if startedAt.Valid {
		t := startedAt.Time.UTC()
		exp.StartedAt = &t
	}
	if finishedAt.Valid {
		t := finishedAt.Time.UTC()
		exp.FinishedAt = &t
	}
	exp.CreatedAt = exp.CreatedAt.UTC()
}

func scanObservation(s rowScanner) (Observation, error) {
	var obs Observation
	var selRaw, fieldsRaw []byte
	var shotID, domID sql.NullString

	err := s.Scan(
		&obs.ID,
		&obs.ProjectID,
		&obs.ExplorationID,
		&obs.ObservationType,
		&obs.ObservedURL,
		&obs.PageTitle,
		&selRaw,
		&fieldsRaw,
		&obs.ObservationNotes,
		&shotID,
		&domID,
		&obs.ObservedAt,
	)
	if err != nil {
		return Observation{}, err
	}
	if shotID.Valid {
		s := shotID.String
		obs.ScreenshotEvidenceID = &s
	}
	if domID.Valid {
		s := domID.String
		obs.DOMSnapshotEvidenceID = &s
	}
	obs.DOMSelectorCandidates = []any{}
	if len(selRaw) > 0 {
		if err := json.Unmarshal(selRaw, &obs.DOMSelectorCandidates); err != nil {
			return Observation{}, fmt.Errorf("unmarshal dom_selector_candidates: %w", err)
		}
	}
	obs.FormFields = []any{}
	if len(fieldsRaw) > 0 {
		if err := json.Unmarshal(fieldsRaw, &obs.FormFields); err != nil {
			return Observation{}, fmt.Errorf("unmarshal form_fields: %w", err)
		}
	}
	obs.ObservedAt = obs.ObservedAt.UTC()
	return obs, nil
}

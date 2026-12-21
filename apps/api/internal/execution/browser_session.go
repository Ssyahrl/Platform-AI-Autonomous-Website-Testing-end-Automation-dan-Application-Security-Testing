package execution

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/project"
)

const (
	// BrowserStreamInactive indicates a browser_sessions row exists before live frames stream.
	BrowserStreamInactive = "inactive"
	// BrowserStreamStreaming indicates live pre-masked browser frames are actively streaming.
	BrowserStreamStreaming = "streaming"
	// BrowserStreamClosed indicates the browser session has closed deterministically.
	BrowserStreamClosed = "closed"

	defaultBrowserName     = "chromium"
	defaultBrowserViewport = "1280x720"
)

var browserViewportRegex = regexp.MustCompile(`^[0-9]+x[0-9]+$`)

// BrowserSession models a row in PostgreSQL table browser_sessions (migration 00009).
type BrowserSession struct {
	ID             string     `json:"id"`
	ExecutionJobID string     `json:"execution_job_id"`
	BrowserName    string     `json:"browser_name"`
	BrowserVersion string     `json:"browser_version"`
	Viewport       string     `json:"viewport"`
	StreamStatus   string     `json:"stream_status"`
	FramesEmitted  int64      `json:"frames_emitted"`
	LastFrameAt    *time.Time `json:"last_frame_at"`
	CreatedAt      time.Time  `json:"created_at"`
	ClosedAt       *time.Time `json:"closed_at"`
}

// BrowserSessionInput configures creation/initialization of a browser_sessions row.
type BrowserSessionInput struct {
	BrowserName    string
	BrowserVersion string
	Viewport       string
}

func normalizeBrowserSessionInput(in BrowserSessionInput) (BrowserSessionInput, error) {
	name := strings.TrimSpace(in.BrowserName)
	if name == "" {
		name = defaultBrowserName
	}
	if len(name) > 40 {
		return BrowserSessionInput{}, fmt.Errorf("%w: browser_name exceeds 40 characters", ErrValidation)
	}
	version := strings.TrimSpace(in.BrowserVersion)
	if len(version) > 80 {
		version = version[:80]
	}
	viewport := strings.TrimSpace(in.Viewport)
	if viewport == "" {
		viewport = defaultBrowserViewport
	}
	if len(viewport) > 32 || !browserViewportRegex.MatchString(viewport) {
		return BrowserSessionInput{}, fmt.Errorf("%w: viewport must match WxH (e.g. 1280x720)", ErrValidation)
	}
	return BrowserSessionInput{
		BrowserName:    name,
		BrowserVersion: version,
		Viewport:       viewport,
	}, nil
}

// BrowserSessionRepository persists browser_sessions state in PostgreSQL.
type BrowserSessionRepository struct {
	db *sql.DB
}

// NewBrowserSessionRepository constructs a BrowserSessionRepository backed by PostgreSQL.
func NewBrowserSessionRepository(db *sql.DB) (*BrowserSessionRepository, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	return &BrowserSessionRepository{db: db}, nil
}

// EnsureSession idempotently creates or loads the browser_sessions row for executionJobID.
func (r *BrowserSessionRepository) EnsureSession(
	ctx context.Context,
	executionJobID string,
	in BrowserSessionInput,
) (BrowserSession, error) {
	execID, ok := project.NormalizeUUID(executionJobID)
	if !ok {
		return BrowserSession{}, ErrValidation
	}
	norm, err := normalizeBrowserSessionInput(in)
	if err != nil {
		return BrowserSession{}, err
	}

	const q = `
INSERT INTO browser_sessions (execution_job_id, browser_name, browser_version, viewport, stream_status)
VALUES ($1::uuid, $2, $3, $4, 'inactive')
ON CONFLICT (execution_job_id) DO UPDATE
SET browser_name = CASE WHEN browser_sessions.stream_status = 'inactive' THEN EXCLUDED.browser_name ELSE browser_sessions.browser_name END,
    browser_version = CASE WHEN browser_sessions.stream_status = 'inactive' AND EXCLUDED.browser_version <> '' THEN EXCLUDED.browser_version ELSE browser_sessions.browser_version END,
    viewport = CASE WHEN browser_sessions.stream_status = 'inactive' THEN EXCLUDED.viewport ELSE browser_sessions.viewport END
RETURNING id::text, execution_job_id::text, browser_name, browser_version, viewport, stream_status, frames_emitted, last_frame_at, created_at, closed_at`

	sess, err := scanBrowserSession(r.db.QueryRowContext(ctx, q, execID, norm.BrowserName, norm.BrowserVersion, norm.Viewport))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return BrowserSession{}, ErrNotFound
		}
		return BrowserSession{}, fmt.Errorf("ensure browser_session: %w", err)
	}
	return sess, nil
}

// SetStreaming transitions a non-closed browser session to streaming.
func (r *BrowserSessionRepository) SetStreaming(ctx context.Context, executionJobID string) (BrowserSession, error) {
	execID, ok := project.NormalizeUUID(executionJobID)
	if !ok {
		return BrowserSession{}, ErrValidation
	}

	const q = `
UPDATE browser_sessions
SET stream_status = 'streaming'
WHERE execution_job_id = $1::uuid
  AND stream_status <> 'closed'
RETURNING id::text, execution_job_id::text, browser_name, browser_version, viewport, stream_status, frames_emitted, last_frame_at, created_at, closed_at`

	sess, err := scanBrowserSession(r.db.QueryRowContext(ctx, q, execID))
	if err == nil {
		return sess, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return BrowserSession{}, fmt.Errorf("set browser_session streaming: %w", err)
	}

	cur, found, gErr := r.getByExecutionID(ctx, execID)
	if gErr != nil {
		return BrowserSession{}, gErr
	}
	if !found {
		return BrowserSession{}, ErrNotFound
	}
	if cur.StreamStatus == BrowserStreamClosed {
		return BrowserSession{}, fmt.Errorf("%w: browser session already closed", ErrJobTerminal)
	}
	return cur, nil
}

// RecordFrameEmitted atomically increments frames_emitted, updates last_frame_at, and promotes status to streaming.
func (r *BrowserSessionRepository) RecordFrameEmitted(
	ctx context.Context,
	executionJobID string,
	at time.Time,
) (BrowserSession, error) {
	execID, ok := project.NormalizeUUID(executionJobID)
	if !ok {
		return BrowserSession{}, ErrValidation
	}
	ts := at.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	const q = `
UPDATE browser_sessions
SET stream_status = 'streaming',
    frames_emitted = frames_emitted + 1,
    last_frame_at = CASE
        WHEN last_frame_at IS NULL OR last_frame_at < $2 THEN $2
        ELSE last_frame_at
    END
WHERE execution_job_id = $1::uuid
  AND stream_status <> 'closed'
RETURNING id::text, execution_job_id::text, browser_name, browser_version, viewport, stream_status, frames_emitted, last_frame_at, created_at, closed_at`

	sess, err := scanBrowserSession(r.db.QueryRowContext(ctx, q, execID, ts))
	if err == nil {
		return sess, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return BrowserSession{}, fmt.Errorf("record browser frame emitted: %w", err)
	}

	cur, found, gErr := r.getByExecutionID(ctx, execID)
	if gErr != nil {
		return BrowserSession{}, gErr
	}
	if !found {
		return BrowserSession{}, ErrNotFound
	}
	if cur.StreamStatus == BrowserStreamClosed {
		return BrowserSession{}, fmt.Errorf("%w: browser session already closed", ErrJobTerminal)
	}
	return cur, nil
}

// CloseSession idempotently transitions a browser session to closed while preserving the first closed_at.
// Returns (zero, false, nil) if no browser session row exists for executionJobID.
func (r *BrowserSessionRepository) CloseSession(
	ctx context.Context,
	executionJobID string,
	closedAt time.Time,
) (BrowserSession, bool, error) {
	execID, ok := project.NormalizeUUID(executionJobID)
	if !ok {
		return BrowserSession{}, false, ErrValidation
	}
	ts := closedAt.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	const q = `
UPDATE browser_sessions
SET stream_status = 'closed',
    closed_at = COALESCE(closed_at, $2)
WHERE execution_job_id = $1::uuid
RETURNING id::text, execution_job_id::text, browser_name, browser_version, viewport, stream_status, frames_emitted, last_frame_at, created_at, closed_at`

	sess, err := scanBrowserSession(r.db.QueryRowContext(ctx, q, execID, ts))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return BrowserSession{}, false, nil
		}
		return BrowserSession{}, false, fmt.Errorf("close browser_session: %w", err)
	}
	return sess, true, nil
}

// GetByExecutionForOwner fetches the browser_sessions row after enforcing execution project ownership.
func (r *BrowserSessionRepository) GetByExecutionForOwner(
	ctx context.Context,
	ownerID string,
	executionJobID string,
) (BrowserSession, error) {
	ownerNorm, ok := project.NormalizeUUID(ownerID)
	if !ok {
		return BrowserSession{}, ErrValidation
	}
	execID, ok := project.NormalizeUUID(executionJobID)
	if !ok {
		return BrowserSession{}, ErrValidation
	}

	var actualOwner string
	if err := r.db.QueryRowContext(ctx, `
SELECT p.created_by::text
FROM execution_jobs ej
JOIN projects p ON p.id = ej.project_id
WHERE ej.id = $1::uuid`, execID).Scan(&actualOwner); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return BrowserSession{}, ErrNotFound
		}
		return BrowserSession{}, fmt.Errorf("lookup browser_session execution owner: %w", err)
	}
	if actualOwner != ownerNorm {
		return BrowserSession{}, ErrForbidden
	}

	sess, found, err := r.getByExecutionID(ctx, execID)
	if err != nil {
		return BrowserSession{}, err
	}
	if !found {
		return BrowserSession{}, ErrNotFound
	}
	return sess, nil
}

func (r *BrowserSessionRepository) getByExecutionID(ctx context.Context, execID string) (BrowserSession, bool, error) {
	const q = `
SELECT id::text, execution_job_id::text, browser_name, browser_version, viewport, stream_status, frames_emitted, last_frame_at, created_at, closed_at
FROM browser_sessions
WHERE execution_job_id = $1::uuid`

	sess, err := scanBrowserSession(r.db.QueryRowContext(ctx, q, execID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return BrowserSession{}, false, nil
		}
		return BrowserSession{}, false, fmt.Errorf("load browser_session: %w", err)
	}
	return sess, true, nil
}

func scanBrowserSession(scanner interface{ Scan(...any) error }) (BrowserSession, error) {
	var s BrowserSession
	var lastFrame sql.NullTime
	var closedAt sql.NullTime
	if err := scanner.Scan(
		&s.ID,
		&s.ExecutionJobID,
		&s.BrowserName,
		&s.BrowserVersion,
		&s.Viewport,
		&s.StreamStatus,
		&s.FramesEmitted,
		&lastFrame,
		&s.CreatedAt,
		&closedAt,
	); err != nil {
		return BrowserSession{}, err
	}
	if lastFrame.Valid {
		t := lastFrame.Time.UTC()
		s.LastFrameAt = &t
	}
	if closedAt.Valid {
		t := closedAt.Time.UTC()
		s.ClosedAt = &t
	}
	s.CreatedAt = s.CreatedAt.UTC()
	return s, nil
}

// EnsureBrowserSession initializes browser_sessions for executionJobID and publishes a session event.
func (s *Service) EnsureBrowserSession(
	ctx context.Context,
	executionJobID string,
	in BrowserSessionInput,
) (BrowserSession, error) {
	bsRepo, err := NewBrowserSessionRepository(s.db)
	if err != nil {
		return BrowserSession{}, err
	}
	sess, err := bsRepo.EnsureSession(ctx, executionJobID, in)
	if err != nil {
		return BrowserSession{}, err
	}
	s.broker.PublishBrowserSession(sess)
	return sess, nil
}

// SetBrowserSessionStreaming promotes browser_sessions to streaming and publishes a session event.
func (s *Service) SetBrowserSessionStreaming(ctx context.Context, executionJobID string) (BrowserSession, error) {
	bsRepo, err := NewBrowserSessionRepository(s.db)
	if err != nil {
		return BrowserSession{}, err
	}
	sess, err := bsRepo.SetStreaming(ctx, executionJobID)
	if err != nil {
		return BrowserSession{}, err
	}
	s.broker.PublishBrowserSession(sess)
	return sess, nil
}

// RecordBrowserFrameEmitted atomically increments frames_emitted and publishes a session update.
func (s *Service) RecordBrowserFrameEmitted(ctx context.Context, executionJobID string, at time.Time) (BrowserSession, error) {
	bsRepo, err := NewBrowserSessionRepository(s.db)
	if err != nil {
		return BrowserSession{}, err
	}
	if at.IsZero() {
		at = s.Now()
	}
	sess, err := bsRepo.RecordFrameEmitted(ctx, executionJobID, at)
	if err != nil {
		return BrowserSession{}, err
	}
	s.broker.PublishBrowserSession(sess)
	return sess, nil
}

// CloseBrowserSession idempotently closes browser_sessions for executionJobID and notifies live subscribers.
func (s *Service) CloseBrowserSession(ctx context.Context, executionJobID string) (BrowserSession, bool, error) {
	bsRepo, err := NewBrowserSessionRepository(s.db)
	if err != nil {
		return BrowserSession{}, false, err
	}
	sess, ok, err := bsRepo.CloseSession(ctx, executionJobID, s.Now())
	if err != nil || !ok {
		return sess, ok, err
	}
	s.broker.PublishBrowserSession(sess)
	return sess, true, nil
}

// GetBrowserSessionForOwner enforces execution ownership and returns the browser_sessions record.
func (s *Service) GetBrowserSessionForOwner(ctx context.Context, ownerID, executionJobID string) (BrowserSession, error) {
	bsRepo, err := NewBrowserSessionRepository(s.db)
	if err != nil {
		return BrowserSession{}, err
	}
	return bsRepo.GetByExecutionForOwner(ctx, ownerID, executionJobID)
}

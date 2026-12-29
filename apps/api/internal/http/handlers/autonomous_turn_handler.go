package handlers

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

const (
	maxTurnObsBodyBytes = 256 << 10 // 256 KiB (ADR-017)
	maxTurnCmdBodyBytes = 64 << 10  // 64 KiB (ADR-017)
)

// AutonomousTurnHandler serves E7-T03-2 OpenAPI endpoints:
//   - QA read-only: GET /executions/{id}/turns, /turns/recovery, /turns/{seq}
//   - Internal workerBearerAuth ONLY: POST /internal/executions/{id}/turns/observations,
//     POST /turns/commands, GET /turns/{seq}/command, POST /turns/{seq}/result
type AutonomousTurnHandler struct {
	store       *execution.PGAutonomousTurnStore
	execSvc     *execution.Service
	execRepo    *execution.Repository
	db          *sql.DB
	workDirBase string
	coordDeps   *execution.AutonomousCoordinatorDeps
	logger      *slog.Logger
}

// SetCoordinatorDeps attaches live AgentCoordinator dependencies wired by the Control Plane server.
func (h *AutonomousTurnHandler) SetCoordinatorDeps(deps execution.AutonomousCoordinatorDeps) {
	if h == nil {
		return
	}
	cp := deps
	h.coordDeps = &cp
}

// NewAutonomousTurnHandler constructs an AutonomousTurnHandler backed by authoritative PostgreSQL.
func NewAutonomousTurnHandler(
	store *execution.PGAutonomousTurnStore,
	execSvc *execution.Service,
	execRepo *execution.Repository,
	db *sql.DB,
	workDirBase string,
	logger *slog.Logger,
) *AutonomousTurnHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &AutonomousTurnHandler{
		store:       store,
		execSvc:     execSvc,
		execRepo:    execRepo,
		db:          db,
		workDirBase: workDirBase,
		logger:      logger,
	}
}

// AutonomousTurnDTO matches OpenAPI AutonomousTurn (zero plaintext secrets or filesystem paths).
type AutonomousTurnDTO struct {
	Seq                    uint64  `json:"seq"`
	ProjectID              string  `json:"project_id"`
	ExecutionJobID         string  `json:"execution_job_id"`
	AttemptNumber          int     `json:"attempt_number"`
	SessionID              *string `json:"session_id"`
	AgentName              string  `json:"agent_name"`
	State                  string  `json:"state"`
	TerminationReason      *string `json:"termination_reason"`
	ReplayBlocked          bool    `json:"replay_blocked"`
	ObsSeq                 *uint64 `json:"obs_seq"`
	ObsSHA256              *string `json:"obs_sha256"`
	ObservedURLRedacted    string  `json:"observed_url_redacted"`
	TurnStateHash          *string `json:"turn_state_hash"`
	CmdSeq                 *uint64 `json:"cmd_seq"`
	CmdAction              *string `json:"cmd_action"`
	CmdTargetRedacted      string  `json:"cmd_target_redacted"`
	CmdIsMutating          bool    `json:"cmd_is_mutating"`
	ReasoningStep          int     `json:"reasoning_step"`
	ReplanCount            int     `json:"replan_count"`
	RepeatStateCount       int     `json:"repeat_state_count"`
	LLMAttempts            int     `json:"llm_attempts"`
	ToolRetryCount         int     `json:"tool_retry_count"`
	RetryOfSeq             *uint64 `json:"retry_of_seq"`
	ThoughtSummaryRedacted string  `json:"thought_summary_redacted"`
	VerificationStatus     *string `json:"verification_status"`
	ProviderUsed           *string `json:"provider_used"`
	ModelUsed              *string `json:"model_used"`
	TokensIn               int     `json:"tokens_in"`
	TokensOut              int     `json:"tokens_out"`
	ObservedAt             *string `json:"observed_at"`
	CmdIssuedAt            *string `json:"cmd_issued_at"`
	CompletedAt            *string `json:"completed_at"`
}

// AutonomousTurnDetailDTO matches OpenAPI AutonomousTurnDetail.
type AutonomousTurnDetailDTO struct {
	AutonomousTurnDTO
	AIDecision   map[string]any `json:"ai_decision"`
	Replan       map[string]any `json:"replan"`
	Verification map[string]any `json:"verification"`
}

// AutonomousTurnsSummaryDTO matches OpenAPI AutonomousTurnsSummary.
type AutonomousTurnsSummaryDTO struct {
	TotalTurns         int            `json:"total_turns"`
	ReplayBlockedCount int            `json:"replay_blocked_count"`
	TotalTokensIn      int            `json:"total_tokens_in"`
	TotalTokensOut     int            `json:"total_tokens_out"`
	MaxReplanCount     int            `json:"max_replan_count"`
	ByState            map[string]int `json:"by_state"`
}

// PaginatedAutonomousTurnsDTO matches OpenAPI PaginatedAutonomousTurns.
type PaginatedAutonomousTurnsDTO struct {
	ExecutionJobID string                    `json:"execution_job_id"`
	AttemptNumber  int                       `json:"attempt_number"`
	Items          []AutonomousTurnDTO       `json:"items"`
	Summary        AutonomousTurnsSummaryDTO `json:"summary"`
	Pagination     execution.Pagination      `json:"pagination"`
}

func (h *AutonomousTurnHandler) resolveJobAndAttempt(r *http.Request) (execution.Job, int, int, string, string) {
	execID, ok := project.NormalizeUUID(chi.URLParam(r, "executionId"))
	if !ok {
		return execution.Job{}, 0, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid execution identifier"
	}
	job, err := h.execRepo.GetByID(r.Context(), execID)
	if err != nil {
		if errors.Is(err, execution.ErrNotFound) {
			return execution.Job{}, 0, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Execution not found"
		}
		return execution.Job{}, 0, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load execution"
	}
	attempt := job.AttemptNumber
	if raw := strings.TrimSpace(r.URL.Query().Get("attempt_number")); raw != "" {
		v, pErr := strconv.Atoi(raw)
		if pErr != nil || v < 1 || v > 2 {
			return execution.Job{}, 0, http.StatusBadRequest, "VALIDATION_FAILED", "Query parameter attempt_number must be 1 or 2"
		}
		attempt = v
	}
	return job, attempt, 0, "", ""
}

// HandleListTurns handles GET /api/v1/executions/{executionId}/turns (read-only, QA owner only).
func (h *AutonomousTurnHandler) HandleListTurns(w http.ResponseWriter, r *http.Request) {
	if h.store == nil || h.execRepo == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Autonomous turn store unavailable", nil)
		return
	}
	job, attempt, status, code, msg := h.resolveJobAndAttempt(r)
	if status != 0 {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}

	page, limit := 1, 20
	if raw := strings.TrimSpace(r.URL.Query().Get("page")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Query parameter page must be >= 1", nil)
			return
		}
		page = v
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > 100 {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Query parameter limit must be 1..100", nil)
			return
		}
		limit = v
	}
	stateFilter := strings.TrimSpace(r.URL.Query().Get("state"))
	agentFilter := strings.TrimSpace(r.URL.Query().Get("agent_name"))
	var afterSeqFilter *uint64
	if raw := strings.TrimSpace(r.URL.Query().Get("after_seq")); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Query parameter after_seq must be a non-negative integer", nil)
			return
		}
		afterSeqFilter = &v
	}
	var replayFilter *bool
	if raw := strings.TrimSpace(r.URL.Query().Get("replay_blocked")); raw != "" {
		b, err := strconv.ParseBool(raw)
		if err != nil {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Query parameter replay_blocked must be boolean", nil)
			return
		}
		replayFilter = &b
	}

	allTurns, err := h.store.ListTurns(r.Context(), job.ProjectID, job.ID, attempt)
	if err != nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load autonomous turns", nil)
		return
	}

	summary := AutonomousTurnsSummaryDTO{ByState: map[string]int{}}
	filtered := make([]execution.TurnRecord, 0, len(allTurns))
	for _, t := range allTurns {
		summary.TotalTurns++
		summary.TotalTokensIn += t.TokensIn
		summary.TotalTokensOut += t.TokensOut
		if t.ReplayBlocked {
			summary.ReplayBlockedCount++
		}
		if t.ReplanCount > summary.MaxReplanCount {
			summary.MaxReplanCount = t.ReplanCount
		}
		summary.ByState[string(t.State)]++

		if stateFilter != "" && string(t.State) != stateFilter {
			continue
		}
		if agentFilter != "" && t.AgentName != agentFilter {
			continue
		}
		if replayFilter != nil && t.ReplayBlocked != *replayFilter {
			continue
		}
		if afterSeqFilter != nil && t.Seq <= *afterSeqFilter {
			continue
		}
		filtered = append(filtered, t)
	}

	total := len(filtered)
	start := (page - 1) * limit
	if start > total {
		start = total
	}
	end := start + limit
	if end > total {
		end = total
	}
	items := make([]AutonomousTurnDTO, 0, end-start)
	for _, t := range filtered[start:end] {
		items = append(items, toAutonomousTurnDTO(job.ID, attempt, t))
	}
	totalPages := (total + limit - 1) / limit
	httpx.WriteJSON(w, http.StatusOK, PaginatedAutonomousTurnsDTO{
		ExecutionJobID: job.ID,
		AttemptNumber:  attempt,
		Items:          items,
		Summary:        summary,
		Pagination: execution.Pagination{
			Page:       page,
			Limit:      limit,
			TotalItems: total,
			TotalPages: totalPages,
		},
	})
}

// HandleGetTurnRecovery handles GET /api/v1/executions/{executionId}/turns/recovery (strictly read-only).
func (h *AutonomousTurnHandler) HandleGetTurnRecovery(w http.ResponseWriter, r *http.Request) {
	if h.store == nil || h.execRepo == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Autonomous turn store unavailable", nil)
		return
	}
	job, attempt, status, code, msg := h.resolveJobAndAttempt(r)
	if status != 0 {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	snap, err := execution.InspectTurnRecoveryReadOnly(r.Context(), h.store, h.workDirBase, job.ProjectID, job.ID, attempt)
	if err != nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to inspect turn recovery state", nil)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, snap)
}

// HandleGetTurn handles GET /api/v1/executions/{executionId}/turns/{seq} (read-only, QA owner only).
func (h *AutonomousTurnHandler) HandleGetTurn(w http.ResponseWriter, r *http.Request) {
	if h.store == nil || h.execRepo == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Autonomous turn store unavailable", nil)
		return
	}
	job, attempt, status, code, msg := h.resolveJobAndAttempt(r)
	if status != 0 {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	seq, err := strconv.ParseUint(chi.URLParam(r, "seq"), 10, 64)
	if err != nil || seq == 0 {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid turn sequence parameter", nil)
		return
	}
	turns, err := h.store.ListTurns(r.Context(), job.ProjectID, job.ID, attempt)
	if err != nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load turn detail", nil)
		return
	}
	for _, t := range turns {
		if t.Seq == seq {
			var retryOf *uint64
			if t.RetryOfSeq > 0 {
				v := t.RetryOfSeq
				retryOf = &v
			}
			var verifyStatus *string
			if t.VerificationStatus != "" {
				v := t.VerificationStatus
				verifyStatus = &v
			}
			httpx.WriteJSON(w, http.StatusOK, AutonomousTurnDetailDTO{
				AutonomousTurnDTO: toAutonomousTurnDTO(job.ID, attempt, t),
				AIDecision: map[string]any{
					"agent_name":               t.AgentName,
					"llm_attempts":             t.LLMAttempts,
					"provider_used":            nullableStr(t.ProviderUsed),
					"model_used":               nullableStr(t.ModelUsed),
					"tokens_in":                t.TokensIn,
					"tokens_out":               t.TokensOut,
					"thought_summary_redacted": t.ThoughtSummary,
				},
				Replan: map[string]any{
					"reasoning_step":     t.ReasoningStep,
					"replan_count":       t.ReplanCount,
					"repeat_state_count": t.RepeatStateCount,
					"tool_retry_count":   t.ToolRetryCount,
					"retry_of_seq":       retryOf,
				},
				Verification: map[string]any{
					"verification_status":     verifyStatus,
					"referenced_evidence_ids": []string{},
				},
			})
			return
		}
	}
	httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Autonomous turn not found", nil)
}

// ── Internal-Only Worker Endpoints (RequireWorkerAuth + RequireWorkerExecutionMatch) ──

// HandleInternalSubmitObservation handles POST /api/v1/internal/executions/{executionId}/turns/observations.
func (h *AutonomousTurnHandler) HandleInternalSubmitObservation(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.AuthenticatedWorkerFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Worker authentication required", nil)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxTurnObsBodyBytes+1))
	if err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Failed to read observation body", nil)
		return
	}
	if int64(len(raw)) > maxTurnObsBodyBytes {
		httpx.WriteError(w, r, http.StatusRequestEntityTooLarge, "ERR_IPC_QUOTA_EXCEEDED", "Observation exceeds 256 KiB limit", nil)
		return
	}
	var obs execution.TurnObservation
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&obs); err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Malformed observation JSON", nil)
		return
	}
	if obs.SchemaVersion != execution.TurnIPCSchemaVersion || obs.Seq == 0 || !strings.EqualFold(obs.ExecutionID, claims.ExecutionID) || obs.AttemptNumber != claims.AttemptNumber {
		httpx.WriteError(w, r, http.StatusConflict, "ERR_IPC_SEQUENCE_VIOLATION", "Observation identity or schema binding mismatch", nil)
		return
	}
	job, err := h.execRepo.GetByID(r.Context(), claims.ExecutionID)
	if err != nil {
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Execution job not found", nil)
		return
	}
	existing, err := h.store.ListTurns(r.Context(), job.ProjectID, job.ID, claims.AttemptNumber)
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "DB_UNAVAILABLE", "Authoritative turn store unavailable", nil)
		return
	}
	var lastObsSeq uint64
	for _, t := range existing {
		if t.ObsSeq > lastObsSeq {
			lastObsSeq = t.ObsSeq
		}
	}
	if obs.Seq != lastObsSeq+1 {
		httpx.WriteError(w, r, http.StatusConflict, "ERR_IPC_SEQUENCE_VIOLATION", "Observation sequence must be strictly monotonic", nil)
		return
	}
	if strings.TrimSpace(obs.TurnStateHash) == "" || len(obs.TurnStateHash) != 64 {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Observation turn_state_hash must be 64 hex chars", nil)
		return
	}
	sum := sha256.Sum256(raw)
	obsSHA := hex.EncodeToString(sum[:])
	now := time.Now().UTC()
	state := execution.TurnStateObserved
	var verify, term string
	var completed time.Time
	if obs.ObservationType == "barrier" {
		state = execution.TurnStateBlocked
		verify = "BARRIER_BLOCKED"
		term = "BARRIER_BLOCKED"
		completed = now
	}
	rec := execution.TurnRecord{
		Seq:                obs.Seq,
		ProjectID:          job.ProjectID,
		AgentName:          "orchestrator",
		State:              state,
		TerminationReason:  term,
		ObsSeq:             obs.Seq,
		ObsSHA256:          obsSHA,
		ObservedURL:        obs.ObservedURL,
		TurnStateHash:      obs.TurnStateHash,
		ReplanCount:        obs.ReplanCount,
		RepeatStateCount:   obs.RepeatStateCount,
		VerificationStatus: verify,
		ObservedAt:         now,
		CompletedAt:        completed,
	}
	if err := h.store.UpsertTurnTx(r.Context(), job.ID, claims.AttemptNumber, rec); err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "DB_PERSISTENCE_FAILED", "Failed to persist observation authoritatively", nil)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, map[string]any{
		"execution_job_id": job.ID,
		"attempt_number":   claims.AttemptNumber,
		"seq":              obs.Seq,
		"state":            string(state),
		"obs_sha256":       obsSHA,
	})
}

// HandleInternalIssueCommand handles POST /api/v1/internal/executions/{executionId}/turns/commands.
func (h *AutonomousTurnHandler) HandleInternalIssueCommand(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.AuthenticatedWorkerFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Worker authentication required", nil)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxTurnCmdBodyBytes+1))
	if err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Failed to read command body", nil)
		return
	}
	if int64(len(raw)) > maxTurnCmdBodyBytes {
		httpx.WriteError(w, r, http.StatusRequestEntityTooLarge, "ERR_IPC_QUOTA_EXCEEDED", "Command exceeds 64 KiB limit", nil)
		return
	}
	var cmd execution.TurnCommand
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cmd); err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Malformed command JSON", nil)
		return
	}
	if cmd.Seq == 0 || !execution.IsValidTurnAction(cmd.Action) {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid command sequence or action", nil)
		return
	}
	job, err := h.execRepo.GetByID(r.Context(), claims.ExecutionID)
	if err != nil {
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Execution job not found", nil)
		return
	}
	if execution.IsTerminal(job.Status) || job.Status == execution.StatusCancelled {
		httpx.WriteError(w, r, http.StatusConflict, "INVALID_STATE_TRANSITION", "Execution job is no longer active", nil)
		return
	}
	existingTurns, err := h.store.ListTurns(r.Context(), job.ProjectID, job.ID, claims.AttemptNumber)
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "DB_UNAVAILABLE", "Authoritative turn store unavailable", nil)
		return
	}
	var lastCmdSeq uint64
	for _, t := range existingTurns {
		if t.CmdSeq > lastCmdSeq {
			lastCmdSeq = t.CmdSeq
		}
	}
	if cmd.Seq != lastCmdSeq+1 {
		httpx.WriteError(w, r, http.StatusConflict, "ERR_IPC_SEQUENCE_VIOLATION", "Command sequence must be strictly monotonic", nil)
		return
	}
	// Live approval + read_only fail-closed policy enforcement; NEVER trust caller cmd.IsMutating.
	var envJSON []byte
	var appStatus string
	var appExpires, appInvalidated sql.NullTime
	if qErr := h.db.QueryRowContext(r.Context(), `
		SELECT a.status, a.expires_at, a.invalidated_at, COALESCE(a.plan_snapshot->'plan'->'autonomous_envelope', '{}'::jsonb)
		  FROM approvals a WHERE a.id = $1::uuid`, job.ApprovalID).Scan(&appStatus, &appExpires, &appInvalidated, &envJSON); qErr != nil {
		httpx.WriteError(w, r, http.StatusConflict, "APPROVAL_INVALID", "Unable to verify live approval", nil)
		return
	}
	if appStatus != "Approved" || appInvalidated.Valid || !appExpires.Valid || !appExpires.Time.After(time.Now().UTC()) {
		httpx.WriteError(w, r, http.StatusConflict, "APPROVAL_EXPIRED", "Approval is not active", nil)
		return
	}
	var env planhash.AutonomousEnvelope
	if len(envJSON) > 2 {
		_ = json.Unmarshal(envJSON, &env)
	}
	derivedMutating, risk, polErr := execution.ClassifyTurnActionMutation(cmd, execution.ElementRiskContext{}, env.ExcludePaths, &env)
	if polErr != nil {
		httpx.WriteError(w, r, http.StatusConflict, planhash.ErrCodeEnvelopeExpansionRequiresApproval, "Command rejected by mutation policy", nil)
		return
	}
	if env.MutationPolicy == planhash.MutationPolicyReadOnly && (derivedMutating || (cmd.Action == "goto" && risk != execution.EndpointRiskSafeReadOnly)) {
		httpx.WriteError(w, r, http.StatusConflict, planhash.ErrCodeEnvelopeExpansionRequiresApproval, "Mutating or side-effecting command blocked under read_only policy", nil)
		return
	}
	now := time.Now().UTC()
	obsSeq := cmd.ExpectedObsSeq
	if obsSeq == 0 {
		obsSeq = cmd.Seq
	}
	rec := execution.TurnRecord{
		Seq:           cmd.Seq,
		ProjectID:     job.ProjectID,
		AgentName:     "automation_agent",
		State:         execution.TurnStateCmdIssued,
		ObsSeq:        obsSeq,
		CmdSeq:        cmd.Seq,
		CmdAction:     cmd.Action,
		CmdTarget:     execution.RedactExecutionText(firstNonEmptyHandler(cmd.TargetURL, cmd.Target), 512),
		CmdIsMutating: derivedMutating,
		CmdIssuedAt:   now,
	}
	if err := h.store.UpsertTurnTx(r.Context(), job.ID, claims.AttemptNumber, rec); err != nil {
		if errors.Is(err, execution.ErrIPCReplayForbidden) || errors.Is(err, execution.ErrTurnStateRegression) {
			httpx.WriteError(w, r, http.StatusConflict, "ERR_IPC_REPLAY_FORBIDDEN", "Duplicate or regressive turn command rejected", nil)
			return
		}
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "DB_PERSISTENCE_FAILED", "Failed to commit CMD_ISSUED authoritatively", nil)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, map[string]any{
		"execution_job_id": job.ID,
		"attempt_number":   claims.AttemptNumber,
		"seq":              cmd.Seq,
		"state":            string(execution.TurnStateCmdIssued),
		"cmd_action":       cmd.Action,
		"cmd_is_mutating":  derivedMutating,
	})
}

// HandleInternalGetCommand handles GET /api/v1/internal/executions/{executionId}/turns/{seq}/command.
func (h *AutonomousTurnHandler) HandleInternalGetCommand(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.AuthenticatedWorkerFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Worker authentication required", nil)
		return
	}
	seq, err := strconv.ParseUint(chi.URLParam(r, "seq"), 10, 64)
	if err != nil || seq == 0 {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid turn sequence parameter", nil)
		return
	}
	job, err := h.execRepo.GetByID(r.Context(), claims.ExecutionID)
	if err != nil {
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Execution job not found", nil)
		return
	}
	turns, err := h.store.ListTurns(r.Context(), job.ProjectID, job.ID, claims.AttemptNumber)
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "DB_UNAVAILABLE", "Authoritative turn store unavailable", nil)
		return
	}
	for _, t := range turns {
		if t.Seq == seq {
			httpx.WriteJSON(w, http.StatusOK, map[string]any{
				"execution_job_id":    job.ID,
				"attempt_number":      claims.AttemptNumber,
				"seq":                 t.Seq,
				"state":               string(t.State),
				"cmd_action":          nullableStr(t.CmdAction),
				"cmd_target_redacted": t.CmdTarget,
				"cmd_is_mutating":     t.CmdIsMutating,
				"replay_blocked":      t.ReplayBlocked,
			})
			return
		}
	}
	httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Turn command not found", nil)
}

// HandleInternalSubmitResult handles POST /api/v1/internal/executions/{executionId}/turns/{seq}/result.
func (h *AutonomousTurnHandler) HandleInternalSubmitResult(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.AuthenticatedWorkerFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Worker authentication required", nil)
		return
	}
	seq, err := strconv.ParseUint(chi.URLParam(r, "seq"), 10, 64)
	if err != nil || seq == 0 {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid turn sequence parameter", nil)
		return
	}
	var body struct {
		State              string `json:"state"`
		VerificationStatus string `json:"verification_status"`
		TerminationReason  string `json:"termination_reason"`
		ReplayBlocked      bool   `json:"replay_blocked"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Malformed turn result JSON", nil)
		return
	}
	job, err := h.execRepo.GetByID(r.Context(), claims.ExecutionID)
	if err != nil {
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Execution job not found", nil)
		return
	}
	rec := execution.TurnRecord{
		Seq:                seq,
		ProjectID:          job.ProjectID,
		AgentName:          "automation_agent",
		State:              execution.TurnState(strings.TrimSpace(body.State)),
		VerificationStatus: strings.TrimSpace(body.VerificationStatus),
		TerminationReason:  strings.TrimSpace(body.TerminationReason),
		ReplayBlocked:      body.ReplayBlocked,
		CompletedAt:        time.Now().UTC(),
	}
	if err := h.store.UpsertTurnTx(r.Context(), job.ID, claims.AttemptNumber, rec); err != nil {
		if errors.Is(err, execution.ErrTurnStateRegression) || errors.Is(err, execution.ErrIPCReplayForbidden) {
			httpx.WriteError(w, r, http.StatusConflict, "INVALID_STATE_TRANSITION", "Invalid turn state transition or replay unlock", nil)
			return
		}
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Failed to persist turn result", nil)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"execution_job_id": job.ID,
		"attempt_number":   claims.AttemptNumber,
		"seq":              seq,
		"state":            string(rec.State),
		"replay_blocked":   rec.ReplayBlocked,
	})
}

// LookupOwner satisfies middleware.RequireResourceOwner using execution ownership.
func (h *AutonomousTurnHandler) LookupOwner(ctx context.Context, r *http.Request) (string, error) {
	if h.execSvc == nil {
		return "", errors.New("execution service unavailable")
	}
	ownerID, err := h.execSvc.LookupExecutionOwnerID(ctx, chi.URLParam(r, "executionId"))
	if errors.Is(err, execution.ErrNotFound) {
		return "", middleware.ErrResourceNotFound
	}
	return ownerID, err
}

func toAutonomousTurnDTO(execID string, attempt int, t execution.TurnRecord) AutonomousTurnDTO {
	var obsSeq, cmdSeq, retryOf *uint64
	if t.ObsSeq > 0 {
		v := t.ObsSeq
		obsSeq = &v
	}
	if t.CmdSeq > 0 {
		v := t.CmdSeq
		cmdSeq = &v
	}
	if t.RetryOfSeq > 0 {
		v := t.RetryOfSeq
		retryOf = &v
	}
	var obsAt, cmdAt, doneAt *string
	if !t.ObservedAt.IsZero() {
		s := t.ObservedAt.UTC().Format(time.RFC3339Nano)
		obsAt = &s
	}
	if !t.CmdIssuedAt.IsZero() {
		s := t.CmdIssuedAt.UTC().Format(time.RFC3339Nano)
		cmdAt = &s
	}
	if !t.CompletedAt.IsZero() {
		s := t.CompletedAt.UTC().Format(time.RFC3339Nano)
		doneAt = &s
	}
	return AutonomousTurnDTO{
		Seq:                    t.Seq,
		ProjectID:              t.ProjectID,
		ExecutionJobID:         execID,
		AttemptNumber:          attempt,
		SessionID:              nullableStr(t.SessionID),
		AgentName:              t.AgentName,
		State:                  string(t.State),
		TerminationReason:      nullableStr(t.TerminationReason),
		ReplayBlocked:          t.ReplayBlocked,
		ObsSeq:                 obsSeq,
		ObsSHA256:              nullableStr(t.ObsSHA256),
		ObservedURLRedacted:    t.ObservedURL,
		TurnStateHash:          nullableStr(t.TurnStateHash),
		CmdSeq:                 cmdSeq,
		CmdAction:              nullableStr(t.CmdAction),
		CmdTargetRedacted:      t.CmdTarget,
		CmdIsMutating:          t.CmdIsMutating,
		ReasoningStep:          t.ReasoningStep,
		ReplanCount:            t.ReplanCount,
		RepeatStateCount:       t.RepeatStateCount,
		LLMAttempts:            t.LLMAttempts,
		ToolRetryCount:         t.ToolRetryCount,
		RetryOfSeq:             retryOf,
		ThoughtSummaryRedacted: t.ThoughtSummary,
		VerificationStatus:     nullableStr(t.VerificationStatus),
		ProviderUsed:           nullableStr(t.ProviderUsed),
		ModelUsed:              nullableStr(t.ModelUsed),
		TokensIn:               t.TokensIn,
		TokensOut:              t.TokensOut,
		ObservedAt:             obsAt,
		CmdIssuedAt:            cmdAt,
		CompletedAt:            doneAt,
	}
}

func nullableStr(s string) *string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	v := s
	return &v
}

func firstNonEmptyHandler(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

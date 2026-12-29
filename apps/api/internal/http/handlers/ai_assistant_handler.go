package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/secassessment"
	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
)

const (
	aiMaxPromptRunes = 16000
	aiCallTimeout    = 45 * time.Second
)

// AISessionDTO matches OpenAPI AISession.
type AISessionDTO struct {
	ID             string  `json:"id"`
	ProjectID      *string `json:"project_id"`
	UserID         string  `json:"user_id"`
	SessionPurpose string  `json:"session_purpose"`
	Title          string  `json:"title"`
	PrivacyMode    string  `json:"privacy_mode"`
	TotalTokensIn  int64   `json:"total_tokens_in"`
	TotalTokensOut int64   `json:"total_tokens_out"`
	CreatedAt      string  `json:"created_at"`
}

// AIMessageDTO matches OpenAPI AIMessage.
type AIMessageDTO struct {
	ID                    string          `json:"id"`
	SessionID             string          `json:"session_id"`
	Role                  string          `json:"role"`
	AgentName             *string         `json:"agent_name"`
	ProviderUsed          *string         `json:"provider_used"`
	ModelUsed             *string         `json:"model_used"`
	Content               string          `json:"content"`
	StructuredPayload     json.RawMessage `json:"structured_payload"`
	ReferencedEvidenceIDs []string        `json:"referenced_evidence_ids"`
	CreatedAt             string          `json:"created_at"`
}

// AISessionDetailDTO matches OpenAPI AISessionDetail.
type AISessionDetailDTO struct {
	AISessionDTO
	Messages []AIMessageDTO `json:"messages"`
}

// RoutingInfoDTO reports actual provider routing metadata without exposing secrets.
type RoutingInfoDTO struct {
	Provider     string `json:"provider"`
	Model        string `json:"model"`
	DegradedMode bool   `json:"degraded_mode"`
}

// AIAssistantHandler serves /api/v1/ai/sessions*, /explorations/{id}/generate-test-cases,
// /projects/{id}/ai/generate-plan, and /executions/{id}/ai/analyze.
type AIAssistantHandler struct {
	db        *sql.DB
	completer secassessment.AICompleter
	planSvc   *plan.Service
	audit     *auditlog.Service
	logger    *slog.Logger
}

// NewAIAssistantHandler constructs an AIAssistantHandler backed by PostgreSQL and BYOAI router.
func NewAIAssistantHandler(
	db *sql.DB,
	completer secassessment.AICompleter,
	planSvc *plan.Service,
	audit *auditlog.Service,
	logger *slog.Logger,
) *AIAssistantHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &AIAssistantHandler{
		db:        db,
		completer: completer,
		planSvc:   planSvc,
		audit:     audit,
		logger:    logger,
	}
}

// RequireValidSessionID rejects malformed UUID sessionId path params with 400.
func (h *AIAssistantHandler) RequireValidSessionID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := chi.URLParam(r, "sessionId")
		if _, ok := project.NormalizeUUID(raw); !ok {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid sessionId UUID", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// LookupSessionOwner returns the user_id owner for an ai_sessions row.
func (h *AIAssistantHandler) LookupSessionOwner(ctx context.Context, r *http.Request) (string, error) {
	id, ok := project.NormalizeUUID(chi.URLParam(r, "sessionId"))
	if !ok {
		return "", project.ErrValidation
	}
	var owner string
	err := h.db.QueryRowContext(ctx, `SELECT user_id::text FROM ai_sessions WHERE id = $1::uuid`, id).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return "", middleware.ErrResourceNotFound
	}
	if err != nil {
		return "", err
	}
	return owner, nil
}

// HandleListSessions handles GET /api/v1/ai/sessions.
func (h *AIAssistantHandler) HandleListSessions(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	page, limit := parsePageLimit(r)
	var projectFilter *string
	if raw := strings.TrimSpace(r.URL.Query().Get("project_id")); raw != "" {
		norm, ok := project.NormalizeUUID(raw)
		if !ok {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid project_id UUID", nil)
			return
		}
		projectFilter = &norm
	}

	args := []any{u.ID}
	where := `user_id = $1::uuid`
	if projectFilter != nil {
		args = append(args, *projectFilter)
		where += fmt.Sprintf(` AND project_id = $%d::uuid`, len(args))
	}

	var total int
	if err := h.db.QueryRowContext(r.Context(), `SELECT COUNT(*)::int FROM ai_sessions WHERE `+where, args...).Scan(&total); err != nil {
		h.logger.Error("ai_sessions_count_failed", slog.String("request_id", chimw.GetReqID(r.Context())), slog.String("err", err.Error()))
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list AI sessions", nil)
		return
	}

	args = append(args, limit, (page-1)*limit)
	rows, err := h.db.QueryContext(r.Context(), fmt.Sprintf(`
		SELECT id::text, project_id::text, user_id::text, session_purpose, title, privacy_mode,
		       total_tokens_in, total_tokens_out, created_at
		FROM ai_sessions
		WHERE %s
		ORDER BY updated_at DESC, created_at DESC
		LIMIT $%d OFFSET $%d`, where, len(args)-1, len(args)), args...)
	if err != nil {
		h.logger.Error("ai_sessions_list_failed", slog.String("request_id", chimw.GetReqID(r.Context())), slog.String("err", err.Error()))
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list AI sessions", nil)
		return
	}
	defer func() { _ = rows.Close() }()

	items := []AISessionDTO{}
	for rows.Next() {
		var s AISessionDTO
		var pid sql.NullString
		var ca time.Time
		if err := rows.Scan(&s.ID, &pid, &s.UserID, &s.SessionPurpose, &s.Title, &s.PrivacyMode, &s.TotalTokensIn, &s.TotalTokensOut, &ca); err != nil {
			httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to read AI session", nil)
			return
		}
		if pid.Valid {
			v := pid.String
			s.ProjectID = &v
		}
		s.CreatedAt = ca.UTC().Format(time.RFC3339)
		items = append(items, s)
	}
	totalPages := 0
	if total > 0 {
		totalPages = (total + limit - 1) / limit
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"items": items,
		"pagination": map[string]int{
			"page":        page,
			"limit":       limit,
			"total_items": total,
			"total_pages": totalPages,
		},
	})
}

// HandleCreateSession handles POST /api/v1/ai/sessions.
func (h *AIAssistantHandler) HandleCreateSession(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	var req struct {
		ProjectID      *string `json:"project_id"`
		SessionPurpose string  `json:"session_purpose"`
		Title          string  `json:"title"`
		PrivacyMode    string  `json:"privacy_mode"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 16*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid create session payload", nil)
		return
	}
	title := strings.TrimSpace(req.Title)
	if l := utf8.RuneCountInString(title); l < 2 || l > 200 {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "title must be between 2 and 200 characters", nil)
		return
	}
	switch req.SessionPurpose {
	case "assistant_chat", "test_planning", "result_analysis", "source_audit", "report_generation":
	default:
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Unsupported session_purpose", nil)
		return
	}
	privacy := strings.TrimSpace(req.PrivacyMode)
	if privacy == "" {
		privacy = "standard"
	}
	if privacy != "standard" && privacy != "local_only" {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "privacy_mode must be standard or local_only", nil)
		return
	}

	var pidArg any
	if req.ProjectID != nil && strings.TrimSpace(*req.ProjectID) != "" {
		pid, ok := project.NormalizeUUID(*req.ProjectID)
		if !ok {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid project_id UUID", nil)
			return
		}
		var owner string
		err := h.db.QueryRowContext(r.Context(), `SELECT created_by::text FROM projects WHERE id = $1::uuid`, pid).Scan(&owner)
		if errors.Is(err, sql.ErrNoRows) {
			httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Project not found", nil)
			return
		}
		if err != nil {
			httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to verify project ownership", nil)
			return
		}
		if owner != u.ID {
			httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "Caller does not own project", nil)
			return
		}
		pidArg = pid
	}

	var out AISessionDTO
	var pid sql.NullString
	var ca time.Time
	err := h.db.QueryRowContext(r.Context(), `
		INSERT INTO ai_sessions (project_id, user_id, session_purpose, title, privacy_mode)
		VALUES ($1::uuid, $2::uuid, $3, $4, $5)
		RETURNING id::text, project_id::text, user_id::text, session_purpose, title, privacy_mode,
		          total_tokens_in, total_tokens_out, created_at`,
		pidArg, u.ID, req.SessionPurpose, title, privacy,
	).Scan(&out.ID, &pid, &out.UserID, &out.SessionPurpose, &out.Title, &out.PrivacyMode, &out.TotalTokensIn, &out.TotalTokensOut, &ca)
	if err != nil {
		h.logger.Error("ai_session_create_failed", slog.String("request_id", chimw.GetReqID(r.Context())), slog.String("err", err.Error()))
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to create AI session", nil)
		return
	}
	if pid.Valid {
		v := pid.String
		out.ProjectID = &v
	}
	out.CreatedAt = ca.UTC().Format(time.RFC3339)
	httpx.WriteJSON(w, http.StatusCreated, out)
}

// HandleGetSession handles GET /api/v1/ai/sessions/{sessionId}.
func (h *AIAssistantHandler) HandleGetSession(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	sid := chi.URLParam(r, "sessionId")
	detail, err := h.loadSessionDetail(r.Context(), sid, u.ID)
	if errors.Is(err, project.ErrNotFound) {
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "AI session not found", nil)
		return
	}
	if errors.Is(err, project.ErrForbidden) {
		httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "Caller does not own AI session", nil)
		return
	}
	if err != nil {
		h.logger.Error("ai_session_get_failed", slog.String("request_id", chimw.GetReqID(r.Context())), slog.String("err", err.Error()))
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load AI session", nil)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, detail)
}

// HandleSendMessage handles POST /api/v1/ai/sessions/{sessionId}/messages.
func (h *AIAssistantHandler) HandleSendMessage(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.completer == nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "AI_PROVIDER_UNAVAILABLE", "AI provider router is not configured", nil)
		return
	}
	sid := chi.URLParam(r, "sessionId")
	detail, err := h.loadSessionDetail(r.Context(), sid, u.ID)
	if errors.Is(err, project.ErrNotFound) {
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "AI session not found", nil)
		return
	}
	if errors.Is(err, project.ErrForbidden) {
		httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "Caller does not own AI session", nil)
		return
	}
	if err != nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load AI session", nil)
		return
	}

	var req struct {
		Content   string `json:"content"`
		AgentHint string `json:"agent_hint"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 64*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid message payload", nil)
		return
	}
	content := strings.TrimSpace(req.Content)
	if l := utf8.RuneCountInString(content); l < 1 || l > aiMaxPromptRunes {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "content must be between 1 and 16000 characters", nil)
		return
	}
	agentName := strings.TrimSpace(req.AgentHint)
	if agentName == "" {
		agentName = "orchestrator"
	}
	switch agentName {
	case "orchestrator", "qa_agent", "automation_agent", "security_agent", "source_audit_agent", "reporting_agent":
	default:
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Unsupported agent_hint", nil)
		return
	}

	msgs := []orch.ChatMessage{
		{
			Role: "system",
			Content: "You are SENTRIQ's governed QA and AppSec assistant. " +
				"You may analyze evidence and suggest draft test scenarios, but you MUST NEVER claim to execute Docker workers, mutate raw findings, confirm vulnerabilities, or bypass Approval Center.",
		},
	}
	// Include last 12 messages for bounded conversation continuity.
	start := 0
	if len(detail.Messages) > 12 {
		start = len(detail.Messages) - 12
	}
	for _, m := range detail.Messages[start:] {
		if m.Role == "user" || m.Role == "assistant" {
			msgs = append(msgs, orch.ChatMessage{Role: m.Role, Content: m.Content})
		}
	}
	msgs = append(msgs, orch.ChatMessage{Role: "user", Content: content})

	temp := 0.2
	callCtx, cancel := context.WithTimeout(r.Context(), aiCallTimeout)
	defer cancel()
	resp, meta, callErr := h.completer.Complete(callCtx, router.Caller{UserID: u.ID, IsOwner: u.IsOwner}, router.Selection{
		Task:         "chat",
		Confidential: detail.PrivacyMode == "local_only",
	}, orch.ChatRequest{
		Messages:    msgs,
		MaxTokens:   1024,
		Temperature: &temp,
	})
	if callErr != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "AI_PROVIDER_UNAVAILABLE", "No configured AI provider could satisfy the request: "+callErr.Error(), nil)
		return
	}

	tx, err := h.db.BeginTx(r.Context(), nil)
	if err != nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to start message transaction", nil)
		return
	}
	defer func() { _ = tx.Rollback() }()

	var userMsg AIMessageDTO
	var uCA time.Time
	if err := tx.QueryRowContext(r.Context(), `
		INSERT INTO ai_messages (session_id, role, content)
		VALUES ($1::uuid, 'user', $2)
		RETURNING id::text, session_id::text, role, content, created_at`,
		sid, content,
	).Scan(&userMsg.ID, &userMsg.SessionID, &userMsg.Role, &userMsg.Content, &uCA); err != nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to persist user message", nil)
		return
	}
	userMsg.CreatedAt = uCA.UTC().Format(time.RFC3339)
	userMsg.ReferencedEvidenceIDs = []string{}

	prov := string(meta.AdapterKind)
	model := meta.ModelID
	var asstMsg AIMessageDTO
	var aCA time.Time
	if err := tx.QueryRowContext(r.Context(), `
		INSERT INTO ai_messages (session_id, role, agent_name, provider_used, model_used, content)
		VALUES ($1::uuid, 'assistant', $2, $3, $4, $5)
		RETURNING id::text, session_id::text, role, content, created_at`,
		sid, agentName, prov, model, strings.TrimSpace(resp.Content),
	).Scan(&asstMsg.ID, &asstMsg.SessionID, &asstMsg.Role, &asstMsg.Content, &aCA); err != nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to persist assistant message", nil)
		return
	}
	asstMsg.AgentName = &agentName
	asstMsg.ProviderUsed = &prov
	asstMsg.ModelUsed = &model
	asstMsg.CreatedAt = aCA.UTC().Format(time.RFC3339)
	asstMsg.ReferencedEvidenceIDs = []string{}

	if _, err := tx.ExecContext(r.Context(), `
		UPDATE ai_sessions
		SET total_tokens_in = total_tokens_in + $2,
		    total_tokens_out = total_tokens_out + $3,
		    updated_at = NOW()
		WHERE id = $1::uuid`,
		sid, int64(resp.TokensIn), int64(resp.TokensOut),
	); err != nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to update session token usage", nil)
		return
	}
	if err := tx.Commit(); err != nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to commit AI message", nil)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"session_id":        sid,
		"user_message":      userMsg,
		"assistant_message": asstMsg,
		"routing_info": RoutingInfoDTO{
			Provider:     prov,
			Model:        model,
			DegradedMode: false,
		},
	})
}

// HandleGenerateExplorationTestCases handles POST /api/v1/explorations/{explorationId}/generate-test-cases.
func (h *AIAssistantHandler) HandleGenerateExplorationTestCases(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.completer == nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "AI_PROVIDER_UNAVAILABLE", "AI provider router is not configured", nil)
		return
	}
	expID := chi.URLParam(r, "explorationId")
	var req struct {
		Objective        string   `json:"objective"`
		PreferredPrivacy string   `json:"preferred_privacy"`
		Classifications  []string `json:"classifications"`
		MaxTestCases     int      `json:"max_test_cases"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		dec := json.NewDecoder(io.LimitReader(r.Body, 32*1024))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid generate-test-cases payload", nil)
			return
		}
	}
	if req.MaxTestCases <= 0 {
		req.MaxTestCases = 20
	}
	if req.MaxTestCases > 200 {
		req.MaxTestCases = 200
	}
	privacy := strings.TrimSpace(req.PreferredPrivacy)
	if privacy == "" {
		privacy = "standard"
	}

	var projectID, targetID string
	err := h.db.QueryRowContext(r.Context(), `
		SELECT e.project_id::text, e.target_id::text
		FROM explorations e
		JOIN projects p ON p.id = e.project_id
		WHERE e.id = $1::uuid AND p.created_by = $2::uuid`, expID, u.ID,
	).Scan(&projectID, &targetID)
	if errors.Is(err, sql.ErrNoRows) {
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Exploration not found", nil)
		return
	}
	if err != nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load exploration", nil)
		return
	}

	var receiptExists bool
	_ = h.db.QueryRowContext(r.Context(), `
		SELECT EXISTS (SELECT 1 FROM exploration_inventory_receipts WHERE project_id = $1::uuid AND exploration_id = $2::uuid)`,
		projectID, expID,
	).Scan(&receiptExists)
	if !receiptExists {
		httpx.WriteError(w, r, http.StatusConflict, "INVENTORY_RECEIPT_REQUIRED", "Exploration must have an accepted inventory receipt before generating element-linked test cases", nil)
		return
	}

	type elemRow struct {
		ID         string `json:"-"`
		ElementUID string `json:"element_uid"`
		Type       string `json:"element_type"`
		Name       string `json:"accessible_name"`
		Locator    string `json:"locator_strategy"`
		Risk       string `json:"interaction_risk"`
	}
	rows, err := h.db.QueryContext(r.Context(), `
		SELECT id::text, element_uid, element_type, accessible_name, locator_strategy, interaction_risk
		FROM interactive_elements
		WHERE project_id = $1::uuid AND target_id = $2::uuid
		  AND discovery_status = 'ACTIVE' AND scope_status = 'IN_SCOPE'
		  AND disposition_status = 'PENDING'
		ORDER BY created_at ASC
		LIMIT $3`, projectID, targetID, req.MaxTestCases)
	if err != nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load interactive elements", nil)
		return
	}
	defer func() { _ = rows.Close() }()

	validByUID := map[string]elemRow{}
	elems := []elemRow{}
	for rows.Next() {
		var er elemRow
		if err := rows.Scan(&er.ID, &er.ElementUID, &er.Type, &er.Name, &er.Locator, &er.Risk); err != nil {
			httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to read interactive elements", nil)
			return
		}
		validByUID[er.ElementUID] = er
		elems = append(elems, er)
	}
	if len(elems) == 0 {
		httpx.WriteError(w, r, http.StatusConflict, "NO_PENDING_ELEMENTS", "No PENDING ACTIVE IN_SCOPE interactive elements remain for this exploration", nil)
		return
	}

	elemsJSON, _ := json.Marshal(elems)
	prompt := fmt.Sprintf(
		"Generate concise draft QA test cases as JSON object {\"cases\":[{\"element_uids\":[\"...\"],\"classification\":\"Positive|Negative|Boundary|Edge Case\",\"title\":\"...\",\"objective\":\"...\",\"expected_result\":\"...\",\"priority\":\"Critical|High|Medium|Low\"}]}. "+
			"Rules: ONLY reference element_uid values present in the input inventory. NEVER invent selectors or URLs. Objective: %s\nInventory: %s",
		strings.TrimSpace(req.Objective), string(elemsJSON),
	)

	temp := 0.1
	callCtx, cancel := context.WithTimeout(r.Context(), aiCallTimeout)
	defer cancel()
	resp, meta, callErr := h.completer.Complete(callCtx, router.Caller{UserID: u.ID, IsOwner: u.IsOwner}, router.Selection{
		Task:         "test_planning",
		Confidential: privacy == "local_only",
	}, orch.ChatRequest{
		Messages: []orch.ChatMessage{
			{Role: "system", Content: "Return strictly valid JSON only matching the requested schema. No markdown fences."},
			{Role: "user", Content: prompt},
		},
		MaxTokens:       2048,
		Temperature:     &temp,
		JSONMode:        true,
		DisableThinking: true,
	})
	if callErr != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "AI_PROVIDER_UNAVAILABLE", "AI provider unavailable for test case generation: "+callErr.Error(), nil)
		return
	}

	rawJSON := extractFirstJSONObject(resp.Content)
	var parsed struct {
		Cases []struct {
			ElementUIDs    []string `json:"element_uids"`
			Classification string   `json:"classification"`
			Title          string   `json:"title"`
			Objective      string   `json:"objective"`
			ExpectedResult string   `json:"expected_result"`
			Priority       string   `json:"priority"`
		} `json:"cases"`
	}
	if err := json.Unmarshal([]byte(rawJSON), &parsed); err != nil || len(parsed.Cases) == 0 {
		httpx.WriteError(w, r, http.StatusUnprocessableEntity, "AI_OUTPUT_INVALID", "AI output did not produce valid grounded test cases", nil)
		return
	}

	tx, err := h.db.BeginTx(r.Context(), nil)
	if err != nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to start transaction", nil)
		return
	}
	defer func() { _ = tx.Rollback() }()

	var sessionID string
	if err := tx.QueryRowContext(r.Context(), `
		INSERT INTO ai_sessions (project_id, user_id, session_purpose, title, privacy_mode, total_tokens_in, total_tokens_out)
		VALUES ($1::uuid, $2::uuid, 'test_planning', $3, $4, $5, $6)
		RETURNING id::text`,
		projectID, u.ID, "QA Agent: Generate Cases from Exploration "+expID[:8], privacy, int64(resp.TokensIn), int64(resp.TokensOut),
	).Scan(&sessionID); err != nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to record AI session", nil)
		return
	}

	createdIDs := []string{}
	linkedElems := map[string]struct{}{}
	classSummary := map[string]int{}

	for i, c := range parsed.Cases {
		if i >= req.MaxTestCases {
			break
		}
		validElemIDs := []string{}
		for _, uid := range c.ElementUIDs {
			if er, ok := validByUID[strings.TrimSpace(uid)]; ok {
				validElemIDs = append(validElemIDs, er.ID)
			}
		}
		if len(validElemIDs) == 0 {
			continue
		}
		cls := strings.TrimSpace(c.Classification)
		switch cls {
		case "Positive", "Negative", "Boundary", "Edge Case":
		default:
			cls = "Positive"
		}
		prio := strings.TrimSpace(c.Priority)
		switch prio {
		case "Critical", "High", "Medium", "Low":
		default:
			prio = "Medium"
		}
		title := strings.TrimSpace(c.Title)
		if title == "" {
			continue
		}
		if len(title) > 240 {
			title = title[:240]
		}
		expected := strings.TrimSpace(c.ExpectedResult)
		if expected == "" {
			expected = "Element responds as expected without errors."
		}
		code := fmt.Sprintf("TC-AI-%s-%03d", expID[:4], i+1)
		var tcID string
		if err := tx.QueryRowContext(r.Context(), `
			INSERT INTO test_cases (
				project_id, target_id, test_case_code, classification, title, objective,
				source_type, review_status, priority, expected_result, created_by
			) VALUES (
				$1::uuid, $2::uuid, $3, $4, $5, $6,
				'ai_recommended', 'ai_suggested', $7, $8, $9::uuid
			) RETURNING id::text`,
			projectID, targetID, code, cls, title, strings.TrimSpace(c.Objective), prio, expected, u.ID,
		).Scan(&tcID); err != nil {
			continue
		}
		createdIDs = append(createdIDs, tcID)
		classSummary[cls]++
		for _, eid := range validElemIDs {
			if _, err := tx.ExecContext(r.Context(), `
				INSERT INTO test_case_element_links (project_id, test_case_id, interactive_element_id, link_source, created_by)
				VALUES ($1::uuid, $2::uuid, $3::uuid, 'qa_agent', $4::uuid)
				ON CONFLICT DO NOTHING`, projectID, tcID, eid, u.ID,
			); err != nil {
				continue
			}
			_, _ = tx.ExecContext(r.Context(), `
				UPDATE interactive_elements
				SET disposition_status = 'HAS_TEST_CASE',
				    disposition_reason_code = NULL,
				    disposition_reason_detail = NULL
				WHERE id = $1::uuid AND project_id = $2::uuid`, eid, projectID)
			linkedElems[eid] = struct{}{}
		}
	}

	var pendingCount int
	_ = tx.QueryRowContext(r.Context(), `
		SELECT COUNT(*)::int FROM interactive_elements
		WHERE project_id = $1::uuid AND target_id = $2::uuid
		  AND discovery_status = 'ACTIVE' AND scope_status = 'IN_SCOPE'
		  AND disposition_status = 'PENDING'`, projectID, targetID,
	).Scan(&pendingCount)

	if err := tx.Commit(); err != nil {
		httpx.WriteError(w, r, http.StatusConflict, "INVARIANT_VIOLATION", "Failed to commit element-linked test cases: "+err.Error(), nil)
		return
	}

	httpx.WriteJSON(w, http.StatusCreated, map[string]any{
		"session_id":             sessionID,
		"exploration_id":         expID,
		"generated_count":        len(createdIDs),
		"linked_elements_count":  len(linkedElems),
		"pending_in_scope_count": pendingCount,
		"created_test_case_ids":  createdIDs,
		"classifications_summary": classSummary,
		"routing_info": RoutingInfoDTO{
			Provider:     string(meta.AdapterKind),
			Model:        meta.ModelID,
			DegradedMode: false,
		},
	})
}

// HandleGeneratePlan handles POST /api/v1/projects/{projectId}/ai/generate-plan.
func (h *AIAssistantHandler) HandleGeneratePlan(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.completer == nil || h.planSvc == nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "AI_PROVIDER_UNAVAILABLE", "AI planner service unavailable", nil)
		return
	}
	projectID := chi.URLParam(r, "projectId")
	var req struct {
		TargetID         string `json:"target_id"`
		Module           string `json:"module"`
		Objective        string `json:"objective"`
		PreferredPrivacy string `json:"preferred_privacy"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 16*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid generate-plan payload", nil)
		return
	}
	if _, ok := project.NormalizeUUID(req.TargetID); !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid target_id UUID", nil)
		return
	}
	obj := strings.TrimSpace(req.Objective)
	if utf8.RuneCountInString(obj) < 5 {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "objective must be at least 5 characters", nil)
		return
	}
	privacy := strings.TrimSpace(req.PreferredPrivacy)
	if privacy == "" {
		privacy = "standard"
	}

	temp := 0.2
	callCtx, cancel := context.WithTimeout(r.Context(), aiCallTimeout)
	defer cancel()
	resp, meta, callErr := h.completer.Complete(callCtx, router.Caller{UserID: u.ID, IsOwner: u.IsOwner}, router.Selection{
		Task:         "test_planning",
		Confidential: privacy == "local_only",
	}, orch.ChatRequest{
		Messages: []orch.ChatMessage{
			{Role: "system", Content: "Return JSON only: {\"title\":\"...\",\"description\":\"...\"}. Keep title concise (<=120 chars)."},
			{Role: "user", Content: fmt.Sprintf("Draft a %s test plan for objective: %s", req.Module, obj)},
		},
		MaxTokens:       512,
		Temperature:     &temp,
		JSONMode:        true,
		DisableThinking: true,
	})
	if callErr != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "AI_PROVIDER_UNAVAILABLE", "AI provider unavailable: "+callErr.Error(), nil)
		return
	}

	var parsed struct {
		Title       string `json:"title"`
		Description string `json:"description"`
	}
	_ = json.Unmarshal([]byte(extractFirstJSONObject(resp.Content)), &parsed)
	title := strings.TrimSpace(parsed.Title)
	if utf8.RuneCountInString(title) < 3 {
		title = "AI Draft Plan: " + req.Module
	}
	if len(title) > 180 {
		title = title[:180]
	}

	scanMode := plan.ScanModeFunctional
	tools := []string{"playwright"}
	switch req.Module {
	case plan.ModuleExploration:
		scanMode = plan.ScanModeExploration
	case plan.ModuleSecurity:
		scanMode = plan.ScanModePassive
		tools = []string{"zap"}
	case plan.ModuleSourceAudit:
		scanMode = plan.ScanModeStaticAI
		tools = []string{"gitleaks", "semgrep"}
	}

	var sessionID string
	_ = h.db.QueryRowContext(r.Context(), `
		INSERT INTO ai_sessions (project_id, user_id, session_purpose, title, privacy_mode, total_tokens_in, total_tokens_out)
		VALUES ($1::uuid, $2::uuid, 'test_planning', $3, $4, $5, $6)
		RETURNING id::text`,
		projectID, u.ID, title, privacy, int64(resp.TokensIn), int64(resp.TokensOut),
	).Scan(&sessionID)
	var sessionPtr *string
	if sessionID != "" {
		sessionPtr = &sessionID
	}

	detail, err := h.planSvc.Create(r.Context(), plan.ActorContext{UserID: u.ID}, projectID, plan.CreateInput{
		TargetID:    req.TargetID,
		AISessionID: sessionPtr,
		Title:       title,
		Module:      req.Module,
		ScanMode:    scanMode,
		Tools:       tools,
		Parameters: map[string]any{
			"objective":   obj,
			"description": strings.TrimSpace(parsed.Description),
		},
		Status: plan.StatusDraft,
	})
	if err != nil {
		httpx.WriteError(w, r, http.StatusUnprocessableEntity, "PLAN_CREATE_FAILED", err.Error(), nil)
		return
	}

	httpx.WriteJSON(w, http.StatusCreated, map[string]any{
		"session_id":      sessionID,
		"draft_test_plan": detail,
		"approval_status": "Draft",
		"routing_info": RoutingInfoDTO{
			Provider:     string(meta.AdapterKind),
			Model:        meta.ModelID,
			DegradedMode: false,
		},
	})
}

// HandleAnalyzeExecution handles POST /api/v1/executions/{executionId}/ai/analyze.
func (h *AIAssistantHandler) HandleAnalyzeExecution(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.completer == nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "AI_PROVIDER_UNAVAILABLE", "AI provider unavailable", nil)
		return
	}
	execID := chi.URLParam(r, "executionId")
	var req struct {
		Focus string `json:"focus"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		dec := json.NewDecoder(io.LimitReader(r.Body, 8*1024))
		dec.DisallowUnknownFields()
		_ = dec.Decode(&req)
	}

	var projectID, status, mod, workerType string
	err := h.db.QueryRowContext(r.Context(), `
		SELECT ej.project_id::text, ej.status, ej.module, ej.worker_type
		FROM execution_jobs ej
		JOIN projects p ON p.id = ej.project_id
		WHERE ej.id = $1::uuid AND p.created_by = $2::uuid`, execID, u.ID,
	).Scan(&projectID, &status, &mod, &workerType)
	if errors.Is(err, sql.ErrNoRows) {
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Execution not found", nil)
		return
	}
	if err != nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load execution", nil)
		return
	}

	evRows, _ := h.db.QueryContext(r.Context(), `
		SELECT e.id::text
		FROM evidence e
		JOIN execution_results er ON er.id = e.execution_result_id
		WHERE er.execution_job_id = $1::uuid
		LIMIT 50`, execID)
	evIDs := []string{}
	if evRows != nil {
		defer func() { _ = evRows.Close() }()
		for evRows.Next() {
			var id string
			if err := evRows.Scan(&id); err == nil {
				evIDs = append(evIDs, id)
			}
		}
	}

	temp := 0.1
	callCtx, cancel := context.WithTimeout(r.Context(), aiCallTimeout)
	defer cancel()
	resp, _, callErr := h.completer.Complete(callCtx, router.Caller{UserID: u.ID, IsOwner: u.IsOwner}, router.Selection{
		Task: "result_analysis",
	}, orch.ChatRequest{
		Messages: []orch.ChatMessage{
			{Role: "system", Content: "Summarize this execution factually without changing PASS/FAIL statuses or fabricating evidence IDs."},
			{Role: "user", Content: fmt.Sprintf("Execution %s module=%s worker=%s status=%s evidence_count=%d focus=%s", execID, mod, workerType, status, len(evIDs), strings.TrimSpace(req.Focus))},
		},
		MaxTokens:   768,
		Temperature: &temp,
	})
	if callErr != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "AI_PROVIDER_UNAVAILABLE", "AI provider unavailable: "+callErr.Error(), nil)
		return
	}

	var sessionID string
	_ = h.db.QueryRowContext(r.Context(), `
		INSERT INTO ai_sessions (project_id, user_id, session_purpose, title, privacy_mode, total_tokens_in, total_tokens_out)
		VALUES ($1::uuid, $2::uuid, 'result_analysis', $3, 'standard', $4, $5)
		RETURNING id::text`,
		projectID, u.ID, "Execution Analysis "+execID[:8], int64(resp.TokensIn), int64(resp.TokensOut),
	).Scan(&sessionID)

	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"session_id":              sessionID,
		"execution_id":            execID,
		"summary":                 strings.TrimSpace(resp.Content),
		"referenced_evidence_ids": evIDs,
		"degraded_mode":           false,
	})
}

func (h *AIAssistantHandler) loadSessionDetail(ctx context.Context, sid, callerID string) (AISessionDetailDTO, error) {
	var out AISessionDetailDTO
	var pid sql.NullString
	var ca time.Time
	err := h.db.QueryRowContext(ctx, `
		SELECT id::text, project_id::text, user_id::text, session_purpose, title, privacy_mode,
		       total_tokens_in, total_tokens_out, created_at
		FROM ai_sessions WHERE id = $1::uuid`, sid,
	).Scan(&out.ID, &pid, &out.UserID, &out.SessionPurpose, &out.Title, &out.PrivacyMode, &out.TotalTokensIn, &out.TotalTokensOut, &ca)
	if errors.Is(err, sql.ErrNoRows) {
		return out, project.ErrNotFound
	}
	if err != nil {
		return out, err
	}
	if out.UserID != callerID {
		return out, project.ErrForbidden
	}
	if pid.Valid {
		v := pid.String
		out.ProjectID = &v
	}
	out.CreatedAt = ca.UTC().Format(time.RFC3339)

	rows, err := h.db.QueryContext(ctx, `
		SELECT id::text, session_id::text, role, agent_name, provider_used, model_used,
		       content, structured_payload, referenced_evidence_ids, created_at
		FROM ai_messages
		WHERE session_id = $1::uuid
		ORDER BY created_at ASC`, sid)
	if err != nil {
		return out, err
	}
	defer func() { _ = rows.Close() }()

	out.Messages = []AIMessageDTO{}
	for rows.Next() {
		var m AIMessageDTO
		var an, pu, mu sql.NullString
		var sp []byte
		var refs []byte
		var mca time.Time
		if err := rows.Scan(&m.ID, &m.SessionID, &m.Role, &an, &pu, &mu, &m.Content, &sp, &refs, &mca); err != nil {
			return out, err
		}
		if an.Valid {
			v := an.String
			m.AgentName = &v
		}
		if pu.Valid {
			v := pu.String
			m.ProviderUsed = &v
		}
		if mu.Valid {
			v := mu.String
			m.ModelUsed = &v
		}
		if len(sp) > 0 {
			m.StructuredPayload = json.RawMessage(sp)
		}
		m.ReferencedEvidenceIDs = []string{}
		if len(refs) > 0 {
			_ = json.Unmarshal(refs, &m.ReferencedEvidenceIDs)
		}
		m.CreatedAt = mca.UTC().Format(time.RFC3339)
		out.Messages = append(out.Messages, m)
	}
	return out, nil
}

func parsePageLimit(r *http.Request) (page, limit int) {
	page, limit = 1, 20
	if raw := strings.TrimSpace(r.URL.Query().Get("page")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 1 {
			page = v
		}
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 1 && v <= 100 {
			limit = v
		}
	}
	return page, limit
}

func extractFirstJSONObject(s string) string {
	s = strings.TrimSpace(s)
	start := strings.IndexByte(s, '{')
	end := strings.LastIndexByte(s, '}')
	if start >= 0 && end > start {
		return s[start : end+1]
	}
	return s
}

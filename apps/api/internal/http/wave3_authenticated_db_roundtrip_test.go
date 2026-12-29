package httpapi_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/scope"
	"github.com/sentriq/sentriq/apps/api/internal/target"
	"github.com/sentriq/sentriq/apps/api/internal/user"
	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
)

type stubAICompleter struct{}

func (stubAICompleter) Complete(_ context.Context, _ router.Caller, _ router.Selection, req orch.ChatRequest) (orch.ChatResponse, router.Usage, error) {
	// Return structured JSON appropriate to the endpoint based on system+user prompt.
	var joined strings.Builder
	for _, m := range req.Messages {
		joined.WriteString(strings.ToLower(m.Content))
		joined.WriteByte('\n')
	}
	prompt := joined.String()
	content := "Grounded assistant reply."
	switch {
	case strings.Contains(prompt, "element_uids"):
		content = `{"cases":[{"element_uids":["` + strings.Repeat("f", 64) + `"],"classification":"positive","title":"Verify Checkout Button","objective":"Confirm clicking checkout progresses order","expected_result":"Order summary shown","priority":"high"}]}`
	case strings.Contains(prompt, "scan_mode"):
		content = `{"title":"AI Generated Passive Plan","scan_mode":"passive","tools":["zap"],"parameters":{}}`
	case strings.Contains(prompt, "risks") && strings.Contains(prompt, "recommendations"):
		content = `{"summary":"Execution completed cleanly.","risks":[],"recommendations":["Review evidence"]}`
	}
	return orch.ChatResponse{
			Content:   content,
			ModelID:   "stub-model-v1",
			TokensIn:  42,
			TokensOut: 18,
		}, router.Usage{
			AdapterKind: "ollama",
			ModelID:     "stub-model-v1",
		}, nil
}

func withAuthUser(req *http.Request, u user.User) *http.Request {
	return req.WithContext(middleware.WithAuthenticatedUser(req.Context(), u))
}

func withChiParam(req *http.Request, key, val string) *http.Request {
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add(key, val)
	return req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
}

func TestWave3AuthenticatedDBRoundTrip_All7AIRoutesPlusDashboardAndGovernance(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("SENTRIQ_TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("SENTRIQ_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer func() { _ = db.Close() }()

	var userID, otherUserID, projID, targetID, expID, planID, approvalID, execID string
	stamp := time.Now().Format("20060102150405.000000")
	if err := db.QueryRowContext(ctx, `
INSERT INTO users (email, full_name, password_hash, role, account_status, is_owner)
VALUES ($1, 'Wave3 Owner', 'hash', 'qa_engineer', 'active', false) RETURNING id::text`,
		"wave3-owner-"+stamp+"@sentriq.local").Scan(&userID); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
INSERT INTO users (email, full_name, password_hash, role, account_status, is_owner)
VALUES ($1, 'Wave3 Other', 'hash', 'qa_engineer', 'active', false) RETURNING id::text`,
		"wave3-other-"+stamp+"@sentriq.local").Scan(&otherUserID); err != nil {
		t.Fatalf("insert other user: %v", err)
	}
	defer func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM exploration_inventory_receipts WHERE project_id = $1::uuid`, projID)
		_, _ = db.ExecContext(ctx, `DELETE FROM execution_jobs WHERE project_id = $1::uuid`, projID)
		_, _ = db.ExecContext(ctx, `DELETE FROM projects WHERE id = $1::uuid`, projID)
		_, _ = db.ExecContext(ctx, `DELETE FROM ai_sessions WHERE user_id IN ($1::uuid, $2::uuid)`, userID, otherUserID)
		_, _ = db.ExecContext(ctx, `DELETE FROM audit_logs WHERE actor_id IN ($1::uuid, $2::uuid)`, userID, otherUserID)
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE id IN ($1::uuid, $2::uuid)`, userID, otherUserID)
	}()

	if err := db.QueryRowContext(ctx, `
INSERT INTO projects (name, description, status, created_by)
VALUES ('Wave3 AI RoundTrip', 'test', 'active', $1::uuid) RETURNING id::text`, userID).Scan(&projID); err != nil {
		t.Fatalf("insert project: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
INSERT INTO project_targets (project_id, target_type, name, web_url, authorization_status)
VALUES ($1::uuid, 'web_url', 'Lab', 'http://127.0.0.1:9999', 'declared_authorized') RETURNING id::text`, projID).Scan(&targetID); err != nil {
		t.Fatalf("insert target: %v", err)
	}
	if _, err := db.ExecContext(ctx, `
INSERT INTO target_scopes (target_id, allowed_hosts, updated_by)
VALUES ($1::uuid, '["127.0.0.1"]'::jsonb, $2::uuid)`, targetID, userID); err != nil {
		t.Fatalf("insert target_scope: %v", err)
	}
	planHash := strings.Repeat("c", 64)
	if err := db.QueryRowContext(ctx, `
INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, parameters, plan_hash, status, created_by)
VALUES ($1::uuid, $2::uuid, 'Seed Plan', 'security', 'passive', '["zap"]'::jsonb, '{}'::jsonb, $3, 'ready', $4::uuid)
RETURNING id::text`, projID, targetID, planHash, userID).Scan(&planID); err != nil {
		t.Fatalf("insert plan: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by, decided_by, decided_at, expires_at)
VALUES ($1::uuid, $2::uuid, 1, $3, '{}'::jsonb, 'Approved', $4::uuid, $4::uuid, NOW(), NOW() + interval '24 hours')
RETURNING id::text`, projID, planID, planHash, userID).Scan(&approvalID); err != nil {
		t.Fatalf("insert approval: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, status, triggered_by)
VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 'security', 'zap', 'Completed', $5::uuid)
RETURNING id::text`, projID, planID, approvalID, planHash, userID).Scan(&execID); err != nil {
		t.Fatalf("insert job: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
INSERT INTO explorations (project_id, target_id, execution_job_id, status, created_by, inventory_generation)
VALUES ($1::uuid, $2::uuid, $3::uuid, 'COMPLETED', $4::uuid, 1)
RETURNING id::text`, projID, targetID, execID, userID).Scan(&expID); err != nil {
		t.Fatalf("insert exploration: %v", err)
	}

	auditRepo, _ := auditlog.NewRepository(db)
	auditSvc, _ := auditlog.NewService(db, auditRepo)
	planRepo, _ := plan.NewRepository(db)
	targetRepo, _ := target.NewRepository(db)
	scopeRepo, _ := scope.NewRepository(db)
	planSvc, _ := plan.NewService(db, planRepo, targetRepo, scopeRepo, auditSvc)
	aiH := handlers.NewAIAssistantHandler(db, stubAICompleter{}, planSvc, auditSvc, nil)
	dashH := handlers.NewDashboardHandler(db, auditSvc, nil, nil)
	govH := handlers.NewGovernanceHandler(handlers.GovernanceSettingsDTO{
		ApprovalTTLHours:          24,
		MaxExecutionsPerApproval:  1,
		EvidenceRetentionDays:     30,
		RepoMaxSizeMB:             100,
		RepoMaxExtractedMB:        250,
		RepoMaxFileCount:          15000,
		MaxConcurrentHeavyWorkers: 1,
		MaxConcurrentWorkers:      2,
	}, db, auditSvc, nil)

	owner := user.User{ID: userID, Email: "wave3-owner@sentriq.local", FullName: "Wave3 Owner", Role: "qa_engineer"}
	other := user.User{ID: otherUserID, Email: "wave3-other@sentriq.local", FullName: "Wave3 Other", Role: "qa_engineer"}

	// 1. POST /ai/sessions
	createBody, _ := json.Marshal(map[string]any{
		"project_id":      projID,
		"session_purpose": "assistant_chat",
		"title":           "RoundTrip Chat Session",
		"privacy_mode":    "standard",
	})
	rr := httptest.NewRecorder()
	aiH.HandleCreateSession(rr, withAuthUser(httptest.NewRequest(http.MethodPost, "/api/v1/ai/sessions", bytes.NewReader(createBody)), owner))
	if rr.Code != http.StatusCreated {
		t.Fatalf("POST /ai/sessions got %d: %s", rr.Code, rr.Body.String())
	}
	var created handlers.AISessionDTO
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil || created.ID == "" {
		t.Fatalf("decode created session: err=%v body=%s", err, rr.Body.String())
	}

	// 2. GET /ai/sessions
	rr = httptest.NewRecorder()
	aiH.HandleListSessions(rr, withAuthUser(httptest.NewRequest(http.MethodGet, "/api/v1/ai/sessions", nil), owner))
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), created.ID) {
		t.Fatalf("GET /ai/sessions got %d: %s", rr.Code, rr.Body.String())
	}

	// 3. GET /ai/sessions/{sessionId} (+ cross-user 403)
	rr = httptest.NewRecorder()
	aiH.HandleGetSession(rr, withChiParam(withAuthUser(httptest.NewRequest(http.MethodGet, "/api/v1/ai/sessions/"+created.ID, nil), owner), "sessionId", created.ID))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /ai/sessions/{id} got %d: %s", rr.Code, rr.Body.String())
	}
	rr403 := httptest.NewRecorder()
	aiH.HandleGetSession(rr403, withChiParam(withAuthUser(httptest.NewRequest(http.MethodGet, "/api/v1/ai/sessions/"+created.ID, nil), other), "sessionId", created.ID))
	if rr403.Code != http.StatusForbidden {
		t.Fatalf("expected 403 cross-user GET session, got %d: %s", rr403.Code, rr403.Body.String())
	}

	// 4. POST /ai/sessions/{sessionId}/messages
	msgBody := []byte(`{"content":"Summarize test coverage"}`)
	rr = httptest.NewRecorder()
	aiH.HandleSendMessage(rr, withChiParam(withAuthUser(httptest.NewRequest(http.MethodPost, "/api/v1/ai/sessions/"+created.ID+"/messages", bytes.NewReader(msgBody)), owner), "sessionId", created.ID))
	if rr.Code != http.StatusOK && rr.Code != http.StatusCreated {
		t.Fatalf("POST /ai/sessions/{id}/messages got %d: %s", rr.Code, rr.Body.String())
	}

	// 5. POST /explorations/{explorationId}/generate-test-cases
	// 5a. Fail-closed 409 without accepted inventory receipt
	genTCBody := []byte(`{"objective":"Generate checkout test cases","max_test_cases":5}`)
	rr = httptest.NewRecorder()
	aiH.HandleGenerateExplorationTestCases(rr, withChiParam(withAuthUser(httptest.NewRequest(http.MethodPost, "/api/v1/explorations/"+expID+"/generate-test-cases", bytes.NewReader(genTCBody)), owner), "explorationId", expID))
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 INVENTORY_RECEIPT_REQUIRED without receipt, got %d: %s", rr.Code, rr.Body.String())
	}
	// 5b. Seed accepted inventory receipt and confirm 200/201 happy path
	var resultID, evID string
	if err := db.QueryRowContext(ctx, `
INSERT INTO execution_results (project_id, execution_job_id, outcome)
VALUES ($1::uuid, $2::uuid, 'Passed') RETURNING id::text`, projID, execID).Scan(&resultID); err != nil {
		t.Fatalf("insert execution_result: %v", err)
	}
	invDigest := strings.Repeat("d", 64)
	if err := db.QueryRowContext(ctx, `
INSERT INTO evidence (project_id, execution_result_id, evidence_type, storage_path, file_name, mime_type, size_bytes, sha256_digest)
VALUES ($1::uuid, $2::uuid, 'exploration_log', $3, 'inventory.jsonl', 'application/x-ndjson', 100, $4) RETURNING id::text`,
		projID, resultID, "blobs/"+projID+"/dd/"+invDigest, invDigest).Scan(&evID); err != nil {
		t.Fatalf("insert inventory evidence: %v", err)
	}
	if _, err := db.ExecContext(ctx, `
INSERT INTO exploration_inventory_receipts (project_id, target_id, exploration_id, inventory_generation, worker_raw_digest, server_stored_redacted_digest, evidence_id)
VALUES ($1::uuid, $2::uuid, $3::uuid, 1, $4, $4, $5::uuid)`,
		projID, targetID, expID, invDigest, evID); err != nil {
		t.Fatalf("insert inventory receipt: %v", err)
	}
	var pageID string
	if err := db.QueryRowContext(ctx, `
INSERT INTO discovered_pages (project_id, target_id, canonical_url, state_hash, inspection_status, scope_status, discovery_status, last_accepted_generation)
VALUES ($1::uuid, $2::uuid, 'http://127.0.0.1:9999/checkout', $3, 'COMPLETED', 'IN_SCOPE', 'ACTIVE', 1)
RETURNING id::text`, projID, targetID, strings.Repeat("e", 64)).Scan(&pageID); err != nil {
		t.Fatalf("insert discovered_page: %v", err)
	}
	if _, err := db.ExecContext(ctx, `
INSERT INTO interactive_elements (project_id, target_id, page_id, element_uid, element_type, locator_strategy, anchor_source, identity_confidence, scope_status, discovery_status, disposition_status)
VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 'button', 'getByRole("button",{name:"Checkout"})', 'accessible_name', 'STABLE', 'IN_SCOPE', 'ACTIVE', 'PENDING')`,
		projID, targetID, pageID, strings.Repeat("f", 64)); err != nil {
		t.Fatalf("insert interactive_element: %v", err)
	}
	rr = httptest.NewRecorder()
	aiH.HandleGenerateExplorationTestCases(rr, withChiParam(withAuthUser(httptest.NewRequest(http.MethodPost, "/api/v1/explorations/"+expID+"/generate-test-cases", bytes.NewReader(genTCBody)), owner), "explorationId", expID))
	if rr.Code != http.StatusOK && rr.Code != http.StatusCreated {
		t.Fatalf("POST /explorations/{id}/generate-test-cases with receipt got %d: %s", rr.Code, rr.Body.String())
	}

	// 6. POST /projects/{projectId}/ai/generate-plan
	genPlanBody, _ := json.Marshal(map[string]any{
		"target_id": targetID,
		"module":    "security",
		"objective": "Run passive baseline scan",
	})
	rr = httptest.NewRecorder()
	aiH.HandleGeneratePlan(rr, withChiParam(withAuthUser(httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projID+"/ai/generate-plan", bytes.NewReader(genPlanBody)), owner), "projectId", projID))
	if rr.Code != http.StatusOK && rr.Code != http.StatusCreated {
		t.Fatalf("POST /projects/{id}/ai/generate-plan got %d: %s", rr.Code, rr.Body.String())
	}

	// 7. POST /executions/{executionId}/ai/analyze
	anBody := []byte(`{"focus":"security"}`)
	rr = httptest.NewRecorder()
	aiH.HandleAnalyzeExecution(rr, withChiParam(withAuthUser(httptest.NewRequest(http.MethodPost, "/api/v1/executions/"+execID+"/ai/analyze", bytes.NewReader(anBody)), owner), "executionId", execID))
	if rr.Code != http.StatusOK && rr.Code != http.StatusCreated {
		t.Fatalf("POST /executions/{id}/ai/analyze got %d: %s", rr.Code, rr.Body.String())
	}

	// 8. GET /dashboard/summary
	rr = httptest.NewRecorder()
	dashH.HandleSummary(rr, withAuthUser(httptest.NewRequest(http.MethodGet, "/api/v1/dashboard/summary", nil), owner))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /dashboard/summary got %d: %s", rr.Code, rr.Body.String())
	}

	// 9. GET /settings/governance & PUT locked ADR-010 -> 422 GUARDRAIL_LOCKED
	rr = httptest.NewRecorder()
	govH.HandleGet(rr, withAuthUser(httptest.NewRequest(http.MethodGet, "/api/v1/settings/governance", nil), owner))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /settings/governance got %d: %s", rr.Code, rr.Body.String())
	}
	badGov := []byte(`{"approval_ttl_hours":999,"max_executions_per_approval":5}`)
	rr = httptest.NewRecorder()
	govH.HandleUpdate(rr, withAuthUser(httptest.NewRequest(http.MethodPut, "/api/v1/settings/governance", bytes.NewReader(badGov)), owner))
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 GUARDRAIL_LOCKED on PUT /settings/governance, got %d: %s", rr.Code, rr.Body.String())
	}
}

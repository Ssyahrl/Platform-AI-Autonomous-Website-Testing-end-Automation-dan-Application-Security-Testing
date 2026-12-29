package httpapi_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/execution"
	httpapi "github.com/sentriq/sentriq/apps/api/internal/http"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/runtime"
	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
	"github.com/sentriq/sentriq/services/ai-orchestrator/engine"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
)

const e2ePlaywrightImage = "sentriq/automation-playwright:0.1.0@sha256:eb7dd740504c003e4cc9d4a21329447a6746f9347bc6200c5b4439f52277550d"

type scriptedEngineCompleter struct {
	fn    func(ctx context.Context, sel router.Selection, req orch.ChatRequest, call int) (orch.ChatResponse, router.Usage, error)
	calls int
}

func (s *scriptedEngineCompleter) Complete(ctx context.Context, _ router.Caller, sel router.Selection, req orch.ChatRequest) (orch.ChatResponse, router.Usage, error) {
	s.calls++
	return s.fn(ctx, sel, req, s.calls)
}

func setupAutonomousIntegrationHarness(t *testing.T) (*ingestHTTPHarness, *execution.PGAutonomousTurnStore, *handlers.AutonomousTurnHandler, string, string, *http.Cookie, *http.Cookie) {
	t.Helper()
	ih := setupIngestHTTPTest(t, 1<<20)
	turnStore, err := execution.NewPGAutonomousTurnStore(ih.db)
	if err != nil {
		t.Fatalf("NewPGAutonomousTurnStore: %v", err)
	}
	workDirBase := t.TempDir()
	autoH := handlers.NewAutonomousTurnHandler(turnStore, ih.execSvc, ih.execRepo, ih.db, workDirBase, ih.logger)
	ih.router = httpapi.NewRouterWithDeps(ih.cfg, ih.logger, httpapi.Dependencies{
		DB:                    ih.db,
		AuthSvc:               ih.authSvc,
		AuthHandler:           ih.authHandler,
		AuditHandler:          ih.auditHandler,
		ProjectHandler:        ih.projHandler,
		TargetHandler:         ih.targetHandler,
		ScopeHandler:          ih.scopeHandler,
		TargetAccountHandler:  ih.targetAccountHandler,
		AIModelHandler:        ih.aiModelHandler,
		FeatureHandler:        ih.featureHandler,
		ExplorationHandler:    ih.explorationHandler,
		PlanHandler:           ih.planHandler,
		TestCaseHandler:       ih.testCaseHandler,
		ApprovalHandler:       ih.approvalHandler,
		ExecutionHandler:      ih.execH,
		AutonomousTurnHandler: autoH,
		WorkerTokenVerifier:   ih.workerIssuer.Verifier(),
		WorkerIngestHandler:   handlers.NewWorkerIngestHandler(ih.execSvc, ih.logger, 1<<20, 1<<20),
	})

	owner, accessC := seedAndLoginQAUser(t, ih.authTestHarness, "auto-owner@sentriq.test", "Auto Owner", true, "")
	_, otherAccess := seedAndLoginQAUser(t, ih.authTestHarness, "auto-other@sentriq.test", "Other User", false, owner.ID)
	return ih, turnStore, autoH, workDirBase, owner.ID, accessC, otherAccess
}

func seedAutonomous13ActiveJob(t *testing.T, ih *ingestHTTPHarness, ownerID, suffix string, mutationPolicy string, maxReplans int) (execution.VerifiedExecutionContext, string) {
	t.Helper()
	ctx := context.Background()

	var projectID, targetID, planID, approvalID string
	if err := ih.db.QueryRowContext(ctx, `
		INSERT INTO projects (created_by, name, description)
		VALUES ($1::uuid, $2, 'Autonomous E7-T03-5 test project')
		RETURNING id::text`, ownerID, "AutoProj-"+suffix).Scan(&projectID); err != nil {
		t.Fatalf("seed project: %v", err)
	}
	if err := ih.db.QueryRowContext(ctx, `
		INSERT INTO project_targets (project_id, name, target_type, web_url, authorization_status, is_private_lab)
		VALUES ($1::uuid, $2, 'web_url', 'http://dummy-shop.lab:3000/', 'declared_authorized', FALSE)
		RETURNING id::text`, projectID, "AutoTarget-"+suffix).Scan(&targetID); err != nil {
		t.Fatalf("seed target: %v", err)
	}
	if _, err := ih.db.ExecContext(ctx, `
		INSERT INTO target_scopes (target_id, allowed_hosts, include_paths, exclude_paths, allowed_methods, allow_active_scan, updated_by)
		VALUES ($1::uuid, '["dummy-shop.lab:3000"]'::jsonb, '["/*"]'::jsonb, '["/admin/*"]'::jsonb, '["GET","HEAD"]'::jsonb, FALSE, $2::uuid)`, targetID, ownerID); err != nil {
		t.Fatalf("seed scope: %v", err)
	}

	env := planhash.AutonomousEnvelope{
		Mode:                 planhash.EnvelopeModeHybrid,
		AllowedHosts:         []string{"dummy-shop.lab:3000"},
		IncludePaths:         []string{"/*"},
		ExcludePaths:         []string{"/admin/*"},
		AllowedMethods:       []string{"GET", "HEAD"},
		MutationPolicy:       mutationPolicy,
		MaxPages:             10,
		MaxReasoningSteps:    10,
		MaxReplans:           maxReplans,
		RepeatStateLimit:     3,
		AuthorizedAccountIDs: []string{},
	}
	paramsRaw, _ := json.Marshal(map[string]any{"timeout_seconds": 180, "autonomous_envelope": env})
	if err := ih.db.QueryRowContext(ctx, `
		INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, parameters, plan_hash, version, status, created_by)
		VALUES ($1::uuid, $2::uuid, $3, 'exploration', 'exploration', '[]'::jsonb, $4::jsonb, $5, 1, 'ready', $6::uuid)
		RETURNING id::text`, projectID, targetID, "AutoPlan-"+suffix, string(paramsRaw), strings.Repeat("0", 64), ownerID).Scan(&planID); err != nil {
		t.Fatalf("seed plan: %v", err)
	}
	snap := planhash.PlanSnapshot{
		SchemaVersion: planhash.SchemaVersionAutonomous,
		ProjectID:     projectID,
		Target: planhash.TargetSnapshot{
			ID:                  targetID,
			TargetType:          "web_url",
			CanonicalURL:        "http://dummy-shop.lab:3000/",
			IsPrivateLab:        true,
			PrivateLabEndpoints: []planhash.LabEndpointSnapshot{{Host: "dummy-shop.lab", IP: "127.0.0.1", Port: 3000}},
			AuthorizationStatus: "declared_authorized",
		},
		Scope: planhash.ScopeSnapshot{
			AllowedHosts:   []string{"dummy-shop.lab:3000"},
			IncludePaths:   []string{"/*"},
			ExcludePaths:   []string{"/admin/*"},
			AllowedMethods: []string{"GET", "HEAD"},
		},
		Plan: planhash.PlanDetailSnapshot{
			ID:                 planID,
			Version:            1,
			Module:             "exploration",
			ScanMode:           "exploration",
			Tools:              []string{},
			Parameters:         map[string]any{"timeout_seconds": 180, "autonomous_envelope": env},
			AutonomousEnvelope: &env,
		},
	}
	hashRes, err := planhash.BuildPlanHash(snap, []planhash.TestCaseSnapshot{})
	if err != nil {
		t.Fatalf("BuildPlanHash 1.3: %v", err)
	}
	if _, err := ih.db.ExecContext(ctx, `UPDATE test_plans SET plan_hash = $2 WHERE id = $1::uuid`, planID, hashRes.PlanHash); err != nil {
		t.Fatalf("update plan hash: %v", err)
	}
	if err := ih.db.QueryRowContext(ctx, `
		INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by, decided_by, decided_at, expires_at)
		VALUES ($1::uuid, $2::uuid, 1, $3, $4::jsonb, 'Approved', $5::uuid, $5::uuid, NOW(), NOW() + INTERVAL '2 hours')
		RETURNING id::text`, projectID, planID, hashRes.PlanHash, string(hashRes.CanonicalSnapshot), ownerID).Scan(&approvalID); err != nil {
		t.Fatalf("seed approval: %v", err)
	}

	var jobID string
	if err := ih.db.QueryRowContext(ctx, `
		INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, worker_id, status, timeout_seconds, attempt_number, triggered_by)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 'exploration', 'playwright', 'pw-auto-e2e-1', 'Running', 180, 1, $5::uuid)
		RETURNING id::text`, projectID, planID, approvalID, hashRes.PlanHash, ownerID).Scan(&jobID); err != nil {
		t.Fatalf("seed running job: %v", err)
	}

	job, err := ih.execRepo.GetByID(ctx, jobID)
	if err != nil {
		t.Fatalf("GetByID job: %v", err)
	}
	var appRec execution.ApprovalDispatchRecord
	var expTime time.Time
	if err := ih.db.QueryRowContext(ctx, `
		SELECT id::text, project_id::text, test_plan_id::text, plan_version, plan_hash, plan_snapshot, status, expires_at
		  FROM approvals WHERE id = $1::uuid`, approvalID).
		Scan(&appRec.ID, &appRec.ProjectID, &appRec.TestPlanID, &appRec.PlanVersion, &appRec.PlanHash, &appRec.PlanSnapshot, &appRec.Status, &expTime); err != nil {
		t.Fatalf("load approval: %v", err)
	}
	expUTC := expTime.UTC()
	appRec.ExpiresAt = &expUTC
	return execution.VerifiedExecutionContext{
		Job:      job,
		Approval: appRec,
		Snapshot: snap,
		Envelope: &env,
	}, projectID
}

func doJSONReq(t *testing.T, handler http.Handler, method, target string, body any, cookies []*http.Cookie, bearer string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rdr = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, target, rdr)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, c := range cookies {
		if c != nil {
			req.AddCookie(c)
		}
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestE7T035_AutonomousTurnsAPIAuthIsolationRecoveryAndWorkerGuards(t *testing.T) {
	ih, turnStore, _, workDirBase, ownerID, ownerAccess, otherAccess := setupAutonomousIntegrationHarness(t)
	ctx := context.Background()
	verified, projectID := seedAutonomous13ActiveJob(t, ih, ownerID, "api-guards", planhash.MutationPolicyReadOnly, 1)
	jobID := verified.Job.ID

	// 1. Unauthenticated request rejected (401).
	if rec := doJSONReq(t, ih.router, http.MethodGet, "/api/v1/executions/"+jobID+"/turns", nil, nil, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /turns = %d, want 401", rec.Code)
	}
	// 2. Cross-tenant/project request rejected (403).
	if rec := doJSONReq(t, ih.router, http.MethodGet, "/api/v1/executions/"+jobID+"/turns", nil, []*http.Cookie{otherAccess}, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant GET /turns = %d, want 403", rec.Code)
	}
	// 3. Ordinary QA client rejected on internal worker endpoint (401/403 — CSRF/worker auth boundary).
	if rec := doJSONReq(t, ih.router, http.MethodPost, "/api/v1/internal/executions/"+jobID+"/turns/observations", map[string]any{}, []*http.Cookie{ownerAccess}, ""); rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
		t.Fatalf("QA cookie on internal worker endpoint = %d, want 401 or 403", rec.Code)
	}
	if rec := doJSONReq(t, ih.router, http.MethodPost, "/api/v1/internal/executions/"+jobID+"/turns/observations", map[string]any{}, nil, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated internal worker endpoint = %d, want 401", rec.Code)
	}

	// 4. Mint genuine Ed25519 worker token bound to jobID/attempt=1.
	minted, err := ih.workerIssuer.Mint(execution.WorkerTokenMintInput{
		ExecutionID:      jobID,
		WorkerID:         "pw-auto-1",
		AttemptNumber:    1,
		VerifiedPlanHash: verified.Job.VerifiedPlanHash,
		TTL:              10 * time.Minute,
	}, time.Now().UTC())
	if err != nil {
		t.Fatalf("Issue worker token: %v", err)
	}

	// Submit monotonic observation seq=1.
	obsBody := map[string]any{
		"schema_version":   "1.0",
		"execution_id":     jobID,
		"attempt_number":   1,
		"seq":              1,
		"observed_url":     "http://dummy-shop.lab:3000/",
		"page_title":       "Home",
		"turn_state_hash":  strings.Repeat("1", 64),
		"observation_type": "ready",
		"summary":          "Ready for autonomous QA",
		"observed_at":      time.Now().UTC().Format(time.RFC3339),
	}
	if rec := doJSONReq(t, ih.router, http.MethodPost, "/api/v1/internal/executions/"+jobID+"/turns/observations", obsBody, nil, minted.Token); rec.Code != http.StatusCreated {
		t.Fatalf("POST obs seq=1 = %d body=%s, want 201", rec.Code, rec.Body.String())
	}
	// Duplicate obs seq=1 rejected (409).
	if rec := doJSONReq(t, ih.router, http.MethodPost, "/api/v1/internal/executions/"+jobID+"/turns/observations", obsBody, nil, minted.Token); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate obs seq=1 = %d, want 409", rec.Code)
	}

	// Spoofed is_mutating:false on fill+GET rejected under read_only (409).
	badCmd := map[string]any{
		"schema_version":   "1.0",
		"execution_id":     jobID,
		"attempt_number":   1,
		"seq":              1,
		"expected_obs_seq": 1,
		"action":           "fill",
		"target":           "#email",
		"method":           "GET",
		"is_mutating":      false,
		"value":            "a@b.test",
		"issued_at":        time.Now().UTC().Format(time.RFC3339),
	}
	if rec := doJSONReq(t, ih.router, http.MethodPost, "/api/v1/internal/executions/"+jobID+"/turns/commands", badCmd, nil, minted.Token); rec.Code != http.StatusConflict {
		t.Fatalf("spoofed fill+GET under read_only = %d body=%s, want 409", rec.Code, rec.Body.String())
	}

	// Valid read-only goto command accepted (201).
	okCmd := map[string]any{
		"schema_version":   "1.0",
		"execution_id":     jobID,
		"attempt_number":   1,
		"seq":              1,
		"expected_obs_seq": 1,
		"action":           "goto",
		"target_url":       "http://dummy-shop.lab:3000/products",
		"method":           "GET",
		"issued_at":        time.Now().UTC().Format(time.RFC3339),
	}
	if rec := doJSONReq(t, ih.router, http.MethodPost, "/api/v1/internal/executions/"+jobID+"/turns/commands", okCmd, nil, minted.Token); rec.Code != http.StatusCreated {
		t.Fatalf("valid goto cmd seq=1 = %d body=%s, want 201", rec.Code, rec.Body.String())
	}
	// Duplicate cmd seq=1 rejected (409).
	if rec := doJSONReq(t, ih.router, http.MethodPost, "/api/v1/internal/executions/"+jobID+"/turns/commands", okCmd, nil, minted.Token); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate cmd seq=1 = %d, want 409", rec.Code)
	}

	// QA owner reads paginated turns, single turn detail, and read-only recovery snapshot.
	listRec := doJSONReq(t, ih.router, http.MethodGet, "/api/v1/executions/"+jobID+"/turns?page=1&limit=10", nil, []*http.Cookie{ownerAccess}, "")
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), `"automation_agent"`) {
		t.Fatalf("GET /turns = %d body=%s", listRec.Code, listRec.Body.String())
	}
	detRec := doJSONReq(t, ih.router, http.MethodGet, "/api/v1/executions/"+jobID+"/turns/1", nil, []*http.Cookie{ownerAccess}, "")
	if detRec.Code != http.StatusOK || !strings.Contains(detRec.Body.String(), `"ai_decision"`) {
		t.Fatalf("GET /turns/1 = %d body=%s", detRec.Code, detRec.Body.String())
	}
	recBefore := doJSONReq(t, ih.router, http.MethodGet, "/api/v1/executions/"+jobID+"/turns/recovery", nil, []*http.Cookie{ownerAccess}, "")
	if recBefore.Code != http.StatusOK || !strings.Contains(recBefore.Body.String(), `"incomplete_turns_found":1`) {
		t.Fatalf("GET /turns/recovery before restart = %d body=%s", recBefore.Code, recBefore.Body.String())
	}

	// Simulate crash recovery & zero-replay lock!
	closed, err := turnStore.RecoverPendingTurns(ctx, jobID, 1, time.Now().UTC(), execution.TerminationIncompleteTurn)
	if err != nil || closed != 1 {
		t.Fatalf("RecoverPendingTurns = (%d, %v), want (1, nil)", closed, err)
	}
	recAfter := doJSONReq(t, ih.router, http.MethodGet, "/api/v1/executions/"+jobID+"/turns/recovery", nil, []*http.Cookie{ownerAccess}, "")
	if recAfter.Code != http.StatusOK || !strings.Contains(recAfter.Body.String(), `"replay_blocked_seqs":[1]`) {
		t.Fatalf("GET /turns/recovery after restart = %d body=%s", recAfter.Code, recAfter.Body.String())
	}

	// Revoked/invalid approval rejected by LiveEnvelopeVerifier.
	if _, err := ih.db.ExecContext(ctx, `UPDATE approvals SET status = 'Invalidated', invalidated_at = NOW() WHERE id = $1::uuid`, verified.Approval.ID); err != nil {
		t.Fatal(err)
	}
	verifier := execution.LiveEnvelopeVerifier{DB: ih.db}
	envSnap := execution.BuildEnvelopeSnapshot(verified, "", 50000, false)
	if err := verifier.VerifyActive(ctx, envSnap); err == nil {
		t.Fatal("expected LiveEnvelopeVerifier to reject invalidated approval")
	}
	// Cancellation also blocks LiveEnvelopeVerifier.
	if _, err := ih.db.ExecContext(ctx, `UPDATE approvals SET status = 'Approved', invalidated_at = NULL WHERE id = $1::uuid`, verified.Approval.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := ih.db.ExecContext(ctx, `UPDATE execution_jobs SET status = 'Cancelled' WHERE id = $1::uuid`, jobID); err != nil {
		t.Fatal(err)
	}
	if err := verifier.VerifyActive(ctx, envSnap); err == nil {
		t.Fatal("expected LiveEnvelopeVerifier to reject cancelled job")
	}
	// Also verify ReadOnly recovery handles empty workDirBase cleanly.
	if _, err := execution.InspectTurnRecoveryReadOnly(ctx, turnStore, workDirBase, projectID, jobID, 1); err != nil {
		t.Fatalf("InspectTurnRecoveryReadOnly err = %v", err)
	}
}

func TestE7T035_FullCoordinatorToRealPlaywrightDockerE2E(t *testing.T) {
	ih, turnStore, _, workDirBase, ownerID, ownerAccess, _ := setupAutonomousIntegrationHarness(t)
	ownerScope, err := runtime.ResolveDBScopeFromSQL(context.Background(), ih.db, "")
	if err != nil {
		t.Fatalf("ResolveDBScopeFromSQL: %v", err)
	}
	ownerInst, err := runtime.GenerateInstanceID("mgr-auto")
	if err != nil {
		t.Fatalf("GenerateInstanceID: %v", err)
	}
	rt, err := runtime.NewDockerRuntime(runtime.DockerRuntimeConfig{
		Production:      false,
		OwnerDBScope:    ownerScope,
		OwnerInstanceID: ownerInst,
	})
	if err != nil {
		t.Skipf("Docker runtime unavailable: %v", err)
	}
	defer func() { _ = rt.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	verified, _ := seedAutonomous13ActiveJob(t, ih, ownerID, "docker-e2e", planhash.MutationPolicyReadOnly, 1)
	jobID := verified.Job.ID
	workDir := filepath.Join(workDirBase, fmt.Sprintf("%s-a1", jobID))
	if err := os.MkdirAll(workDir, 0o755); err != nil { // #nosec G301 -- test fixture dir
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(workDir, "control"), 0o755) }) // #nosec G302

	// Build real StagedTurnChannel with store=nil (DB-first owned authoritatively by AutomationAgent!).
	ch, err := execution.NewStagedTurnChannel(workDir, verified, ih.db, ih.auditSvc, nil, nil)
	if err != nil {
		t.Fatalf("NewStagedTurnChannel: %v", err)
	}

	// Write JobSpec 1.1 for the real Playwright worker TurnIPCClient.
	spec11, err := execution.BuildJobSpec(verified, execution.JobSpecBuildOptions{
		ProxyURL:       "http://sentriq-egress-proxy:3128",
		ProxyTokenFile: "/work/secrets/proxy.token",
		EnableTurnIPC:  true,
	})
	if err != nil {
		t.Fatalf("BuildJobSpec 1.1: %v", err)
	}
	specPath := filepath.Join(workDir, "spec.json")
	rawSpec, _ := json.Marshal(spec11)
	if err := os.WriteFile(specPath, rawSpec, 0o444); err != nil { // #nosec G306
		t.Fatal(err)
	}
	if err := os.Chmod(workDir, 0o755); err != nil { // #nosec G302
		t.Fatal(err)
	}

	// Subscribe to real EventBroker SSE channel before running AgentCoordinator!
	sub, err := ih.execSvc.EventBroker().Subscribe(ctx, jobID, "")
	if err != nil {
		t.Fatalf("EventBroker.Subscribe: %v", err)
	}
	defer sub.Close()

	// Seed an initial observation (seq=1) via host ONLY after container writes obs_1? No — let the real
	// Playwright worker container itself emit obs_1.json, obs_2.json, and obs_3.json atomically!
	var obs1Sum [32]byte

	// Scripted Completer driving:
	//   1) QA Agent Plan (Positive scenario: goto /products)
	//   2) Automation Agent step 1 -> goto /products (cmd_1 -> worker returns retryable_error -> replan!)
	//   3) Automation Agent step 1 (replanned!) -> goto /products (cmd_2 -> worker returns action_result OK!)
	//   4) QA Agent Evaluate -> PASS backed by validated evidence!
	planJSON := `{"schema_version":"qa_scenario_plan.v1","objective_summary":"Verify products page","scenarios":[{"scenario_id":"TC-E2E-1","title":"Open products page","classification":"Positive","priority":"High","objective":"Open catalog","page_url":"http://dummy-shop.lab:3000/","element_uids":["el-nav-products"],"expected_result":"Products listing renders HTTP 200 cleanly","steps":[{"step_index":1,"action":"goto","target_url":"http://dummy-shop.lab:3000/products","method":"GET","expected":"Products page loads"}]}]}`
	comp := &scriptedEngineCompleter{fn: func(_ context.Context, sel router.Selection, _ orch.ChatRequest, _ int) (orch.ChatResponse, router.Usage, error) {
		switch sel.Task {
		case "qa_scenario_plan":
			return orch.ChatResponse{Content: planJSON}, router.Usage{AdapterKind: "ollama", ModelID: "e2e-model", TokensIn: 20, TokensOut: 40}, nil
		case "automation_step":
			return orch.ChatResponse{Content: `{"schema_version":"turn_tool_call.v1","plan_step":"nav","rationale":"safe read-only nav","action":"goto","target_url":"http://dummy-shop.lab:3000/products","method":"GET"}`}, router.Usage{AdapterKind: "ollama", ModelID: "e2e-model", TokensIn: 10, TokensOut: 15}, nil
		case "qa_evaluation":
			return orch.ChatResponse{Content: `{"schema_version":"qa_evaluation.v1","verdict":"PASS","summary":"Products verified via real Playwright Docker IPC","actual_behavior":"Products listing rendered","evidence_ids":["ev-e2e-3"],"confidence":"HIGH"}`}, router.Usage{AdapterKind: "ollama", ModelID: "e2e-model", TokensIn: 15, TokensOut: 20}, nil
		default:
			return orch.ChatResponse{}, router.Usage{}, errors.New("unexpected task: " + sel.Task)
		}
	}}

	deps := execution.AutonomousCoordinatorDeps{
		DB:        ih.db,
		TurnStore: turnStore,
		Completer: comp,
		Audit:     ih.auditSvc,
		Broker:    ih.execSvc.EventBroker(),
	}
	coord, _, obsSrc, err := deps.BuildCoordinatorForChannel(ch, 20*time.Second, 80*time.Millisecond)
	if err != nil {
		t.Fatalf("BuildCoordinatorForChannel: %v", err)
	}
	// Attach validated evidence ref for obs_3 (delivered after replan).
	obsSrc.AttachEvidence(3, engine.EvidenceRef{
		ArtifactID:   "ev-e2e-3",
		EvidenceType: "screenshot",
		RelativePath: "screenshots/products.png",
		SHA256Digest: strings.Repeat("d", 64),
		SizeBytes:    4096,
		MimeType:     "image/png",
		StepIndex:    1,
	})

	// Launch real hardened sentriq/automation-playwright:0.1.0 container executing real compiled TurnIPCClient!
	nodeScript := fmt.Sprintf(`
const fs = require('node:fs');
const { TurnIPCClient } = require('/app/dist/ipc.js');
const { SecretRedactor } = require('/app/dist/redactor.js');
const spec = JSON.parse(fs.readFileSync('/work/spec.json', 'utf8'));
const ipc = new TurnIPCClient('/work/control', '/work/out/ipc', spec, new SecretRedactor([]));
async function waitCmd(expectedSeq) {
  for (let i = 0; i < 200; i++) {
    const cmd = ipc.pollNextCommand({ reasoningStep: expectedSeq - 1, currentPages: 1, replanCount: expectedSeq > 1 ? 1 : 0, repeatStateCount: 0 });
    if (cmd) return cmd;
    await new Promise(r => setTimeout(r, 80));
  }
  throw new Error('timed out waiting for cmd_' + expectedSeq);
}
(async () => {
  // Confirm /work/control is read-only inside container.
  try { fs.writeFileSync('/work/control/tamper.json', '{}'); process.exit(99); } catch {}
  ipc.writeObservationAtomic({
    seq: 1, observed_url: 'http://dummy-shop.lab:3000/', page_title: 'Home',
    turn_state_hash: '%s', observation_type: 'ready',
    summary: 'Initial page ready from Playwright worker', observed_at: new Date().toISOString()
  });
  const c1 = await waitCmd(1);
  if (c1.action !== 'goto' || Boolean(c1.is_mutating) !== false) throw new Error('unexpected cmd1: ' + JSON.stringify(c1));
  ipc.writeObservationAtomic({
    seq: 2, observed_url: 'http://dummy-shop.lab:3000/products', page_title: 'Timeout',
    turn_state_hash: '%s', observation_type: 'error', last_action_status: 'retryable_error',
    summary: 'Transient navigation timeout from Playwright IPC', observed_at: new Date().toISOString()
  });
  const c2 = await waitCmd(2);
  if (c2.action !== 'goto') throw new Error('unexpected cmd2: ' + JSON.stringify(c2));
  ipc.writeObservationAtomic({
    seq: 3, observed_url: 'http://dummy-shop.lab:3000/products', page_title: 'Products',
    turn_state_hash: '%s', observation_type: 'action_result', last_action_status: 'ok',
    summary: 'Products catalog rendered cleanly in Playwright worker', observed_at: new Date().toISOString()
  });
})().catch(e => { console.error(e); process.exit(1); });
`, strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64))

	cSpec, err := execution.BuildRuntimeContainerSpec(execution.DispatchInput{Job: verified.Job, Spec: spec11}, execution.RuntimeSpecOptions{
		ImageRef:               e2ePlaywrightImage,
		AllowedInternalNetwork: runtime.NetworkNone,
		WorkerUser:             fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		SpecFilePath:           specPath,
		ControlDirHostPath:     filepath.Join(workDir, "control"),
		OutputDirHostPath:      filepath.Join(workDir, "out"),
		Command:                []string{"node", "-e", nodeScript},
	})
	if err != nil {
		t.Fatalf("BuildRuntimeContainerSpec: %v", err)
	}
	cSpec.Security.NetworkMode = runtime.NetworkNone
	handle, err := rt.CreateContainer(ctx, cSpec)
	if err != nil {
		t.Fatalf("CreateContainer: %v", err)
	}
	t.Cleanup(func() {
		_ = rt.RemoveContainer(context.Background(), handle.ID, runtime.RemoveOptions{ForceAfterStopTimeout: true})
	})
	if err := rt.StartContainer(ctx, handle.ID); err != nil {
		t.Fatalf("StartContainer: %v", err)
	}
	// Host polls real obs_1.json written atomically by the Playwright container!
	obs1, err := ch.WaitForNextObservation(ctx, 15*time.Second, 80*time.Millisecond)
	if err != nil {
		t.Fatalf("WaitForNextObservation(1) from Playwright container: %v", err)
	}
	rawObs1Ack, _ := json.Marshal(obs1)
	obs1Sum = sha256.Sum256(rawObs1Ack)

	// Run full AgentCoordinator lifecycle concurrently with the real Playwright Docker container!
	pages := []engine.ObservedPageRef{
		{CanonicalURL: "http://dummy-shop.lab:3000/", PageTitle: "Home", InspectionStatus: "COMPLETED", ScopeStatus: "IN_SCOPE"},
		{CanonicalURL: "http://dummy-shop.lab:3000/products", PageTitle: "Products", InspectionStatus: "COMPLETED", ScopeStatus: "IN_SCOPE"},
	}
	elems := []engine.ObservedElementRef{
		{ElementUID: "el-nav-products", PageURL: "http://dummy-shop.lab:3000/", ElementType: "link", AccessibleName: "Products", LocatorStrategy: "a[href='/products']", ScopeStatus: "IN_SCOPE", DispositionStatus: "PENDING", Risk: "read_only", Href: "http://dummy-shop.lab:3000/products"},
	}
	coordOut, runErr := coord.Run(ctx, engine.CoordinatedRunRequest{
		Caller:    router.Caller{UserID: ownerID},
		Objective: "Verify products catalog",
		Envelope:  execution.BuildEnvelopeSnapshot(verified, "", 50000, false),
		Pages:     pages,
		Elements:  elems,
		InitialObs: engine.ObservationInput{
			Seq: 1, ObsSHA256: hex.EncodeToString(obs1Sum[:]), ObservedURL: "http://dummy-shop.lab:3000/",
			PageTitle: "Home", TurnStateHash: strings.Repeat("1", 64), ObservationType: "ready", PagesVisited: 1,
		},
	})
	waitRes, wErr := rt.WaitContainer(ctx, handle.ID)
	if wErr != nil || waitRes.ExitCode != 0 {
		t.Fatalf("Playwright container failed: waitRes=%+v err=%v (coordErr=%v)", waitRes, wErr, runErr)
	}
	if runErr != nil {
		t.Fatalf("AgentCoordinator.Run failed: %v (out=%+v)", runErr, coordOut)
	}
	if coordOut.FinalPhase != engine.PhaseComplete || coordOut.ReplansUsed != 1 || len(coordOut.Outcomes) != 1 || coordOut.Outcomes[0].Evaluation.Verdict != engine.VerdictPass {
		t.Fatalf("unexpected coordinated outcome: %+v", coordOut)
	}

	// Verify real EventBroker delivered live SSE events!
	select {
	case ev := <-sub.Events():
		if ev.ExecutionID != jobID {
			t.Fatalf("unexpected broker event execID=%s", ev.ExecutionID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected live SSE event published to EventBroker")
	}

	// Verify authoritative PostgreSQL turns via real authenticated HTTP API!
	listRec := doJSONReq(t, ih.router, http.MethodGet, "/api/v1/executions/"+jobID+"/turns?page=1&limit=10", nil, []*http.Cookie{ownerAccess}, "")
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), `"total_turns":2`) || !strings.Contains(listRec.Body.String(), `"automation_agent"`) {
		t.Fatalf("GET /turns after Docker E2E = %d body=%s", listRec.Code, listRec.Body.String())
	}
}

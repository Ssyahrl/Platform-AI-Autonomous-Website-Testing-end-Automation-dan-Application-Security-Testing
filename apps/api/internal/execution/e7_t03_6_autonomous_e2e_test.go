package execution_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
	"github.com/sentriq/sentriq/services/ai-orchestrator/engine"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
)

type autoE2ECompleter struct {
	mu          sync.Mutex
	planCalls   int
	stepCalls   int
	evalCalls   int
	seenActions []string
	targetBase  string
}

func (c *autoE2ECompleter) Complete(_ context.Context, _ router.Caller, sel router.Selection, req orch.ChatRequest) (orch.ChatResponse, router.Usage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch sel.Task {
	case "qa_scenario_plan":
		c.planCalls++
		// Pick the first real IN_SCOPE element UID observed on the dummy-web-app home page (from user prompt JSON).
		firstUID := "el-page-root"
		if idx := indexOfSubstr(req.Messages[1].Content, `"element_uid":"`); idx >= 0 {
			rest := req.Messages[1].Content[idx+len(`"element_uid":"`):]
			if end := indexOfSubstr(rest, `"`); end > 0 {
				firstUID = rest[:end]
			}
		}
		plan := fmt.Sprintf(`{"schema_version":"qa_scenario_plan.v1","objective_summary":"Verify dummy-web-app navigation in real Chromium","scenarios":[{"scenario_id":"TC-E2E-AUTO-1","title":"Navigate to dummy-web-app register page","classification":"Positive","priority":"High","objective":"Verify /register loads cleanly through egress proxy","page_url":"%s/","element_uids":[%q],"expected_result":"Register page renders HTTP 200 inside headless Chromium","steps":[{"step_index":1,"action":"goto","target_url":"%s/register","method":"GET","expected":"Register route loads cleanly"}]}]}`, c.targetBase, firstUID, c.targetBase)
		return orch.ChatResponse{Content: plan}, router.Usage{AdapterKind: "ollama", ModelID: "e2e-auto", TokensIn: 30, TokensOut: 50}, nil
	case "automation_step":
		c.stepCalls++
		target := c.targetBase + "/register"
		c.seenActions = append(c.seenActions, "goto:"+target)
		cmd := fmt.Sprintf(`{"schema_version":"turn_tool_call.v1","plan_step":"nav","rationale":"safe read-only nav via egress proxy","action":"goto","target_url":%q,"method":"GET"}`, target)
		return orch.ChatResponse{Content: cmd}, router.Usage{AdapterKind: "ollama", ModelID: "e2e-auto", TokensIn: 15, TokensOut: 20}, nil
	case "qa_evaluation":
		c.evalCalls++
		ev := `{"schema_version":"qa_evaluation.v1","verdict":"PASS","summary":"Verified real Chromium navigation to /register with screenshot evidence","actual_behavior":"Register page rendered cleanly via egress proxy","evidence_ids":["ev-turn-2"],"confidence":"HIGH"}`
		return orch.ChatResponse{Content: ev}, router.Usage{AdapterKind: "ollama", ModelID: "e2e-auto", TokensIn: 20, TokensOut: 25}, nil
	default:
		return orch.ChatResponse{}, router.Usage{}, errors.New("unexpected task: " + sel.Task)
	}
}

func indexOfSubstr(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestE7T036_ManagerAutoActivatesCoordinatorAndRealPlaywrightBrowserLoopE2E(t *testing.T) {
	h := setupExecutionHarness(t)
	rt := requireOrchestratorDockerSetupForDB(t, h.db)
	setupIngestionService(t, h)
	turnStore, err := execution.NewPGAutonomousTurnStore(h.db)
	if err != nil {
		t.Fatalf("NewPGAutonomousTurnStore: %v", err)
	}

	// Align harness clock with wall time so live DB expiry checks match real container runtime.
	if delta := time.Now().UTC().Sub(h.clock.Now()); delta > 0 {
		h.clock.Advance(delta)
	}

	const labIP = "172.29.0.72"
	startRealDummyWebAppContainer(t, labIP)

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	// Seed an authentic approved plan_hash 1.3 autonomous exploration job bound to dummy-shop.lab:3000.
	bundle := seedApprovedExplorationPlan(t, ctx, h, "e7t036-auto")
	endpointsJSON, _ := json.Marshal([]map[string]any{
		{"host": "dummy-shop.lab", "ip": labIP, "port": 3000},
	})
	if _, err := h.db.ExecContext(ctx, `
		UPDATE project_targets
		   SET web_url = 'http://dummy-shop.lab:3000/', is_private_lab = TRUE, private_lab_endpoints = $1::jsonb
		 WHERE id = $2`, string(endpointsJSON), bundle.TargetID); err != nil {
		t.Fatalf("update project_targets: %v", err)
	}
	if _, err := h.db.ExecContext(ctx, `
		UPDATE target_scopes
		   SET allowed_hosts = '["dummy-shop.lab:3000"]'::jsonb,
		       include_paths = '["/*"]'::jsonb,
		       exclude_paths = '["/admin/*"]'::jsonb,
		       allowed_methods = '["GET","HEAD"]'::jsonb,
		       allow_active_scan = FALSE,
		       max_requests_per_sec = 20
		 WHERE target_id = $1`, bundle.TargetID); err != nil {
		t.Fatalf("update target_scopes: %v", err)
	}
	if _, err := h.db.ExecContext(ctx, `UPDATE approvals SET status = 'Invalidated', invalidated_at = NOW() WHERE id = $1`, bundle.Approval.ID); err != nil {
		t.Fatal(err)
	}
	bundle = reapproveExplorationPlanForPrivateLab(t, ctx, h, bundle)

	// Upgrade snapshot + approval to immutable plan_hash 1.3 with AutonomousEnvelope (read_only).
	var snap planhash.PlanSnapshot
	if err := json.Unmarshal(bundle.Approval.PlanSnapshot, &snap); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	env := planhash.AutonomousEnvelope{
		Mode:                 planhash.EnvelopeModeDiscovery,
		AllowedHosts:         []string{"dummy-shop.lab:3000"},
		IncludePaths:         []string{"/*"},
		ExcludePaths:         []string{"/admin/*"},
		AllowedMethods:       []string{"GET", "HEAD"},
		MutationPolicy:       planhash.MutationPolicyReadOnly,
		MaxPages:             10,
		MaxReasoningSteps:    10,
		MaxReplans:           2,
		RepeatStateLimit:     3,
		AuthorizedAccountIDs: []string{},
	}
	params := map[string]any{"timeout_seconds": 90, "autonomous_envelope": env}
	paramsJSON, _ := json.Marshal(params)
	snap.SchemaVersion = planhash.SchemaVersionAutonomous
	snap.Plan.Version = 2
	snap.Plan.Parameters = params
	snap.Plan.TestCasesDigest = ""
	snap.Plan.AutonomousEnvelope = &env
	res13, err := planhash.BuildPlanHash(snap, []planhash.TestCaseSnapshot{})
	if err != nil {
		t.Fatalf("BuildPlanHash 1.3: %v", err)
	}
	if _, err := h.db.ExecContext(ctx, `UPDATE approvals SET status = 'Invalidated', invalidated_at = NOW() WHERE id = $1`, bundle.Approval.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.ExecContext(ctx, `UPDATE test_plans SET version = 2, plan_hash = $2, parameters = $3::jsonb, status = 'ready' WHERE id = $1`,
		bundle.PlanID, res13.PlanHash, string(paramsJSON)); err != nil {
		t.Fatal(err)
	}
	var app13ID string
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by, decided_by, decided_at, expires_at)
		VALUES ($1::uuid, $2::uuid, 2, $3, $4::jsonb, 'Approved', $5::uuid, $5::uuid, NOW(), NOW() + INTERVAL '2 hours')
		RETURNING id::text`, bundle.ProjectID, bundle.PlanID, res13.PlanHash, string(res13.CanonicalSnapshot), bundle.UserID).Scan(&app13ID); err != nil {
		t.Fatal(err)
	}

	// Build real Vault + SecretMaterializer + DispatchOrchestrator + execution.Manager WITH AutonomousCoordinator!
	masterRaw := make([]byte, crypto.MasterKeySize)
	if _, err := rand.Read(masterRaw); err != nil {
		t.Fatal(err)
	}
	vault, err := crypto.NewVaultFromBase64(base64.StdEncoding.EncodeToString(masterRaw))
	if err != nil {
		t.Fatal(err)
	}
	secretsDir := t.TempDir()
	workDir, err := os.MkdirTemp("", "sqe-e7t036-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(workDir)
	})
	mat, err := execution.NewFileSecretMaterializer(secretsDir, vault, h.execRepo)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	dispatchOrch, err := execution.NewDispatchOrchestrator(
		h.db, h.execRepo, h.auditSvc, mat,
		execution.WithDispatchClock(h.clock.Now),
		execution.WithDispatchEventBroker(h.execSvc.EventBroker()),
	)
	if err != nil {
		t.Fatal(err)
	}
	comp := &autoE2ECompleter{targetBase: "http://dummy-shop.lab:3000"}
	coordDeps := execution.AutonomousCoordinatorDeps{
		DB:        h.db,
		TurnStore: turnStore,
		Completer: comp,
		Audit:     h.auditSvc,
		Broker:    h.execSvc.EventBroker(),
	}
	mgr, err := execution.NewManager(h.execSvc, h.execRepo, dispatchOrch, rt, execution.ManagerConfig{
		WorkDir:               workDir,
		WorkerUser:            testWorkerUserFromProcess(),
		EgressProxyImage:      e2eEgressProxyImage,
		CommandBuilder:        execution.DefaultCommandBuilder,
		PollInterval:          150 * time.Millisecond,
		HeartbeatPollInterval: 200 * time.Millisecond,
		LivePollInterval:      100 * time.Millisecond,
		OrphanReapInterval:    30 * time.Second,
		HeavyConcurrency:      1,
		LightConcurrency:      1,
		StopTimeout:           5 * time.Second,
		WorkerImages: map[string]string{
			execution.WorkerPlaywright: e2eAutomationPlaywrightImage,
		},
		AutonomousCoordinator: &coordDeps,
	}, logger)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Enqueue through the NORMAL approval governance path — NO manual AgentCoordinator call!
	job, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: bundle.UserID}, app13ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval: %v", err)
	}
	// Duplicate enqueue from single-use approval MUST fail!
	if _, dupErr := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: bundle.UserID}, app13ID, execution.EnqueueInput{}); dupErr == nil {
		t.Fatal("expected duplicate EnqueueFromApproval rejected")
	}

	// Trigger Manager claim + automatic AgentCoordinator activation + real Playwright Docker container!
	if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce = (%d, %v), want (1, nil)", n, err)
	}
	// Second StepOnce cannot double-claim the same execution job!
	if n2, _ := mgr.StepOnce(ctx); n2 != 0 {
		t.Fatalf("expected 0 duplicate claims, got %d", n2)
	}

	doneJob := waitForJobStatus(t, h.execSvc, job.ID, execution.StatusCompleted, execution.StatusFailed)
	mgr.Wait()

	// Verify full autonomous lifecycle fired inside real Manager + real Playwright Chromium Docker container!
	comp.mu.Lock()
	pCalls, sCalls, eCalls := comp.planCalls, comp.stepCalls, comp.evalCalls
	comp.mu.Unlock()
	if pCalls < 1 || sCalls < 1 || eCalls < 1 {
		errMsg := "<nil>"
		if doneJob.ErrorMessage != nil {
			errMsg = *doneJob.ErrorMessage
		}
		t.Fatalf("expected auto-activated QA->Automation->QA lifecycle, got plan=%d step=%d eval=%d status=%s err=%s",
			pCalls, sCalls, eCalls, doneJob.Status, errMsg)
	}
	if !doneJob.TargetContacted {
		t.Fatal("expected target_contacted=true after real Chromium egress proxy navigation")
	}
	turns, err := turnStore.ListTurns(ctx, bundle.ProjectID, job.ID, 1)
	if err != nil || len(turns) == 0 {
		t.Fatalf("expected persisted autonomous_turns rows, got len=%d err=%v", len(turns), err)
	}
	if turns[0].AgentName != "automation_agent" || turns[0].CmdAction != "goto" {
		t.Fatalf("unexpected persisted autonomous turn: %+v", turns[0])
	}
	if turns[0].State != execution.TurnStateApplied {
		t.Fatalf("expected turn 1 APPLIED, got %+v", turns[0])
	}

	// Verify real Chromium screenshot evidence was atomically ingested and persisted in PostgreSQL!
	var shotCount int
	if err := h.db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		  FROM evidence e
		  JOIN execution_results r ON r.id = e.execution_result_id
		 WHERE e.project_id = $1::uuid AND r.execution_job_id = $2::uuid
		   AND e.evidence_type = 'screenshot' AND e.size_bytes > 0 AND e.sha256_digest ~ '^[0-9a-f]{64}$'`,
		bundle.ProjectID, job.ID).Scan(&shotCount); err != nil {
		t.Fatalf("query persisted screenshot evidence: %v", err)
	}
	if shotCount < 2 {
		t.Fatalf("expected >= 2 persisted Chromium screenshot evidence rows in PostgreSQL, got %d", shotCount)
	}

	// Verify LiveEnvelopeVerifier rejects revoked approval post-run!
	if _, err := h.db.ExecContext(ctx, `UPDATE approvals SET status = 'Invalidated', invalidated_at = NOW() WHERE id = $1::uuid`, app13ID); err != nil {
		t.Fatal(err)
	}
	verifier := execution.LiveEnvelopeVerifier{DB: h.db}
	if err := verifier.VerifyActive(ctx, engine.EnvelopeSnapshot{
		ExecutionID: job.ID, AttemptNumber: 1, PlanHash: res13.PlanHash,
	}); err == nil {
		t.Fatal("expected LiveEnvelopeVerifier rejection for invalidated approval")
	}
}

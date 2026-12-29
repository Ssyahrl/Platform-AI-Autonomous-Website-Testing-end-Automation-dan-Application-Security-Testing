package execution_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/approval"
	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/scope"
	"github.com/sentriq/sentriq/apps/api/internal/target"
	"github.com/sentriq/sentriq/apps/api/internal/testcase"
)

type functionalTestCaseSeed struct {
	Code           string
	Classification string
	Title          string
	TestData       map[string]any
	Steps          []map[string]any
	ExpectedResult string
	Assertions     []any
	OrderIndex     int
}

func seedApprovedFunctionalPlanWithCases(
	t *testing.T,
	ctx context.Context,
	h *execHarness,
	vault *crypto.Vault,
	suffix string,
	targetURL string,
	labEndpoints []map[string]any,
	allowedHosts []string,
	planParams map[string]any,
	casesToSeed []functionalTestCaseSeed,
	accountSecret *struct {
		Username string
		Email    string
		Password string
	},
) (seededPlanBundle, []string) {
	t.Helper()

	var userID, projID, tgtID, planID string
	email := fmt.Sprintf("qa-func-%s@sentriq.local", suffix)
	if err := h.db.QueryRowContext(ctx,
		`INSERT INTO users (email, full_name, role, account_status)
		 VALUES ($1, 'QA Functional', 'qa_engineer', 'active')
		 ON CONFLICT (email) DO UPDATE SET full_name = EXCLUDED.full_name
		 RETURNING id::text`,
		email,
	).Scan(&userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := h.db.QueryRowContext(ctx,
		`INSERT INTO projects (created_by, name) VALUES ($1, $2) RETURNING id::text`,
		userID, "Func Project "+suffix,
	).Scan(&projID); err != nil {
		t.Fatalf("seed project: %v", err)
	}

	endpointsJSON, _ := json.Marshal(labEndpoints)
	if err := h.db.QueryRowContext(ctx,
		`INSERT INTO project_targets (project_id, name, target_type, web_url, is_private_lab, private_lab_endpoints, authorization_status)
		 VALUES ($1, $2, 'web_url', $3, TRUE, $4::jsonb, 'declared_authorized') RETURNING id::text`,
		projID, "Func Target "+suffix, targetURL, string(endpointsJSON),
	).Scan(&tgtID); err != nil {
		t.Fatalf("seed target: %v", err)
	}

	hostsJSON, _ := json.Marshal(allowedHosts)
	if _, err := h.db.ExecContext(ctx,
		`INSERT INTO target_scopes (target_id, allowed_hosts, include_paths, exclude_paths, allowed_methods, allow_active_scan, max_requests_per_sec, max_crawl_depth, updated_by)
		 VALUES ($1, $2::jsonb, '["/*"]'::jsonb, '["/logout"]'::jsonb, '["GET","POST"]'::jsonb, TRUE, 30, 3, $3)`,
		tgtID, string(hostsJSON), userID,
	); err != nil {
		t.Fatalf("seed scope: %v", err)
	}

	if accountSecret != nil {
		var acctID string
		if err := h.db.QueryRowContext(ctx,
			`INSERT INTO target_accounts (
				project_id, target_id, account_label, email, username,
				password_encrypted, password_nonce, account_origin, registration_status, created_by
			) VALUES ($1, $2, $3, $4, $5, $6, $7, 'manual', 'login_verified', $8) RETURNING id::text`,
			projID, tgtID, "acct-"+suffix, accountSecret.Email, accountSecret.Username,
			[]byte("placeholder"), make([]byte, 12), userID,
		).Scan(&acctID); err != nil {
			t.Fatalf("insert target_account placeholder: %v", err)
		}
		encPW, noncePW, err := vault.EncryptString(
			accountSecret.Password,
			crypto.AADContext{Table: crypto.TableTargetAccounts, RecordID: acctID, ProjectID: projID},
		)
		if err != nil {
			t.Fatalf("EncryptString account password: %v", err)
		}
		if _, err := h.db.ExecContext(ctx,
			`UPDATE target_accounts SET password_encrypted = $1, password_nonce = $2 WHERE id = $3`,
			encPW, noncePW, acctID,
		); err != nil {
			t.Fatalf("update encrypted account password: %v", err)
		}
		if planParams == nil {
			planParams = map[string]any{}
		}
		planParams["target_account_id"] = acctID
	}

	paramsJSON, _ := json.Marshal(planParams)
	if err := h.db.QueryRowContext(ctx,
		`INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, parameters, plan_hash, status, created_by)
		 VALUES ($1, $2, $3, 'automation', 'functional', '["playwright"]'::jsonb, $4::jsonb, $5, 'ready', $6) RETURNING id::text`,
		projID, tgtID, "Functional Plan "+suffix, string(paramsJSON), stringsZeroHash(), userID,
	).Scan(&planID); err != nil {
		t.Fatalf("seed functional plan: %v", err)
	}

	tcIDs := make([]string, 0, len(casesToSeed))
	for _, tc := range casesToSeed {
		tdJSON, _ := json.Marshal(tc.TestData)
		if tc.TestData == nil {
			tdJSON = []byte(`{}`)
		}
		stJSON, _ := json.Marshal(tc.Steps)
		asJSON, _ := json.Marshal(tc.Assertions)
		if tc.Assertions == nil {
			asJSON = []byte(`[]`)
		}
		var tcID string
		if err := h.db.QueryRowContext(ctx,
			`INSERT INTO test_cases (
				project_id, target_id, test_plan_id, test_case_code, classification, title,
				source_type, review_status, priority, preconditions, test_data, steps,
				expected_result, assertions, dependencies, is_enabled, order_index, created_by
			) VALUES (
				$1, $2, $3, $4, $5, $6,
				'manual', 'approved', 'High', 'Dummy app seeded', $7::jsonb, $8::jsonb,
				$9, $10::jsonb, '[]'::jsonb, TRUE, $11, $12
			) RETURNING id::text`,
			projID, tgtID, planID, tc.Code, tc.Classification, tc.Title,
			string(tdJSON), string(stJSON), tc.ExpectedResult, string(asJSON), tc.OrderIndex, userID,
		).Scan(&tcID); err != nil {
			t.Fatalf("insert test case %s: %v", tc.Code, err)
		}
		tcIDs = append(tcIDs, tcID)
	}

	tgtRepo, _ := target.NewRepository(h.db)
	scRepo, _ := scope.NewRepository(h.db)
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin canonicalize tx: %v", err)
	}
	tgtState, err := tgtRepo.GetWithOwnerForUpdateTx(ctx, tx, tgtID)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("load target: %v", err)
	}
	sc, err := scRepo.GetForUpdateTx(ctx, tx, tgtID)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("load scope: %v", err)
	}
	tcSnaps, err := h.planRepo.GetTestCasesByPlanTx(ctx, tx, projID, planID)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("GetTestCasesByPlanTx: %v", err)
	}
	res, _, err := plan.BuildCanonicalSnapshot(
		projID, planID, 1, plan.ModuleAutomation, plan.ScanModeFunctional,
		[]string{"playwright"}, planParams, tgtState.Target, sc, tcSnaps,
	)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("BuildCanonicalSnapshot: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE test_plans SET plan_hash = $2 WHERE id = $1::uuid`, planID, res.PlanHash); err != nil {
		_ = tx.Rollback()
		t.Fatalf("update plan_hash: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit tx: %v", err)
	}

	reqApp, err := h.approvalSvc.RequestForPlan(ctx, approval.ActorContext{UserID: userID}, planID)
	if err != nil {
		t.Fatalf("RequestForPlan: %v", err)
	}
	app, err := h.approvalSvc.Approve(ctx, approval.ActorContext{UserID: userID}, reqApp.ID, reqApp.PlanHash, "E6-T02-B4 functional approved")
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}

	return seededPlanBundle{
		UserID:     userID,
		ProjectID:  projID,
		TargetID:   tgtID,
		PlanID:     planID,
		TestCaseID: tcIDs[0],
		Approval:   app,
	}, tcIDs
}

func stringsZeroHash() string {
	b := make([]byte, 64)
	for i := range b {
		b[i] = '0'
	}
	return string(b)
}

func TestPlaywrightFunctionalPositiveNegativeBoundaryOnDummyWebAppE2E(t *testing.T) {
	h := setupExecutionHarness(t)
	rt := requireOrchestratorDockerSetupForDB(t, h.db)
	setupIngestionService(t, h)

	const labIP = "172.29.0.67"
	startRealDummyWebAppContainer(t, labIP)

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()

	mgr, vault, secretsDir, workDir := newExplorationTestManager(t, rt, h)

	cases := []functionalTestCaseSeed{
		{
			Code:           "TC-FUNC-POS-001",
			Classification: "Positive",
			Title:          "Valid login with Vault credentials",
			OrderIndex:     1,
			ExpectedResult: "Authenticated session lands on /dashboard showing qa_demo",
			Steps: []map[string]any{
				{"step_index": 1, "action": "goto", "target": "/login", "expected": "Login form rendered"},
				{"step_index": 2, "action": "fill", "target": `[data-testid="login-identifier"]`, "value_ref": "account.username", "expected": "Username filled"},
				{"step_index": 3, "action": "fill", "target": `[data-testid="login-password"]`, "value_ref": "account.password", "expected": "Password filled"},
				{"step_index": 4, "action": "click", "target": `[data-testid="login-submit"]`, "expected": "Redirects to dashboard"},
				{"step_index": 5, "action": "assert_text", "target": `[data-testid="dashboard-username"]`, "value": "qa_demo", "expected": "Dashboard shows qa_demo"},
			},
			Assertions: []any{
				map[string]any{"type": "url_contains", "value": "/dashboard"},
				map[string]any{"type": "status_code", "value": 200},
				map[string]any{"type": "text_visible", "target": `[data-testid="dashboard-email"]`, "value": "qa_demo@dummy.lab"},
			},
		},
		{
			Code:           "TC-FUNC-POS-002",
			Classification: "Positive",
			Title:          "Authenticated checkout flow using select and fill",
			OrderIndex:     2,
			TestData:       map[string]any{"product_id": "prod-scanner", "qty": "2", "recipient": "QA Buyer", "street": "100 Audit Way", "city": "Jakarta", "postal": "12345"},
			ExpectedResult: "Order confirmation displayed for Hardware Token Key",
			Steps: []map[string]any{
				{"step_index": 1, "action": "goto", "target": "/login", "expected": "Login form"},
				{"step_index": 2, "action": "fill", "target": `[data-testid="login-identifier"]`, "value_ref": "account.username", "expected": "Username filled"},
				{"step_index": 3, "action": "fill", "target": `[data-testid="login-password"]`, "value_ref": "account.password", "expected": "Password filled"},
				{"step_index": 4, "action": "click", "target": `[data-testid="login-submit"]`, "expected": "Logged in"},
				{"step_index": 5, "action": "goto", "target": "/checkout", "expected": "Checkout step 1 loaded"},
				{"step_index": 6, "action": "select", "target": `[data-testid="checkout-product"]`, "value_ref": "test_data.product_id", "expected": "Hardware Token Key selected"},
				{"step_index": 7, "action": "fill", "target": `[data-testid="checkout-quantity"]`, "value_ref": "test_data.qty", "expected": "Quantity set to 2"},
				{"step_index": 8, "action": "click", "target": `[data-testid="checkout-next"]`, "expected": "Shipping address step rendered"},
				{"step_index": 9, "action": "fill", "target": `[data-testid="checkout-recipient"]`, "value_ref": "test_data.recipient", "expected": "Recipient entered"},
				{"step_index": 10, "action": "fill", "target": `[data-testid="checkout-street"]`, "value_ref": "test_data.street", "expected": "Street entered"},
				{"step_index": 11, "action": "fill", "target": `[data-testid="checkout-city"]`, "value_ref": "test_data.city", "expected": "City entered"},
				{"step_index": 12, "action": "fill", "target": `[data-testid="checkout-postal"]`, "value_ref": "test_data.postal", "expected": "Postal entered"},
				{"step_index": 13, "action": "click", "target": `[data-testid="checkout-submit"]`, "expected": "Order confirmed"},
			},
			Assertions: []any{
				map[string]any{"type": "url_contains", "value": "/checkout/confirmation"},
				map[string]any{"type": "text_visible", "target": `[data-testid="order-product"]`, "value": "Hardware Token Key"},
				map[string]any{"type": "text_visible", "target": `[data-testid="order-total"]`, "value": "$98.00"},
			},
		},
		{
			Code:           "TC-FUNC-NEG-003",
			Classification: "Negative",
			Title:          "Invalid credentials rejected with HTTP 401 and isolated session",
			OrderIndex:     3,
			TestData:       map[string]any{"bad_input": "WrongPass#000"},
			ExpectedResult: "HTTP 401 Invalid credentials displayed without dashboard access",
			Steps: []map[string]any{
				{"step_index": 1, "action": "goto", "target": "/login", "expected": "Clean unauthenticated login page"},
				{"step_index": 2, "action": "fill", "target": `[data-testid="login-identifier"]`, "value": "qa_demo", "expected": "Username filled"},
				{"step_index": 3, "action": "fill", "target": `[data-testid="login-password"]`, "value_ref": "test_data.bad_input", "expected": "Wrong password filled"},
				{"step_index": 4, "action": "click", "target": `[data-testid="login-submit"]`, "expected": "Login error returned"},
				{"step_index": 5, "action": "assert_visible", "target": `[data-testid="login-error"]`, "expected": "Error alert visible"},
			},
			Assertions: []any{
				map[string]any{"type": "status_code", "value": 401},
				map[string]any{"type": "url_not_contains", "value": "/dashboard"},
				map[string]any{"type": "text_visible", "target": `[data-testid="login-error"]`, "value": "Invalid credentials"},
			},
		},
		{
			Code:           "TC-FUNC-BND-004",
			Classification: "Boundary",
			Title:          "Feedback rating above max boundary (6) rejected cleanly",
			OrderIndex:     4,
			ExpectedResult: "HTTP 400 Rating boundary validation error displayed",
			Steps: []map[string]any{
				{"step_index": 1, "action": "goto", "target": "/feedback", "expected": "Feedback form visible"},
				{"step_index": 2, "action": "fill", "target": `[data-testid="feedback-name"]`, "value": "QA", "expected": "Min valid name 2 chars"},
				{"step_index": 3, "action": "fill", "target": `[data-testid="feedback-email"]`, "value": "qa@dummy.lab", "expected": "Valid email"},
				{"step_index": 4, "action": "fill", "target": `[data-testid="feedback-rating"]`, "value": "6", "expected": "Out-of-range boundary rating 6"},
				{"step_index": 5, "action": "fill", "target": `[data-testid="feedback-message"]`, "value": "Boundary verification message over ten chars.", "expected": "Valid message"},
				{"step_index": 6, "action": "click", "target": `[data-testid="feedback-submit"]`, "expected": "Validation rejected"},
			},
			Assertions: []any{
				map[string]any{"type": "status_code", "value": 400},
				map[string]any{"type": "element_visible", "target": `[data-testid="feedback-error"]`},
				map[string]any{"type": "text_visible", "target": `[data-testid="feedback-error"]`, "value": "Rating must be an integer between 1 and 5"},
			},
		},
	}

	bundle, tcIDs := seedApprovedFunctionalPlanWithCases(
		t, ctx, h, vault, "pos-neg-bnd",
		"http://dummy-shop.lab:3000/",
		[]map[string]any{{"host": "dummy-shop.lab", "ip": labIP, "port": 3000}},
		[]string{"dummy-shop.lab:3000"},
		map[string]any{"timeout_seconds": float64(120)},
		cases,
		&struct {
			Username string
			Email    string
			Password string
		}{
			Username: "qa_demo",
			Email:    "qa_demo@dummy.lab",
			Password: "SentriqDemo#2026",
		},
	)

	job, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: bundle.UserID}, bundle.Approval.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval: %v", err)
	}

	sseSub, err := h.execSvc.EventBroker().Subscribe(ctx, job.ID, "")
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sseSub.Close()

	liveSub, err := h.execSvc.EventBroker().SubscribeLive(ctx, job.ID)
	if err != nil {
		t.Fatalf("SubscribeLive: %v", err)
	}
	defer liveSub.Close()

	var (
		collectWG  sync.WaitGroup
		sseEvents  []execution.BrokerEvent
		liveMsgs   []execution.BrokerEvent
		liveFrames []execution.LiveFrame
	)
	collectWG.Add(3)
	go func() {
		defer collectWG.Done()
		for ev := range sseSub.Events() {
			sseEvents = append(sseEvents, ev)
		}
	}()
	go func() {
		defer collectWG.Done()
		for ev := range liveSub.Messages() {
			liveMsgs = append(liveMsgs, ev)
		}
	}()
	go func() {
		defer collectWG.Done()
		for fr := range liveSub.Frames() {
			liveFrames = append(liveFrames, fr)
		}
	}()

	if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce = (%d, %v)", n, err)
	}

	doneJob := waitForJobStatus(t, h.execSvc, job.ID, execution.StatusCompleted, execution.StatusFailed)
	mgr.Wait()
	collectWG.Wait()

	if doneJob.Status != execution.StatusCompleted {
		errMsg := "<nil>"
		if doneJob.ErrorMessage != nil {
			errMsg = *doneJob.ErrorMessage
		}
		t.Fatalf("expected StatusCompleted, got %s (%s)", doneJob.Status, errMsg)
	}
	if !doneJob.TargetContacted || doneJob.LastHeartbeatAt == nil {
		t.Fatalf("expected target_contacted=true and non-nil last_heartbeat_at, got contacted=%v hb=%v", doneJob.TargetContacted, doneJob.LastHeartbeatAt)
	}
	if len(liveFrames) == 0 {
		t.Fatal("expected >= 1 live JPEG frame during functional execution")
	}

	stepEvents := 0
	for _, ev := range liveMsgs {
		if ev.Type == execution.BrokerEventStep && ev.Step != nil {
			stepEvents++
			if containsAnySecret(ev.Step.ActualOutput, "SentriqDemo#2026") || containsAnySecret(ev.Step.TargetLocator, "SentriqDemo#2026") {
				t.Fatalf("secret leaked in live step telemetry: %+v", ev.Step)
			}
		}
	}
	if stepEvents == 0 {
		t.Fatal("expected >= 1 live step telemetry event from /work/out/live/step.json")
	}

	// Verify PostgreSQL test_case_executions + execution_step_results + checkpoint screenshot evidence + zero secret leak!
	stepsRes, err := h.execRepo.GetStepsForOwner(ctx, bundle.UserID, job.ID, "")
	if err != nil {
		t.Fatalf("GetStepsForOwner: %v", err)
	}
	if len(stepsRes.Items) != 4 {
		t.Fatalf("expected 4 test_case_executions persisted, got %d", len(stepsRes.Items))
	}
	byTC := make(map[string]execution.TestCaseExecutionStepsRecord, len(stepsRes.Items))
	for _, tce := range stepsRes.Items {
		byTC[tce.TestCaseID] = tce
	}
	for i, tcID := range tcIDs {
		tce, ok := byTC[tcID]
		if !ok {
			t.Fatalf("missing test_case_execution for scenario[%d] (%s)", i, tcID)
		}
		if tce.Status != "PASS" {
			t.Fatalf("expected scenario[%d] (%s) PASS, got %s (actual=%q)", i, tce.TestCaseID, tce.Status, tce.ActualResult)
		}
		if len(tce.Steps) != len(cases[i].Steps) {
			t.Fatalf("scenario[%d] persisted %d steps, want %d", i, len(tce.Steps), len(cases[i].Steps))
		}
		for _, st := range tce.Steps {
			if st.Status != "PASS" {
				t.Fatalf("scenario[%d] step %d expected PASS, got %s (%q)", i, st.StepIndex, st.Status, st.ActualOutput)
			}
			if containsAnySecret(st.ActualOutput, "SentriqDemo#2026") {
				t.Fatalf("plaintext secret password leaked into execution_step_results: %q", st.ActualOutput)
			}
		}
	}

	var screenshotCount int
	if err := h.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM evidence e
		 JOIN execution_results er ON er.id = e.execution_result_id
		 WHERE er.execution_job_id = $1::uuid AND e.evidence_type = 'screenshot'`,
		job.ID,
	).Scan(&screenshotCount); err != nil || screenshotCount < 4 {
		t.Fatalf("expected >= 4 checkpoint screenshot evidence rows, got %d err=%v", screenshotCount, err)
	}

	// Verify dynamic latest_execution_status on test_cases repository!
	tcRepo, err := testcase.NewRepository(h.db)
	if err != nil {
		t.Fatalf("testcase.NewRepository: %v", err)
	}
	for _, tcID := range tcIDs {
		detail, _, err := tcRepo.GetDetailWithOwner(ctx, tcID)
		if err != nil || detail.LatestExecutionStatus != "PASS" {
			t.Fatalf("expected dynamic latest_execution_status=PASS for %s, got %q err=%v", tcID, detail.LatestExecutionStatus, err)
		}
	}

	if cList, err := rt.ListManagedContainers(ctx); err != nil {
		t.Fatalf("ListManagedContainers failed: %v", err)
	} else {
		for _, c := range cList {
			if c.ExecutionID == job.ID {
				t.Fatalf("expected 0 managed containers left for execution %s, got %+v", job.ID, c)
			}
		}
	}
	if nList, err := rt.ListExecNetworks(ctx); err != nil {
		t.Fatalf("ListExecNetworks failed: %v", err)
	} else {
		netNeedle := strings.ReplaceAll(job.ID, "-", "")
		for _, n := range nList {
			if strings.Contains(n, netNeedle) {
				t.Fatalf("expected 0 exec networks left for execution %s, got %q", job.ID, n)
			}
		}
	}
	if entries, _ := os.ReadDir(secretsDir); len(entries) != 0 {
		t.Fatalf("expected 0 secret dirs left, got %d", len(entries))
	}
	if entries, _ := os.ReadDir(workDir); len(entries) != 0 {
		t.Fatalf("expected 0 work dirs left, got %d", len(entries))
	}
}

func TestPlaywrightFunctionalFailuresCheckUncheckTimeoutCancelAndRetryE2E(t *testing.T) {
	h := setupExecutionHarness(t)
	rt := requireOrchestratorDockerSetupForDB(t, h.db)
	setupIngestionService(t, h)

	const targetIP = "172.29.0.68"
	const evilIP = "172.29.0.69"
	// Reuse crawl fixture container & extend /sensitive (which has checkbox, select, radio)
	// plus let's run against real dummy-web-app for failures AND crawl-fixture for check/uncheck!
	_, evilContainer := startCrawlFixtureContainers(t, targetIP, evilIP)
	_ = evilContainer

	t.Run("real_selector_failure_assertion_failure_anti_fake_pass_and_check_uncheck", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
		defer cancel()

		mgr, vault, _, _ := newExplorationTestManager(t, rt, h)
		cases := []functionalTestCaseSeed{
			{
				Code:           "TC-B4-BADSEL-001",
				Classification: "Positive",
				Title:          "Missing selector fails loudly without fake PASS",
				OrderIndex:     1,
				ExpectedResult: "Fails at step 2 with screenshot evidence",
				Steps: []map[string]any{
					{"step_index": 1, "action": "goto", "target": "/sensitive", "expected": "Page loaded"},
					{"step_index": 2, "action": "click", "target": `[data-testid="does-not-exist"]`, "expected": "Button clicked"},
					{"step_index": 3, "action": "assert_visible", "target": "h1", "expected": "Should be skipped"},
				},
			},
			{
				Code:           "TC-B4-ASSERTFAIL-002",
				Classification: "Positive",
				Title:          "Real DOM assertion mismatch fails honestly",
				OrderIndex:     2,
				ExpectedResult: "Must report FAIL when expected text is absent",
				Steps: []map[string]any{
					{"step_index": 1, "action": "goto", "target": "/sensitive", "expected": "Page loaded"},
				},
				Assertions: []any{
					map[string]any{"type": "text_visible", "target": "h1", "value": "NON_EXISTENT_HEADING_XYZ"},
				},
			},
			{
				Code:           "TC-B4-CHECKBOX-003",
				Classification: "Positive",
				Title:          "Check, uncheck, and select actions pass cleanly on real DOM controls",
				OrderIndex:     3,
				ExpectedResult: "Checkbox toggles checked/unchecked and select picks admin",
				Steps: []map[string]any{
					{"step_index": 1, "action": "goto", "target": "/sensitive", "expected": "Controls rendered"},
					{"step_index": 2, "action": "check", "target": `input[name="agree"]`, "expected": "Agree checkbox checked"},
					{"step_index": 3, "action": "uncheck", "target": `input[name="agree"]`, "expected": "Agree checkbox unchecked"},
					{"step_index": 4, "action": "select", "target": `select[name="role"]`, "value": "admin", "expected": "Admin option selected"},
					{"step_index": 5, "action": "assert_value", "target": `select[name="role"]`, "value": "admin", "expected": "Value is admin"},
				},
				Assertions: []any{
					map[string]any{"type": "input_value", "target": `select[name="role"]`, "value": "admin"},
				},
			},
		}

		bundle, tcIDs := seedApprovedFunctionalPlanWithCases(
			t, ctx, h, vault, "fail-chk",
			"http://crawl-lab.test:3000/",
			[]map[string]any{{"host": "crawl-lab.test", "ip": targetIP, "port": 3000}},
			[]string{"crawl-lab.test:3000"},
			map[string]any{"timeout_seconds": float64(90), "step_timeout_ms": float64(1800)},
			cases,
			nil,
		)

		job, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: bundle.UserID}, bundle.Approval.ID, execution.EnqueueInput{})
		if err != nil {
			t.Fatalf("EnqueueFromApproval: %v", err)
		}
		if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
			t.Fatalf("StepOnce = (%d, %v)", n, err)
		}
		doneJob := waitForJobStatus(t, h.execSvc, job.ID, execution.StatusCompleted, execution.StatusFailed)
		mgr.Wait()
		if doneJob.Status != execution.StatusCompleted {
			t.Fatalf("expected job Completed (Failed outcome), got %s", doneJob.Status)
		}

		detail, err := h.execSvc.GetDetail(ctx, bundle.UserID, job.ID)
		if err != nil || detail.Result == nil || detail.Result.Outcome != "Failed" {
			t.Fatalf("expected execution_results.outcome=Failed (no fake PASS), got %+v err=%v", detail.Result, err)
		}

		stepsRes, err := h.execRepo.GetStepsForOwner(ctx, bundle.UserID, job.ID, "")
		if err != nil || len(stepsRes.Items) != 3 {
			t.Fatalf("GetStepsForOwner len=%d err=%v", len(stepsRes.Items), err)
		}
		byTC := make(map[string]execution.TestCaseExecutionStepsRecord, len(stepsRes.Items))
		for _, item := range stepsRes.Items {
			byTC[item.TestCaseID] = item
		}
		// TC 0: step 1 PASS, step 2 FAIL (with screenshot evidence), step 3 SKIPPED!
		tc0 := byTC[tcIDs[0]]
		if tc0.Status != "FAIL" || tc0.Steps[0].Status != "PASS" || tc0.Steps[1].Status != "FAIL" || tc0.Steps[2].Status != "SKIPPED" {
			t.Fatalf("unexpected selector failure case breakdown: %+v", tc0)
		}
		if tc0.Steps[1].ScreenshotEvidenceID == nil {
			t.Fatalf("expected failure screenshot_evidence_id linked on failed step 2: %+v", tc0.Steps[1])
		}
		// TC 1: assertion mismatch -> FAIL + failure screenshot attached!
		tc1 := byTC[tcIDs[1]]
		if tc1.Status != "FAIL" || tc1.Steps[0].ScreenshotEvidenceID == nil {
			t.Fatalf("expected assertion failure status=FAIL with screenshot evidence: %+v", tc1)
		}
		// TC 2: check/uncheck/select -> PASS!
		tc2 := byTC[tcIDs[2]]
		if tc2.Status != "PASS" {
			t.Fatalf("expected check/uncheck/select test case PASS, got %s (%s)", tc2.Status, tc2.ActualResult)
		}

		tcRepo, _ := testcase.NewRepository(h.db)
		d0, _, _ := tcRepo.GetDetailWithOwner(ctx, tcIDs[0])
		d2, _, _ := tcRepo.GetDetailWithOwner(ctx, tcIDs[2])
		if d0.LatestExecutionStatus != "FAIL" || d2.LatestExecutionStatus != "PASS" {
			t.Fatalf("unexpected dynamic latest_execution_status: tc0=%s tc2=%s", d0.LatestExecutionStatus, d2.LatestExecutionStatus)
		}

		// Safe retry check: once target_contacted=true, RetryZeroContact MUST refuse!
		if _, rErr := h.execSvc.RetryZeroContact(ctx, execution.ActorContext{UserID: bundle.UserID}, job.ID, execution.RetryInput{Reason: "should fail"}); rErr == nil {
			t.Fatal("expected RetryZeroContact to fail when target_contacted=true and Completed")
		}
	})

	t.Run("partial_timeout_cancellation_and_cleanup", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()

		mgr, vault, _, _ := newExplorationTestManager(t, rt, h)
		cases := []functionalTestCaseSeed{
			{
				Code:           "TC-TO-001",
				Classification: "Positive",
				Title:          "Fast home page before slow timeout",
				OrderIndex:     1,
				ExpectedResult: "Passes before timeout on scenario 2",
				Steps:          []map[string]any{{"step_index": 1, "action": "goto", "target": "/sensitive", "expected": "OK"}},
			},
			{
				Code:           "TC-TO-002",
				Classification: "Positive",
				Title:          "Slow endpoint triggers soft timeout",
				OrderIndex:     2,
				ExpectedResult: "Times out cleanly while preserving scenario 1",
				Steps:          []map[string]any{{"step_index": 1, "action": "goto", "target": "/slow", "expected": "OK"}},
			},
		}

		toBundle, toIDs := seedApprovedFunctionalPlanWithCases(
			t, ctx, h, vault, "func-to",
			"http://crawl-lab.test:3000/",
			[]map[string]any{{"host": "crawl-lab.test", "ip": targetIP, "port": 3000}},
			[]string{"crawl-lab.test:3000"},
			map[string]any{
				"timeout_seconds":       float64(30),
				"functional_timeout_ms": float64(1500),
				"step_timeout_ms":       float64(5000),
			},
			cases,
			nil,
		)

		toJob, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: toBundle.UserID}, toBundle.Approval.ID, execution.EnqueueInput{})
		if err != nil {
			t.Fatalf("EnqueueFromApproval(timeout): %v", err)
		}
		if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
			t.Fatalf("StepOnce timeout = (%d, %v)", n, err)
		}
		doneTO := waitForJobStatus(t, h.execSvc, toJob.ID, execution.StatusTimedOut, execution.StatusFailed)
		mgr.Wait()
		if doneTO.Status != execution.StatusTimedOut {
			t.Fatalf("expected StatusTimedOut, got %s", doneTO.Status)
		}
		toSteps, err := h.execRepo.GetStepsForOwner(ctx, toBundle.UserID, toJob.ID, "")
		if err != nil || len(toSteps.Items) < 1 {
			t.Fatalf("expected partial steps persisted on soft timeout, got %+v err=%v", toSteps.Items, err)
		}
		toByTC := make(map[string]execution.TestCaseExecutionStepsRecord, len(toSteps.Items))
		for _, item := range toSteps.Items {
			toByTC[item.TestCaseID] = item
		}
		if tc1, ok := toByTC[toIDs[0]]; !ok || tc1.Status != "PASS" {
			t.Fatalf("expected partial scenario 1 (%s) PASS persisted on soft timeout, got %+v", toIDs[0], toByTC)
		}

		// Active cancellation test on slow functional route.
		cancelBundle, _ := seedApprovedFunctionalPlanWithCases(
			t, ctx, h, vault, "func-cancel",
			"http://crawl-lab.test:3000/",
			[]map[string]any{{"host": "crawl-lab.test", "ip": targetIP, "port": 3000}},
			[]string{"crawl-lab.test:3000"},
			map[string]any{"timeout_seconds": float64(60), "step_timeout_ms": float64(8000)},
			[]functionalTestCaseSeed{cases[1]},
			nil,
		)
		cJob, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: cancelBundle.UserID}, cancelBundle.Approval.ID, execution.EnqueueInput{})
		if err != nil {
			t.Fatalf("EnqueueFromApproval(cancel): %v", err)
		}
		h.execSvc.SetRuntimeTerminator(mgr)
		if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
			t.Fatalf("StepOnce cancel = (%d, %v)", n, err)
		}

		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			cur, gErr := h.execSvc.GetByID(ctx, cJob.ID)
			if gErr == nil && cur.Status == execution.StatusRunning {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if _, err := h.execSvc.Cancel(ctx, execution.ActorContext{UserID: cancelBundle.UserID}, cJob.ID, execution.CancelInput{Reason: "E6-T02-B4 cancel test"}); err != nil {
			t.Fatalf("Cancel: %v", err)
		}
		doneCancel := waitForJobStatus(t, h.execSvc, cJob.ID, execution.StatusCancelled, execution.StatusFailed)
		mgr.Wait()
		if doneCancel.Status != execution.StatusCancelled {
			t.Fatalf("expected StatusCancelled, got %s", doneCancel.Status)
		}

		if cList, err := rt.ListManagedContainers(ctx); err != nil || len(cList) != 0 {
			t.Fatalf("expected 0 managed containers after functional tests, got %+v err=%v", cList, err)
		}
		if nList, err := rt.ListExecNetworks(ctx); err != nil || len(nList) != 0 {
			t.Fatalf("expected 0 exec networks after functional tests, got %+v err=%v", nList, err)
		}
	})
}

func containsAnySecret(haystack, needle string) bool {
	return needle != "" && len(haystack) > 0 && containsSubstr(haystack, needle)
}

func containsSubstr(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || (len(sub) > 0 && indexString(s, sub) >= 0))
}

func indexString(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

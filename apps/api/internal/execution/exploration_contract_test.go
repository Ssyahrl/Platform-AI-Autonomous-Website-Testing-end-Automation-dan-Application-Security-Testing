package execution

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
)

func buildDualGateModeFixture(t *testing.T, module, scanMode string, allowAutoReg bool, withFrozenCase bool, injectedParamScanMode string) (Job, ApprovalDispatchRecord, time.Time) {
	t.Helper()

	now := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)
	expires := now.Add(24 * time.Hour)
	projID := "11111111-1111-4111-8111-111111111111"
	tgtID := "22222222-2222-4222-8222-222222222222"
	planID := "33333333-3333-4333-8333-333333333333"
	appID := "44444444-4444-4444-8444-444444444444"
	tcID := "55555555-5555-4555-8555-555555555555"
	jobID := "66666666-6666-4666-8666-666666666666"
	userID := "77777777-7777-4777-8777-777777777777"

	cases := make([]planhash.TestCaseSnapshot, 0, 1)
	if withFrozenCase {
		cases = append(cases, planhash.TestCaseSnapshot{
			ID:             tcID,
			TargetID:       tgtID,
			TestCaseCode:   "TC-001",
			Classification: "Positive",
			Title:          "Valid Login",
			Objective:      "Authenticate user cleanly",
			SourceType:     "manual",
			ReviewStatus:   "approved",
			Priority:       "High",
			Preconditions:  "Account exists",
			TestData:       map[string]any{},
			Steps:          []any{map[string]any{"step_index": 1, "action": "goto", "target": "/login", "expected": "Login visible"}},
			ExpectedResult: "Redirected to /dashboard",
			Assertions:     []any{},
			Dependencies:   []string{},
			IsEnabled:      true,
			OrderIndex:     1,
		})
	}

	params := map[string]any{"timeout_seconds": 600}
	if injectedParamScanMode != "" {
		params["scan_mode"] = injectedParamScanMode
	}

	snap := planhash.PlanSnapshot{
		SchemaVersion: planhash.SchemaVersion,
		ProjectID:     projID,
		Target: planhash.TargetSnapshot{
			ID:                  tgtID,
			TargetType:          "web_url",
			CanonicalURL:        "http://dummy-shop.lab:3000",
			IsPrivateLab:        true,
			PrivateLabEndpoints: []planhash.LabEndpointSnapshot{{Host: "dummy-shop.lab", IP: "172.29.0.10", Port: 3000}},
			AuthorizationStatus: "declared_authorized",
			HasAuthConfig:       false,
		},
		Scope: planhash.ScopeSnapshot{
			AllowedHosts:      []string{"dummy-shop.lab:3000"},
			IncludePaths:      []string{"/*"},
			ExcludePaths:      []string{},
			AllowedMethods:    []string{"GET", "POST"},
			MaxRequestsPerSec: 10,
			MaxCrawlDepth:     3,
			AllowAutoRegister: allowAutoReg,
			ConsentPolicy:     "reject_all",
		},
		Plan: planhash.PlanDetailSnapshot{
			ID:         planID,
			Version:    1,
			Module:     module,
			ScanMode:   scanMode,
			Tools:      []string{"playwright"},
			Parameters: params,
		},
	}

	res, err := planhash.BuildPlanHash(snap, cases)
	if err != nil {
		t.Fatalf("BuildPlanHash: %v", err)
	}
	frozenRaw, _ := json.Marshal(cases)
	worker := "pw-worker-1"

	job := Job{
		ID:               jobID,
		AttemptNumber:    1,
		ProjectID:        projID,
		TestPlanID:       planID,
		ApprovalID:       appID,
		VerifiedPlanHash: res.PlanHash,
		Module:           module,
		WorkerType:       WorkerPlaywright,
		Status:           StatusValidating,
		WorkerID:         &worker,
		FrozenTestCases:  frozenRaw,
		TimeoutSeconds:   600,
		ResourceLimits:   json.RawMessage(`{}`),
		TriggeredBy:      userID,
		QueuedAt:         now,
		StartedAt:        &now,
	}
	app := ApprovalDispatchRecord{
		ID:             appID,
		ProjectID:      projID,
		TestPlanID:     planID,
		PlanVersion:    1,
		PlanHash:       res.PlanHash,
		PlanSnapshot:   res.CanonicalSnapshot,
		Status:         "Approved",
		MaxExecutions:  1,
		ExecutionsUsed: 1,
		ExpiresAt:      &expires,
	}
	return job, app, now
}

func TestScanModeInjectionAndVerifyDualGate(t *testing.T) {
	t.Parallel()

	t.Run("exploration_injects_scan_mode_and_allows_empty_frozen_cases", func(t *testing.T) {
		job, app, now := buildDualGateModeFixture(t, ModuleExploration, plan.ScanModeExploration, false, false, "functional")
		verified, failClass, err := VerifyDualGate(job, app, nil, now.Add(time.Minute))
		if err != nil || failClass != "" {
			t.Fatalf("VerifyDualGate(exploration) failed: failClass=%s err=%v", failClass, err)
		}
		spec, err := BuildJobSpec(verified, JobSpecBuildOptions{
			ProxyURL:       "http://sentriq-egress-proxy:3128",
			ProxyTokenFile: "/work/secrets/proxy.token",
		})
		if err != nil {
			t.Fatalf("BuildJobSpec(exploration) err = %v", err)
		}
		// Authoritative plan scan_mode MUST override conflicting parameters["scan_mode"].
		if spec.Parameters["scan_mode"] != plan.ScanModeExploration {
			t.Fatalf("Parameters[scan_mode] = %v, want %q", spec.Parameters["scan_mode"], plan.ScanModeExploration)
		}
		if len(spec.Scenarios) != 0 {
			t.Fatalf("expected 0 scenarios for exploration, got %d", len(spec.Scenarios))
		}
	})

	t.Run("functional_requires_frozen_cases_and_injects_functional", func(t *testing.T) {
		jobEmpty, appEmpty, now := buildDualGateModeFixture(t, ModuleAutomation, plan.ScanModeFunctional, false, false, "")
		if _, failClass, err := VerifyDualGate(jobEmpty, appEmpty, nil, now.Add(time.Minute)); !errors.Is(err, ErrDualGateRejected) || failClass != FailureInfraStartup {
			t.Fatalf("functional with 0 cases expected ErrDualGateRejected/infra_startup_failure, got failClass=%s err=%v", failClass, err)
		}

		jobOK, appOK, now2 := buildDualGateModeFixture(t, ModuleAutomation, plan.ScanModeFunctional, false, true, "auto_registration")
		verified, _, err := VerifyDualGate(jobOK, appOK, nil, now2.Add(time.Minute))
		if err != nil {
			t.Fatalf("functional with frozen case failed: %v", err)
		}
		spec, err := BuildJobSpec(verified, JobSpecBuildOptions{})
		if err != nil {
			t.Fatalf("BuildJobSpec(functional) err = %v", err)
		}
		if spec.Parameters["scan_mode"] != plan.ScanModeFunctional {
			t.Fatalf("Parameters[scan_mode] = %v, want %q", spec.Parameters["scan_mode"], plan.ScanModeFunctional)
		}
		if len(spec.Scenarios) != 1 {
			t.Fatalf("expected 1 scenario, got %d", len(spec.Scenarios))
		}
	})

	t.Run("auto_registration_requires_allow_auto_register_and_allows_empty_cases", func(t *testing.T) {
		jobBlocked, appBlocked, now := buildDualGateModeFixture(t, ModuleAutomation, plan.ScanModeAutoRegistration, false, false, "")
		if _, failClass, err := VerifyDualGate(jobBlocked, appBlocked, nil, now.Add(time.Minute)); !errors.Is(err, ErrScopeViolation) || failClass != FailureScopeViolation {
			t.Fatalf("auto_registration with allow_auto_register=false expected ErrScopeViolation, got failClass=%s err=%v", failClass, err)
		}

		jobAllowed, appAllowed, now2 := buildDualGateModeFixture(t, ModuleAutomation, plan.ScanModeAutoRegistration, true, false, "functional")
		verified, failClass, err := VerifyDualGate(jobAllowed, appAllowed, nil, now2.Add(time.Minute))
		if err != nil || failClass != "" {
			t.Fatalf("auto_registration with allow_auto_register=true failed: failClass=%s err=%v", failClass, err)
		}
		spec, err := BuildJobSpec(verified, JobSpecBuildOptions{})
		if err != nil {
			t.Fatalf("BuildJobSpec(auto_registration) err = %v", err)
		}
		if spec.Parameters["scan_mode"] != plan.ScanModeAutoRegistration {
			t.Fatalf("Parameters[scan_mode] = %v, want %q", spec.Parameters["scan_mode"], plan.ScanModeAutoRegistration)
		}
	})

	t.Run("rejects_mismatched_module_scan_mode_and_empty_scan_mode", func(t *testing.T) {
		jobBad, appBad, now := buildDualGateModeFixture(t, ModuleExploration, plan.ScanModeFunctional, false, false, "")
		if _, failClass, err := VerifyDualGate(jobBad, appBad, nil, now.Add(time.Minute)); !errors.Is(err, ErrDualGateRejected) || failClass != FailureScopeViolation {
			t.Fatalf("expected scope violation for module=exploration + scan_mode=functional, got failClass=%s err=%v", failClass, err)
		}

		// Hand-crafted snapshot bypassing BuildPlanHash to verify DualGate fails closed if scan_mode is empty.
		_, appTemplate, now2 := buildDualGateModeFixture(t, ModuleExploration, plan.ScanModeExploration, false, false, "")
		var badSnap planhash.PlanSnapshot
		if err := json.Unmarshal(appTemplate.PlanSnapshot, &badSnap); err != nil {
			t.Fatalf("unmarshal snapshot: %v", err)
		}
		badSnap.Plan.ScanMode = ""
		badSnapRaw, err := json.Marshal(badSnap)
		if err != nil {
			t.Fatalf("marshal bad snapshot: %v", err)
		}
		badHash, err := planhash.HashJSON(badSnapRaw)
		if err != nil {
			t.Fatalf("HashJSON: %v", err)
		}
		jobNoMode, appNoMode, _ := buildDualGateModeFixture(t, ModuleExploration, plan.ScanModeExploration, false, false, "")
		jobNoMode.VerifiedPlanHash = badHash
		appNoMode.PlanHash = badHash
		appNoMode.PlanSnapshot = badSnapRaw
		if _, _, err := VerifyDualGate(jobNoMode, appNoMode, nil, now2.Add(time.Minute)); !errors.Is(err, ErrDualGateRejected) {
			t.Fatalf("expected ErrDualGateRejected for empty scan_mode, got %v", err)
		}
	})
}

func TestExplorationWorkerResultContractValidation(t *testing.T) {
	t.Parallel()

	execID := "11111111-1111-4111-8111-111111111111"

	validExplore := fmt.Sprintf(`{
		"schema_version": "1.0",
		"execution_id": %q,
		"outcome": "Passed",
		"duration_ms": 1400,
		"metrics": {"pages_visited": 2, "forms_detected": 1},
		"items": [{
			"status": "COMPLETED",
			"pages_visited": 2,
			"forms_detected": 1,
			"summary": "Explored login and catalog routes.",
			"blocked_reason": null,
			"observations": [{
				"observation_type": "auth_flow",
				"observed_url": "http://dummy-shop.lab:3000/login",
				"page_title": "Sign In",
				"dom_selector_candidates": ["form#login", "[name=email]"],
				"form_fields": [{"name": "email", "type": "email"}],
				"observation_notes": "Login form uses email and password",
				"observed_at": "2026-12-17T10:00:05Z",
				"screenshot_relative_path": "screenshots/obs-1.png",
				"dom_snapshot_relative_path": "dom/obs-1.html"
			}]
		}],
		"artifacts": [
			{"evidence_type": "screenshot", "relative_path": "screenshots/obs-1.png", "mime_type": "image/png"},
			{"evidence_type": "dom_snapshot", "relative_path": "dom/obs-1.html", "mime_type": "text/html"}
		]
	}`, execID)

	bundle, err := ParseWorkerResultBundleV1(strings.NewReader(validExplore), 1<<20, 10)
	if err != nil {
		t.Fatalf("valid exploration payload rejected: %v", err)
	}
	if len(bundle.ExplorationItems) != 1 || len(bundle.AutomationItems) != 0 || len(bundle.ExplorationItems[0].Observations) != 1 {
		t.Fatalf("unexpected parsed bundle: %+v", bundle)
	}

	invalidVectors := []struct {
		name    string
		payload string
	}{
		{
			name:    "invalid_observation_type",
			payload: strings.Replace(validExplore, `"auth_flow"`, `"magic_type"`, 1),
		},
		{
			name:    "blocked_without_blocked_reason",
			payload: strings.Replace(validExplore, `"status": "COMPLETED"`, `"status": "BLOCKED"`, 1),
		},
		{
			name:    "completed_with_failed_outcome",
			payload: strings.Replace(validExplore, `"outcome": "Passed"`, `"outcome": "Failed"`, 1),
		},
		{
			name:    "failed_exploration_with_passed_outcome",
			payload: strings.Replace(validExplore, `"status": "COMPLETED"`, `"status": "FAILED"`, 1),
		},
		{
			name: "ambiguity_mixing_test_case_id_and_observations",
			payload: strings.Replace(validExplore, `"status": "COMPLETED"`,
				`"test_case_id": "22222222-2222-4222-8222-222222222222", "status": "COMPLETED"`, 1),
		},
		{
			name:    "missing_declared_dom_snapshot_artifact",
			payload: strings.Replace(validExplore, `"dom_snapshot_relative_path": "dom/obs-1.html"`, `"dom_snapshot_relative_path": "dom/undeclared.html"`, 1),
		},
		{
			name:    "wrong_artifact_type_for_screenshot",
			payload: strings.Replace(validExplore, `"screenshot_relative_path": "screenshots/obs-1.png"`, `"screenshot_relative_path": "dom/obs-1.html"`, 1),
		},
		{
			name:    "traversal_in_dom_snapshot_path",
			payload: strings.Replace(validExplore, `"dom_snapshot_relative_path": "dom/obs-1.html"`, `"dom_snapshot_relative_path": "../etc/passwd"`, 1),
		},
		{
			name:    "empty_observed_url",
			payload: strings.Replace(validExplore, `"http://dummy-shop.lab:3000/login"`, `"   "`, 1),
		},
		{
			name:    "non_array_form_fields",
			payload: strings.Replace(validExplore, `"form_fields": [{"name": "email", "type": "email"}]`, `"form_fields": {}`, 1),
		},
	}

	for _, tc := range invalidVectors {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseWorkerResultBundleV1(strings.NewReader(tc.payload), 1<<20, 10); err == nil {
				t.Fatalf("expected ParseWorkerResultBundleV1 to reject %s", tc.name)
			}
		})
	}
}

func TestExplorationLiveTelemetryIgnoresStepJSONAndStreamsFrames(t *testing.T) {
	t.Parallel()

	outDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(outDir, "live"), 0o755); err != nil {
		t.Fatalf("mkdir live: %v", err)
	}

	// Write valid JPEG frame.
	img := image.NewRGBA(image.Rect(0, 0, 16, 16))
	for y := 0; y < 16; y++ {
		for x := 0; x < 16; x++ {
			img.SetRGBA(x, y, color.RGBA{R: 10, G: 100, B: 200, A: 255})
		}
	}
	var jpgBuf bytes.Buffer
	if err := jpeg.Encode(&jpgBuf, img, &jpeg.Options{Quality: 75}); err != nil {
		t.Fatalf("jpeg.Encode: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "live", "frame.jpg"), jpgBuf.Bytes(), 0o600); err != nil {
		t.Fatalf("write frame.jpg: %v", err)
	}

	execID := "11111111-1111-4111-8111-111111111111"
	workerID := "pw-worker-exp"
	// Write a step.json even though exploration should NOT emit live/step.json.
	stepJSON := fmt.Sprintf(`{
		"execution_id": %q,
		"worker_id": %q,
		"attempt_number": 1,
		"sequence": 1,
		"test_case_id": "22222222-2222-4222-8222-222222222222",
		"step_index": 1,
		"action": "goto",
		"target_locator": "/",
		"status": "PASS",
		"actual_output": "ok",
		"duration_ms": 10,
		"timestamp": "2026-12-17T10:00:01Z"
	}`, execID, workerID)
	if err := os.WriteFile(filepath.Join(outDir, "live", "step.json"), []byte(stepJSON), 0o600); err != nil {
		t.Fatalf("write step.json: %v", err)
	}

	broker := NewEventBroker(BrokerConfig{})
	defer broker.Close()
	sub, err := broker.Subscribe(context.Background(), execID, "")
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Close()

	liveSub, err := broker.SubscribeLive(context.Background(), execID)
	if err != nil {
		t.Fatalf("SubscribeLive: %v", err)
	}
	defer liveSub.Close()

	mgr := &Manager{
		svc: &Service{
			broker: broker,
			nowFn:  func() time.Time { return time.Date(2026, 12, 17, 10, 0, 2, 0, time.UTC) },
		},
	}

	state := mgr.pollLiveIPCOnce(context.Background(), execID, workerID, 1, true, false, outDir, nil, liveIPCState{})
	if state.lastStepSeq != 0 {
		t.Fatalf("exploration pollLiveIPCOnce must ignore step.json (lastStepSeq=%d, want 0)", state.lastStepSeq)
	}
	if state.lastFrameSHA == "" {
		t.Fatal("expected exploration pollLiveIPCOnce to publish live/frame.jpg")
	}

	// Verify live frame received via SubscribeLive and NO step event received via Subscribe.
	select {
	case fr := <-liveSub.Frames():
		if len(fr.Data) == 0 {
			t.Fatal("expected non-empty live JPEG frame payload")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for live frame event")
	}
	select {
	case extra := <-sub.Events():
		t.Fatalf("expected no live step event when allowStepTelemetry=false, got %s", extra.Type)
	default:
	}
}

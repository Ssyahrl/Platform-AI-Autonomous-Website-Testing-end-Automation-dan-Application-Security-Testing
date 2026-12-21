package execution

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
)

func buildValidDualGateFixture(t *testing.T, hasAuth bool, acctID *string) (Job, ApprovalDispatchRecord, []FrozenTestCase, time.Time) {
	t.Helper()

	now := time.Date(2026, 12, 15, 11, 0, 0, 0, time.UTC)
	expires := now.Add(24 * time.Hour)
	projID := "11111111-1111-4111-8111-111111111111"
	tgtID := "22222222-2222-4222-8222-222222222222"
	planID := "33333333-3333-4333-8333-333333333333"
	appID := "44444444-4444-4444-8444-444444444444"
	tcID := "55555555-5555-4555-8555-555555555555"
	jobID := "66666666-6666-4666-8666-666666666666"
	userID := "77777777-7777-4777-8777-777777777777"

	step := map[string]any{
		"step_index": 1,
		"action":     "goto",
		"target":     "/login",
		"expected":   "Login form visible",
	}
	if acctID != nil {
		step["value_ref"] = "account.password"
	}

	cases := []planhash.TestCaseSnapshot{
		{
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
			TestData:       map[string]any{"account_ref": "account.primary"},
			Steps:          []any{step},
			ExpectedResult: "Redirected to /dashboard",
			Assertions:     []any{map[string]any{"type": "url_contains", "value": "/dashboard"}},
			Dependencies:   []string{},
			IsEnabled:      true,
			OrderIndex:     1,
		},
	}

	params := map[string]any{"timeout_seconds": 600}
	if acctID != nil {
		params["target_account_id"] = *acctID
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
			HasAuthConfig:       hasAuth,
		},
		Scope: planhash.ScopeSnapshot{
			AllowedHosts:        []string{"dummy-shop.lab:3000"},
			IncludePaths:        []string{"/*"},
			ExcludePaths:        []string{"/logout"},
			AllowedMethods:      []string{"GET", "POST"},
			AllowActiveScan:     false,
			MaxRequestsPerSec:   10,
			MaxCrawlDepth:       3,
			RepoMaxSizeMB:       100,
			RepoMaxExtractedMB:  250,
			RepoMaxFileCount:    15000,
			RepoMaxSingleFileKB: 2048,
			RepoExcludeGlobs:    []string{},
			PrivacyLevel:        "standard",
			AllowAutoRegister:   false,
			ConsentPolicy:       "reject_all",
		},
		Plan: planhash.PlanDetailSnapshot{
			ID:         planID,
			Version:    1,
			Module:     ModuleAutomation,
			ScanMode:   "functional",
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
		Module:           ModuleAutomation,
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
	return job, app, cases, now
}

func TestVerifyDualGateAndBuildJobSpecUnit(t *testing.T) {
	t.Parallel()

	acctID := "88888888-8888-4888-8888-888888888888"
	job, app, _, now := buildValidDualGateFixture(t, true, &acctID)

	verified, failClass, err := VerifyDualGate(job, app, nil, now.Add(time.Minute))
	if err != nil || failClass != "" {
		t.Fatalf("valid VerifyDualGate failed: failClass=%s err=%v", failClass, err)
	}
	spec, err := BuildJobSpec(verified, JobSpecBuildOptions{
		ProxyURL:       "http://egress-proxy:3128",
		ProxyTokenFile: "/work/secrets/proxy.token",
		AuthSecretFile: "/work/secrets/auth.json",
	})
	if err != nil {
		t.Fatalf("BuildJobSpec failed: %v", err)
	}
	if spec.SchemaVersion != "1.0" || spec.ExecutionID != job.ID || spec.PlanHash != job.VerifiedPlanHash {
		t.Fatalf("unexpected JobSpec header: %+v", spec)
	}
	if len(spec.Scenarios) != 1 || spec.Scenarios[0].Objective != "Authenticate user cleanly" || spec.Scenarios[0].Steps[0].ValueRef != "account.password" {
		t.Fatalf("unexpected JobSpec scenarios: %+v", spec.Scenarios)
	}
	if spec.Target.AuthSecretFile != "/work/secrets/auth.json" {
		t.Fatalf("AuthSecretFile = %q, want /work/secrets/auth.json", spec.Target.AuthSecretFile)
	}

	// Mutating frozen_test_cases fails digest check.
	badFrozenJob := job
	badFrozenJob.FrozenTestCases = json.RawMessage(strings.ReplaceAll(string(job.FrozenTestCases), "Valid Login", "Tampered Login"))
	if _, _, err := VerifyDualGate(badFrozenJob, app, nil, now); !errors.Is(err, ErrDualGateRejected) {
		t.Fatalf("tampered frozen_test_cases err = %v, want ErrDualGateRejected", err)
	}

	// Mutating snapshot breaks RFC 8785 hash verification.
	badSnapApp := app
	badSnapApp.PlanSnapshot = json.RawMessage(strings.ReplaceAll(string(app.PlanSnapshot), "dummy-shop.lab:3000", "evil.attacker:80"))
	if _, _, err := VerifyDualGate(job, badSnapApp, nil, now); !errors.Is(err, ErrDualGateRejected) {
		t.Fatalf("tampered snapshot err = %v, want ErrDualGateRejected", err)
	}

	// Expired or non-Approved approval fails closed.
	if _, _, err := VerifyDualGate(job, app, nil, now.Add(25*time.Hour)); !errors.Is(err, ErrApprovalExpired) {
		t.Fatalf("expired approval err = %v, want ErrApprovalExpired", err)
	}
	invApp := app
	invApp.Status = "Invalidated"
	if _, _, err := VerifyDualGate(job, invApp, nil, now); !errors.Is(err, ErrDualGateRejected) {
		t.Fatalf("invalidated approval err = %v, want ErrDualGateRejected", err)
	}

	// Project/target/scope mismatch rejected.
	mismatchApp := app
	mismatchApp.ProjectID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	if _, fc, err := VerifyDualGate(job, mismatchApp, nil, now); !errors.Is(err, ErrDualGateRejected) || fc != FailureScopeViolation {
		t.Fatalf("project mismatch err=%v fc=%s", err, fc)
	}
}

func TestParseSecretRefAndFileMaterializerUnit(t *testing.T) {
	t.Parallel()

	targetID := "22222222-2222-4222-8222-222222222222"
	acctID := "88888888-8888-4888-8888-888888888888"

	if ref, err := ParseSecretRef("target.auth", targetID, nil); err != nil || ref.Kind != SecretKindTargetAuth {
		t.Fatalf("valid target.auth failed: ref=%+v err=%v", ref, err)
	}
	if ref, err := ParseSecretRef("account:"+acctID+".password", targetID, nil); err != nil || ref.Field != "password" {
		t.Fatalf("valid account:<uuid>.password failed: ref=%+v err=%v", ref, err)
	}
	if ref, err := ParseSecretRef("account.username", targetID, &acctID); err != nil || ref.RecordID != acctID {
		t.Fatalf("valid account.username failed: ref=%+v err=%v", ref, err)
	}

	invalidRefs := []string{
		"",
		"../etc/passwd",
		"env:OPENAI_API_KEY",
		"file:///etc/shadow",
		"account.password",          // missing defaultAccountID
		"account:not-uuid.password", // bad UUID
		"account:" + acctID + ".token",
		"target.password",
	}
	for _, r := range invalidRefs {
		if _, err := ParseSecretRef(r, targetID, nil); !errors.Is(err, ErrInvalidSecretRef) {
			t.Fatalf("invalid ref %q err = %v, want ErrInvalidSecretRef", r, err)
		}
	}

	// Test partial materialization failure cleans up directory and AAD mismatch fails closed.
	key := make([]byte, crypto.MasterKeySize)
	for i := range key {
		key[i] = byte(i + 1)
	}
	vault, err := crypto.NewVault(key)
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	wrongProjectCT, wrongProjectNonce, err := vault.EncryptString(`{"token":"super-secret"}`, crypto.AADContext{
		Table:     crypto.TableProjectTargets,
		RecordID:  targetID,
		ProjectID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", // wrong project AAD!
	})
	if err != nil {
		t.Fatalf("EncryptString: %v", err)
	}

	store := stubSecretStore{
		auth: EncryptedTargetAuth{
			TargetID:      targetID,
			ProjectID:     "11111111-1111-4111-8111-111111111111",
			Ciphertext:    wrongProjectCT,
			Nonce:         wrongProjectNonce,
			HasAuthConfig: true,
		},
	}

	tmpBase := t.TempDir()
	mat, err := NewFileSecretMaterializer(tmpBase, vault, store)
	if err != nil {
		t.Fatalf("NewFileSecretMaterializer: %v", err)
	}
	job, app, _, now := buildValidDualGateFixture(t, true, nil)
	verified, _, err := VerifyDualGate(job, app, nil, now)
	if err != nil {
		t.Fatalf("VerifyDualGate: %v", err)
	}

	if _, err := mat.Materialize(context.Background(), verified); !errors.Is(err, ErrSecretMaterialization) {
		t.Fatalf("expected ErrSecretMaterialization on AAD mismatch, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(tmpBase, job.ID)); !os.IsNotExist(statErr) {
		t.Fatalf("expected staging directory removed after failed Materialize, statErr=%v", statErr)
	}

	// Verify production constructor rejects non-tmpfs directory (fail-closed) while explicit
	// WithAllowNonTmpfsForTest bypasses only when requested for non-tmpfs unit tests.
	nonTmpfsDir, err := os.MkdirTemp(".", "non-tmpfs-unit-*")
	if err != nil {
		t.Fatalf("create workspace non-tmpfs dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(nonTmpfsDir) }()

	if _, err := NewFileSecretMaterializer(nonTmpfsDir, vault, store); !errors.Is(err, ErrSecretFilesystemNotTmpfs) {
		t.Fatalf("production NewFileSecretMaterializer on non-tmpfs err = %v, want ErrSecretFilesystemNotTmpfs", err)
	}
	if _, err := NewFileSecretMaterializer(nonTmpfsDir, vault, store, WithAllowNonTmpfsForTest(true)); err != nil {
		t.Fatalf("explicit test override WithAllowNonTmpfsForTest failed: %v", err)
	}

	// Verify encodeJSONStringBytes escapes special JSON characters cleanly.
	rawSecret := []byte("p@ss\"\\line\n\t\x01")
	escaped := encodeJSONStringBytes(rawSecret)
	var decoded string
	if err := json.Unmarshal(escaped, &decoded); err != nil || decoded != "p@ss\"\\line\n\t\x01" {
		t.Fatalf("encodeJSONStringBytes roundtrip failed: raw=%s decoded=%q err=%v", string(escaped), decoded, err)
	}
}

func TestDispatchSentinelMaskingAndReapUnknownUnit(t *testing.T) {
	t.Parallel()

	sentinel, err := NewDispatchSentinel()
	if err != nil || !strings.HasPrefix(sentinel, DispatchSentinelPrefix) {
		t.Fatalf("NewDispatchSentinel invalid: %q err=%v", sentinel, err)
	}
	if !IsDispatchSentinel(&sentinel) {
		t.Fatal("expected IsDispatchSentinel=true")
	}
	if PublicContainerID(&sentinel) != nil {
		t.Fatal("PublicContainerID MUST mask dispatching sentinel to nil")
	}
	actual := "ctr-real-123"
	if got := PublicContainerID(&actual); got == nil || *got != actual {
		t.Fatalf("PublicContainerID actual = %v, want %s", got, actual)
	}

	// Verify ReapStale treats Validating + sentinel as worker_crash + dispatch_outcome_unknown.
	job := sampleJob(StatusValidating)
	job.ContainerID = &sentinel
	job.LastHeartbeatAt = nil
	old := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	job.StartedAt = &old

	res, stale, err := ReapStale(job, old.Add(5*time.Minute), 45*time.Second, 60*time.Second)
	if err != nil || !stale {
		t.Fatalf("expected stale sentinel job reaped: stale=%v err=%v", stale, err)
	}
	if *res.Job.FailureClassification != FailureWorkerCrash || res.AuditEvent.EventType != "execution.dispatch_outcome_unknown" {
		t.Fatalf("unexpected sentinel reap result: fc=%v event=%s", res.Job.FailureClassification, res.AuditEvent.EventType)
	}
	if !IsDispatchSentinel(res.Job.ContainerID) {
		t.Fatal("sentinel MUST be preserved after reap")
	}
	if IsZeroContactRetryEligible(res.Job) {
		t.Fatal("outcome-unknown job with sentinel MUST NOT be retry eligible")
	}

	// SanitizedForAPI hides sentinel even after failure.
	if res.Job.SanitizedForAPI().ContainerID != nil {
		t.Fatal("SanitizedForAPI leaked sentinel into ContainerID")
	}
}

type stubSecretStore struct {
	auth EncryptedTargetAuth
	acct EncryptedTargetAccount
}

func (s stubSecretStore) LoadEncryptedTargetAuth(_ context.Context, _, _ string) (EncryptedTargetAuth, error) {
	return s.auth, nil
}

func (s stubSecretStore) LoadEncryptedTargetAccount(_ context.Context, _, _, _ string) (EncryptedTargetAccount, error) {
	return s.acct, nil
}

func TestVerifyDualGateAutonomous13AndPolicyGuards(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)
	expires := now.Add(24 * time.Hour)
	projID := "11111111-1111-4111-8111-111111111111"
	tgtID := "22222222-2222-4222-8222-222222222222"
	planID := "33333333-3333-4333-8333-333333333333"
	appID := "44444444-4444-4444-8444-444444444444"
	jobID := "66666666-6666-4666-8666-666666666666"
	userID := "77777777-7777-4777-8777-777777777777"
	acctID := "88888888-8888-4888-8888-888888888888"

	env := planhash.AutonomousEnvelope{
		Mode:                 planhash.EnvelopeModeHybrid,
		AllowedHosts:         []string{"dummy-shop.lab:3000"},
		IncludePaths:         []string{"/*"},
		ExcludePaths:         []string{"/logout"},
		AllowedMethods:       []string{"GET", "POST"},
		MutationPolicy:       planhash.MutationPolicyFormTestBounded,
		MaxPages:             25,
		MaxReasoningSteps:    60,
		MaxReplans:           3,
		RepeatStateLimit:     2,
		AuthorizedAccountIDs: []string{acctID},
	}

	snap := planhash.PlanSnapshot{
		SchemaVersion: planhash.SchemaVersionAutonomous,
		ProjectID:     projID,
		Target: planhash.TargetSnapshot{
			ID:                  tgtID,
			TargetType:          "web_url",
			CanonicalURL:        "http://dummy-shop.lab:3000",
			IsPrivateLab:        true,
			PrivateLabEndpoints: []planhash.LabEndpointSnapshot{{Host: "dummy-shop.lab", IP: "172.29.0.10", Port: 3000}},
			AuthorizationStatus: "declared_authorized",
			HasAuthConfig:       true,
		},
		Scope: planhash.ScopeSnapshot{
			AllowedHosts:        []string{"dummy-shop.lab:3000"},
			IncludePaths:        []string{"/*"},
			ExcludePaths:        []string{"/logout"},
			AllowedMethods:      []string{"GET", "POST"},
			AllowActiveScan:     false,
			MaxRequestsPerSec:   10,
			MaxCrawlDepth:       3,
			RepoMaxSizeMB:       100,
			RepoMaxExtractedMB:  250,
			RepoMaxFileCount:    15000,
			RepoMaxSingleFileKB: 2048,
			RepoExcludeGlobs:    []string{},
			PrivacyLevel:        "standard",
			AllowAutoRegister:   false,
			ConsentPolicy:       "reject_all",
		},
		Plan: planhash.PlanDetailSnapshot{
			ID:                 planID,
			Version:            1,
			Module:             ModuleAutomation,
			ScanMode:           "functional",
			Tools:              []string{"playwright"},
			Parameters:         map[string]any{"timeout_seconds": 600, "target_account_id": acctID},
			AutonomousEnvelope: &env,
		},
	}

	res, err := planhash.BuildPlanHash(snap, []planhash.TestCaseSnapshot{})
	if err != nil {
		t.Fatalf("BuildPlanHash 1.3: %v", err)
	}
	worker := "pw-worker-1"
	job := Job{
		ID:               jobID,
		AttemptNumber:    1,
		ProjectID:        projID,
		TestPlanID:       planID,
		ApprovalID:       appID,
		VerifiedPlanHash: res.PlanHash,
		Module:           ModuleAutomation,
		WorkerType:       WorkerPlaywright,
		Status:           StatusValidating,
		WorkerID:         &worker,
		FrozenTestCases:  json.RawMessage(`[]`),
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

	verified, failClass, err := VerifyDualGate(job, app, nil, now.Add(time.Minute))
	if err != nil || failClass != "" {
		t.Fatalf("valid 1.3 VerifyDualGate failed: failClass=%s err=%v", failClass, err)
	}
	if verified.Envelope == nil || verified.Envelope.MaxPages != 25 {
		t.Fatalf("expected verified.Envelope populated, got %+v", verified.Envelope)
	}

	// Tampered autonomous_envelope in snapshot MUST fail hash verification.
	tamperedApp := app
	tamperedApp.PlanSnapshot = json.RawMessage(strings.ReplaceAll(string(app.PlanSnapshot), `"max_pages":25`, `"max_pages":999`))
	if _, _, err := VerifyDualGate(job, tamperedApp, nil, now.Add(time.Minute)); !errors.Is(err, ErrDualGateRejected) {
		t.Fatalf("tampered envelope err = %v, want ErrDualGateRejected", err)
	}

	// 1.3 plan binding target_account_id outside envelope.authorized_account_ids MUST fail closed.
	unauthSnap := snap
	unauthEnv := env
	unauthEnv.AuthorizedAccountIDs = []string{}
	unauthSnap.Plan.AutonomousEnvelope = &unauthEnv
	unauthRes, err := planhash.BuildPlanHash(unauthSnap, []planhash.TestCaseSnapshot{})
	if err != nil {
		t.Fatalf("BuildPlanHash unauth account: %v", err)
	}
	unauthJob := job
	unauthJob.VerifiedPlanHash = unauthRes.PlanHash
	unauthApp := app
	unauthApp.PlanHash = unauthRes.PlanHash
	unauthApp.PlanSnapshot = unauthRes.CanonicalSnapshot
	if _, _, err := VerifyDualGate(unauthJob, unauthApp, nil, now.Add(time.Minute)); !errors.Is(err, ErrDualGateRejected) {
		t.Fatalf("target_account_id outside authorized_account_ids err = %v, want ErrDualGateRejected", err)
	}
}

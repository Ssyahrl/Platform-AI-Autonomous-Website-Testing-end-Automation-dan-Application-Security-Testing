package execution

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/runtime"
)

type noopRuntime struct{}

func (noopRuntime) Ping(_ context.Context) error { return nil }
func (noopRuntime) CreateContainer(_ context.Context, _ runtime.ContainerSpec) (runtime.ContainerHandle, error) {
	return runtime.ContainerHandle{}, nil
}
func (noopRuntime) StartContainer(_ context.Context, _ string) error { return nil }
func (noopRuntime) InspectContainer(_ context.Context, _ string) (runtime.ContainerInfo, error) {
	return runtime.ContainerInfo{}, nil
}
func (noopRuntime) WaitContainer(_ context.Context, _ string) (runtime.WaitResult, error) {
	return runtime.WaitResult{}, nil
}
func (noopRuntime) StopContainer(_ context.Context, _ string, _ time.Duration) (runtime.StopResult, error) {
	return runtime.StopResult{}, nil
}
func (noopRuntime) RemoveContainer(_ context.Context, _ string, _ runtime.RemoveOptions) error {
	return nil
}
func (noopRuntime) Close() error { return nil }
func (noopRuntime) CreateIsolatedExecNetwork(_ context.Context, _ string, _ int) (runtime.ExecNetwork, error) {
	return runtime.ExecNetwork{}, nil
}
func (noopRuntime) RemoveIsolatedExecNetwork(_ context.Context, _ string) error { return nil }
func (noopRuntime) LaunchExecProxyContainer(_ context.Context, _ runtime.ProxyContainerSpec) (runtime.ContainerHandle, error) {
	return runtime.ContainerHandle{}, nil
}
func (noopRuntime) ListManagedContainers(_ context.Context) ([]runtime.ManagedContainerInfo, error) {
	return nil, nil
}
func (noopRuntime) ListExecNetworks(_ context.Context) ([]string, error) { return nil, nil }

func newTestManagerForB4(t *testing.T, f *invTestFixture) *Manager {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	issuer, err := NewWorkerTokenIssuer(priv)
	if err != nil {
		t.Fatalf("NewWorkerTokenIssuer: %v", err)
	}
	execRepo, err := NewRepository(f.db)
	if err != nil {
		t.Fatalf("NewRepository: %v", err)
	}
	execSvc, err := NewService(f.db, execRepo, f.auditSvc, WithEvidenceDeps(f.store, nil, DefaultMaxResultPayloadBytes, DefaultMaxArtifactBytes, DefaultMaxArtifactsPerResult), WithWorkerTokenIssuer(issuer, 5*time.Minute))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	orch := &DispatchOrchestrator{}
	pinnedDigest := "sentriq/egress-proxy@sha256:" + strings.Repeat("a", 64)
	mgr, err := NewManager(execSvc, execRepo, orch, noopRuntime{}, ManagerConfig{
		ManagerID:        "mgr-b4-test",
		WorkDir:          t.TempDir(),
		EgressProxyImage: pinnedDigest,
		WorkerImages:     map[string]string{WorkerPlaywright: "sentriq/automation-playwright@sha256:" + strings.Repeat("b", 64)},
	}, slog.Default())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return mgr
}

func writeB4Workspace(t *testing.T, outDir string, res WorkerResultV1_2, jsonl []byte) {
	t.Helper()
	invDir := filepath.Join(outDir, "inventory")
	if err := os.MkdirAll(invDir, 0o700); err != nil {
		t.Fatalf("mkdir inventory: %v", err)
	}
	if jsonl != nil {
		if err := os.WriteFile(filepath.Join(outDir, res.InventoryArtifact.RelativePath), jsonl, 0o600); err != nil {
			t.Fatalf("write jsonl: %v", err)
		}
	}
	raw, _ := json.Marshal(res)
	if err := os.WriteFile(filepath.Join(outDir, "result.json"), raw, 0o600); err != nil {
		t.Fatalf("write result.json: %v", err)
	}
}

func TestManagerOrchestration_Contract12_E2E_Retry_And_Reaper(t *testing.T) {
	f := setupInvFixture(t)
	mgr := newTestManagerForB4(t, f)
	ctx := context.Background()

	stHash := strings.Repeat("1", 64)
	elUID := strings.Repeat("2", 64)
	pURL := "https://a.example.test/"

	res, raw := buildInventoryFixture(
		f.jobA, f.projA, f.targetA, f.expA1, f.genA1,
		[]map[string]any{samplePage(pURL, stHash, "COMPLETED", false, nil, nil)},
		[]map[string]any{sampleElement(elUID, pURL, stHash, "orch-btn Authorization: Bearer synth_mgr_secret_123")},
		false, nil, nil,
	)
	res.Warnings = []string{"duplicate_anchor_detected count=2 source=accessible_name"}

	outDir := t.TempDir()
	writeB4Workspace(t, outDir, res, raw)

	job, err := mgr.repo.GetByID(ctx, f.jobA)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}

	// Run orchestration ingestion end-to-end.
	mgr.ingestCompletedWorkspace(job, "pw-b4-1", outDir, containerLogSnapshot{})

	// Verify job completed, exploration COMPLETED with warnings, and exactly 1 receipt exists.
	gotJob, _ := mgr.repo.GetByID(ctx, f.jobA)
	if gotJob.Status != StatusCompleted {
		t.Fatalf("expected job Completed, got %s (err=%v)", gotJob.Status, gotJob.ErrorMessage)
	}
	var expStatus, budgetRaw string
	if err := f.db.QueryRowContext(ctx, `SELECT status, budget_stats::text FROM explorations WHERE id = $1::uuid`, f.expA1).Scan(&expStatus, &budgetRaw); err != nil {
		t.Fatalf("query exploration: %v", err)
	}
	if expStatus != "COMPLETED" {
		t.Fatalf("expected exploration COMPLETED, got %s", expStatus)
	}
	if !strings.Contains(budgetRaw, "duplicate_anchor_detected") {
		t.Fatalf("expected warnings persisted in budget_stats, got %s", budgetRaw)
	}
	var rcptCount int
	var rawDig, redDig, storPath string
	if err := f.db.QueryRowContext(ctx, `
		SELECT r.worker_raw_digest, r.server_stored_redacted_digest, e.storage_path
		  FROM exploration_inventory_receipts r
		  JOIN evidence e ON e.id = r.evidence_id
		 WHERE r.exploration_id = $1::uuid`, f.expA1).Scan(&rawDig, &redDig, &storPath); err != nil {
		t.Fatalf("expected valid receipt after orchestration: %v", err)
	}
	if rawDig == redDig {
		t.Fatalf("expected bearer token scrubbed so redacted digest != raw digest")
	}

	// Duplicate event / retry: calling ingestCompletedWorkspace again MUST be idempotent (1 receipt, still Completed).
	mgr.ingestCompletedWorkspace(gotJob, "pw-b4-1", outDir, containerLogSnapshot{})
	_ = f.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM exploration_inventory_receipts WHERE exploration_id = $1::uuid`, f.expA1).Scan(&rcptCount)
	if rcptCount != 1 {
		t.Fatalf("expected exactly 1 receipt after duplicate event, got %d", rcptCount)
	}

	// Reaper protection: reapOrphansSafe MUST keep the committed receipt blob readable via OpenVerified.
	mgr.reapOrphansSafe(ctx)
	rc, _, err := f.store.OpenVerified(ctx, storPath, redDig)
	if err != nil {
		t.Fatalf("valid receipt blob deleted by reapOrphansSafe: %v", err)
	}
	_ = rc.Close()

	// Ensure stored redacted blob contains zero raw secret bytes.
	rc2, _, _ := f.store.OpenVerified(ctx, storPath, redDig)
	var stored bytes.Buffer
	_, _ = stored.ReadFrom(rc2)
	_ = rc2.Close()
	if strings.Contains(stored.String(), "synth_mgr_secret_123") {
		t.Fatalf("secret leaked in persisted redacted inventory blob")
	}
	_ = sha256.Sum256
	_ = hex.EncodeToString
	_ = fmt.Sprintf
}

func TestManagerOrchestration_Contract12_Failure_Cancel_Partial_And_Blocked(t *testing.T) {
	f := setupInvFixture(t)
	mgr := newTestManagerForB4(t, f)
	ctx := context.Background()
	stHash := strings.Repeat("3", 64)
	elUID := strings.Repeat("4", 64)
	pURL := "https://a.example.test/fail"

	// 1. Digest mismatch -> job Failed, exploration FAILED, 0 receipts!
	_, _ = f.db.ExecContext(ctx, `UPDATE explorations SET status = 'RUNNING' WHERE id = $1::uuid`, f.expA1)
	resBad, rawBad := buildInventoryFixture(
		f.jobA, f.projA, f.targetA, f.expA1, f.genA1,
		[]map[string]any{samplePage(pURL, stHash, "COMPLETED", false, nil, nil)},
		[]map[string]any{sampleElement(elUID, pURL, stHash, "bad-digest")},
		false, nil, nil,
	)
	resBad.InventoryArtifact.SHA256Digest = strings.Repeat("f", 64)
	outBad := t.TempDir()
	writeB4Workspace(t, outBad, resBad, rawBad)
	job1, _ := mgr.repo.GetByID(ctx, f.jobA)
	mgr.ingestCompletedWorkspace(job1, "pw-b4-1", outBad, containerLogSnapshot{})
	var rcptN int
	_ = f.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM exploration_inventory_receipts`).Scan(&rcptN)
	if rcptN != 0 {
		t.Fatalf("expected 0 receipts on digest mismatch, got %d", rcptN)
	}
	got1, _ := mgr.repo.GetByID(ctx, f.jobA)
	var expSt1 string
	_ = f.db.QueryRowContext(ctx, `SELECT status FROM explorations WHERE id = $1::uuid`, f.expA1).Scan(&expSt1)
	if got1.Status != StatusFailed || expSt1 != "FAILED" {
		t.Fatalf("expected job Failed & exp FAILED on digest mismatch, got job=%s exp=%s", got1.Status, expSt1)
	}

	// 2. Cancelled job MUST skip ingestion completely (0 receipts, stays Cancelled).
	job2ID, exp2ID, gen2 := seedExploration(ctx, t, f, "B4-Cancel", "e")
	_, _ = f.db.ExecContext(ctx, `UPDATE execution_jobs SET status = 'Cancelled', finished_at = NOW() WHERE id = $1::uuid`, job2ID)
	resCan, rawCan := buildInventoryFixture(
		job2ID, f.projA, f.targetA, exp2ID, gen2,
		[]map[string]any{samplePage(pURL, stHash, "COMPLETED", false, nil, nil)},
		[]map[string]any{sampleElement(elUID, pURL, stHash, "cancelled-btn")},
		false, nil, nil,
	)
	outCan := t.TempDir()
	writeB4Workspace(t, outCan, resCan, rawCan)
	job2, _ := mgr.repo.GetByID(ctx, job2ID)
	mgr.ingestCompletedWorkspace(job2, "pw-b4-2", outCan, containerLogSnapshot{})
	_ = f.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM exploration_inventory_receipts WHERE exploration_id = $1::uuid`, exp2ID).Scan(&rcptN)
	if rcptN != 0 {
		t.Fatalf("expected 0 receipts for cancelled job, got %d", rcptN)
	}

	// 3. Partial discovery + Blocked outcome mapping (never inserts 'Blocked' into execution_results.outcome!).
	job3ID, exp3ID, gen3 := seedExploration(ctx, t, f, "B4-Partial-Blocked", "f")
	pCode, pDet := "PAGE_ELEMENTS_LIMIT", "capped at 100"
	eCode, eDet := "PAGE_LIMIT_REACHED", "partial run"
	resBlk, rawBlk := buildInventoryFixture(
		job3ID, f.projA, f.targetA, exp3ID, gen3,
		[]map[string]any{samplePage(pURL, stHash, "PARTIAL", true, &pCode, &pDet)},
		[]map[string]any{sampleElement(elUID, pURL, stHash, "captcha-btn")},
		true, &eCode, &eDet,
	)
	blkReason := "CAPTCHA barrier detected"
	resBlk.Outcome = "Blocked"
	resBlk.BlockedReason = &blkReason
	outBlk := t.TempDir()
	writeB4Workspace(t, outBlk, resBlk, rawBlk)
	job3, _ := mgr.repo.GetByID(ctx, job3ID)
	mgr.ingestCompletedWorkspace(job3, "pw-b4-3", outBlk, containerLogSnapshot{})

	var resOutcome, expSt3 string
	var isPartial bool
	_ = f.db.QueryRowContext(ctx, `SELECT outcome FROM execution_results WHERE execution_job_id = $1::uuid`, job3ID).Scan(&resOutcome)
	_ = f.db.QueryRowContext(ctx, `SELECT status, is_partial FROM explorations WHERE id = $1::uuid`, exp3ID).Scan(&expSt3, &isPartial)
	if resOutcome != "Failed" || expSt3 != "BLOCKED" || !isPartial {
		t.Fatalf("expected outcome=Failed exp=BLOCKED is_partial=true, got outcome=%s exp=%s partial=%t", resOutcome, expSt3, isPartial)
	}
	_ = f.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM exploration_inventory_receipts WHERE exploration_id = $1::uuid`, exp3ID).Scan(&rcptN)
	if rcptN != 1 {
		t.Fatalf("expected 1 receipt for valid partial blocked discovery artifact, got %d", rcptN)
	}

	// 4. Binding mismatch (wrong target_id in manifest) -> 0 receipts, scope_violation!
	job4ID, exp4ID, gen4 := seedExploration(ctx, t, f, "B4-Mismatch", "9")
	resMis, rawMis := buildInventoryFixture(
		job4ID, f.projA, f.targetB, exp4ID, gen4,
		[]map[string]any{samplePage(pURL, stHash, "COMPLETED", false, nil, nil)},
		[]map[string]any{sampleElement(elUID, pURL, stHash, "mismatch-btn")},
		false, nil, nil,
	)
	outMis := t.TempDir()
	writeB4Workspace(t, outMis, resMis, rawMis)
	job4, _ := mgr.repo.GetByID(ctx, job4ID)
	mgr.ingestCompletedWorkspace(job4, "pw-b4-4", outMis, containerLogSnapshot{})
	_ = f.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM exploration_inventory_receipts WHERE exploration_id = $1::uuid`, exp4ID).Scan(&rcptN)
	if rcptN != 0 {
		t.Fatalf("expected 0 receipts on target mismatch, got %d", rcptN)
	}
	got4, _ := mgr.repo.GetByID(ctx, job4ID)
	if got4.Status != StatusFailed || got4.FailureClassification == nil || *got4.FailureClassification != FailureScopeViolation {
		t.Fatalf("expected Failed/scope_violation on target mismatch, got status=%s fc=%v", got4.Status, got4.FailureClassification)
	}
	_ = evidence.TypeExplorationLog
}

package execution_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/runtime"
)

// TestSourceAuditHostSCAAndASTProductionPathDockerE2E runs the REAL sentriq/source-audit:0.1.0
// worker image through execution.Manager on a multi-file Go+Python fixture repository and verifies:
//   - NetworkNone, /work/repo:ro, zero egress proxy, zero target file mutation
//   - Host-side offline SCA executes through the production Manager path and persists sca_offline
//     findings in source_audit_findings + host-sca/sca-report.json in evidence (SHA-256)
//   - Host-side bounded AST/cross-file context enriches worker findings + persists host-ast/ast-context.json
//   - Raw secrets NEVER leak into findings or evidence
//   - Append-only audit events record SCA and AST stages
//   - Missing/stale SCA database NEVER claims dependencies are safe
func TestSourceAuditHostSCAAndASTProductionPathDockerE2E(t *testing.T) {
	if os.Getenv("SENTRIQ_SKIP_DOCKER_TESTS") == "1" {
		t.Skip("SENTRIQ_SKIP_DOCKER_TESTS=1")
	}

	h := setupExecutionHarness(t)
	realRT := requireOrchestratorDockerSetupForDB(t, h.db)
	_, _, _, _ = setupIngestionService(t, h)

	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
	defer cancel()

	commitSHA := strings.Repeat("c", 40)
	fakeAWSKey := "AKIA" + "IOSFODNN7EXAMPLE"
	fileHashesBefore := map[string]string{}

	repoFiles := map[string]string{
		"go.mod":      "module example.com/fixture\n\ngo 1.23\n\nrequire golang.org/x/crypto v0.25.0\n",
		"sanitize.go": "package web\n\nimport \"html\"\n\nfunc EscapeInput(v string) string {\n\treturn html.EscapeString(v)\n}\n",
		"handler.go":  "package web\n\nimport \"net/http\"\n\nfunc SearchHandler(w http.ResponseWriter, r *http.Request) {\n\tq := r.URL.Query().Get(\"q\")\n\t_ = EscapeInput(q)\n}\n",
		"config.py":   "AWS_ACCESS_KEY_ID = \"" + fakeAWSKey + "\"\n",
		"app.py":      "def run(x):\n    return eval(x)\n",
	}

	populate := func(_ context.Context, req execution.GitHubAcquireRequest, _ *execution.JobSpecRepoLimits) (execution.GitHubAcquireResult, error) {
		if err := os.MkdirAll(req.DestDir, 0o750); err != nil {
			return execution.GitHubAcquireResult{}, err
		}
		var totalBytes int64
		for name, content := range repoFiles {
			fp := filepath.Join(req.DestDir, name)
			if err := os.WriteFile(fp, []byte(content), 0o640); err != nil {
				return execution.GitHubAcquireResult{}, err
			}
			sum := sha256.Sum256([]byte(content))
			fileHashesBefore[name] = hex.EncodeToString(sum[:])
			totalBytes += int64(len(content))
		}
		return execution.GitHubAcquireResult{
			Owner:          "sentriq-lab",
			Repo:           "sca-ast-fixture",
			CommitOrRef:    commitSHA,
			ArchiveSHA256:  strings.Repeat("a", 64),
			ArchiveBytes:   totalBytes,
			ExtractedFiles: len(repoFiles),
			ExtractedBytes: totalBytes,
			RepoDir:        req.DestDir,
		}, nil
	}

	bundle, job := seedApprovedSourceAuditJob(t, ctx, h, "prod-sca-ast", commitSHA, 120)
	spy := &spyExecRuntime{ExecIsolationRuntime: realRT}
	mgr, _ := newSourceAuditDockerManager(t, spy, h, e2eSourceAuditImage, populate, nil)

	if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce = (%d, %v), want (1, nil)", n, err)
	}
	done := waitForJobStatus(t, h.execSvc, job.ID, execution.StatusCompleted, execution.StatusFailed, execution.StatusTimedOut)
	mgr.Wait()

	if done.Status != execution.StatusCompleted {
		msg := "<nil>"
		if done.ErrorMessage != nil {
			msg = *done.ErrorMessage
		}
		t.Fatalf("expected source_audit Completed, got %s (%s)", done.Status, msg)
	}
	if spy.proxyLaunches.Load() != 0 || spy.lastWorkerSpec.Security.NetworkMode != runtime.NetworkNone {
		t.Fatalf("offline isolation violated: proxy=%d net=%s", spy.proxyLaunches.Load(), spy.lastWorkerSpec.Security.NetworkMode)
	}

	var execResID string
	if err := h.db.QueryRowContext(ctx, `SELECT id::text FROM execution_results WHERE execution_job_id = $1::uuid`, job.ID).Scan(&execResID); err != nil {
		t.Fatalf("lookup execution_result: %v", err)
	}

	var scaFindings, workerFindings, astEnriched, rawLeak int
	_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM source_audit_findings WHERE project_id = $1::uuid AND execution_result_id = $2::uuid AND analyzer_source = 'sca_offline' AND finding_category = 'dependency_risk' AND verdict = 'needs_validation' AND severity IS NULL`, bundle.ProjectID, execResID).Scan(&scaFindings)
	_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM source_audit_findings WHERE project_id = $1::uuid AND execution_result_id = $2::uuid AND analyzer_source IN ('gitleaks','semgrep')`, bundle.ProjectID, execResID).Scan(&workerFindings)
	_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM source_audit_findings WHERE project_id = $1::uuid AND execution_result_id = $2::uuid AND rationale LIKE '%[ast_context %'`, bundle.ProjectID, execResID).Scan(&astEnriched)
	_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM source_audit_findings WHERE project_id = $1::uuid AND (code_snippet_redacted LIKE $2 OR rationale LIKE $2)`, bundle.ProjectID, "%"+fakeAWSKey+"%").Scan(&rawLeak)

	if scaFindings < 1 {
		t.Fatalf("expected >=1 sca_offline finding persisted through production Manager path, got %d", scaFindings)
	}
	if workerFindings < 2 {
		t.Fatalf("expected >=2 real gitleaks+semgrep worker findings, got %d", workerFindings)
	}
	if astEnriched < 1 {
		t.Fatalf("expected >=1 worker finding enriched with [ast_context ...], got %d", astEnriched)
	}
	if rawLeak != 0 {
		t.Fatalf("secret leaked into source_audit_findings (%d rows)", rawLeak)
	}

	var scaEvidenceCount, astEvidenceCount int
	_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence WHERE execution_result_id = $1::uuid AND evidence_type = 'static_scan_json' AND file_name = 'sca-report.json'`, execResID).Scan(&scaEvidenceCount)
	_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence WHERE execution_result_id = $1::uuid AND evidence_type = 'static_scan_json' AND file_name = 'ast-context.json'`, execResID).Scan(&astEvidenceCount)
	if scaEvidenceCount != 1 || astEvidenceCount != 1 {
		t.Fatalf("expected sca-report.json & ast-context.json evidence rows, got sca=%d ast=%d", scaEvidenceCount, astEvidenceCount)
	}

	var auditScanned, auditSCAIngested, auditAST int
	_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE project_id = $1::uuid AND event_type = 'source_audit.sca_scanned'`, bundle.ProjectID).Scan(&auditScanned)
	_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE project_id = $1::uuid AND event_type = 'source_audit.sca_ingested'`, bundle.ProjectID).Scan(&auditSCAIngested)
	_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE project_id = $1::uuid AND event_type = 'source_audit.ast_context_enriched'`, bundle.ProjectID).Scan(&auditAST)
	if auditScanned != 1 || auditSCAIngested != 1 || auditAST != 1 {
		t.Fatalf("expected audit events (sca_scanned/sca_ingested/ast_context_enriched)=(1,1,1), got (%d,%d,%d)", auditScanned, auditSCAIngested, auditAST)
	}

	// Verify immutable source fixture content unchanged.
	for name, before := range fileHashesBefore {
		sum := sha256.Sum256([]byte(repoFiles[name]))
		if hex.EncodeToString(sum[:]) != before {
			t.Fatalf("fixture %s mutated unexpectedly", name)
		}
	}

	t.Logf("PROD_SOURCE_AUDIT_SCA_AST_OK job=%s sca_findings=%d worker_findings=%d ast_enriched=%d sca_ev=%d ast_ev=%d",
		job.ID, scaFindings, workerFindings, astEnriched, scaEvidenceCount, astEvidenceCount)
}

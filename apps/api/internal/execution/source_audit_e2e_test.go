package execution_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/secassessment"
)

const e2eSourceAuditImage = "sentriq/source-audit:0.1.0@sha256:07ec235952b7b7daea68cb6a08a1912ee82baf5cdd231f86fbf30eccea30e95b"

func TestSourceAuditCommandBuilderAndNormalizationUnit(t *testing.T) {
	t.Parallel()

	cmd, err := execution.BuildWorkerCommand(execution.JobSpec{
		WorkerType: execution.WorkerSourceAudit,
		Module:     execution.ModuleSourceAudit,
		Parameters: map[string]any{"scan_mode": plan.ScanModeStaticAI},
	})
	if err != nil || len(cmd) != 7 || cmd[0] != "/opt/sentriq/source-audit-worker" {
		t.Fatalf("unexpected source_audit command: cmd=%v err=%v", cmd, err)
	}
	if _, err := execution.BuildWorkerCommand(execution.JobSpec{
		WorkerType: execution.WorkerSourceAudit,
		Module:     execution.ModuleSecurity,
		Parameters: map[string]any{"scan_mode": plan.ScanModeStaticAI},
	}); err == nil {
		t.Fatal("expected unsupported module rejected")
	}

	fakeAWS := "AKIA" + "IOSFODNN7EXAMPLE"
	norm, saIn, err := execution.ConvertSourceAuditItem(
		"11111111-1111-4111-8111-111111111111",
		"22222222-2222-4222-8222-222222222222",
		"33333333-3333-4333-8333-333333333333",
		nil,
		execution.SourceAuditItem{
			Tool:            "gitleaks",
			RuleID:          "sentriq-aws-access-key-id",
			Category:        "hardcoded_secret",
			Severity:        "High",
			Title:           "Hardcoded AWS Key",
			Description:     "Found " + fakeAWS,
			FilePath:        "config/app.py",
			LineStart:       4,
			LineEnd:         4,
			SnippetRedacted: fakeAWS, // Even if caller passes raw secret, converter MUST force [REDACTED_SECRET].
			CWEID:           "CWE-798",
			OWASPCategory:   "A07:2021",
			CommitSHA:       strings.Repeat("a", 40),
		},
		[]string{"ev-sa-1"},
	)
	if err != nil {
		t.Fatalf("ConvertSourceAuditItem: %v", err)
	}
	if norm.VerificationStatus != secassessment.VerificationPotential || saIn.Verdict != "needs_validation" {
		t.Fatalf("source audit findings must stay POTENTIAL/needs_validation, got %s/%s", norm.VerificationStatus, saIn.Verdict)
	}
	if strings.Contains(saIn.CodeSnippetRedacted, fakeAWS) || saIn.CodeSnippetRedacted != "[REDACTED_SECRET]" {
		t.Fatalf("secret leaked or not force-redacted: %q", saIn.CodeSnippetRedacted)
	}

	// Path traversal MUST be rejected.
	if _, _, err := execution.ConvertSourceAuditItem("11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333", nil, execution.SourceAuditItem{
		Tool: "semgrep", RuleID: "r1", FilePath: "../../etc/passwd",
	}, nil); err == nil {
		t.Fatal("expected traversal path rejected")
	}
}

func hashDirectorySnapshot(t *testing.T, dir string) string {
	t.Helper()
	var lines []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		data, rErr := os.ReadFile(p)
		if rErr != nil {
			return rErr
		}
		sum := sha256.Sum256(data)
		lines = append(lines, rel+":"+hex.EncodeToString(sum[:]))
		return nil
	})
	if err != nil {
		t.Fatalf("hashDirectorySnapshot: %v", err)
	}
	sort.Strings(lines)
	final := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(final[:])
}

func TestSourceAuditWorkerDockerE2E(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker unavailable")
	}
	h := setupExecutionHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	// Seed a real source_audit project/target/plan/approval matching DB FK fk_exec_jobs_plan_same_project_module.
	bundle := seedApprovedExplorationPlan(t, ctx, h, "e7t04-srcaudit")
	commitSHA := strings.Repeat("c", 40)
	var saPlanID, saApprovalID, jobID, execResultID string
	saHash := strings.Repeat("d", 64)
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO test_plans (
			project_id, target_id, title, module, scan_mode, tools, parameters,
			plan_hash, version, status, created_by
		) VALUES (
			$1::uuid, $2::uuid, 'E7-T04 Source Audit Plan', 'source_audit', 'static_ai',
			'["gitleaks","semgrep"]'::jsonb, '{}'::jsonb,
			$3, 1, 'ready', $4::uuid
		) RETURNING id::text`,
		bundle.ProjectID, bundle.TargetID, saHash, bundle.UserID,
	).Scan(&saPlanID); err != nil {
		t.Fatalf("seed source_audit plan: %v", err)
	}
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO approvals (
			project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status,
			requested_by, decided_by, decided_at, expires_at
		) VALUES (
			$1::uuid, $2::uuid, 1, $3, '{}'::jsonb, 'Approved',
			$4::uuid, $4::uuid, NOW(), NOW() + INTERVAL '1 hour'
		) RETURNING id::text`,
		bundle.ProjectID, saPlanID, saHash, bundle.UserID,
	).Scan(&saApprovalID); err != nil {
		t.Fatalf("seed source_audit approval: %v", err)
	}
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO execution_jobs (
			project_id, test_plan_id, approval_id, verified_plan_hash,
			module, worker_type, status, timeout_seconds, attempt_number, triggered_by
		) VALUES (
			$1::uuid, $2::uuid, $3::uuid, $4,
			'source_audit', 'source_audit', 'Completed', 120, 1, $5::uuid
		) RETURNING id::text`,
		bundle.ProjectID, saPlanID, saApprovalID, saHash, bundle.UserID,
	).Scan(&jobID); err != nil {
		t.Fatalf("seed source_audit job: %v", err)
	}
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO execution_results (project_id, execution_job_id, outcome, summary_metrics, duration_ms)
		VALUES ($1::uuid, $2::uuid, 'Passed', '{}'::jsonb, 1000)
		RETURNING id::text`,
		bundle.ProjectID, jobID,
	).Scan(&execResultID); err != nil {
		t.Fatalf("seed execution_results: %v", err)
	}

	// Build disposable test repository containing synthetic fake secret + risky code patterns.
	fakeAWS := "AKIA" + "IOSFODNN7EXAMPLE"
	fakeGH := "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
	repoDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(repoDir, "secrets.py"), []byte("AWS_ACCESS_KEY = \""+fakeAWS+"\"\nGITHUB_TOKEN = \""+fakeGH+"\"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repoDir, "app.py"), []byte("import subprocess, yaml\ndef run(x):\n    eval(x)\n    subprocess.run(x, shell=True)\n    return yaml.load(x)\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repoDir, "client.go"), []byte("package c\nimport \"crypto/tls\"\nfunc f() *tls.Config { return &tls.Config{InsecureSkipVerify: true} }\n"), 0o644)
	_ = os.Chmod(repoDir, 0o555)
	t.Cleanup(func() { _ = os.Chmod(repoDir, 0o755) })
	beforeHash := hashDirectorySnapshot(t, repoDir)

	workOut := t.TempDir()
	_ = os.Chmod(workOut, 0o777)
	specPath := filepath.Join(t.TempDir(), "spec.json")
	specJSON, _ := json.Marshal(map[string]any{
		"schema_version":  "1.0",
		"execution_id":    jobID,
		"worker_type":     "source_audit",
		"worker_id":       "srcaudit-e2e-01",
		"module":          "source_audit",
		"timeout_seconds": 120,
		"runtime": map[string]any{
			"output_dir":     "/work/out",
			"heartbeat_path": "/work/out/heartbeat.json",
			"result_path":    "/work/out/result.json",
		},
		"target": map[string]any{
			"url":        "https://github.com/example/disposable-repo",
			"commit_sha": commitSHA,
		},
		"scope": map[string]any{
			"repo_limits": map[string]any{
				"max_file_count":     500,
				"max_single_file_kb": 512,
			},
		},
		"parameters": map[string]any{
			"scan_mode":  "static_ai",
			"commit_sha": commitSHA,
		},
	})
	_ = os.WriteFile(specPath, specJSON, 0o644)

	// Execute real hardened container: --network none, --read-only rootfs, :ro repo mount, non-root 10001:10001, cap-drop ALL.
	runCmd := exec.CommandContext(ctx, "docker", "run", "--rm",
		"--user", testWorkerUserFromProcess(),
		"--network", "none",
		"--read-only",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--memory", "1g",
		"--cpus", "1.0",
		"--tmpfs", "/tmp:rw,nosuid,size=256m",
		"-v", specPath+":/work/spec.json:ro",
		"-v", repoDir+":/work/repo:ro",
		"-v", workOut+":/work/out:rw",
		e2eSourceAuditImage,
	)
	var stderr bytes.Buffer
	runCmd.Stderr = &stderr
	if err := runCmd.Run(); err != nil {
		t.Fatalf("docker run sentriq/source-audit failed: %v stderr=%s", err, stderr.String())
	}

	// 1. Verify target repository was NOT modified.
	afterHash := hashDirectorySnapshot(t, repoDir)
	if beforeHash != afterHash {
		t.Fatalf("target repository was modified during read-only source audit! before=%s after=%s", beforeHash, afterHash)
	}

	// 2. Verify result.json & static_scan_json artifact contain ZERO raw secrets.
	resBytes, err := os.ReadFile(filepath.Join(workOut, "result.json"))
	if err != nil {
		t.Fatalf("read result.json: %v", err)
	}
	repBytes, err := os.ReadFile(filepath.Join(workOut, "evidence", "source-audit-report.json"))
	if err != nil {
		t.Fatalf("read source-audit-report.json: %v", err)
	}
	for name, blob := range map[string]string{"result.json": string(resBytes), "report.json": string(repBytes), "stderr": stderr.String()} {
		if strings.Contains(blob, fakeAWS) || strings.Contains(blob, fakeGH) {
			t.Fatalf("RAW SECRET LEAKED in %s!", name)
		}
	}

	// 3. Persist through SENTRIQ pipeline (secassessment.NormalizeAndVerifyFinding + sourceaudit.Repository.UpsertTx + auditlog).
	job := execution.Job{ID: jobID, ProjectID: bundle.ProjectID, TestPlanID: saPlanID, Module: execution.ModuleSourceAudit, WorkerType: execution.WorkerSourceAudit}
	tgtID := bundle.TargetID
	sum1, err := execution.PersistSourceAuditFindingsFromResult(ctx, h.db, h.auditSvc, job, execResultID, &tgtID, resBytes)
	if err != nil {
		t.Fatalf("PersistSourceAuditFindingsFromResult (run 1): %v", err)
	}
	if sum1.Inserted < 4 {
		t.Fatalf("expected both Gitleaks + Semgrep findings inserted (>=4), got %+v result=%s", sum1, string(resBytes))
	}

	// 4. Duplicate re-ingestion MUST be strictly idempotent.
	sum2, err := execution.PersistSourceAuditFindingsFromResult(ctx, h.db, h.auditSvc, job, execResultID, &tgtID, resBytes)
	if err != nil || sum2.Inserted != 0 || sum2.Duplicates != sum1.Inserted {
		t.Fatalf("expected idempotent dedup (0 inserted, %d dup), got %+v err=%v", sum1.Inserted, sum2, err)
	}

	// 5. Verify PostgreSQL source_audit_findings invariants: both analyzers present, zero confirmed, zero raw secrets.
	var glCnt, sgCnt, confirmedCnt, leakCnt int
	_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM source_audit_findings WHERE execution_result_id = $1::uuid AND analyzer_source = 'gitleaks'`, execResultID).Scan(&glCnt)
	_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM source_audit_findings WHERE execution_result_id = $1::uuid AND analyzer_source = 'semgrep'`, execResultID).Scan(&sgCnt)
	_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM source_audit_findings WHERE execution_result_id = $1::uuid AND verdict = 'confirmed'`, execResultID).Scan(&confirmedCnt)
	_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM source_audit_findings WHERE execution_result_id = $1::uuid AND (code_snippet_redacted LIKE '%' || $2 || '%' OR code_snippet_redacted LIKE '%' || $3 || '%')`, execResultID, fakeAWS, fakeGH).Scan(&leakCnt)
	if glCnt < 1 || sgCnt < 3 || confirmedCnt > 0 || leakCnt > 0 {
		t.Fatalf("DB invariants failed: gitleaks=%d semgrep=%d confirmed=%d leaked=%d", glCnt, sgCnt, confirmedCnt, leakCnt)
	}

	// 6. Unapproved remote ruleset MUST fail closed with non-zero exit code.
	badSpecPath := filepath.Join(t.TempDir(), "bad-spec.json")
	badSpec, _ := json.Marshal(map[string]any{
		"schema_version": "1.0", "execution_id": jobID, "worker_type": "source_audit", "module": "source_audit",
		"parameters": map[string]any{"scan_mode": "static_ai", "rulesets": []string{"https://evil.invalid/rules.yaml"}},
	})
	_ = os.WriteFile(badSpecPath, badSpec, 0o644)
	badCmd := exec.CommandContext(ctx, "docker", "run", "--rm", "--network", "none", "--read-only",
		"--tmpfs", "/tmp:rw,nosuid,size=64m",
		"-v", badSpecPath+":/work/spec.json:ro", "-v", repoDir+":/work/repo:ro", "-v", workOut+":/work/out:rw",
		e2eSourceAuditImage)
	if err := badCmd.Run(); err == nil {
		t.Fatal("expected unapproved remote ruleset to fail closed inside Docker container")
	}

	t.Logf("SOURCE_AUDIT_E2E_OK gitleaks=%d semgrep=%d inserted=%d dedup_verified=true repo_immutable=true zero_secret_leak=true", glCnt, sgCnt, sum1.Inserted)
}

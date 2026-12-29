package httpapi_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/execution"
	httpapi "github.com/sentriq/sentriq/apps/api/internal/http"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/securityfinding"
	"github.com/sentriq/sentriq/apps/api/internal/sourceaudit"
)

func hexFP(tag string) string {
	sum := sha256.Sum256([]byte(tag))
	return hex.EncodeToString(sum[:])
}

type seededExecChain struct {
	targetID   string
	planID     string
	approvalID string
	jobID      string
	resultID   string
}

func seedUnifiedExecChain(t *testing.T, db *sql.DB, projectID, ownerID, label, module, workerType, toolJSON, pHash string) seededExecChain {
	t.Helper()
	ctx := context.Background()
	var c seededExecChain
	if err := db.QueryRowContext(ctx, `
		INSERT INTO project_targets (project_id, name, target_type, web_url, authorization_status)
		VALUES ($1::uuid, $2, 'web_url', 'http://dummy-shop.lab:3000/', 'declared_authorized')
		RETURNING id::text`, projectID, "Target-"+label).Scan(&c.targetID); err != nil {
		t.Fatalf("seed target %s: %v", label, err)
	}
	scanMode := "passive"
	if module == "source_audit" {
		scanMode = "static_ai"
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, parameters, plan_hash, version, status, created_by)
		VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6::jsonb, '{}'::jsonb, $7, 1, 'ready', $8::uuid)
		RETURNING id::text`, projectID, c.targetID, "Plan-"+label, module, scanMode, toolJSON, pHash, ownerID).Scan(&c.planID); err != nil {
		t.Fatalf("seed plan %s: %v", label, err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by, decided_by, decided_at, expires_at, executions_used)
		VALUES ($1::uuid, $2::uuid, 1, $3, '{}'::jsonb, 'Approved', $4::uuid, $4::uuid, NOW(), NOW() + INTERVAL '1 hour', 1)
		RETURNING id::text`, projectID, c.planID, pHash, ownerID).Scan(&c.approvalID); err != nil {
		t.Fatalf("seed approval %s: %v", label, err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, status, timeout_seconds, attempt_number, triggered_by)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, 'Completed', 120, 1, $7::uuid)
		RETURNING id::text`, projectID, c.planID, c.approvalID, pHash, module, workerType, ownerID).Scan(&c.jobID); err != nil {
		t.Fatalf("seed job %s: %v", label, err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO execution_results (project_id, execution_job_id, outcome, summary_metrics, duration_ms)
		VALUES ($1::uuid, $2::uuid, 'Passed', '{}'::jsonb, 250)
		RETURNING id::text`, projectID, c.jobID).Scan(&c.resultID); err != nil {
		t.Fatalf("seed execution_result %s: %v", label, err)
	}
	return c
}

func setupUnifiedPaginationHarness(t *testing.T) (*ingestHTTPHarness, string, *http.Cookie, *http.Cookie, string) {
	t.Helper()
	ih := setupIngestHTTPTest(t, 1<<20)
	secRepo, err := securityfinding.NewRepository(ih.db)
	if err != nil {
		t.Fatalf("securityfinding.NewRepository: %v", err)
	}
	secSvc, err := securityfinding.NewService(ih.db, secRepo, ih.auditSvc)
	if err != nil {
		t.Fatalf("securityfinding.NewService: %v", err)
	}
	saRepo, err := sourceaudit.NewRepository(ih.db)
	if err != nil {
		t.Fatalf("sourceaudit.NewRepository: %v", err)
	}
	saSvc, err := sourceaudit.NewService(ih.db, saRepo, ih.auditSvc)
	if err != nil {
		t.Fatalf("sourceaudit.NewService: %v", err)
	}
	ih.router = httpapi.NewRouterWithDeps(ih.cfg, ih.logger, httpapi.Dependencies{
		DB:                     ih.db,
		AuthSvc:                ih.authSvc,
		AuthHandler:            ih.authHandler,
		AuditHandler:           ih.auditHandler,
		ProjectHandler:         ih.projHandler,
		TargetHandler:          ih.targetHandler,
		ScopeHandler:           ih.scopeHandler,
		TargetAccountHandler:   ih.targetAccountHandler,
		AIModelHandler:         ih.aiModelHandler,
		FeatureHandler:         ih.featureHandler,
		ExplorationHandler:     ih.explorationHandler,
		PlanHandler:            ih.planHandler,
		TestCaseHandler:        ih.testCaseHandler,
		ApprovalHandler:        ih.approvalHandler,
		ExecutionHandler:       ih.execH,
		SecurityFindingHandler: handlers.NewSecurityFindingHandler(secSvc, ih.logger),
		SourceAuditHandler:     handlers.NewSourceAuditHandler(saSvc, ih.logger),
		UnifiedFindingsHandler: handlers.NewUnifiedFindingsHandler(secSvc, saSvc, ih.logger).WithDB(ih.db),
		WorkerTokenVerifier:    ih.workerIssuer.Verifier(),
		WorkerIngestHandler:    handlers.NewWorkerIngestHandler(ih.execSvc, ih.logger, execution.DefaultMaxResultPayloadBytes, 1<<20),
	})
	owner, cookieOwner := seedAndLoginQAUser(t, ih.authTestHarness, "uf-pag-owner@sentriq.local", "UF Owner", true, "")
	_, cookieOther := seedAndLoginQAUser(t, ih.authTestHarness, "uf-pag-other@sentriq.local", "UF Other", false, owner.ID)
	return ih, owner.ID, cookieOwner, cookieOther, "http://127.0.0.1:5173"
}

func getUnifiedPage(t *testing.T, ih *ingestHTTPHarness, projectID, query string, cookie *http.Cookie, origin string) (int, handlers.UnifiedFindingsResponseDTO, string) {
	t.Helper()
	path := "/api/v1/projects/" + projectID + "/unified-security-findings"
	if query != "" {
		path += "?" + query
	}
	rec := doAuthRequest(t, ih.authTestHarness, http.MethodGet, path, "", cookie, origin)
	var dto handlers.UnifiedFindingsResponseDTO
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
			t.Fatalf("decode unified response for %s: %v body=%s", path, err, rec.Body.String())
		}
	}
	return rec.Code, dto, rec.Body.String()
}

func TestUnifiedSecurityFindings_GlobalSQLPaginationFilteringSortingAndSummary(t *testing.T) {
	ih, ownerID, cookieOwner, cookieOther, origin := setupUnifiedPaginationHarness(t)
	ctx := context.Background()

	projA := createTestProject(t, ih.authTestHarness, cookieOwner, "E7-T06-4 Project A")
	projB := createTestProject(t, ih.authTestHarness, cookieOwner, "E7-T06-4 Project B")
	projEmpty := createTestProject(t, ih.authTestHarness, cookieOwner, "E7-T06-4 Empty")
	proj99 := createTestProject(t, ih.authTestHarness, cookieOwner, "E7-T06-4 Count 99")
	proj100 := createTestProject(t, ih.authTestHarness, cookieOwner, "E7-T06-4 Count 100")

	// Chains for Project A (two executions so shared fingerprints produce duplicate_groups > 0).
	chainZAP1 := seedUnifiedExecChain(t, ih.db, projA.ID, ownerID, "zap-1", "security", "zap", `["zap"]`, strings.Repeat("1", 64))
	chainZAP2 := seedUnifiedExecChain(t, ih.db, projA.ID, ownerID, "zap-2", "security", "zap", `["zap"]`, strings.Repeat("2", 64))
	chainNuclei := seedUnifiedExecChain(t, ih.db, projA.ID, ownerID, "nuclei-1", "security", "nuclei", `["nuclei"]`, strings.Repeat("3", 64))
	chainSA1 := seedUnifiedExecChain(t, ih.db, projA.ID, ownerID, "sa-1", "source_audit", "source_audit", `["gitleaks","semgrep"]`, strings.Repeat("4", 64))
	chainSA2 := seedUnifiedExecChain(t, ih.db, projA.ID, ownerID, "sa-2", "source_audit", "source_audit", `["gitleaks","semgrep"]`, strings.Repeat("5", 64))
	chainB := seedUnifiedExecChain(t, ih.db, projB.ID, ownerID, "projB-zap", "security", "zap", `["zap"]`, strings.Repeat("6", 64))
	chain99 := seedUnifiedExecChain(t, ih.db, proj99.ID, ownerID, "p99-zap", "security", "zap", `["zap"]`, strings.Repeat("7", 64))
	chain100 := seedUnifiedExecChain(t, ih.db, proj100.ID, ownerID, "p100-zap", "security", "zap", `["zap"]`, strings.Repeat("8", 64))

	baseTime := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	tieTime := baseTime.Add(500 * time.Minute)
	severities := []string{"Critical", "High", "Medium", "Low", "Informational"}
	secStatuses := []string{"open", "confirmed", "mitigated", "accepted_risk", "false_positive"}
	saStatuses := []string{"open", "triaged", "resolved", "false_positive"}
	commitSHA := strings.Repeat("a", 40)

	// Shared fingerprints:
	// - fpSharedZAP appears in 3 ZAP rows across chainZAP1 (1) and chainZAP2 (2? unique per result, so use 2 rows: 1 in zap1, 1 in zap2)
	// - fpSharedCross appears in 1 ZAP row + 1 Gitleaks row (cross-table dup group!)
	// - fpSharedSA appears in 2 Semgrep rows across chainSA1 and chainSA2
	fpSharedZAP := hexFP("shared-zap-group")
	fpSharedCross := hexFP("shared-cross-table-group")
	fpSharedSA := hexFP("shared-sa-group")

	// Seed 120 ZAP findings in Project A.
	for i := 0; i < 120; i++ {
		erID := chainZAP1.resultID
		if i == 1 {
			erID = chainZAP2.resultID
		}
		sev := severities[i%len(severities)]
		st := secStatuses[i%len(secStatuses)]
		conf := "High"
		if st == "confirmed" {
			conf = "Confirmed"
		}
		fp := hexFP(fmt.Sprintf("zap-%d", i))
		switch i {
		case 0, 1:
			fp = fpSharedZAP
		case 2:
			fp = fpSharedCross
		}
		ts := baseTime.Add(time.Duration(i) * time.Minute)
		if i >= 115 {
			ts = tieTime // create deliberate ties across tables
		}
		title := fmt.Sprintf("ZAP Finding %03d", i)
		asset := fmt.Sprintf("http://dummy-shop.lab:3000/page/%d", i)
		if i == 119 {
			title = "ZAP Finding 119 wildcard_100% match"
			asset = "http://dummy-shop.lab:3000/auth?token=raw_asset_secret_987654"
		}
		if _, err := ih.db.ExecContext(ctx, `
			INSERT INTO security_findings (
				project_id, execution_result_id, tool_source, rule_or_template_id, title, description,
				severity, confidence, affected_url, evidence_snippet, remediation, status, fingerprint, created_at
			) VALUES (
				$1::uuid, $2::uuid, 'zap', $3, $4, $5, $6, $7, $8, 'Authorization: Bearer snippet_secret_abc', 'Fix it', $9, $10, $11
			)`, projA.ID, erID, fmt.Sprintf("100%02d", i%50), title, "ZAP desc "+fmt.Sprint(i), sev, conf, asset, st, fp, ts); err != nil {
			t.Fatalf("insert zap %d: %v", i, err)
		}
	}

	// Seed 120 Nuclei findings in Project A.
	for i := 0; i < 120; i++ {
		sev := severities[(i+1)%len(severities)]
		st := secStatuses[(i+2)%len(secStatuses)]
		conf := "Medium"
		if st == "confirmed" {
			conf = "Confirmed"
		}
		ts := baseTime.Add(time.Duration(i+200) * time.Minute)
		if i >= 115 {
			ts = tieTime
		}
		if _, err := ih.db.ExecContext(ctx, `
			INSERT INTO security_findings (
				project_id, execution_result_id, tool_source, rule_or_template_id, title, description,
				severity, confidence, affected_url, evidence_snippet, remediation, status, fingerprint, created_at
			) VALUES (
				$1::uuid, $2::uuid, 'nuclei', $3, $4, $5, $6, $7, $8, 'sample', 'Remediate', $9, $10, $11
			)`, projA.ID, chainNuclei.resultID, fmt.Sprintf("sentriq-tpl-%03d", i), fmt.Sprintf("Nuclei Finding %03d", i), "Nuclei desc "+fmt.Sprint(i), sev, conf, fmt.Sprintf("http://dummy-shop.lab:3000/api/%d", i), st, hexFP(fmt.Sprintf("nuclei-%d", i)), ts); err != nil {
			t.Fatalf("insert nuclei %d: %v", i, err)
		}
	}

	// Seed 120 Source Audit findings (60 gitleaks + 60 semgrep) in Project A.
	for i := 0; i < 120; i++ {
		analyzer := "gitleaks"
		erID := chainSA1.resultID
		if i >= 60 {
			analyzer = "semgrep"
		}
		if i == 61 {
			erID = chainSA2.resultID
		}
		st := saStatuses[i%len(saStatuses)]
		verdict := "confirmed"
		var sev any = severities[i%len(severities)]
		if i%6 == 0 {
			verdict = "needs_validation"
			sev = nil // Unassigned per chk_src_audit_verdict_severity
		} else if i%6 == 5 {
			verdict = "rejected"
		}
		fp := hexFP(fmt.Sprintf("sa-%d", i))
		switch i {
		case 0:
			fp = fpSharedCross // cross-table match with ZAP i=2
		case 60, 61:
			fp = fpSharedSA
		}
		ts := baseTime.Add(time.Duration(i+350) * time.Minute)
		if i >= 115 {
			ts = tieTime
		}
		if _, err := ih.db.ExecContext(ctx, `
			INSERT INTO source_audit_findings (
				project_id, execution_result_id, target_id, commit_sha, analyzer_source, finding_category,
				verdict, severity, title, rationale, file_path, line_start, line_end,
				code_snippet_redacted, remediation, status, fingerprint, created_at
			) VALUES (
				$1::uuid, $2::uuid, $3::uuid, $4, $5, 'hardcoded_secret',
				$6, $7, $8, 'SA rationale', $9, $10, $10,
				'[REDACTED]', 'Rotate secret', $11, $12, $13
			)`, projA.ID, erID, chainSA1.targetID, commitSHA, analyzer, verdict, sev, fmt.Sprintf("SA Finding %s %03d", analyzer, i), fmt.Sprintf("src/file_%d.go", i), i+1, st, fp, ts); err != nil {
			t.Fatalf("insert sa %d: %v", i, err)
		}
	}

	// Seed Project B (cross-project isolation check: 5 findings).
	for i := 0; i < 5; i++ {
		if _, err := ih.db.ExecContext(ctx, `
			INSERT INTO security_findings (
				project_id, execution_result_id, tool_source, rule_or_template_id, title, description,
				severity, confidence, affected_url, evidence_snippet, remediation, status, fingerprint, created_at
			) VALUES (
				$1::uuid, $2::uuid, 'zap', '99999', $3, 'Project B secret row',
				'Critical', 'Confirmed', 'http://other-project.lab/', '', 'Fix', 'confirmed', $4, $5
			)`, projB.ID, chainB.resultID, fmt.Sprintf("ProjectB Finding %d", i), hexFP(fmt.Sprintf("projb-%d", i)), tieTime); err != nil {
			t.Fatalf("insert projB %d: %v", i, err)
		}
	}

	// Seed Project 99 (99 rows) & Project 100 (100 rows).
	for _, tc := range []struct {
		projID string
		erID   string
		count  int
	}{
		{proj99.ID, chain99.resultID, 99},
		{proj100.ID, chain100.resultID, 100},
	} {
		for i := 0; i < tc.count; i++ {
			if _, err := ih.db.ExecContext(ctx, `
				INSERT INTO security_findings (
					project_id, execution_result_id, tool_source, rule_or_template_id, title, description,
					severity, confidence, affected_url, evidence_snippet, remediation, status, fingerprint, created_at
				) VALUES (
					$1::uuid, $2::uuid, 'zap', '10001', $3, 'Boundary test',
					'Low', 'Low', 'http://dummy-shop.lab:3000/', '', 'Fix', 'open', $4, $5
				)`, tc.projID, tc.erID, fmt.Sprintf("Boundary %d-%d", tc.count, i), hexFP(fmt.Sprintf("b-%d-%d", tc.count, i)), baseTime.Add(time.Duration(i)*time.Second)); err != nil {
				t.Fatalf("insert boundary %d/%d: %v", tc.count, i, err)
			}
		}
	}

	// 1. Empty project.
	t.Run("empty_project", func(t *testing.T) {
		code, dto, body := getUnifiedPage(t, ih, projEmpty.ID, "", cookieOwner, origin)
		if code != http.StatusOK || dto.Pagination.Total != 0 || dto.Pagination.TotalPages != 0 || len(dto.Items) != 0 {
			t.Fatalf("expected empty project ok, got code=%d dto=%+v body=%s", code, dto, body)
		}
		if dto.Summary.Total != 0 || dto.Summary.DuplicateGroups != 0 || dto.Summary.UnverifiedCount != 0 {
			t.Fatalf("expected zero summary, got %+v", dto.Summary)
		}
	})

	// 2. Boundary 99 & 100 rows.
	t.Run("boundary_99_and_100", func(t *testing.T) {
		code, dto99, _ := getUnifiedPage(t, ih, proj99.ID, "limit=100", cookieOwner, origin)
		if code != http.StatusOK || dto99.Pagination.Total != 99 || dto99.Pagination.TotalPages != 1 || len(dto99.Items) != 99 {
			t.Fatalf("99 boundary failed: code=%d pagination=%+v len=%d", code, dto99.Pagination, len(dto99.Items))
		}
		code, dto100, _ := getUnifiedPage(t, ih, proj100.ID, "limit=100", cookieOwner, origin)
		if code != http.StatusOK || dto100.Pagination.Total != 100 || dto100.Pagination.TotalPages != 1 || len(dto100.Items) != 100 {
			t.Fatalf("100 boundary failed: code=%d pagination=%+v len=%d", code, dto100.Pagination, len(dto100.Items))
		}
	})

	// 3. >100 single source (ZAP = 120, Nuclei = 120, SA = 120).
	t.Run("single_source_over_100", func(t *testing.T) {
		seen := map[string]bool{}
		for p := 1; p <= 3; p++ {
			code, dto, _ := getUnifiedPage(t, ih, projA.ID, fmt.Sprintf("tool=zap&page=%d&limit=50", p), cookieOwner, origin)
			if code != http.StatusOK {
				t.Fatalf("zap page %d code=%d", p, code)
			}
			if dto.Pagination.Total != 120 || dto.Summary.Total != 120 || dto.Pagination.TotalPages != 3 {
				t.Fatalf("zap page %d wrong totals: pagination=%+v summary=%+v", p, dto.Pagination, dto.Summary)
			}
			// Filtered duplicate groups for tool=zap ONLY: fpSharedZAP has 2 ZAP rows; fpSharedCross only has 1 ZAP row!
			if dto.Summary.DuplicateGroups != 1 {
				t.Fatalf("expected filtered zap duplicate_groups=1, got %d", dto.Summary.DuplicateGroups)
			}
			for _, it := range dto.Items {
				if it.Tool != "zap" {
					t.Fatalf("expected only zap, got %s", it.Tool)
				}
				if seen[it.ID] {
					t.Fatalf("duplicate ID %s across zap pages", it.ID)
				}
				seen[it.ID] = true
			}
		}
		if len(seen) != 120 {
			t.Fatalf("expected 120 unique zap rows across pages, got %d", len(seen))
		}

		// Check alias ?source=nuclei returns 120 as well.
		code, nDTO, _ := getUnifiedPage(t, ih, projA.ID, "source=nuclei&limit=100", cookieOwner, origin)
		if code != http.StatusOK || nDTO.Pagination.Total != 120 || len(nDTO.Items) != 100 || nDTO.Pagination.TotalPages != 2 {
			t.Fatalf("source=nuclei failed: code=%d pag=%+v len=%d", code, nDTO.Pagination, len(nDTO.Items))
		}
	})

	// 4. Full 360 combined pagination — page 1, middle, last — zero missing/duplicate, Project B excluded.
	t.Run("combined_360_zero_missing_zero_duplicates", func(t *testing.T) {
		seen := map[string]bool{}
		var lastDTO handlers.UnifiedFindingsResponseDTO
		for p := 1; p <= 8; p++ {
			code, dto, body := getUnifiedPage(t, ih, projA.ID, fmt.Sprintf("page=%d&limit=50", p), cookieOwner, origin)
			if code != http.StatusOK {
				t.Fatalf("page %d code=%d body=%s", p, code, body)
			}
			if dto.Pagination.Total != 360 || dto.Pagination.TotalPages != 8 {
				t.Fatalf("page %d unexpected pagination: %+v", p, dto.Pagination)
			}
			if strings.Contains(body, "ProjectB Finding") {
				t.Fatalf("cross-project leakage on page %d", p)
			}
			if strings.Contains(body, "raw_asset_secret_987654") || strings.Contains(body, "snippet_secret_abc") {
				t.Fatalf("raw secret leaked on page %d", p)
			}
			wantLen := 50
			if p == 8 {
				wantLen = 10
			}
			if len(dto.Items) != wantLen {
				t.Fatalf("page %d want len=%d got %d", p, wantLen, len(dto.Items))
			}
			for _, it := range dto.Items {
				key := it.SourceTable + ":" + it.ID
				if seen[key] {
					t.Fatalf("duplicate finding %s on page %d", key, p)
				}
				seen[key] = true
				if it.ExecutionJobID == nil || *it.ExecutionJobID == "" {
					t.Fatalf("missing execution_job_id on finding %s", key)
				}
				if it.ApprovalID == nil || *it.ApprovalID == "" {
					t.Fatalf("missing approval_id on finding %s", key)
				}
				if it.ExecutionStatus == nil || *it.ExecutionStatus != "Completed" {
					t.Fatalf("unexpected execution_status on %s: %+v", key, it.ExecutionStatus)
				}
				if it.ApprovalStatus == nil || *it.ApprovalStatus != "Approved" {
					t.Fatalf("unexpected approval_status on %s: %+v", key, it.ApprovalStatus)
				}
			}
			lastDTO = dto
		}
		if len(seen) != 360 {
			t.Fatalf("expected 360 unique rows across 8 pages, got %d", len(seen))
		}
		// Global summary checks on unfiltered 360 set: 3 dup groups (fpSharedZAP, fpSharedCross, fpSharedSA).
		if lastDTO.Summary.Total != 360 || lastDTO.Summary.DuplicateGroups != 3 {
			t.Fatalf("expected summary total=360 dupGroups=3, got %+v", lastDTO.Summary)
		}
		if lastDTO.Summary.ByTool["zap"] != 120 || lastDTO.Summary.ByTool["nuclei"] != 120 ||
			lastDTO.Summary.ByTool["gitleaks"] != 60 || lastDTO.Summary.ByTool["semgrep"] != 60 {
			t.Fatalf("unexpected by_tool breakdown: %+v", lastDTO.Summary.ByTool)
		}
		sumSev := 0
		for _, v := range lastDTO.Summary.BySeverity {
			sumSev += v
		}
		sumStatus := 0
		for _, v := range lastDTO.Summary.ByStatus {
			sumStatus += v
		}
		if sumSev != 360 || sumStatus != 360 {
			t.Fatalf("breakdown totals mismatch: sumSev=%d sumStatus=%d summary=%+v", sumSev, sumStatus, lastDTO.Summary)
		}
	})

	// 5. Filtering & combined filtering + LIKE wildcard escaping + duplicate_count scoped to filtered set.
	t.Run("filtering_and_wildcard_search", func(t *testing.T) {
		code, dto, _ := getUnifiedPage(t, ih, projA.ID, "severity=Critical&tool=zap&limit=100", cookieOwner, origin)
		if code != http.StatusOK || dto.Pagination.Total != 24 || dto.Summary.Total != 24 {
			t.Fatalf("severity=Critical&tool=zap expected 24, got code=%d pag=%+v sum=%+v", code, dto.Pagination, dto.Summary)
		}
		for _, it := range dto.Items {
			if it.Severity != "Critical" || it.Tool != "zap" {
				t.Fatalf("filter mismatch: %+v", it)
			}
		}

		// Status filter across tables (false_positive exists in both security_findings and source_audit_findings).
		code, fpDTO, _ := getUnifiedPage(t, ih, projA.ID, "status=false_positive&limit=100", cookieOwner, origin)
		// ZAP: 24, Nuclei: 24, SA: 30 => 78
		if code != http.StatusOK || fpDTO.Pagination.Total != 78 || fpDTO.Summary.ByStatus["false_positive"] != 78 {
			t.Fatalf("status=false_positive expected 78, got code=%d pag=%+v sum=%+v", code, fpDTO.Pagination, fpDTO.Summary)
		}

		// Unassigned severity filter (from source_audit needs_validation rows: 120/6 = 20).
		code, unDTO, _ := getUnifiedPage(t, ih, projA.ID, "severity=Unassigned&limit=100", cookieOwner, origin)
		if code != http.StatusOK || unDTO.Pagination.Total != 20 {
			t.Fatalf("severity=Unassigned expected 20, got code=%d pag=%+v", code, unDTO.Pagination)
		}

		// Search with literal '%' wildcard must NOT match all 360 rows!
		code, wDTO, _ := getUnifiedPage(t, ih, projA.ID, "search="+url.QueryEscape("wildcard_100%"), cookieOwner, origin)
		if code != http.StatusOK || wDTO.Pagination.Total != 1 || len(wDTO.Items) != 1 {
			t.Fatalf("wildcard search expected 1 exact match, got code=%d pag=%+v", code, wDTO.Pagination)
		}

		// Filter by execution_result_id returns only that execution's rows.
		code, erDTO, _ := getUnifiedPage(t, ih, projA.ID, "execution_result_id="+chainNuclei.resultID+"&limit=100", cookieOwner, origin)
		if code != http.StatusOK || erDTO.Pagination.Total != 120 {
			t.Fatalf("execution_result_id=nuclei expected 120, got code=%d pag=%+v", code, erDTO.Pagination)
		}

		// Verify ?q= alias works.
		code, qDTO, _ := getUnifiedPage(t, ih, projA.ID, "q="+url.QueryEscape("SA Finding semgrep 061"), cookieOwner, origin)
		if code != http.StatusOK || qDTO.Pagination.Total != 1 {
			t.Fatalf("q alias search expected 1, got code=%d pag=%+v", code, qDTO.Pagination)
		}
	})

	// 6. Sorting ASC/DESC across all 6 allowlisted sort_by columns + deterministic tie-breaker.
	t.Run("sorting_and_deterministic_tie_breaker", func(t *testing.T) {
		for _, col := range []string{"created_at", "severity", "tool", "status", "title", "verification_status"} {
			for _, dir := range []string{"ASC", "DESC"} {
				code, dto, body := getUnifiedPage(t, ih, projA.ID, fmt.Sprintf("sort_by=%s&sort_dir=%s&limit=25", col, dir), cookieOwner, origin)
				if code != http.StatusOK || len(dto.Items) != 25 {
					t.Fatalf("sort %s %s failed: code=%d len=%d body=%s", col, dir, code, len(dto.Items), body)
				}
			}
		}

		// Verify severity DESC starts with Critical and ASC starts with Unassigned (rank 0).
		_, sDesc, _ := getUnifiedPage(t, ih, projA.ID, "sort_by=severity&sort_dir=DESC&limit=10", cookieOwner, origin)
		if sDesc.Items[0].Severity != "Critical" {
			t.Fatalf("expected severity DESC first=Critical, got %s", sDesc.Items[0].Severity)
		}
		_, sAsc, _ := getUnifiedPage(t, ih, projA.ID, "sort_by=severity&sort_dir=ASC&limit=10", cookieOwner, origin)
		if sAsc.Items[0].Severity != "Unassigned" {
			t.Fatalf("expected severity ASC first=Unassigned, got %s", sAsc.Items[0].Severity)
		}

		// Deterministic tie-breaker: equal created_at rows must appear in (source_table ASC, id ASC) order across repeated calls.
		_, t1, _ := getUnifiedPage(t, ih, projA.ID, "sort_by=created_at&sort_dir=DESC&limit=15", cookieOwner, origin)
		_, t2, _ := getUnifiedPage(t, ih, projA.ID, "sort_by=created_at&sort_dir=DESC&limit=15", cookieOwner, origin)
		for i := range t1.Items {
			if t1.Items[i].ID != t2.Items[i].ID || t1.Items[i].SourceTable != t2.Items[i].SourceTable {
				t.Fatalf("non-deterministic tie order at idx %d: %s vs %s", i, t1.Items[i].ID, t2.Items[i].ID)
			}
		}
		// Check first 10 tied security_findings rows are ordered by id ASC.
		for i := 1; i < 10; i++ {
			if t1.Items[i-1].CreatedAt == t1.Items[i].CreatedAt && t1.Items[i-1].SourceTable == t1.Items[i].SourceTable {
				if t1.Items[i-1].ID > t1.Items[i].ID {
					t.Fatalf("expected deterministic id ASC tie-breaker at idx %d: %s > %s", i, t1.Items[i-1].ID, t1.Items[i].ID)
				}
			}
		}
	})

	// 7. Auth & validation errors.
	t.Run("auth_isolation_and_invalid_params", func(t *testing.T) {
		code, _, _ := getUnifiedPage(t, ih, projA.ID, "", nil, origin)
		if code != http.StatusUnauthorized {
			t.Fatalf("expected 401 unauth, got %d", code)
		}
		code, _, _ = getUnifiedPage(t, ih, projA.ID, "", cookieOther, origin)
		if code != http.StatusForbidden {
			t.Fatalf("expected 403 cross-tenant, got %d", code)
		}
		code, _, _ = getUnifiedPage(t, ih, "00000000-0000-4000-8000-000000000099", "", cookieOwner, origin)
		if code != http.StatusNotFound {
			t.Fatalf("expected 404 missing project, got %d", code)
		}
		for _, bad := range []string{
			"page=0",
			"page=-2",
			"page=abc",
			"limit=0",
			"limit=101",
			"sort_by=id;DROP+TABLE+users",
			"sort_by=id%3BDROP+TABLE+users",
			"sort_by=unknown_col",
			"sort_dir=SIDEWAYS",
			"execution_result_id=not-a-uuid",
		} {
			code, _, body := getUnifiedPage(t, ih, projA.ID, bad, cookieOwner, origin)
			if code != http.StatusBadRequest {
				t.Fatalf("expected 400 for %q, got %d body=%s", bad, code, body)
			}
		}
	})

	// 8. EXPLAIN ANALYZE on the global UNION ALL pagination query for real PostgreSQL plan evidence.
	t.Run("explain_analyze", func(t *testing.T) {
		explainSQL := `EXPLAIN ANALYZE
WITH unified AS (
    SELECT sf.id::text AS id, 'security_findings'::text AS source_table, sf.project_id::text AS project_id,
           sf.execution_result_id::text AS execution_result_id, ej.id::text AS execution_job_id,
           ej.approval_id::text AS approval_id, ej.status::text AS execution_status,
           COALESCE(ap.status, '')::text AS approval_status, LOWER(sf.tool_source)::text AS tool,
           sf.rule_or_template_id::text AS rule_id, 'dast_passive'::text AS category,
           sf.title::text AS title, sf.description::text AS description, sf.severity::text AS severity,
           CASE sf.severity WHEN 'Critical' THEN 5 WHEN 'High' THEN 4 WHEN 'Medium' THEN 3 WHEN 'Low' THEN 2 WHEN 'Informational' THEN 1 ELSE 0 END AS severity_rank,
           sf.confidence::text AS confidence,
           CASE WHEN LOWER(sf.status) = 'confirmed' AND LOWER(sf.confidence) = 'confirmed' THEN 'CONFIRMED' WHEN LOWER(sf.status) = 'false_positive' THEN 'NOT_REPRODUCIBLE' ELSE 'POTENTIAL' END::text AS verification_status,
           sf.affected_url::text AS affected_asset, sf.affected_url::text AS location,
           sf.status::text AS status, NULLIF(BTRIM(sf.fingerprint), '')::text AS fingerprint, sf.created_at AS created_at
    FROM security_findings sf
    JOIN execution_results er ON er.id = sf.execution_result_id AND er.project_id = sf.project_id
    JOIN execution_jobs ej ON ej.id = er.execution_job_id AND ej.project_id = er.project_id
    LEFT JOIN approvals ap ON ap.id = ej.approval_id AND ap.project_id = ej.project_id
    WHERE sf.project_id = $1::uuid
    UNION ALL
    SELECT saf.id::text AS id, 'source_audit_findings'::text AS source_table, saf.project_id::text AS project_id,
           saf.execution_result_id::text AS execution_result_id, ej.id::text AS execution_job_id,
           ej.approval_id::text AS approval_id, ej.status::text AS execution_status,
           COALESCE(ap.status, '')::text AS approval_status, LOWER(saf.analyzer_source)::text AS tool,
           saf.finding_category::text AS rule_id, saf.finding_category::text AS category,
           saf.title::text AS title, saf.rationale::text AS description,
           COALESCE(NULLIF(BTRIM(saf.severity), ''), 'Unassigned')::text AS severity,
           CASE saf.severity WHEN 'Critical' THEN 5 WHEN 'High' THEN 4 WHEN 'Medium' THEN 3 WHEN 'Low' THEN 2 WHEN 'Informational' THEN 1 ELSE 0 END AS severity_rank,
           saf.verdict::text AS confidence,
           CASE WHEN LOWER(saf.verdict) = 'confirmed' THEN 'CONFIRMED' WHEN LOWER(saf.verdict) = 'rejected' THEN 'NOT_REPRODUCIBLE' ELSE 'POTENTIAL' END::text AS verification_status,
           saf.file_path::text AS affected_asset,
           CASE WHEN saf.line_start IS NOT NULL THEN saf.file_path || ':' || saf.line_start::text ELSE saf.file_path END::text AS location,
           saf.status::text AS status, NULLIF(BTRIM(saf.fingerprint), '')::text AS fingerprint, saf.created_at AS created_at
    FROM source_audit_findings saf
    JOIN execution_results er ON er.id = saf.execution_result_id AND er.project_id = saf.project_id
    JOIN execution_jobs ej ON ej.id = er.execution_job_id AND ej.project_id = er.project_id
    LEFT JOIN approvals ap ON ap.id = ej.approval_id AND ap.project_id = ej.project_id
    WHERE saf.project_id = $1::uuid
),
filtered AS (SELECT u.* FROM unified u),
counted AS (SELECT fl.*, CASE WHEN fl.fingerprint IS NOT NULL THEN COUNT(*) OVER (PARTITION BY fl.fingerprint)::int ELSE 1 END AS duplicate_count FROM filtered fl)
SELECT id, source_table, duplicate_count FROM counted ORDER BY created_at DESC, source_table ASC, id ASC LIMIT 50 OFFSET 100`
		rows, err := ih.db.QueryContext(ctx, explainSQL, projA.ID)
		if err != nil {
			t.Fatalf("EXPLAIN ANALYZE failed: %v", err)
		}
		defer func() { _ = rows.Close() }()
		var lines []string
		for rows.Next() {
			var line string
			if sErr := rows.Scan(&line); sErr != nil {
				t.Fatalf("scan explain line: %v", sErr)
			}
			lines = append(lines, line)
		}
		if len(lines) == 0 {
			t.Fatal("empty EXPLAIN ANALYZE output")
		}
		t.Logf("EXPLAIN_ANALYZE_PLAN:\n%s", strings.Join(lines, "\n"))
	})
}

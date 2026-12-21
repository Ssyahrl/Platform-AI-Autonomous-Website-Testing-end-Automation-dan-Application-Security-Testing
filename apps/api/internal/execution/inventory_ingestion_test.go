package execution

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/database"
	"github.com/sentriq/sentriq/apps/api/internal/evidence"
)

type invTestFixture struct {
	db       *sql.DB
	auditSvc *auditlog.Service
	store    *evidence.LocalFSStore
	ingestor *InventoryIngestor
	userID   string
	projA    string
	projB    string
	targetA  string
	targetB  string
	planA    string
	appA     string
	jobA     string
	resA     string
	expA1    string
	genA1    int64
	expA2    string
	genA2    int64
}

func resolveInvTestDSN() string {
	for _, key := range []string{"SENTRIQ_TEST_DB_DSN", "SENTRIQ_DB_DSN"} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return v
		}
	}
	f, err := os.Open("../../../../.env")
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "SENTRIQ_DB_DSN=") {
			return strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "SENTRIQ_DB_DSN=")), `"'`)
		}
	}
	return ""
}

func seedExploration(ctx context.Context, t *testing.T, f *invTestFixture, label, hashChar string) (string, string, int64) {
	t.Helper()
	var planID, appID, jobID, expID string
	var gen int64
	h := strings.Repeat(hashChar, 64)
	mustQ := func(dest any, q string, args ...any) {
		t.Helper()
		if err := f.db.QueryRowContext(ctx, q, args...).Scan(dest); err != nil {
			t.Fatalf("seed %s failed (%s): %v", label, q, err)
		}
	}
	mustQ(&planID, `INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, plan_hash, created_by) VALUES ($1, $2, $3, 'exploration', 'exploration', $4, $5) RETURNING id::text`, f.projA, f.targetA, label, h, f.userID)
	mustQ(&appID, `INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by, decided_by, decided_at, expires_at) VALUES ($1, $2, 1, $3, '{}'::jsonb, 'Approved', $4, $4, NOW(), NOW() + interval '24 hours') RETURNING id::text`, f.projA, planID, h, f.userID)
	mustQ(&jobID, `INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, status, triggered_by) VALUES ($1, $2, $3, $4, 'exploration', 'playwright', 'Running', $5) RETURNING id::text`, f.projA, planID, appID, h, f.userID)
	mustQ(&expID, `INSERT INTO explorations (project_id, target_id, execution_job_id, status, created_by) VALUES ($1, $2, $3, 'COMPLETED', $4) RETURNING id::text`, f.projA, f.targetA, jobID, f.userID)
	mustQ(&gen, `SELECT inventory_generation FROM explorations WHERE id = $1::uuid`, expID)
	return jobID, expID, gen
}

func setupInvFixture(t *testing.T) *invTestFixture {
	t.Helper()
	baseDSN := resolveInvTestDSN()
	if baseDSN == "" {
		t.Fatal("PostgreSQL integration test requires SENTRIQ_TEST_DB_DSN, SENTRIQ_DB_DSN, or local .env SENTRIQ_DB_DSN")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	adminDB, err := database.Open(ctx, baseDSN)
	if err != nil {
		t.Fatalf("connect PostgreSQL admin DB: %v", err)
	}
	rb := make([]byte, 6)
	_, _ = rand.Read(rb)
	dbName := "sentriq_it_inv_" + hex.EncodeToString(rb)
	if _, err := adminDB.ExecContext(ctx, "CREATE DATABASE "+dbName); err != nil {
		_ = adminDB.Close()
		t.Fatalf("create disposable DB %s: %v", dbName, err)
	}
	parsed, err := url.Parse(baseDSN)
	if err != nil {
		_, _ = adminDB.ExecContext(ctx, "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		_ = adminDB.Close()
		t.Fatalf("parse base DSN: %v", err)
	}
	parsed.Path = "/" + dbName
	tempDSN := parsed.String()
	if err := database.RunMigration(ctx, tempDSN, database.CommandUp); err != nil {
		_, _ = adminDB.ExecContext(ctx, "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		_ = adminDB.Close()
		t.Fatalf("goose up failed: %v", err)
	}
	db, err := database.Open(ctx, tempDSN)
	if err != nil {
		_, _ = adminDB.ExecContext(ctx, "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		_ = adminDB.Close()
		t.Fatalf("open disposable DB: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Close()
		cctx, ccancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer ccancel()
		_, _ = adminDB.ExecContext(cctx, "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		_ = adminDB.Close()
	})

	auditSvc, err := auditlog.New(db)
	if err != nil {
		t.Fatalf("auditlog.New: %v", err)
	}
	store, err := evidence.NewLocalFSStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalFSStore: %v", err)
	}
	ing, err := NewInventoryIngestor(db, store, auditSvc)
	if err != nil {
		t.Fatalf("NewInventoryIngestor: %v", err)
	}
	f := &invTestFixture{db: db, auditSvc: auditSvc, store: store, ingestor: ing}
	mustQ := func(dest any, q string, args ...any) {
		t.Helper()
		if err := db.QueryRowContext(ctx, q, args...).Scan(dest); err != nil {
			t.Fatalf("seed failed (%s): %v", q, err)
		}
	}
	mustQ(&f.userID, `INSERT INTO users (email, full_name, password_hash, role, is_active) VALUES ('inv-b3@sentriq.local', 'Inv B3 QA', 'not-a-real-hash', 'qa_engineer', TRUE) RETURNING id::text`)
	mustQ(&f.projA, `INSERT INTO projects (created_by, name) VALUES ($1, 'InvA') RETURNING id::text`, f.userID)
	mustQ(&f.projB, `INSERT INTO projects (created_by, name) VALUES ($1, 'InvB') RETURNING id::text`, f.userID)
	mustQ(&f.targetA, `INSERT INTO project_targets (project_id, name, target_type, web_url, authorization_status) VALUES ($1, 'T-A', 'web_url', 'https://a.example.test', 'declared_authorized') RETURNING id::text`, f.projA)
	mustQ(&f.targetB, `INSERT INTO project_targets (project_id, name, target_type, web_url, authorization_status) VALUES ($1, 'T-B', 'web_url', 'https://b.example.test', 'declared_authorized') RETURNING id::text`, f.projB)
	hashA := strings.Repeat("a", 64)
	mustQ(&f.planA, `INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, plan_hash, created_by) VALUES ($1, $2, 'InvPlan', 'exploration', 'exploration', $3, $4) RETURNING id::text`, f.projA, f.targetA, hashA, f.userID)
	mustQ(&f.appA, `INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by, decided_by, decided_at, expires_at) VALUES ($1, $2, 1, $3, '{}'::jsonb, 'Approved', $4, $4, NOW(), NOW() + interval '24 hours') RETURNING id::text`, f.projA, f.planA, hashA, f.userID)
	mustQ(&f.jobA, `INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, status, triggered_by) VALUES ($1, $2, $3, $4, 'exploration', 'playwright', 'Running', $5) RETURNING id::text`, f.projA, f.planA, f.appA, hashA, f.userID)
	mustQ(&f.resA, `INSERT INTO execution_results (project_id, execution_job_id, outcome) VALUES ($1, $2, 'Passed') RETURNING id::text`, f.projA, f.jobA)
	mustQ(&f.expA1, `INSERT INTO explorations (project_id, target_id, execution_job_id, status, created_by) VALUES ($1, $2, $3, 'COMPLETED', $4) RETURNING id::text`, f.projA, f.targetA, f.jobA, f.userID)
	mustQ(&f.genA1, `SELECT inventory_generation FROM explorations WHERE id = $1::uuid`, f.expA1)
	_, f.expA2, f.genA2 = seedExploration(ctx, t, f, "InvPlan-2", "b")
	return f
}

func sha256HexBytes(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func buildInventoryFixture(
	execID, projID, targetID, expID string,
	gen int64,
	pages []map[string]any,
	elements []map[string]any,
	isPartial bool,
	partialCode, partialDetail *string,
) (WorkerResultV1_2, []byte) {
	var buf bytes.Buffer
	write := func(obj any) {
		raw, _ := json.Marshal(obj)
		buf.Write(raw)
		buf.WriteByte('\n')
	}
	write(map[string]any{
		"record_type":          "manifest_header",
		"schema_version":       "1.2",
		"execution_id":         execID,
		"project_id":           projID,
		"target_id":            targetID,
		"exploration_id":       expID,
		"inventory_generation": gen,
		"pages_count":          len(pages),
		"elements_count":       len(elements),
	})
	for _, p := range pages {
		p["record_type"] = "discovered_page"
		write(p)
	}
	for _, el := range elements {
		el["record_type"] = "interactive_element"
		write(el)
	}
	jsonl := buf.Bytes()
	res := WorkerResultV1_2{
		SchemaVersion: "1.2",
		ExecutionID:   execID,
		Outcome:       "Passed",
		DurationMs:    120,
		Metrics:       map[string]any{"pages_visited": len(pages)},
		Items:         []json.RawMessage{},
		Artifacts: []WorkerArtifactSpec{{
			EvidenceType: evidence.TypeExplorationLog,
			RelativePath: "inventory/elements.v1_2.jsonl",
			MimeType:     "application/x-ndjson",
		}},
		DiscoveryMetadata: DiscoveryMetadata{
			ProjectID:           projID,
			TargetID:            targetID,
			ExplorationID:       expID,
			InventoryGeneration: gen,
			DiscoveryMode:       "comprehensive_dom_ax",
			AuthContext:         "public",
			BudgetStats: DiscoveryBudgetStats{
				PagesVisited:       len(pages),
				ElementsDiscovered: len(elements),
				LimitsHit:          []string{},
			},
		},
		InventoryArtifact: InventoryArtifactManifest{
			SchemaVersion: "1.2",
			EvidenceType:  evidence.TypeExplorationLog,
			RelativePath:  "inventory/elements.v1_2.jsonl",
			SHA256Digest:  sha256HexBytes(jsonl),
			SizeBytes:     int64(len(jsonl)),
			MimeType:      "application/x-ndjson",
			PagesCount:    len(pages),
			ElementsCount: len(elements),
		},
		IsPartial:           isPartial,
		PartialReasonCode:   partialCode,
		PartialReasonDetail: partialDetail,
		Warnings:            []string{},
	}
	return res, jsonl
}

func samplePage(url, stateHash, inspStatus string, isPartial bool, pCode, pDetail *string) map[string]any {
	return map[string]any{
		"canonical_url":            url,
		"raw_url_redacted":         url,
		"state_hash":               stateHash,
		"auth_context":             "public",
		"page_title":               "Sample",
		"http_status":              200,
		"inspection_status":        inspStatus,
		"scope_status":             "IN_SCOPE",
		"out_of_scope_reason_code": nil,
		"out_of_scope_reason":      nil,
		"discovery_status":         "ACTIVE",
		"is_partial":               isPartial,
		"partial_reason_code":      pCode,
		"partial_reason_detail":    pDetail,
	}
}

func sampleElement(uid, pageURL, stateHash, name string) map[string]any {
	return map[string]any{
		"element_uid":               uid,
		"page_canonical_url":        pageURL,
		"page_state_hash":           stateHash,
		"element_type":              "button",
		"accessible_name":           name,
		"locator_strategy":          fmt.Sprintf(`[data-testid="%s"]`, name),
		"locator_fallbacks":         []string{},
		"anchor_source":             "test_id",
		"identity_confidence":       "STABLE",
		"discovery_source":          "both",
		"parent_component":          "main",
		"frame_path":                "main",
		"shadow_host_chain":         "",
		"auth_context":              "public",
		"associated_journey":        "",
		"is_visible":                true,
		"is_enabled":                true,
		"interaction_risk":          "read_only",
		"scope_status":              "IN_SCOPE",
		"out_of_scope_reason_code":  nil,
		"out_of_scope_reason":       nil,
		"discovery_status":          "ACTIVE",
		"disposition_status":        "PENDING",
		"disposition_reason_code":   nil,
		"disposition_reason_detail": nil,
	}
}

func TestInventoryIngest_E2E_Idempotency_Stale_Partial_And_Historical(t *testing.T) {
	f := setupInvFixture(t)
	ctx := context.Background()
	stHash := strings.Repeat("1", 64)
	el1 := strings.Repeat("2", 64)
	el2 := strings.Repeat("3", 64)
	el3 := strings.Repeat("4", 64)
	pURL := "https://a.example.test/"

	// Gen 1: COMPLETED page with el1 and el2. Also verify secret scrubbing updates redacted digest != raw digest.
	res1, raw1 := buildInventoryFixture(
		f.jobA, f.projA, f.targetA, f.expA1, f.genA1,
		[]map[string]any{samplePage(pURL, stHash, "COMPLETED", false, nil, nil)},
		[]map[string]any{
			sampleElement(el1, pURL, stHash, "btn-one"),
			sampleElement(el2, pURL, stHash, "btn-two Authorization: Bearer synth_secret_e2e_token"),
		},
		false, nil, nil,
	)
	out1, err := f.ingestor.Ingest(ctx, InventoryIngestInput{
		ProjectID: f.projA, TargetID: f.targetA, ExplorationID: f.expA1,
		ExecutionJobID: f.jobA, ExecutionResultID: f.resA, AttemptNumber: 1,
		Result: res1, ArtifactReader: bytes.NewReader(raw1),
	})
	if err != nil {
		t.Fatalf("Ingest gen1 failed: %v", err)
	}
	if out1.Status != "ACCEPTED" || out1.PagesUpserted != 1 || out1.ElementsUpserted != 2 {
		t.Fatalf("unexpected gen1 out: %+v", out1)
	}
	if out1.ServerStoredRedactedDigest == out1.WorkerRawDigest {
		t.Fatalf("expected scrubbed redacted digest to differ from raw digest containing bearer token")
	}

	// Idempotent retry with identical exploration_id + raw digest.
	retryOut, err := f.ingestor.Ingest(ctx, InventoryIngestInput{
		ProjectID: f.projA, TargetID: f.targetA, ExplorationID: f.expA1,
		ExecutionJobID: f.jobA, ExecutionResultID: f.resA, AttemptNumber: 2,
		Result: res1, ArtifactReader: bytes.NewReader(raw1),
	})
	if err != nil || !retryOut.Idempotent || retryOut.Status != "IDEMPOTENT_RETRY" || retryOut.ReceiptID != out1.ReceiptID {
		t.Fatalf("expected IDEMPOTENT_RETRY returning %s, got (%+v, %v)", out1.ReceiptID, retryOut, err)
	}

	// Conflict: same generation, different digest.
	resConflict, rawConflict := buildInventoryFixture(
		f.jobA, f.projA, f.targetA, f.expA1, f.genA1,
		[]map[string]any{samplePage(pURL, stHash, "COMPLETED", false, nil, nil)},
		[]map[string]any{sampleElement(el1, pURL, stHash, "btn-different")},
		false, nil, nil,
	)
	if _, err := f.ingestor.Ingest(ctx, InventoryIngestInput{
		ProjectID: f.projA, TargetID: f.targetA, ExplorationID: f.expA1,
		ExecutionJobID: f.jobA, ExecutionResultID: f.resA, AttemptNumber: 2,
		Result: resConflict, ArtifactReader: bytes.NewReader(rawConflict),
	}); !errors.Is(err, ErrInventoryIdempotencyConflict) {
		t.Fatalf("expected ErrInventoryIdempotencyConflict, got %v", err)
	}

	// Link a test case to el1 and verify re-discovery preserves HAS_TEST_CASE + link!
	var tcID string
	if err := f.db.QueryRowContext(ctx, `
		INSERT INTO test_cases (project_id, target_id, test_plan_id, test_case_code, classification, title, source_type, steps, expected_result, created_by)
		VALUES ($1, $2, $3, 'TC-INV-1', 'Positive', 'Preserve Link', 'manual', '[]'::jsonb, 'ok', $4)
		RETURNING id::text`, f.projA, f.targetA, f.planA, f.userID).Scan(&tcID); err != nil {
		t.Fatalf("insert test_case: %v", err)
	}
	txLink, _ := f.db.BeginTx(ctx, nil)
	var el1DBID string
	_ = txLink.QueryRowContext(ctx, `SELECT id::text FROM interactive_elements WHERE element_uid = $1`, el1).Scan(&el1DBID)
	_, err = txLink.ExecContext(ctx, `UPDATE interactive_elements SET disposition_status = 'HAS_TEST_CASE' WHERE id = $1::uuid`, el1DBID)
	if err != nil {
		t.Fatalf("update disposition: %v", err)
	}
	_, err = txLink.ExecContext(ctx, `INSERT INTO test_case_element_links (project_id, test_case_id, interactive_element_id, created_by) VALUES ($1, $2, $3, $4)`, f.projA, tcID, el1DBID, f.userID)
	if err != nil {
		t.Fatalf("insert link: %v", err)
	}
	if err := txLink.Commit(); err != nil {
		t.Fatalf("commit link tx: %v", err)
	}

	// Gen 2: COMPLETED page with el1 and el3 (el2 disappeared -> STALE; el1 link preserved!).
	res2, raw2 := buildInventoryFixture(
		f.jobA, f.projA, f.targetA, f.expA2, f.genA2,
		[]map[string]any{samplePage(pURL, stHash, "COMPLETED", false, nil, nil)},
		[]map[string]any{
			sampleElement(el1, pURL, stHash, "btn-one"),
			sampleElement(el3, pURL, stHash, "btn-three"),
		},
		false, nil, nil,
	)
	out2, err := f.ingestor.Ingest(ctx, InventoryIngestInput{
		ProjectID: f.projA, TargetID: f.targetA, ExplorationID: f.expA2,
		ExecutionJobID: f.jobA, ExecutionResultID: f.resA, AttemptNumber: 1,
		Result: res2, ArtifactReader: bytes.NewReader(raw2),
	})
	if err != nil {
		t.Fatalf("Ingest gen2 failed: %v", err)
	}
	if out2.ElementsMarkedStale != 1 {
		t.Fatalf("expected 1 STALE element (el2), got %d", out2.ElementsMarkedStale)
	}
	var el1Disp, el2Disc string
	_ = f.db.QueryRowContext(ctx, `SELECT disposition_status FROM interactive_elements WHERE element_uid = $1`, el1).Scan(&el1Disp)
	_ = f.db.QueryRowContext(ctx, `SELECT discovery_status FROM interactive_elements WHERE element_uid = $1`, el2).Scan(&el2Disc)
	if el1Disp != "HAS_TEST_CASE" {
		t.Fatalf("expected el1 HAS_TEST_CASE preserved, got %s", el1Disp)
	}
	if el2Disc != "STALE" {
		t.Fatalf("expected el2 STALE, got %s", el2Disc)
	}

	// Partial page in Gen 3 MUST NOT mark unseen elements on that page as STALE.
	_, expA3, genA3 := seedExploration(ctx, t, f, "InvPlan-3", "c")
	pCode := "PAGE_ELEMENTS_LIMIT"
	pDet := "page cap hit"
	eCode := "PAGE_LIMIT_REACHED"
	eDet := "partial exploration due to page cap"
	res3, raw3 := buildInventoryFixture(
		f.jobA, f.projA, f.targetA, expA3, genA3,
		[]map[string]any{samplePage(pURL, stHash, "PARTIAL", true, &pCode, &pDet)},
		[]map[string]any{sampleElement(el1, pURL, stHash, "btn-one")},
		true, &eCode, &eDet,
	)
	out3, err := f.ingestor.Ingest(ctx, InventoryIngestInput{
		ProjectID: f.projA, TargetID: f.targetA, ExplorationID: expA3,
		ExecutionJobID: f.jobA, ExecutionResultID: f.resA, AttemptNumber: 1,
		Result: res3, ArtifactReader: bytes.NewReader(raw3),
	})
	if err != nil {
		t.Fatalf("Ingest partial gen3 failed: %v", err)
	}
	if out3.ElementsMarkedStale != 0 {
		t.Fatalf("partial page MUST NOT mark unseen elements STALE, got %d", out3.ElementsMarkedStale)
	}
	var el3Disc string
	_ = f.db.QueryRowContext(ctx, `SELECT discovery_status FROM interactive_elements WHERE element_uid = $1`, el3).Scan(&el3Disc)
	if el3Disc != "ACTIVE" {
		t.Fatalf("expected el3 to remain ACTIVE after partial gen3, got %s", el3Disc)
	}

	// Historical-only late arrival: gen 0 < last_accepted (create expOld then set last_accepted higher).
	_, expOld, genOld := seedExploration(ctx, t, f, "InvPlan-Old", "d")
	_, _ = f.db.ExecContext(ctx, `UPDATE project_targets SET last_accepted_inventory_generation = $2 WHERE id = $1::uuid`, f.targetA, genOld+5)
	resOld, rawOld := buildInventoryFixture(
		f.jobA, f.projA, f.targetA, expOld, genOld,
		[]map[string]any{samplePage(pURL, stHash, "COMPLETED", false, nil, nil)},
		[]map[string]any{sampleElement(strings.Repeat("9", 64), pURL, stHash, "old-btn")},
		false, nil, nil,
	)
	outOld, err := f.ingestor.Ingest(ctx, InventoryIngestInput{
		ProjectID: f.projA, TargetID: f.targetA, ExplorationID: expOld,
		ExecutionJobID: f.jobA, ExecutionResultID: f.resA, AttemptNumber: 1,
		Result: resOld, ArtifactReader: bytes.NewReader(rawOld),
	})
	if err != nil || !outOld.HistoricalOnly || outOld.Status != "HISTORICAL_ONLY" || outOld.ElementsUpserted != 0 {
		t.Fatalf("expected HISTORICAL_ONLY without mutating current inventory, got (%+v, %v)", outOld, err)
	}
}

func TestInventoryIngest_Failures_And_Reaper_Protection(t *testing.T) {
	f := setupInvFixture(t)
	ctx := context.Background()
	stHash := strings.Repeat("5", 64)
	elUID := strings.Repeat("6", 64)
	pURL := "https://a.example.test/fail"

	baseRes, baseRaw := buildInventoryFixture(
		f.jobA, f.projA, f.targetA, f.expA1, f.genA1,
		[]map[string]any{samplePage(pURL, stHash, "COMPLETED", false, nil, nil)},
		[]map[string]any{sampleElement(elUID, pURL, stHash, "fail-btn")},
		false, nil, nil,
	)

	// 1. Digest mismatch.
	badDigestRes := baseRes
	badDigestRes.InventoryArtifact.SHA256Digest = strings.Repeat("f", 64)
	if _, err := f.ingestor.Ingest(ctx, InventoryIngestInput{
		ProjectID: f.projA, TargetID: f.targetA, ExplorationID: f.expA1,
		ExecutionJobID: f.jobA, ExecutionResultID: f.resA, AttemptNumber: 1,
		Result: badDigestRes, ArtifactReader: bytes.NewReader(baseRaw),
	}); !errors.Is(err, ErrInventoryDigestMismatch) {
		t.Fatalf("expected digest mismatch, got %v", err)
	}

	// 2. Size mismatch.
	badSizeRes := baseRes
	badSizeRes.InventoryArtifact.SizeBytes = int64(len(baseRaw) + 10)
	if _, err := f.ingestor.Ingest(ctx, InventoryIngestInput{
		ProjectID: f.projA, TargetID: f.targetA, ExplorationID: f.expA1,
		ExecutionJobID: f.jobA, ExecutionResultID: f.resA, AttemptNumber: 1,
		Result: badSizeRes, ArtifactReader: bytes.NewReader(baseRaw),
	}); !errors.Is(err, ErrInventoryDigestMismatch) {
		t.Fatalf("expected size mismatch, got %v", err)
	}

	// 3. Cross-project / cross-target mismatch.
	if _, err := f.ingestor.Ingest(ctx, InventoryIngestInput{
		ProjectID: f.projB, TargetID: f.targetA, ExplorationID: f.expA1,
		ExecutionJobID: f.jobA, ExecutionResultID: f.resA, AttemptNumber: 1,
		Result: baseRes, ArtifactReader: bytes.NewReader(baseRaw),
	}); !errors.Is(err, ErrInventoryTenantMismatch) {
		t.Fatalf("expected tenant mismatch, got %v", err)
	}

	// 4. Invalid JSONL (corrupted record / forbidden disposition).
	badJSONL := []byte("{\"record_type\":\"manifest_header\",\"schema_version\":\"1.2\",\"execution_id\":\"" + f.jobA + "\",\"project_id\":\"" + f.projA + "\",\"target_id\":\"" + f.targetA + "\",\"exploration_id\":\"" + f.expA1 + "\",\"inventory_generation\":1,\"pages_count\":0,\"elements_count\":0}\n{not-json}\n")
	badJSONLRes := baseRes
	badJSONLRes.InventoryArtifact.SHA256Digest = sha256HexBytes(badJSONL)
	badJSONLRes.InventoryArtifact.SizeBytes = int64(len(badJSONL))
	badJSONLRes.InventoryArtifact.PagesCount = 0
	badJSONLRes.InventoryArtifact.ElementsCount = 0
	if _, err := f.ingestor.Ingest(ctx, InventoryIngestInput{
		ProjectID: f.projA, TargetID: f.targetA, ExplorationID: f.expA1,
		ExecutionJobID: f.jobA, ExecutionResultID: f.resA, AttemptNumber: 1,
		Result: badJSONLRes, ArtifactReader: bytes.NewReader(badJSONL),
	}); err == nil {
		t.Fatalf("expected invalid JSONL to fail")
	}

	// 5. Reservation expired before TX-B commit -> no receipt created!
	f.ingestor.afterPromoteHook = func(ctx context.Context, reservationID, _ string) error {
		_, _ = f.db.ExecContext(ctx, `UPDATE pending_blob_reservations SET status = 'EXPIRED', lease_expires_at = NOW() - interval '1 minute' WHERE id = $1::uuid`, reservationID)
		return nil
	}
	if _, err := f.ingestor.Ingest(ctx, InventoryIngestInput{
		ProjectID: f.projA, TargetID: f.targetA, ExplorationID: f.expA1,
		ExecutionJobID: f.jobA, ExecutionResultID: f.resA, AttemptNumber: 1,
		Result: baseRes, ArtifactReader: bytes.NewReader(baseRaw),
	}); !errors.Is(err, ErrInventoryReservationExpired) {
		t.Fatalf("expected ErrInventoryReservationExpired, got %v", err)
	}
	f.ingestor.afterPromoteHook = nil

	// 6. DB failure right before TX-B commit -> zero receipt committed!
	f.ingestor.beforeTXCommitHook = func(_ context.Context, _ *sql.Tx) error {
		return errors.New("injected DB failure before commit")
	}
	if _, err := f.ingestor.Ingest(ctx, InventoryIngestInput{
		ProjectID: f.projA, TargetID: f.targetA, ExplorationID: f.expA1,
		ExecutionJobID: f.jobA, ExecutionResultID: f.resA, AttemptNumber: 1,
		Result: baseRes, ArtifactReader: bytes.NewReader(baseRaw),
	}); err == nil {
		t.Fatalf("expected injected DB failure error")
	}
	f.ingestor.beforeTXCommitHook = nil

	var rcptCount int
	_ = f.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM exploration_inventory_receipts`).Scan(&rcptCount)
	if rcptCount != 0 {
		t.Fatalf("expected 0 receipts after failed ingestions, got %d", rcptCount)
	}

	// 7. Succeed cleanly with attempt 2 (expired attempt 1 is never revived), then run reaper -> valid referenced blob MUST survive!
	outOK, err := f.ingestor.Ingest(ctx, InventoryIngestInput{
		ProjectID: f.projA, TargetID: f.targetA, ExplorationID: f.expA1,
		ExecutionJobID: f.jobA, ExecutionResultID: f.resA, AttemptNumber: 2,
		Result: baseRes, ArtifactReader: bytes.NewReader(baseRaw),
	})
	if err != nil {
		t.Fatalf("clean Ingest failed: %v", err)
	}
	// Insert an expired unreferenced reservation + verify reaper marks it EXPIRED without touching committed blob.
	fakeSHA := strings.Repeat("d", 64)
	fakePath := fmt.Sprintf("blobs/%s/%s/%s", f.projA, fakeSHA[:2], fakeSHA)
	if _, err := f.db.ExecContext(ctx, `
		INSERT INTO pending_blob_reservations (project_id, execution_job_id, attempt_number, storage_path, sha256_digest, idempotency_key, status, lease_expires_at)
		VALUES ($1, $2, 1, $3, $4, $5, 'RESERVED', NOW() - interval '5 minutes')`,
		f.projA, f.jobA, fakePath, fakeSHA, strings.Repeat("c", 64)); err != nil {
		t.Fatalf("insert expired reservation: %v", err)
	}
	expiredN, _, err := f.ingestor.ReapExpiredBlobReservations(ctx, 0)
	if err != nil || expiredN < 1 {
		t.Fatalf("expected reaper to expire >= 1 reservation, got (%d, %v)", expiredN, err)
	}
	rc, _, err := f.store.OpenVerified(ctx, outOK.StoragePath, outOK.ServerStoredRedactedDigest)
	if err != nil {
		t.Fatalf("valid receipt blob must NOT be deleted by reaper: %v", err)
	}
	_ = rc.Close()

	// Ensure promotion failure propagates cleanly with zero receipt.
	failStore := &failingPromoteStore{LocalFSStore: f.store}
	failIng, _ := NewInventoryIngestor(f.db, failStore, f.auditSvc)
	res2, raw2 := buildInventoryFixture(
		f.jobA, f.projA, f.targetA, f.expA2, f.genA2,
		[]map[string]any{samplePage(pURL, stHash, "COMPLETED", false, nil, nil)},
		[]map[string]any{sampleElement(elUID, pURL, stHash, "fail-promote-btn")},
		false, nil, nil,
	)
	if _, err := failIng.Ingest(ctx, InventoryIngestInput{
		ProjectID: f.projA, TargetID: f.targetA, ExplorationID: f.expA2,
		ExecutionJobID: f.jobA, ExecutionResultID: f.resA, AttemptNumber: 1,
		Result: res2, ArtifactReader: bytes.NewReader(raw2),
	}); err == nil {
		t.Fatalf("expected promotion failure to abort ingestion")
	}
	_ = f.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM exploration_inventory_receipts WHERE exploration_id = $1::uuid`, f.expA2).Scan(&rcptCount)
	if rcptCount != 0 {
		t.Fatalf("expected 0 receipts for failed promotion")
	}
}

type failingPromoteStore struct {
	*evidence.LocalFSStore
}

func (f *failingPromoteStore) Promote(_ context.Context, _, _, _, _ string) (evidence.StoredBlob, error) {
	return evidence.StoredBlob{}, errors.New("injected promote failure")
}

func TestInventoryIngest_ConcurrentSameGeneration(t *testing.T) {
	f := setupInvFixture(t)
	ctx := context.Background()
	stHash := strings.Repeat("7", 64)
	elUID := strings.Repeat("8", 64)
	pURL := "https://a.example.test/conc"
	res, raw := buildInventoryFixture(
		f.jobA, f.projA, f.targetA, f.expA1, f.genA1,
		[]map[string]any{samplePage(pURL, stHash, "COMPLETED", false, nil, nil)},
		[]map[string]any{sampleElement(elUID, pURL, stHash, "conc-btn")},
		false, nil, nil,
	)

	var wg sync.WaitGroup
	var accepted, retries, stageBusy, unexpectedErrs atomic.Int32
	for i := 0; i < 4; i++ {
		wg.Add(1)
		attempt := (i % 2) + 1
		go func(att int) {
			defer wg.Done()
			out, err := f.ingestor.Ingest(ctx, InventoryIngestInput{
				ProjectID: f.projA, TargetID: f.targetA, ExplorationID: f.expA1,
				ExecutionJobID: f.jobA, ExecutionResultID: f.resA, AttemptNumber: att,
				Result: res, ArtifactReader: bytes.NewReader(raw),
				LeaseDuration: 30 * time.Second,
			})
			if err != nil {
				if errors.Is(err, evidence.ErrUploadConcurrencyLimit) {
					stageBusy.Add(1)
					return
				}
				t.Logf("unexpected goroutine attempt=%d err=%v", att, err)
				unexpectedErrs.Add(1)
				return
			}
			if out.Idempotent {
				retries.Add(1)
			} else {
				accepted.Add(1)
			}
		}(attempt)
	}
	wg.Wait()

	var rcptCount int
	_ = f.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM exploration_inventory_receipts WHERE project_id = $1::uuid AND target_id = $2::uuid AND inventory_generation = $3`, f.projA, f.targetA, f.genA1).Scan(&rcptCount)
	if rcptCount != 1 {
		t.Fatalf("expected exactly 1 final receipt under concurrency, got %d (accepted=%d retries=%d stageBusy=%d unexpected=%d)", rcptCount, accepted.Load(), retries.Load(), stageBusy.Load(), unexpectedErrs.Load())
	}
	if accepted.Load() != 1 || unexpectedErrs.Load() != 0 {
		t.Fatalf("expected 1 ACCEPTED, 0 unexpected errors (others IDEMPOTENT_RETRY or ErrUploadConcurrencyLimit); got accepted=%d retries=%d stageBusy=%d unexpected=%d", accepted.Load(), retries.Load(), stageBusy.Load(), unexpectedErrs.Load())
	}

	// Second concurrency scenario: 4 distinct relative_paths bypass stage-slot contention and hit TX-B FOR UPDATE simultaneously.
	res2Base, raw2Base := buildInventoryFixture(
		f.jobA, f.projA, f.targetA, f.expA2, f.genA2,
		[]map[string]any{samplePage(pURL, stHash, "COMPLETED", false, nil, nil)},
		[]map[string]any{sampleElement(elUID, pURL, stHash, "conc-txb-btn")},
		false, nil, nil,
	)
	var wg2 sync.WaitGroup
	var acc2, ret2, err2 atomic.Int32
	for i := 0; i < 4; i++ {
		wg2.Add(1)
		go func(idx int) {
			defer wg2.Done()
			rCopy := res2Base
			rCopy.InventoryArtifact.RelativePath = fmt.Sprintf("inventory/conc-%d.v1_2.jsonl", idx)
			rCopy.Artifacts = []WorkerArtifactSpec{{
				EvidenceType: evidence.TypeExplorationLog,
				RelativePath: rCopy.InventoryArtifact.RelativePath,
				MimeType:     "application/x-ndjson",
			}}
			out, err := f.ingestor.Ingest(ctx, InventoryIngestInput{
				ProjectID: f.projA, TargetID: f.targetA, ExplorationID: f.expA2,
				ExecutionJobID: f.jobA, ExecutionResultID: f.resA, AttemptNumber: (idx % 2) + 1,
				Result: rCopy, ArtifactReader: bytes.NewReader(raw2Base),
				LeaseDuration: 30 * time.Second,
			})
			if err != nil {
				t.Logf("txb goroutine idx=%d err=%v", idx, err)
				err2.Add(1)
				return
			}
			if out.Idempotent {
				ret2.Add(1)
			} else {
				acc2.Add(1)
			}
		}(i)
	}
	wg2.Wait()
	var rcptCount2 int
	_ = f.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM exploration_inventory_receipts WHERE project_id = $1::uuid AND target_id = $2::uuid AND inventory_generation = $3`, f.projA, f.targetA, f.genA2).Scan(&rcptCount2)
	if rcptCount2 != 1 || acc2.Load() != 1 || ret2.Load() != 3 || err2.Load() != 0 {
		t.Fatalf("expected TX-B 4-way concurrency: rcpt=1 acc=1 ret=3 err=0; got rcpt=%d acc=%d ret=%d err=%d", rcptCount2, acc2.Load(), ret2.Load(), err2.Load())
	}

	// Regression: ParseWorkerResultBundle (1.0/1.1) must explicitly reject 1.2 without silent fallback.
	v12JSON, _ := json.Marshal(res)
	if _, err := ParseWorkerResultBundle(bytes.NewReader(v12JSON), DefaultMaxResultPayloadBytes, DefaultMaxArtifactsPerResult); err == nil {
		t.Fatalf("ParseWorkerResultBundle(1.0/1.1) must reject schema_version=1.2")
	}
	// ParseWorkerResultV1_2 must reject 1.0/1.1.
	v10JSON := []byte(`{"schema_version":"1.0","execution_id":"` + f.jobA + `","outcome":"Passed","duration_ms":10,"metrics":{},"items":[],"artifacts":[]}`)
	if _, err := ParseWorkerResultV1_2(bytes.NewReader(v10JSON), DefaultMaxResultPayloadBytes); err == nil {
		t.Fatalf("ParseWorkerResultV1_2 must reject schema_version=1.0")
	}
}

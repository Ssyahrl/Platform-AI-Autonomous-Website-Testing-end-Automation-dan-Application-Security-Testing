package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/exploration"
)

func TestInventoryReadAPITenantIsolationPaginationAndSecretSafety(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	ownerA, cookieA := seedAndLoginQAUser(t, h, "inv-api-a@sentriq.local", "Inv Owner A", true, "")
	_, cookieB := seedAndLoginQAUser(t, h, "inv-api-b@sentriq.local", "Inv Owner B", false, ownerA.ID)

	projA := createTestProject(t, h, cookieA, "Inv API Project A")
	_ = createTestProject(t, h, cookieB, "Inv API Project B")
	provA := seedExplorationProvenanceForProject(t, h, ownerA.ID, projA.ID, "https://inv-a.example.test", "a")

	// Seed inventory metadata, pages, elements, test_case link, evidence, and receipt.
	pCode := "PAGE_ELEMENTS_LIMIT"
	pDet := "page cap reached"
	if _, err := h.db.ExecContext(ctx, `
		UPDATE explorations
		   SET is_partial = TRUE,
		       partial_reason_code = 'PAGE_LIMIT_REACHED',
		       partial_reason_detail = 'partial run',
		       budget_stats = '{"pages_visited":2,"elements_discovered":3,"warnings":["duplicate_anchor_detected"]}'::jsonb
		 WHERE id = $1::uuid`, provA.ExplorationID); err != nil {
		t.Fatalf("update exploration metadata: %v", err)
	}

	var gen int64
	var jobID string
	_ = h.db.QueryRowContext(ctx, `SELECT inventory_generation, execution_job_id::text FROM explorations WHERE id = $1::uuid`, provA.ExplorationID).Scan(&gen, &jobID)

	var resID, evID string
	rawDig := strings.Repeat("1", 64)
	redDig := strings.Repeat("2", 64)
	secretStoragePath := "blobs/" + projA.ID + "/" + redDig[:2] + "/" + redDig
	if err := h.db.QueryRowContext(ctx, `INSERT INTO execution_results (project_id, execution_job_id, outcome) VALUES ($1::uuid, $2::uuid, 'Passed') RETURNING id::text`, projA.ID, jobID).Scan(&resID); err != nil {
		t.Fatalf("seed execution_result: %v", err)
	}
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO evidence (project_id, execution_result_id, evidence_type, file_name, storage_path, mime_type, size_bytes, sha256_digest)
		VALUES ($1::uuid, $2::uuid, 'exploration_log', 'elements.v1_2.jsonl', $3, 'application/x-ndjson', 1024, $4)
		RETURNING id::text`, projA.ID, resID, secretStoragePath, redDig).Scan(&evID); err != nil {
		t.Fatalf("seed evidence: %v", err)
	}
	if _, err := h.db.ExecContext(ctx, `
		INSERT INTO exploration_inventory_receipts (project_id, target_id, exploration_id, inventory_generation, worker_raw_digest, server_stored_redacted_digest, evidence_id)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, $7::uuid)`,
		projA.ID, provA.TargetID, provA.ExplorationID, gen, rawDig, redDig, evID); err != nil {
		t.Fatalf("seed receipt: %v", err)
	}

	var page1ID, page2ID string
	st1 := strings.Repeat("3", 64)
	st2 := strings.Repeat("4", 64)
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO discovered_pages (project_id, target_id, canonical_url, state_hash, auth_context, page_title, inspection_status, scope_status, is_partial, partial_reason_code, partial_reason_detail)
		VALUES ($1::uuid, $2::uuid, 'https://inv-a.example.test/', $3, 'public', 'Home', 'PARTIAL', 'IN_SCOPE', TRUE, $4, $5)
		RETURNING id::text`, projA.ID, provA.TargetID, st1, pCode, pDet).Scan(&page1ID); err != nil {
		t.Fatalf("seed page1: %v", err)
	}
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO discovered_pages (project_id, target_id, canonical_url, state_hash, auth_context, page_title, inspection_status, scope_status, out_of_scope_reason_code, out_of_scope_reason)
		VALUES ($1::uuid, $2::uuid, 'https://external.example/docs', $3, 'public', 'Docs', 'SKIPPED_OUT_OF_SCOPE', 'OUT_OF_SCOPE', 'HOST_NOT_ALLOWED', 'external host')
		RETURNING id::text`, projA.ID, provA.TargetID, st2).Scan(&page2ID); err != nil {
		t.Fatalf("seed page2: %v", err)
	}

	var el1ID, el2ID string
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO interactive_elements (project_id, target_id, page_id, element_uid, element_type, accessible_name, locator_strategy, anchor_source, identity_confidence, scope_status, discovery_status, disposition_status, evidence_id)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 'button', 'Submit Form', '[data-testid="submit"]', 'test_id', 'STABLE', 'IN_SCOPE', 'ACTIVE', 'PENDING', $5::uuid)
		RETURNING id::text`, projA.ID, provA.TargetID, page1ID, strings.Repeat("5", 64), evID).Scan(&el1ID); err != nil {
		t.Fatalf("seed el1: %v", err)
	}
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO interactive_elements (project_id, target_id, page_id, element_uid, element_type, accessible_name, locator_strategy, anchor_source, identity_confidence, scope_status, out_of_scope_reason_code, out_of_scope_reason, discovery_status, disposition_status)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 'link', 'External Docs', 'a[href="https://external.example/docs"]', 'canonical_href', 'STABLE', 'OUT_OF_SCOPE', 'HOST_NOT_ALLOWED', 'external host', 'ACTIVE', 'PENDING')
		RETURNING id::text`, projA.ID, provA.TargetID, page2ID, strings.Repeat("6", 64)).Scan(&el2ID); err != nil {
		t.Fatalf("seed el2: %v", err)
	}

	var planID, tcID string
	_ = h.db.QueryRowContext(ctx, `SELECT test_plan_id::text FROM execution_jobs WHERE id = $1::uuid`, jobID).Scan(&planID)
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO test_cases (project_id, target_id, test_plan_id, test_case_code, classification, title, source_type, steps, expected_result, created_by)
		VALUES ($1::uuid, $2::uuid, $3::uuid, 'TC-B4-1', 'Positive', 'Submit works', 'manual', '[]'::jsonb, 'ok', $4::uuid)
		RETURNING id::text`, projA.ID, provA.TargetID, planID, ownerA.ID).Scan(&tcID); err != nil {
		t.Fatalf("seed test_case: %v", err)
	}
	txLk, _ := h.db.BeginTx(ctx, nil)
	_, err := txLk.ExecContext(ctx, `UPDATE interactive_elements SET disposition_status = 'HAS_TEST_CASE' WHERE id = $1::uuid`, el1ID)
	if err != nil {
		t.Fatalf("set HAS_TEST_CASE: %v", err)
	}
	_, err = txLk.ExecContext(ctx, `INSERT INTO test_case_element_links (project_id, test_case_id, interactive_element_id, created_by) VALUES ($1::uuid, $2::uuid, $3::uuid, $4::uuid)`, projA.ID, tcID, el1ID, ownerA.ID)
	if err != nil {
		t.Fatalf("seed link: %v", err)
	}
	if err := txLk.Commit(); err != nil {
		t.Fatalf("commit link: %v", err)
	}

	base := "/api/v1/explorations/" + provA.ExplorationID
	endpoints := []string{
		base + "/inventory",
		base + "/inventory/pages",
		base + "/inventory/elements",
		base + "/inventory/links",
		base + "/inventory/receipt",
	}

	// 1. Unauthenticated -> 401 on all 5 endpoints.
	for _, ep := range endpoints {
		if rec := doAuthRequest(t, h, http.MethodGet, ep, "", nil, origin); rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET %s unauth = %d, want 401", ep, rec.Code)
		}
	}

	// 2. Cross-tenant Owner B -> 403 on all 5 endpoints.
	for _, ep := range endpoints {
		if rec := doAuthRequest(t, h, http.MethodGet, ep, "", cookieB, origin); rec.Code != http.StatusForbidden {
			t.Fatalf("GET %s cross-tenant = %d, want 403", ep, rec.Code)
		}
	}

	// 3. Invalid UUID (400), nonexistent UUID (404), invalid limit (400), invalid enum (400).
	if rec := doAuthRequest(t, h, http.MethodGet, "/api/v1/explorations/not-a-uuid/inventory", "", cookieA, origin); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid uuid = %d, want 400", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodGet, "/api/v1/explorations/99999999-9999-4999-8999-999999999999/inventory", "", cookieA, origin); rec.Code != http.StatusNotFound {
		t.Fatalf("missing uuid = %d, want 404", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodGet, base+"/inventory/elements?limit=101", "", cookieA, origin); rec.Code != http.StatusBadRequest {
		t.Fatalf("limit=101 = %d, want 400", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodGet, base+"/inventory/pages?scope_status=BOGUS", "", cookieA, origin); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad enum = %d, want 400", rec.Code)
	}

	// 4. Owner A reads all endpoints cleanly with zero internal storage_path leakage.
	for _, ep := range endpoints {
		rec := doAuthRequest(t, h, http.MethodGet, ep, "", cookieA, origin)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s ownerA = %d (%s), want 200", ep, rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		if strings.Contains(body, "storage_path") || strings.Contains(body, "blobs/") {
			t.Fatalf("GET %s leaked internal storage path: %s", ep, body)
		}
	}

	// 5. Verify overview warnings, partial status, and counts.
	ovRec := doAuthRequest(t, h, http.MethodGet, base+"/inventory", "", cookieA, origin)
	var ov exploration.InventoryOverview
	if err := json.Unmarshal(ovRec.Body.Bytes(), &ov); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if !ov.IsPartial || ov.PagesCount != 2 || ov.ElementsCount != 2 || ov.OutOfScopeElementsCount != 1 || len(ov.Warnings) != 1 || ov.Receipt == nil {
		t.Fatalf("unexpected overview: %+v", ov)
	}

	// 6. Verify pagination & filters.
	pRec := doAuthRequest(t, h, http.MethodGet, base+"/inventory/pages?page=1&limit=1", "", cookieA, origin)
	var pRes exploration.DiscoveredPageListResult
	_ = json.Unmarshal(pRec.Body.Bytes(), &pRes)
	if len(pRes.Items) != 1 || pRes.Pagination.TotalItems != 2 || pRes.Pagination.TotalPages != 2 {
		t.Fatalf("unexpected pages pagination: %+v", pRes.Pagination)
	}

	eRec := doAuthRequest(t, h, http.MethodGet, base+"/inventory/elements?disposition_status=HAS_TEST_CASE", "", cookieA, origin)
	var eRes exploration.InteractiveElementListResult
	_ = json.Unmarshal(eRec.Body.Bytes(), &eRes)
	if len(eRes.Items) != 1 || eRes.Items[0].ID != el1ID {
		t.Fatalf("unexpected filtered elements: %+v", eRes.Items)
	}

	lRec := doAuthRequest(t, h, http.MethodGet, base+"/inventory/links", "", cookieA, origin)
	var lRes exploration.ElementLinkListResult
	_ = json.Unmarshal(lRec.Body.Bytes(), &lRes)
	if len(lRes.Items) != 1 || lRes.Items[0].TestCaseCode != "TC-B4-1" || lRes.Items[0].DispositionStatus != "HAS_TEST_CASE" {
		t.Fatalf("unexpected element links: %+v", lRes.Items)
	}

	rRec := doAuthRequest(t, h, http.MethodGet, base+"/inventory/receipt", "", cookieA, origin)
	var rcpt exploration.InventoryReceiptInfo
	_ = json.Unmarshal(rRec.Body.Bytes(), &rcpt)
	if rcpt.WorkerRawDigest != rawDig || rcpt.ServerStoredRedactedDigest != redDig || rcpt.FileName != "elements.v1_2.jsonl" {
		t.Fatalf("unexpected receipt: %+v", rcpt)
	}

	_ = el2ID
}

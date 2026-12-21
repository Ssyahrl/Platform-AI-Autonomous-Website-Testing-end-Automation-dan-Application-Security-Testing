package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"database/sql"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/user"
)

type failingAuditRecorder struct {
	err error
}

func (f failingAuditRecorder) RecordTx(_ context.Context, _ *sql.Tx, _ auditlog.EntryInput) (auditlog.Entry, error) {
	return auditlog.Entry{}, f.err
}

func seedAndLoginQAUser(t *testing.T, h *authTestHarness, email, fullName string, first bool, inviterID string) (user.User, *http.Cookie) {
	t.Helper()
	ctx := context.Background()
	cred := randomAuthCredential(t, "qa")

	var u user.User
	var err error
	if first {
		u, err = h.provSvc.SeedFirstUser(ctx, user.ProvisionInput{
			Email:    email,
			FullName: fullName,
			Password: cred,
		})
		if err != nil {
			t.Fatalf("SeedFirstUser(%s): %v", email, err)
		}
	} else {
		u, err = h.provSvc.ProvisionUser(ctx, user.ProvisionInput{
			Email:     email,
			FullName:  fullName,
			Password:  cred,
			InvitedBy: &inviterID,
		})
		if err != nil {
			t.Fatalf("ProvisionUser(%s): %v", email, err)
		}
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(fmt.Sprintf(`{"email":%q,"password":%q}`, email, cred)))
	req.Header.Set("Origin", "http://127.0.0.1:5173")
	rec := httptest.NewRecorder()
	h.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login(%s) failed: status=%d body=%s", email, rec.Code, rec.Body.String())
	}

	accessCookie := findCookie(rec.Result().Cookies(), httpx.AccessTokenCookieName)
	if accessCookie == nil {
		t.Fatalf("missing access cookie for %s", email)
	}
	return u, accessCookie
}

func doAuthRequest(t *testing.T, h *authTestHarness, method, path, body string, cookie *http.Cookie, origin string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *strings.Reader
	if body != "" {
		reader = strings.NewReader(body)
	} else {
		reader = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, reader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	h.router.ServeHTTP(rec, req)
	return rec
}

func decodeAPIError(t *testing.T, rec *httptest.ResponseRecorder) httpx.ErrorResponse {
	t.Helper()
	var errResp httpx.ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("decode error response (status=%d, body=%q): %v", rec.Code, rec.Body.String(), err)
	}
	return errResp
}

func TestProjectCRUDLifecycleAndPersistence(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()

	owner, ownerCookie := seedAndLoginQAUser(t, h, "owner@sentriq.local", "Owner QA", true, "")
	origin := "http://127.0.0.1:5173"

	// 1. Create project.
	createRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects",
		`{"name":"  OWASP Juice Shop  ","description":"Primary e-commerce lab target"}`,
		ownerCookie, origin)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("POST /projects status = %d, want 201; body=%s", createRec.Code, createRec.Body.String())
	}

	var created handlers.ProjectDTO
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created project: %v", err)
	}
	if !project.IsValidUUID(created.ID) {
		t.Fatalf("expected valid UUID project id, got %q", created.ID)
	}
	if created.CreatedBy != owner.ID {
		t.Fatalf("created_by = %q, want %q", created.CreatedBy, owner.ID)
	}
	if created.Name != "OWASP Juice Shop" {
		t.Fatalf("name = %q, want trimmed 'OWASP Juice Shop'", created.Name)
	}
	if created.Status != project.StatusActive || created.ArchivedAt != nil {
		t.Fatalf("expected active project with nil archived_at, got status=%q archived_at=%v", created.Status, created.ArchivedAt)
	}

	// Verify DB persistence.
	var dbName, dbStatus string
	if err := h.db.QueryRowContext(ctx, `SELECT name, status FROM projects WHERE id = $1::uuid`, created.ID).Scan(&dbName, &dbStatus); err != nil {
		t.Fatalf("query created project in db: %v", err)
	}
	if dbName != "OWASP Juice Shop" || dbStatus != project.StatusActive {
		t.Fatalf("unexpected DB row: name=%q status=%q", dbName, dbStatus)
	}

	// 2. Create second project with omitted description (defaults to "").
	createRec2 := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects", `{"name":"DVWA Lab"}`, ownerCookie, origin)
	if createRec2.Code != http.StatusCreated {
		t.Fatalf("POST second project status = %d, want 201; body=%s", createRec2.Code, createRec2.Body.String())
	}
	var created2 handlers.ProjectDTO
	if err := json.Unmarshal(createRec2.Body.Bytes(), &created2); err != nil {
		t.Fatalf("decode created2: %v", err)
	}
	if created2.Description != "" {
		t.Fatalf("expected default empty description, got %q", created2.Description)
	}

	// 3. Insert a target row directly to verify GetDetail targets_count live query.
	if _, err := h.db.ExecContext(ctx, `
		INSERT INTO project_targets (project_id, target_type, name, web_url, is_private_lab, private_lab_endpoints)
		VALUES ($1::uuid, 'web_url', 'Lab Target 1', 'http://172.29.0.10:3000', true, '["172.29.0.10:3000"]'::jsonb)`, created.ID); err != nil {
		t.Fatalf("insert test project_target: %v", err)
	}

	detailRec := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects/"+created.ID, "", ownerCookie, "")
	if detailRec.Code != http.StatusOK {
		t.Fatalf("GET /projects/{id} status = %d, want 200; body=%s", detailRec.Code, detailRec.Body.String())
	}
	var detail handlers.ProjectDetailDTO
	if err := json.Unmarshal(detailRec.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if detail.TargetsCount != 1 || detail.TestPlansCount != 0 || detail.OpenDefectsCount != 0 || detail.OpenVulnerabilitiesCount != 0 {
		t.Fatalf("unexpected detail counts: %+v", detail)
	}

	// 4. PATCH partial name only, then partial description only, then no-op.
	patchNameRec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/projects/"+created.ID,
		`{"name":"Juice Shop Renamed"}`, ownerCookie, origin)
	if patchNameRec.Code != http.StatusOK {
		t.Fatalf("PATCH name status = %d, want 200; body=%s", patchNameRec.Code, patchNameRec.Body.String())
	}
	var patched handlers.ProjectDTO
	if err := json.Unmarshal(patchNameRec.Body.Bytes(), &patched); err != nil {
		t.Fatalf("decode patched: %v", err)
	}
	if patched.Name != "Juice Shop Renamed" || patched.Description != "Primary e-commerce lab target" {
		t.Fatalf("partial name patch lost/corrupted description: %+v", patched)
	}

	patchDescRec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/projects/"+created.ID,
		`{"description":"Updated scope notes"}`, ownerCookie, origin)
	if patchDescRec.Code != http.StatusOK {
		t.Fatalf("PATCH desc status = %d, want 200; body=%s", patchDescRec.Code, patchDescRec.Body.String())
	}
	if err := json.Unmarshal(patchDescRec.Body.Bytes(), &patched); err != nil {
		t.Fatalf("decode patched desc: %v", err)
	}
	if patched.Name != "Juice Shop Renamed" || patched.Description != "Updated scope notes" {
		t.Fatalf("partial desc patch unexpected: %+v", patched)
	}

	// 5. List pagination & status filtering before archiving.
	listAllRec := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects?page=1&limit=1", "", ownerCookie, "")
	if listAllRec.Code != http.StatusOK {
		t.Fatalf("GET /projects?page=1&limit=1 status = %d; body=%s", listAllRec.Code, listAllRec.Body.String())
	}
	var page1 handlers.PaginatedProjectsDTO
	if err := json.Unmarshal(listAllRec.Body.Bytes(), &page1); err != nil {
		t.Fatalf("decode list page1: %v", err)
	}
	if len(page1.Items) != 1 || page1.Pagination.TotalItems != 2 || page1.Pagination.TotalPages != 2 {
		t.Fatalf("unexpected page1 result: items=%d pagination=%+v", len(page1.Items), page1.Pagination)
	}

	// 6. Archive created2, verify persistence, idempotency, and archived filter.
	archRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+created2.ID+"/archive", "", ownerCookie, origin)
	if archRec.Code != http.StatusOK {
		t.Fatalf("POST /archive status = %d, want 200; body=%s", archRec.Code, archRec.Body.String())
	}
	var archived handlers.ProjectDTO
	if err := json.Unmarshal(archRec.Body.Bytes(), &archived); err != nil {
		t.Fatalf("decode archived: %v", err)
	}
	if archived.Status != project.StatusArchived || archived.ArchivedAt == nil {
		t.Fatalf("expected archived status & non-nil archived_at, got %+v", archived)
	}

	// Idempotent archive preserves original archived_at.
	time.Sleep(15 * time.Millisecond)
	archAgainRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+created2.ID+"/archive", "", ownerCookie, origin)
	if archAgainRec.Code != http.StatusOK {
		t.Fatalf("second POST /archive status = %d, want 200", archAgainRec.Code)
	}
	var archivedAgain handlers.ProjectDTO
	if err := json.Unmarshal(archAgainRec.Body.Bytes(), &archivedAgain); err != nil {
		t.Fatalf("decode archivedAgain: %v", err)
	}
	if archivedAgain.ArchivedAt == nil || *archivedAgain.ArchivedAt != *archived.ArchivedAt {
		t.Fatalf("idempotent archive altered archived_at: first=%v second=%v", archived.ArchivedAt, archivedAgain.ArchivedAt)
	}

	// PATCH on archived project must be rejected with 409 CONFLICT.
	patchArchivedRec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/projects/"+created2.ID, `{"name":"Should Fail"}`, ownerCookie, origin)
	if patchArchivedRec.Code != http.StatusConflict {
		t.Fatalf("PATCH archived project status = %d, want 409", patchArchivedRec.Code)
	}

	// Filter status=archived & status=active.
	listArchRec := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects?status=archived", "", ownerCookie, "")
	if listArchRec.Code != http.StatusOK {
		t.Fatalf("GET /projects?status=archived status = %d", listArchRec.Code)
	}
	var archList handlers.PaginatedProjectsDTO
	if err := json.Unmarshal(listArchRec.Body.Bytes(), &archList); err != nil {
		t.Fatalf("decode archList: %v", err)
	}
	if len(archList.Items) != 1 || archList.Items[0].ID != created2.ID {
		t.Fatalf("unexpected archived filter results: %+v", archList.Items)
	}

	listActiveRec := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects?status=active", "", ownerCookie, "")
	var activeList handlers.PaginatedProjectsDTO
	if err := json.Unmarshal(listActiveRec.Body.Bytes(), &activeList); err != nil {
		t.Fatalf("decode activeList: %v", err)
	}
	if len(activeList.Items) != 1 || activeList.Items[0].ID != created.ID {
		t.Fatalf("unexpected active filter results: %+v", activeList.Items)
	}

	// Verify audit trail consistency & hash chain.
	projFilter := created.ID
	auditRes, err := h.auditSvc.List(ctx, auditlog.Filter{
		ProjectID: &projFilter,
		Page:      1,
		Limit:     20,
	})
	if err != nil {
		t.Fatalf("auditSvc.List: %v", err)
	}
	// created (1) + 2 updates = 3 events linked to project created.ID
	if len(auditRes.Items) != 3 {
		t.Fatalf("expected 3 audit entries for project %s, got %d", created.ID, len(auditRes.Items))
	}
	if _, err := h.auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("VerifyChain failed: %v", err)
	}
}

func TestProjectOwnershipIDORCSRFAndUnauthenticated(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	userA, cookieA := seedAndLoginQAUser(t, h, "alice@sentriq.local", "Alice QA", true, "")
	userB, cookieB := seedAndLoginQAUser(t, h, "bob@sentriq.local", "Bob QA", false, userA.ID)

	// Unauthenticated access rejected with 401.
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/v1/projects", ""},
		{http.MethodPost, "/api/v1/projects", `{"name":"Anon Project"}`},
		{http.MethodGet, "/api/v1/projects/11111111-1111-1111-1111-111111111111", ""},
		{http.MethodPatch, "/api/v1/projects/11111111-1111-1111-1111-111111111111", `{"name":"Anon"}`},
		{http.MethodPost, "/api/v1/projects/11111111-1111-1111-1111-111111111111/archive", ""},
	} {
		rec := doAuthRequest(t, h, tc.method, tc.path, tc.body, nil, origin)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without cookie = %d, want 401", tc.method, tc.path, rec.Code)
		}
	}

	// User A creates a project.
	recA := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects", `{"name":"Shared Name Target"}`, cookieA, origin)
	if recA.Code != http.StatusCreated {
		t.Fatalf("Alice create status = %d, want 201", recA.Code)
	}
	var projA handlers.ProjectDTO
	if err := json.Unmarshal(recA.Body.Bytes(), &projA); err != nil {
		t.Fatalf("decode projA: %v", err)
	}

	// User B CAN create a project with the SAME name (unique per created_by).
	recB := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects", `{"name":"Shared Name Target"}`, cookieB, origin)
	if recB.Code != http.StatusCreated {
		t.Fatalf("Bob create with same name status = %d, want 201; body=%s", recB.Code, recB.Body.String())
	}
	var projB handlers.ProjectDTO
	if err := json.Unmarshal(recB.Body.Bytes(), &projB); err != nil {
		t.Fatalf("decode projB: %v", err)
	}
	if projB.CreatedBy != userB.ID || projB.ID == projA.ID {
		t.Fatalf("unexpected projB ownership or ID collision: projA=%+v projB=%+v", projA, projB)
	}

	// User B list sees ONLY projB.
	listB := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects", "", cookieB, "")
	var listBRes handlers.PaginatedProjectsDTO
	if err := json.Unmarshal(listB.Body.Bytes(), &listBRes); err != nil {
		t.Fatalf("decode listB: %v", err)
	}
	if len(listBRes.Items) != 1 || listBRes.Items[0].ID != projB.ID {
		t.Fatalf("User B list leaked/missed projects: %+v", listBRes.Items)
	}

	// IDOR: User B attempting GET/PATCH/archive on User A's project -> 403 FORBIDDEN.
	idorGet := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects/"+projA.ID, "", cookieB, "")
	if idorGet.Code != http.StatusForbidden {
		t.Fatalf("IDOR GET status = %d, want 403", idorGet.Code)
	}
	if errResp := decodeAPIError(t, idorGet); errResp.Error.Code != "FORBIDDEN" {
		t.Fatalf("IDOR GET error code = %q, want FORBIDDEN", errResp.Error.Code)
	}

	idorPatch := doAuthRequest(t, h, http.MethodPatch, "/api/v1/projects/"+projA.ID, `{"name":"Hacked Name"}`, cookieB, origin)
	if idorPatch.Code != http.StatusForbidden {
		t.Fatalf("IDOR PATCH status = %d, want 403", idorPatch.Code)
	}

	idorArch := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA.ID+"/archive", "", cookieB, origin)
	if idorArch.Code != http.StatusForbidden {
		t.Fatalf("IDOR Archive status = %d, want 403", idorArch.Code)
	}

	// Verify User A's project was NOT modified in PostgreSQL.
	var intactName, intactStatus string
	if err := h.db.QueryRowContext(ctx, `SELECT name, status FROM projects WHERE id = $1::uuid`, projA.ID).Scan(&intactName, &intactStatus); err != nil {
		t.Fatalf("verify projA intact: %v", err)
	}
	if intactName != "Shared Name Target" || intactStatus != project.StatusActive {
		t.Fatalf("IDOR altered project row: name=%q status=%q", intactName, intactStatus)
	}

	// Nonexistent valid UUID -> 404 RESOURCE_NOT_FOUND.
	notFoundRec := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects/00000000-0000-4000-8000-000000000999", "", cookieA, "")
	if notFoundRec.Code != http.StatusNotFound {
		t.Fatalf("nonexistent project status = %d, want 404", notFoundRec.Code)
	}

	// Untrusted CSRF Origin on POST /projects -> 403 CSRF_ORIGIN_MISMATCH.
	csrfRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects", `{"name":"CSRF Blocked"}`, cookieA, "https://evil.attacker.example")
	if csrfRec.Code != http.StatusForbidden {
		t.Fatalf("untrusted Origin status = %d, want 403", csrfRec.Code)
	}
	if errResp := decodeAPIError(t, csrfRec); errResp.Error.Code != "CSRF_ORIGIN_MISMATCH" {
		t.Fatalf("expected CSRF_ORIGIN_MISMATCH, got %q", errResp.Error.Code)
	}
}

func TestProjectValidationBoundariesAndConflicts(t *testing.T) {
	h := setupAuthHarness(t, false)
	origin := "http://127.0.0.1:5173"
	_, cookie := seedAndLoginQAUser(t, h, "val@sentriq.local", "Validator QA", true, "")

	// Bad POST payloads -> 400 VALIDATION_FAILED.
	badPayloads := []struct {
		name string
		body string
	}{
		{"missing name", `{"description":"no name"}`},
		{"short name", `{"name":"ab"}`},
		{"long name", fmt.Sprintf(`{"name":%q}`, strings.Repeat("n", 151))},
		{"long desc", fmt.Sprintf(`{"name":"Valid Name","description":%q}`, strings.Repeat("d", 2001))},
		{"unknown field", `{"name":"Valid Name","extra":"nope"}`},
		{"malformed json", `{"name":`},
	}
	for _, tc := range badPayloads {
		rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects", tc.body, cookie, origin)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status = %d, want 400; body=%s", tc.name, rec.Code, rec.Body.String())
		}
	}

	// Body > 1 MiB -> 413 PAYLOAD_TOO_LARGE.
	hugeBody := fmt.Sprintf(`{"name":"Huge Payload","description":%q}`, strings.Repeat("a", (1<<20)+1024))
	reqHuge := httptest.NewRequest(http.MethodPost, "/api/v1/projects", bytes.NewBufferString(hugeBody))
	reqHuge.Header.Set("Content-Type", "application/json")
	reqHuge.Header.Set("Origin", origin)
	reqHuge.AddCookie(cookie)
	recHuge := httptest.NewRecorder()
	h.router.ServeHTTP(recHuge, reqHuge)
	if recHuge.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized payload status = %d, want 413", recHuge.Code)
	}

	// Invalid projectId path param -> 400 VALIDATION_FAILED.
	for _, method := range []string{http.MethodGet, http.MethodPatch} {
		rec := doAuthRequest(t, h, method, "/api/v1/projects/not-a-uuid", `{"name":"Test"}`, cookie, origin)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s invalid UUID status = %d, want 400", method, rec.Code)
		}
	}

	// Invalid list query params -> 400.
	for _, query := range []string{"?status=deleted", "?page=0", "?page=abc", "?limit=0", "?limit=101"} {
		rec := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects"+query, "", cookie, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("GET /projects%s status = %d, want 400", query, rec.Code)
		}
	}

	// Create P1 & P2, verify duplicate name 409 on POST and PATCH, empty PATCH 400.
	p1Rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects", `{"name":"Alpha Project"}`, cookie, origin)
	if p1Rec.Code != http.StatusCreated {
		t.Fatalf("create P1 status = %d", p1Rec.Code)
	}
	dupRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects", `{"name":"Alpha Project"}`, cookie, origin)
	if dupRec.Code != http.StatusConflict {
		t.Fatalf("duplicate create status = %d, want 409", dupRec.Code)
	}

	p2Rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects", `{"name":"Beta Project"}`, cookie, origin)
	if p2Rec.Code != http.StatusCreated {
		t.Fatalf("create P2 status = %d", p2Rec.Code)
	}
	var p2 handlers.ProjectDTO
	if err := json.Unmarshal(p2Rec.Body.Bytes(), &p2); err != nil {
		t.Fatalf("decode p2: %v", err)
	}

	emptyPatchRec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/projects/"+p2.ID, `{}`, cookie, origin)
	if emptyPatchRec.Code != http.StatusBadRequest {
		t.Fatalf("empty PATCH status = %d, want 400", emptyPatchRec.Code)
	}

	dupPatchRec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/projects/"+p2.ID, `{"name":"Alpha Project"}`, cookie, origin)
	if dupPatchRec.Code != http.StatusConflict {
		t.Fatalf("duplicate PATCH status = %d, want 409", dupPatchRec.Code)
	}
}

func TestProjectTransactionRollbackOnAuditFailure(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()

	owner, _ := seedAndLoginQAUser(t, h, "rollback@sentriq.local", "Rollback QA", true, "")

	repo, err := project.NewRepository(h.db)
	if err != nil {
		t.Fatalf("NewRepository: %v", err)
	}
	injectedErr := errors.New("simulated audit failure")
	brokenSvc, err := project.NewService(h.db, repo, failingAuditRecorder{err: injectedErr})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// Create must roll back if RecordTx fails.
	if _, err := brokenSvc.Create(ctx, project.ActorContext{UserID: owner.ID}, project.CreateInput{
		Name:        "Should Rollback",
		Description: "Must not persist",
	}); !errors.Is(err, injectedErr) {
		t.Fatalf("expected injected audit error, got %v", err)
	}

	var count int
	if err := h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM projects WHERE created_by = $1::uuid`, owner.ID).Scan(&count); err != nil {
		t.Fatalf("count projects: %v", err)
	}
	if count != 0 {
		t.Fatalf("expected 0 persisted projects after audit rollback, got %d", count)
	}

	// Create with working service, then test Update & Archive rollbacks.
	created, err := h.projectSvc.Create(ctx, project.ActorContext{UserID: owner.ID}, project.CreateInput{
		Name:        "Persisted Project",
		Description: "Original desc",
	})
	if err != nil {
		t.Fatalf("working Create: %v", err)
	}

	newName := "Rolled Back Rename"
	if _, err := brokenSvc.Update(ctx, project.ActorContext{UserID: owner.ID}, created.ID, project.UpdateInput{
		Name: &newName,
	}); !errors.Is(err, injectedErr) {
		t.Fatalf("expected injected update audit error, got %v", err)
	}
	if _, err := brokenSvc.Archive(ctx, project.ActorContext{UserID: owner.ID}, created.ID); !errors.Is(err, injectedErr) {
		t.Fatalf("expected injected archive audit error, got %v", err)
	}

	var dbName, dbStatus string
	if err := h.db.QueryRowContext(ctx, `SELECT name, status FROM projects WHERE id = $1::uuid`, created.ID).Scan(&dbName, &dbStatus); err != nil {
		t.Fatalf("verify project state: %v", err)
	}
	if dbName != "Persisted Project" || dbStatus != project.StatusActive {
		t.Fatalf("rollback failed to preserve state: name=%q status=%q", dbName, dbStatus)
	}
}

func TestProjectConcurrentDuplicateCreate(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	owner, cookie := seedAndLoginQAUser(t, h, "conc@sentriq.local", "Concurrency QA", true, "")

	const workers = 10
	start := make(chan struct{})
	statuses := make(chan int, workers)
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects", `{"name":"Concurrent Target"}`, cookie, origin)
			statuses <- rec.Code
		}()
	}

	close(start)
	wg.Wait()
	close(statuses)

	var createdCount, conflictCount int
	for code := range statuses {
		switch code {
		case http.StatusCreated:
			createdCount++
		case http.StatusConflict:
			conflictCount++
		default:
			t.Fatalf("unexpected concurrent status %d", code)
		}
	}

	if createdCount != 1 || conflictCount != workers-1 {
		t.Fatalf("expected 1x 201 and %dx 409, got %dx 201 and %dx 409", workers-1, createdCount, conflictCount)
	}

	var dbCount int
	if err := h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM projects WHERE created_by = $1::uuid AND name = 'Concurrent Target'`, owner.ID).Scan(&dbCount); err != nil {
		t.Fatalf("count concurrent rows: %v", err)
	}
	if dbCount != 1 {
		t.Fatalf("expected 1 DB row, got %d", dbCount)
	}

	if _, err := h.auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("audit chain corrupted after concurrent project create: %v", err)
	}
}

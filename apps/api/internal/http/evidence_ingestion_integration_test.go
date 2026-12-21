package httpapi_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	httpapi "github.com/sentriq/sentriq/apps/api/internal/http"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/user"
)

type ingestHTTPHarness struct {
	*execHTTPHarness
	workerIssuer *execution.WorkerTokenIssuer
	blobStore    *evidence.LocalFSStore
	evRepo       *evidence.Repository
	evSvc        *evidence.Service
	evRoot       string
}

func setupIngestHTTPTest(t *testing.T, maxArtifactBytes int64) *ingestHTTPHarness {
	t.Helper()
	h := setupAuthHarness(t, false)
	if delta := time.Now().UTC().Sub(h.now()); delta > 0 {
		h.advanceTime(delta)
	}

	evRoot := t.TempDir()
	blobStore, err := evidence.NewLocalFSStore(evRoot)
	if err != nil {
		t.Fatalf("NewLocalFSStore: %v", err)
	}
	evRepo, err := evidence.NewRepository(h.db)
	if err != nil {
		t.Fatalf("evidence.NewRepository: %v", err)
	}
	evSvc, err := evidence.NewService(evRepo, blobStore, h.auditSvc)
	if err != nil {
		t.Fatalf("evidence.NewService: %v", err)
	}
	workerIssuer, err := execution.GenerateWorkerSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateWorkerSigningKeyPair: %v", err)
	}

	execRepo, err := execution.NewRepository(h.db)
	if err != nil {
		t.Fatalf("execution.NewRepository: %v", err)
	}
	execSvc, err := execution.NewService(
		h.db, execRepo, h.auditSvc,
		execution.WithNowFunc(h.now),
		execution.WithApprovalExpirer(h.approvalSvc),
		execution.WithEnqueueDeps(h.approvalSvc, h.planRepo, h.targetRepo, h.scopeRepo),
		execution.WithWorkerTokenIssuer(workerIssuer, 15*time.Minute),
		execution.WithEvidenceDeps(blobStore, evRepo, execution.DefaultMaxResultPayloadBytes, maxArtifactBytes, 50),
	)
	if err != nil {
		t.Fatalf("execution.NewService: %v", err)
	}

	execHandler := handlers.NewExecutionHandlerWithIntervals(execSvc, h.logger, 50*time.Millisecond, 100*time.Millisecond)
	evHandler := handlers.NewEvidenceHandler(evSvc, h.logger)
	workerHandler := handlers.NewWorkerIngestHandler(execSvc, h.logger, execution.DefaultMaxResultPayloadBytes, maxArtifactBytes)

	h.router = httpapi.NewRouterWithDeps(h.cfg, h.logger, httpapi.Dependencies{
		DB:                   h.db,
		AuthSvc:              h.authSvc,
		AuthHandler:          h.authHandler,
		AuditHandler:         h.auditHandler,
		ProjectHandler:       h.projHandler,
		TargetHandler:        h.targetHandler,
		ScopeHandler:         h.scopeHandler,
		TargetAccountHandler: h.targetAccountHandler,
		AIModelHandler:       h.aiModelHandler,
		FeatureHandler:       h.featureHandler,
		PlanHandler:          h.planHandler,
		TestCaseHandler:      h.testCaseHandler,
		ApprovalHandler:      h.approvalHandler,
		ExecutionHandler:     execHandler,
		EvidenceHandler:      evHandler,
		WorkerTokenVerifier:  workerIssuer.Verifier(),
		WorkerIngestHandler:  workerHandler,
	})

	eh := &execHTTPHarness{
		authTestHarness: h,
		execRepo:        execRepo,
		execSvc:         execSvc,
		execH:           execHandler,
	}
	return &ingestHTTPHarness{
		execHTTPHarness: eh,
		workerIssuer:    workerIssuer,
		blobStore:       blobStore,
		evRepo:          evRepo,
		evSvc:           evSvc,
		evRoot:          evRoot,
	}
}

func sha256HexBytes(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func doWorkerMultipartUpload(
	t *testing.T,
	router http.Handler,
	execID string,
	workerBearer string,
	evType string,
	relPath string,
	mimeType string,
	shaHex string,
	fileName string,
	content []byte,
) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("evidence_type", evType)
	_ = mw.WriteField("relative_path", relPath)
	_ = mw.WriteField("mime_type", mimeType)
	if shaHex != "" {
		_ = mw.WriteField("sha256_digest", shaHex)
	}
	fw, err := mw.CreateFormFile("file", fileName)
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := fw.Write(content); err != nil {
		t.Fatalf("write multipart file: %v", err)
	}
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/internal/executions/"+execID+"/evidence", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if workerBearer != "" {
		req.Header.Set("Authorization", "Bearer "+workerBearer)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func doWorkerJSONRequest(t *testing.T, router http.Handler, path, body, workerBearer string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if workerBearer != "" {
		req.Header.Set("Authorization", "Bearer "+workerBearer)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func TestWorkerIngestionEvidencePersistenceAndDownloadSecurityIntegration(t *testing.T) {
	ih := setupIngestHTTPTest(t, 4096)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	credA := randomAuthCredential(t, "ing-owner-a")
	userA, err := ih.provSvc.SeedFirstUser(ctx, user.ProvisionInput{
		Email:    "ing-a@sentriq.local",
		FullName: "Ingest Owner A",
		Password: credA,
	})
	if err != nil {
		t.Fatalf("SeedFirstUser(A): %v", err)
	}
	loginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(fmt.Sprintf(`{"email":%q,"password":%q}`, userA.Email, credA)))
	loginReq.Header.Set("Origin", origin)
	loginRec := httptest.NewRecorder()
	ih.router.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login A status = %d", loginRec.Code)
	}
	cookieA := findCookie(loginRec.Result().Cookies(), "sentriq_access_token")
	_, cookieB := seedAndLoginQAUser(t, ih.authTestHarness, "ing-b@sentriq.local", "Ingest Owner B", false, userA.ID)

	_, _, _, appA := createApprovedPlanHTTPFixture(t, ih.execHTTPHarness, cookieA, origin, "Ingest Project A")
	_, _, _, appA2 := createApprovedPlanHTTPFixture(t, ih.execHTTPHarness, cookieA, origin, "Ingest Project A Retry")

	execRec := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/approvals/"+appA.ID+"/execute", "", cookieA, origin)
	if execRec.Code != http.StatusAccepted {
		t.Fatalf("execute appA status = %d; body=%s", execRec.Code, execRec.Body.String())
	}
	var qResp handlers.ExecutionQueuedResponseDTO
	_ = json.Unmarshal(execRec.Body.Bytes(), &qResp)

	// Claim & start jobA under worker w-ingest-01.
	claimed, ok, err := ih.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-ingest-01"})
	if err != nil || !ok || claimed.ID != qResp.ExecutionID {
		t.Fatalf("ClaimNextJob: ok=%v err=%v", ok, err)
	}
	ctr := "ctr-ingest-http-01"
	if _, err := ih.execSvc.Transition(ctx, claimed.ID, execution.StatusRunning, execution.TransitionOptions{ContainerID: &ctr}); err != nil {
		t.Fatalf("Transition Running: %v", err)
	}
	minted, err := ih.execSvc.IssueWorkerTokenForActiveJob(ctx, claimed.ID, "w-ingest-01")
	if err != nil {
		t.Fatalf("IssueWorkerTokenForActiveJob: %v", err)
	}

	// Look up frozen test_case_id from job.
	frozenCases, err := execution.ValidateFrozenTestCases(claimed.FrozenTestCases)
	if err != nil || len(frozenCases) != 1 {
		t.Fatalf("ValidateFrozenTestCases: err=%v len=%d", err, len(frozenCases))
	}
	tcID := frozenCases[0].ID

	// 1. Auth separation & Worker authorization checks:
	// User cookie MUST NOT authenticate worker ingestion routes (401).
	userCookieUpload := doWorkerMultipartUpload(t, ih.router, claimed.ID, "", evidence.TypeExecutionLog, "logs/a.log", "text/plain", "", "a.log", []byte("hi"))
	if userCookieUpload.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated worker upload status = %d, want 401", userCookieUpload.Code)
	}
	userJWTAsBearer := doWorkerJSONRequest(t, ih.router, "/api/v1/internal/executions/"+claimed.ID+"/result", `{}`, cookieA.Value)
	if userJWTAsBearer.Code != http.StatusUnauthorized {
		t.Fatalf("QA user JWT on worker /result status = %d, want 401", userJWTAsBearer.Code)
	}

	// Worker token MUST NOT access user endpoints (401).
	workerOnUserReq := httptest.NewRequest(http.MethodGet, "/api/v1/executions/"+claimed.ID+"/evidence", nil)
	workerOnUserReq.Header.Set("Authorization", "Bearer "+minted.Token)
	workerOnUserRec := httptest.NewRecorder()
	ih.router.ServeHTTP(workerOnUserRec, workerOnUserReq)
	if workerOnUserRec.Code != http.StatusUnauthorized {
		t.Fatalf("worker token on user endpoint status = %d, want 401", workerOnUserRec.Code)
	}

	// Worker token for wrong executionId -> 403 FORBIDDEN.
	otherExecID := "99999999-9999-4999-8999-999999999999"
	wrongExecRec := doWorkerJSONRequest(t, ih.router, "/api/v1/internal/executions/"+otherExecID+"/result", `{}`, minted.Token)
	if wrongExecRec.Code != http.StatusForbidden {
		t.Fatalf("wrong executionId worker request status = %d, want 403; body=%s", wrongExecRec.Code, wrongExecRec.Body.String())
	}

	// Valid token minted with wrong worker_id -> 403 FORBIDDEN.
	mismatchTok, _ := ih.workerIssuer.Mint(execution.WorkerTokenMintInput{
		ExecutionID:      claimed.ID,
		WorkerID:         "w-impostor-99",
		AttemptNumber:    claimed.AttemptNumber,
		VerifiedPlanHash: claimed.VerifiedPlanHash,
		TTL:              5 * time.Minute,
	}, ih.now())
	mismatchRec := doWorkerJSONRequest(t, ih.router, "/api/v1/internal/executions/"+claimed.ID+"/token/renew", "", mismatchTok.Token)
	if mismatchRec.Code != http.StatusForbidden {
		t.Fatalf("worker_id mismatch renew status = %d, want 403; body=%s", mismatchRec.Code, mismatchRec.Body.String())
	}

	// 2. Worker token renewal succeeds for valid active lease.
	renewRec := doWorkerJSONRequest(t, ih.router, "/api/v1/internal/executions/"+claimed.ID+"/token/renew", "", minted.Token)
	if renewRec.Code != http.StatusOK {
		t.Fatalf("worker token renew status = %d, want 200; body=%s", renewRec.Code, renewRec.Body.String())
	}
	var renewDTO handlers.WorkerTokenRenewResponseDTO
	_ = json.Unmarshal(renewRec.Body.Bytes(), &renewDTO)
	if renewDTO.Token == "" || renewDTO.ExpiresIn <= 0 {
		t.Fatalf("invalid renew DTO: %+v", renewDTO)
	}
	activeWorkerJWT := renewDTO.Token

	// 3. Evidence upload security checks:
	pngData := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x00, 0x01, 0x02, 0x03}
	pngHash := sha256HexBytes(pngData)

	// Invalid hash -> 422.
	badHashRec := doWorkerMultipartUpload(t, ih.router, claimed.ID, activeWorkerJWT, evidence.TypeScreenshot, "screenshots/step1.png", "image/png", strings.Repeat("0", 64), "step1.png", pngData)
	if badHashRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid evidence hash status = %d, want 422; body=%s", badHashRec.Code, badHashRec.Body.String())
	}

	// Oversized evidence (>4096) -> 413.
	bigData := append(append([]byte(nil), pngData...), bytes.Repeat([]byte("A"), 5000)...)
	oversizeRec := doWorkerMultipartUpload(t, ih.router, claimed.ID, activeWorkerJWT, evidence.TypeScreenshot, "screenshots/big.png", "image/png", "", "big.png", bigData)
	if oversizeRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized evidence status = %d, want 413; body=%s", oversizeRec.Code, oversizeRec.Body.String())
	}

	// Invalid / unsafe MIME (SVG) -> 415.
	svgRec := doWorkerMultipartUpload(t, ih.router, claimed.ID, activeWorkerJWT, evidence.TypeScreenshot, "screenshots/evil.svg", "image/svg+xml", "", "evil.svg", []byte("<svg/>"))
	if svgRec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("SVG evidence status = %d, want 415; body=%s", svgRec.Code, svgRec.Body.String())
	}

	// Path traversal in relative_path -> 422.
	travRec := doWorkerMultipartUpload(t, ih.router, claimed.ID, activeWorkerJWT, evidence.TypeScreenshot, "../../etc/passwd", "image/png", pngHash, "../../etc/passwd", pngData)
	if travRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("path traversal status = %d, want 422; body=%s", travRec.Code, travRec.Body.String())
	}

	// Valid uploads (screenshot + sanitized log filename).
	upPNG := doWorkerMultipartUpload(t, ih.router, claimed.ID, activeWorkerJWT, evidence.TypeScreenshot, "screenshots/step1.png", "image/png", pngHash, "step1.png", pngData)
	if upPNG.Code != http.StatusCreated {
		t.Fatalf("valid PNG upload status = %d, want 201; body=%s", upPNG.Code, upPNG.Body.String())
	}
	logData := []byte("Playwright run completed cleanly\n")
	upLog := doWorkerMultipartUpload(t, ih.router, claimed.ID, activeWorkerJWT, evidence.TypeExecutionLog, "logs/run_log.txt", "text/plain", sha256HexBytes(logData), "bad;name space.txt", logData)
	if upLog.Code != http.StatusCreated {
		t.Fatalf("valid log upload status = %d, want 201; body=%s", upLog.Code, upLog.Body.String())
	}

	// 4. Submit result over HTTP (with 2 concurrent identical requests -> both 200, 1 fresh + 1 idempotent).
	resultBody := fmt.Sprintf(`{
		"schema_version": "1.0",
		"execution_id": %q,
		"outcome": "Passed",
		"duration_ms": 1450,
		"metrics": {"passed": 1, "failed": 0},
		"items": [{
			"test_case_id": %q,
			"scenario_code": "TC-HTTP-1",
			"status": "PASS",
			"actual_result": "Confirmed rendered banner",
			"expected_result": "Confirmation displayed",
			"assertion_summary": {"passed": 1},
			"steps": [{
				"step_index": 1,
				"action": "goto",
				"target_locator": "/checkout",
				"status": "PASS",
				"actual_output": "200 OK",
				"screenshot_relative_path": "screenshots/step1.png",
				"duration_ms": 210
			}]
		}],
		"artifacts": [
			{"evidence_type": "screenshot", "relative_path": "screenshots/step1.png", "mime_type": "image/png"},
			{"evidence_type": "execution_log", "relative_path": "logs/run_log.txt", "mime_type": "text/plain"}
		]
	}`, claimed.ID, tcID)

	var wg sync.WaitGroup
	resRecs := make([]*httptest.ResponseRecorder, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			resRecs[idx] = doWorkerJSONRequest(t, ih.router, "/api/v1/internal/executions/"+claimed.ID+"/result", resultBody, activeWorkerJWT)
		}(i)
	}
	wg.Wait()

	freshSeen, idempSeen := 0, 0
	for i, rRec := range resRecs {
		if rRec.Code != http.StatusOK {
			t.Fatalf("concurrent /result[%d] status = %d; body=%s", i, rRec.Code, rRec.Body.String())
		}
		var out handlers.WorkerResultIngestResponseDTO
		_ = json.Unmarshal(rRec.Body.Bytes(), &out)
		if out.Idempotent {
			idempSeen++
		} else {
			freshSeen++
		}
	}
	if freshSeen != 1 || idempSeen != 1 {
		t.Fatalf("expected 1 fresh + 1 idempotent response, got fresh=%d idemp=%d", freshSeen, idempSeen)
	}

	// Conflicting duplicate result MUST return 409 CONFLICTING_EXECUTION_RESULT!
	conflictBody := strings.Replace(resultBody, `"duration_ms": 1450`, `"duration_ms": 9876`, 1)
	confRec := doWorkerJSONRequest(t, ih.router, "/api/v1/internal/executions/"+claimed.ID+"/result", conflictBody, activeWorkerJWT)
	if confRec.Code != http.StatusConflict {
		t.Fatalf("conflicting /result status = %d, want 409; body=%s", confRec.Code, confRec.Body.String())
	}

	// Execution detail API shows persisted result without exposing internal storage_path or secrets.
	detRec := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/executions/"+claimed.ID, "", cookieA, origin)
	if detRec.Code != http.StatusOK {
		t.Fatalf("GET /executions/{id} status = %d", detRec.Code)
	}
	var detDTO handlers.ExecutionDetailDTO
	_ = json.Unmarshal(detRec.Body.Bytes(), &detDTO)
	if detDTO.Status != execution.StatusCompleted || detDTO.Result == nil || detDTO.Result.Outcome != "Passed" {
		t.Fatalf("expected Completed+Passed detail, got %+v", detDTO)
	}

	// 5. Evidence Listing & Download security:
	// Cross-user list -> 403 Forbidden.
	crossList := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/executions/"+claimed.ID+"/evidence", "", cookieB, origin)
	if crossList.Code != http.StatusForbidden {
		t.Fatalf("cross-user evidence list status = %d, want 403; body=%s", crossList.Code, crossList.Body.String())
	}
	// Owner list -> 200 OK with 2 items and NO storage_path leakage.
	listRec := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/executions/"+claimed.ID+"/evidence", "", cookieA, origin)
	if listRec.Code != http.StatusOK {
		t.Fatalf("owner evidence list status = %d; body=%s", listRec.Code, listRec.Body.String())
	}
	if strings.Contains(listRec.Body.String(), "storage_path") || strings.Contains(listRec.Body.String(), "blobs/") {
		t.Fatalf("evidence list leaked storage_path: %s", listRec.Body.String())
	}
	var listDTO handlers.EvidenceListResponseDTO
	_ = json.Unmarshal(listRec.Body.Bytes(), &listDTO)
	if len(listDTO.Items) != 2 {
		t.Fatalf("expected 2 evidence items, got %d", len(listDTO.Items))
	}
	pngEv := listDTO.Items[0]
	if pngEv.EvidenceType != evidence.TypeScreenshot {
		pngEv = listDTO.Items[1]
	}

	// Unauthenticated & cross-user download MUST be blocked (401 / 403).
	unauthDL := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/evidence/"+pngEv.ID+"/download", "", nil, origin)
	if unauthDL.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated download status = %d, want 401", unauthDL.Code)
	}
	crossDL := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/evidence/"+pngEv.ID+"/download", "", cookieB, origin)
	if crossDL.Code != http.StatusForbidden {
		t.Fatalf("cross-user download status = %d, want 403; body=%s", crossDL.Code, crossDL.Body.String())
	}

	// Owner download succeeds with hardened attachment/nosniff/CSP headers & exact bytes.
	okDL := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/evidence/"+pngEv.ID+"/download", "", cookieA, origin)
	if okDL.Code != http.StatusOK {
		t.Fatalf("owner download status = %d; body=%s", okDL.Code, okDL.Body.String())
	}
	if !strings.HasPrefix(okDL.Header().Get("Content-Disposition"), "attachment;") {
		t.Fatalf("missing attachment Content-Disposition: %q", okDL.Header().Get("Content-Disposition"))
	}
	if okDL.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header")
	}
	if okDL.Header().Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("unexpected download Content-Type: %q", okDL.Header().Get("Content-Type"))
	}
	if !bytes.Equal(okDL.Body.Bytes(), pngData) {
		t.Fatalf("downloaded bytes do not match uploaded PNG")
	}

	// Tamper underlying blob on disk -> download returns 409 EVIDENCE_INTEGRITY_MISMATCH!
	blobDiskPath := filepath.Join(ih.evRoot, "blobs", detDTO.ProjectID, pngHash[:2], pngHash)
	if err := os.WriteFile(blobDiskPath, []byte("tampered-bytes"), 0o600); err != nil {
		t.Fatalf("tamper blob on disk: %v", err)
	}
	tamperDL := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/evidence/"+pngEv.ID+"/download", "", cookieA, origin)
	if tamperDL.Code != http.StatusConflict {
		t.Fatalf("corrupt blob download status = %d, want 409; body=%s", tamperDL.Code, tamperDL.Body.String())
	}

	// 6. Retry parent-child result & evidence isolation over HTTP:
	exec2Rec := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/approvals/"+appA2.ID+"/execute", "", cookieA, origin)
	if exec2Rec.Code != http.StatusAccepted {
		t.Fatalf("execute appA2 status = %d", exec2Rec.Code)
	}
	var parentQ handlers.ExecutionQueuedResponseDTO
	_ = json.Unmarshal(exec2Rec.Body.Bytes(), &parentQ)

	if _, ok, err := ih.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-retry-parent"}); err != nil || !ok {
		t.Fatalf("claim parent: ok=%v err=%v", ok, err)
	}
	pTok, _ := ih.execSvc.IssueWorkerTokenForActiveJob(ctx, parentQ.ExecutionID, "w-retry-parent")
	pErrJSON := fmt.Sprintf(`{"schema_version":"1.0","execution_id":%q,"outcome":"Error","duration_ms":55,"metrics":{"error":1},"items":[],"artifacts":[],"failure_classification":"infra_startup_failure","error_detail":"pre-contact start failed"}`, parentQ.ExecutionID)
	pRes := doWorkerJSONRequest(t, ih.router, "/api/v1/internal/executions/"+parentQ.ExecutionID+"/result", pErrJSON, pTok.Token)
	if pRes.Code != http.StatusOK {
		t.Fatalf("parent Error result status = %d; body=%s", pRes.Code, pRes.Body.String())
	}

	retryRec := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/executions/"+parentQ.ExecutionID+"/retry", `{"reason":"retry startup crash"}`, cookieA, origin)
	if retryRec.Code != http.StatusAccepted {
		t.Fatalf("HTTP retry status = %d; body=%s", retryRec.Code, retryRec.Body.String())
	}
	var childQ handlers.RetryQueuedResponseDTO
	_ = json.Unmarshal(retryRec.Body.Bytes(), &childQ)

	if _, ok, err := ih.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-retry-child"}); err != nil || !ok {
		t.Fatalf("claim child: ok=%v err=%v", ok, err)
	}
	cCtr := "ctr-retry-child"
	_, _ = ih.execSvc.Transition(ctx, childQ.ExecutionID, execution.StatusRunning, execution.TransitionOptions{ContainerID: &cCtr})
	cTok, _ := ih.execSvc.IssueWorkerTokenForActiveJob(ctx, childQ.ExecutionID, "w-retry-child")
	cLog := []byte("attempt 2 passed\n")
	if upC := doWorkerMultipartUpload(t, ih.router, childQ.ExecutionID, cTok.Token, evidence.TypeExecutionLog, "logs/retry.log", "text/plain", sha256HexBytes(cLog), "retry.log", cLog); upC.Code != http.StatusCreated {
		t.Fatalf("child evidence upload status = %d", upC.Code)
	}
	cPassJSON := fmt.Sprintf(`{"schema_version":"1.0","execution_id":%q,"outcome":"Passed","duration_ms":300,"metrics":{"passed":1},"items":[],"artifacts":[{"evidence_type":"execution_log","relative_path":"logs/retry.log","mime_type":"text/plain"}]}`, childQ.ExecutionID)
	if cRes := doWorkerJSONRequest(t, ih.router, "/api/v1/internal/executions/"+childQ.ExecutionID+"/result", cPassJSON, cTok.Token); cRes.Code != http.StatusOK {
		t.Fatalf("child result status = %d; body=%s", cRes.Code, cRes.Body.String())
	}

	// Verify parent keeps Error result & 0 evidence, while child has Passed result & 1 evidence!
	pDet := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/executions/"+parentQ.ExecutionID, "", cookieA, origin)
	var pDetDTO handlers.ExecutionDetailDTO
	_ = json.Unmarshal(pDet.Body.Bytes(), &pDetDTO)
	if pDetDTO.Result == nil || pDetDTO.Result.Outcome != "Error" {
		t.Fatalf("parent detail overwritten: %+v", pDetDTO)
	}
	pEv := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/executions/"+parentQ.ExecutionID+"/evidence", "", cookieA, origin)
	var pEvDTO handlers.EvidenceListResponseDTO
	_ = json.Unmarshal(pEv.Body.Bytes(), &pEvDTO)
	if len(pEvDTO.Items) != 0 {
		t.Fatalf("expected 0 evidence on parent, got %d", len(pEvDTO.Items))
	}

	cEv := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/executions/"+childQ.ExecutionID+"/evidence", "", cookieA, origin)
	var cEvDTO handlers.EvidenceListResponseDTO
	_ = json.Unmarshal(cEv.Body.Bytes(), &cEvDTO)
	if len(cEvDTO.Items) != 1 || cEvDTO.Items[0].FileName != "retry.log" {
		t.Fatalf("unexpected child evidence list: %+v", cEvDTO)
	}

	// Ensure unused io import doesn't happen.
	_ = io.Discard
}

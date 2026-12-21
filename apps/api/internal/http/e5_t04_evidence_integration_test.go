package httpapi_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	httpapi "github.com/sentriq/sentriq/apps/api/internal/http"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/user"
)

func setupE5T04HTTPTest(t *testing.T, maxArtifactBytes, maxExecutionBytes int64) *ingestHTTPHarness {
	t.Helper()
	ih := setupIngestHTTPTest(t, maxArtifactBytes)

	blobStore, err := evidence.NewLocalFSStore(ih.evRoot, evidence.WithExecutionQuota(maxExecutionBytes, evidence.DefaultMaxArtifactsPerExecution))
	if err != nil {
		t.Fatalf("NewLocalFSStoreWithQuota: %v", err)
	}
	evSvc, err := evidence.NewService(ih.evRepo, blobStore, ih.auditSvc)
	if err != nil {
		t.Fatalf("evidence.NewService: %v", err)
	}
	execRepo, err := execution.NewRepository(ih.db)
	if err != nil {
		t.Fatalf("execution.NewRepository: %v", err)
	}
	execSvc, err := execution.NewService(
		ih.db, execRepo, ih.auditSvc,
		execution.WithNowFunc(ih.now),
		execution.WithApprovalExpirer(ih.approvalSvc),
		execution.WithEnqueueDeps(ih.approvalSvc, ih.planRepo, ih.targetRepo, ih.scopeRepo),
		execution.WithWorkerTokenIssuer(ih.workerIssuer, 15*time.Minute),
		execution.WithEvidenceDeps(blobStore, ih.evRepo, execution.DefaultMaxResultPayloadBytes, maxArtifactBytes, 50),
	)
	if err != nil {
		t.Fatalf("execution.NewService: %v", err)
	}

	execHandler := handlers.NewExecutionHandlerWithIntervals(execSvc, ih.logger, 50*time.Millisecond, 100*time.Millisecond)
	evHandler := handlers.NewEvidenceHandler(evSvc, ih.logger)
	workerHandler := handlers.NewWorkerIngestHandler(execSvc, ih.logger, execution.DefaultMaxResultPayloadBytes, maxArtifactBytes)

	ih.blobStore = blobStore
	ih.evSvc = evSvc
	ih.execSvc = execSvc
	ih.router = httpapi.NewRouterWithDeps(ih.cfg, ih.logger, httpapi.Dependencies{
		DB:                   ih.db,
		AuthSvc:              ih.authSvc,
		AuthHandler:          ih.authHandler,
		AuditHandler:         ih.auditHandler,
		ProjectHandler:       ih.projHandler,
		TargetHandler:        ih.targetHandler,
		ScopeHandler:         ih.scopeHandler,
		TargetAccountHandler: ih.targetAccountHandler,
		AIModelHandler:       ih.aiModelHandler,
		FeatureHandler:       ih.featureHandler,
		PlanHandler:          ih.planHandler,
		TestCaseHandler:      ih.testCaseHandler,
		ApprovalHandler:      ih.approvalHandler,
		ExecutionHandler:     execHandler,
		EvidenceHandler:      evHandler,
		WorkerIngestHandler:  workerHandler,
		WorkerTokenVerifier:  ih.workerIssuer.Verifier(),
	})
	return ih
}

func buildTestZIPBytes(t *testing.T, entries []struct {
	Name   string
	Body   []byte
	Method uint16
	Mode   os.FileMode
	Flags  uint16
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		hdr := &zip.FileHeader{
			Name:   e.Name,
			Method: e.Method,
			Flags:  e.Flags,
		}
		if hdr.Method == 0 {
			hdr.Method = zip.Deflate
		}
		if e.Mode != 0 {
			hdr.SetMode(e.Mode)
		}
		fw, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("CreateHeader(%s): %v", e.Name, err)
		}
		if _, err := fw.Write(e.Body); err != nil {
			t.Fatalf("Write(%s): %v", e.Name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip Close: %v", err)
	}
	return buf.Bytes()
}

func TestE5T04DHTTPScrubbedDownloadValidationAndQuotaIntegration(t *testing.T) {
	ih := setupE5T04HTTPTest(t, 256*1024, 24*1024)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	credA := randomAuthCredential(t, "e5t04d-a")
	userA, err := ih.provSvc.SeedFirstUser(ctx, user.ProvisionInput{
		Email:    "e5t04d-a@sentriq.local",
		FullName: "E5T04D Owner A",
		Password: credA,
	})
	if err != nil {
		t.Fatalf("SeedFirstUser: %v", err)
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
	_, cookieB := seedAndLoginQAUser(t, ih.authTestHarness, "e5t04d-b@sentriq.local", "E5T04D Owner B", false, userA.ID)

	_, _, _, appA := createApprovedPlanHTTPFixture(t, ih.execHTTPHarness, cookieA, origin, "E5T04D Project A")
	execRec := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/approvals/"+appA.ID+"/execute", "", cookieA, origin)
	if execRec.Code != http.StatusAccepted {
		t.Fatalf("execute appA status = %d; body=%s", execRec.Code, execRec.Body.String())
	}
	var qResp handlers.ExecutionQueuedResponseDTO
	_ = json.Unmarshal(execRec.Body.Bytes(), &qResp)

	claimed, ok, err := ih.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-e5t04d-01"})
	if err != nil || !ok || claimed.ID != qResp.ExecutionID {
		t.Fatalf("ClaimNextJob: ok=%v err=%v", ok, err)
	}
	ctr := "ctr-e5t04d-01"
	if _, err := ih.execSvc.Transition(ctx, claimed.ID, execution.StatusRunning, execution.TransitionOptions{ContainerID: &ctr}); err != nil {
		t.Fatalf("Transition Running: %v", err)
	}
	minted, err := ih.execSvc.IssueWorkerTokenForActiveJob(ctx, claimed.ID, "w-e5t04d-01")
	if err != nil {
		t.Fatalf("IssueWorkerTokenForActiveJob: %v", err)
	}
	frozenCases, err := execution.ValidateFrozenTestCases(claimed.FrozenTestCases)
	if err != nil || len(frozenCases) != 1 {
		t.Fatalf("ValidateFrozenTestCases: err=%v", err)
	}
	tcID := frozenCases[0].ID

	// 1. Structural ZIP rejections on playwright_trace via HTTP upload.
	badZipCases := []struct {
		name     string
		bytes    []byte
		wantCode int
	}{
		{
			name:     "corrupt_zip",
			bytes:    append([]byte("PK\x03\x04"), bytes.Repeat([]byte{0x14, 0x00, 0x99}, 32)...),
			wantCode: http.StatusUnsupportedMediaType,
		},
		{
			name: "traversal_zip",
			bytes: buildTestZIPBytes(t, []struct {
				Name   string
				Body   []byte
				Method uint16
				Mode   os.FileMode
				Flags  uint16
			}{{Name: "../etc/passwd", Body: []byte("root:x:0:0")}}),
			wantCode: http.StatusUnprocessableEntity,
		},
		{
			name: "symlink_zip",
			bytes: buildTestZIPBytes(t, []struct {
				Name   string
				Body   []byte
				Method uint16
				Mode   os.FileMode
				Flags  uint16
			}{{Name: "trace.trace", Body: []byte("/etc/passwd"), Mode: os.ModeSymlink | 0o777}}),
			wantCode: http.StatusUnprocessableEntity,
		},
		{
			name: "encrypted_zip",
			bytes: buildTestZIPBytes(t, []struct {
				Name   string
				Body   []byte
				Method uint16
				Mode   os.FileMode
				Flags  uint16
			}{{Name: "trace.trace", Body: []byte(`{"ok":true}`), Flags: 0x1}}),
			wantCode: http.StatusUnsupportedMediaType,
		},
	}
	for _, tc := range badZipCases {
		rec := doWorkerMultipartUpload(t, ih.router, claimed.ID, minted.Token, evidence.TypePlaywrightTrace, "traces/"+tc.name+".zip", "application/zip", "", tc.name+".zip", tc.bytes)
		if rec.Code != tc.wantCode {
			t.Fatalf("%s trace.zip status = %d, want %d; body=%s", tc.name, rec.Code, tc.wantCode, rec.Body.String())
		}
	}

	// 2. Upload valid HAR, console log, DOM snapshot, ZAP report, and Playwright trace.zip carrying secrets.
	harRaw := []byte(`{"log":{"version":"1.2","entries":[{"request":{"url":"https://app.test/login?code=HTTP_HAR_QUERY_SECRET","headers":[{"name":"Authorization","value":"Bearer HTTP_HAR_BEARER_SECRET"}],"cookies":[{"name":"custom_cookie","value":"HTTP_HAR_COOKIE_SECRET"}],"postData":{"mimeType":"application/json","text":"{\"client_secret\":\"HTTP_HAR_BODY_SECRET\"}"}}}]}}`)
	domRaw := []byte(`<html><body><input type="password" value="HTTP_DOM_PASS_SECRET"><div data-token="HTTP_DOM_DATA_SECRET">ok</div></body></html>`)
	zapRaw := []byte(`{"site":[{"alerts":[{"evidence":"Authorization: Bearer HTTP_ZAP_BEARER_SECRET"}]}]}`)
	traceZipRaw := buildTestZIPBytes(t, []struct {
		Name   string
		Body   []byte
		Method uint16
		Mode   os.FileMode
		Flags  uint16
	}{
		{
			Name: "trace.trace",
			Body: []byte(`{"type":"log","text":"token=HTTP_TRACE_TEXT_SECRET"}` + "\n"),
		},
		{
			Name: "trace.network",
			Body: []byte(`{"url":"https://app.test/cb?access_token=HTTP_TRACE_URL_SECRET","cookies":[{"name":"sid","value":"HTTP_TRACE_COOKIE_SECRET"}]}` + "\n"),
		},
	})

	type uploadItem struct {
		evType string
		rel    string
		mime   string
		raw    []byte
	}
	uploads := []uploadItem{
		{evType: evidence.TypeNetworkHAR, rel: "har/session.har", mime: "application/json", raw: harRaw},
		{evType: evidence.TypeDOMSnapshot, rel: "dom/login.html", mime: "text/html", raw: domRaw},
		{evType: evidence.TypeZAPReport, rel: "zap/report.json", mime: "application/json", raw: zapRaw},
		{evType: evidence.TypePlaywrightTrace, rel: "traces/run.zip", mime: "application/zip", raw: traceZipRaw},
	}

	stagedDigests := make(map[string]string, len(uploads))
	for _, up := range uploads {
		rawSum := sha256.Sum256(up.raw)
		rec := doWorkerMultipartUpload(t, ih.router, claimed.ID, minted.Token, up.evType, up.rel, up.mime, hex.EncodeToString(rawSum[:]), filepath.Base(up.rel), up.raw)
		if rec.Code != http.StatusCreated {
			t.Fatalf("upload %s status = %d; body=%s", up.rel, rec.Code, rec.Body.String())
		}
		var st evidence.StagedBlob
		if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
			t.Fatalf("decode staged blob %s: %v", up.rel, err)
		}
		if st.SHA256Digest == hex.EncodeToString(rawSum[:]) {
			t.Fatalf("expected scrubbed SHA256 digest to differ from raw secret-bearing payload for %s", up.rel)
		}
		stagedDigests[up.rel] = st.SHA256Digest
	}

	// 3. Execution-level evidence quota rejection (24 KiB cap): upload overflowing 24 KiB console log -> 413 PAYLOAD_TOO_LARGE.
	overQuotaBytes := bytes.Repeat([]byte("A"), 24*1024)
	quotaRec := doWorkerMultipartUpload(t, ih.router, claimed.ID, minted.Token, evidence.TypeConsoleLog, "logs/overquota.log", "text/plain", "", "overquota.log", overQuotaBytes)
	if quotaRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("over-quota upload status = %d, want 413; body=%s", quotaRec.Code, quotaRec.Body.String())
	}

	// 4. Submit /result referencing the 4 scrubbed artifacts -> Completed, evidence persisted.
	resultBody := fmt.Sprintf(`{
		"schema_version":"1.0",
		"execution_id":%q,
		"outcome":"Passed",
		"duration_ms":320,
		"metrics":{"passed":1,"failed":0},
		"items":[{
			"test_case_id":%q,
			"scenario_code":"TC-E5T04D",
			"status":"PASS",
			"actual_result":"ok",
			"expected_result":"ok",
			"assertion_summary":{"passed":1},
			"steps":[{"step_index":1,"action":"goto","target_locator":"/","status":"PASS","actual_output":"ok","duration_ms":50}]
		}],
		"artifacts":[
			{"evidence_type":"network_har","relative_path":"har/session.har","mime_type":"application/json"},
			{"evidence_type":"dom_snapshot","relative_path":"dom/login.html","mime_type":"text/html"},
			{"evidence_type":"zap_report","relative_path":"zap/report.json","mime_type":"application/json"},
			{"evidence_type":"playwright_trace","relative_path":"traces/run.zip","mime_type":"application/zip"}
		]
	}`, claimed.ID, tcID)
	resRec := doWorkerJSONRequest(t, ih.router, "/api/v1/internal/executions/"+claimed.ID+"/result", resultBody, minted.Token)
	if resRec.Code != http.StatusOK {
		t.Fatalf("/result status = %d; body=%s", resRec.Code, resRec.Body.String())
	}

	// 5. List evidence as owner A & verify cross-owner B gets 403.
	listARec := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/executions/"+claimed.ID+"/evidence", "", cookieA, origin)
	if listARec.Code != http.StatusOK {
		t.Fatalf("GET /evidence status = %d; body=%s", listARec.Code, listARec.Body.String())
	}
	var listResp struct {
		Items []evidence.Item `json:"items"`
	}
	if err := json.Unmarshal(listARec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode evidence list: %v", err)
	}
	if len(listResp.Items) != 4 {
		t.Fatalf("expected 4 evidence items, got %d", len(listResp.Items))
	}
	listBRec := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/executions/"+claimed.ID+"/evidence", "", cookieB, origin)
	if listBRec.Code != http.StatusForbidden {
		t.Fatalf("cross-owner GET /evidence status = %d, want 403", listBRec.Code)
	}

	// 6. Download each artifact over HTTP & verify scrubbed SHA-256 + ZERO secret leakage + tamper detection (409).
	forbiddenSecrets := []string{
		"HTTP_HAR_QUERY_SECRET",
		"HTTP_HAR_BEARER_SECRET",
		"HTTP_HAR_COOKIE_SECRET",
		"HTTP_HAR_BODY_SECRET",
		"HTTP_DOM_PASS_SECRET",
		"HTTP_DOM_DATA_SECRET",
		"HTTP_ZAP_BEARER_SECRET",
		"HTTP_TRACE_TEXT_SECRET",
		"HTTP_TRACE_URL_SECRET",
		"HTTP_TRACE_COOKIE_SECRET",
	}

	var firstDownloadID string
	var firstBlobStoragePath string
	for _, ev := range listResp.Items {
		dlRec := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/evidence/"+ev.ID+"/download", "", cookieA, origin)
		if dlRec.Code != http.StatusOK {
			t.Fatalf("GET /evidence/%s/download status = %d", ev.ID, dlRec.Code)
		}
		dlBytes := dlRec.Body.Bytes()
		dlSum := sha256.Sum256(dlBytes)
		if hex.EncodeToString(dlSum[:]) != ev.SHA256Digest {
			t.Fatalf("downloaded %s SHA-256 mismatch: got %x want %s", ev.FileName, dlSum, ev.SHA256Digest)
		}
		if ev.EvidenceType == evidence.TypePlaywrightTrace {
			if string(dlBytes) != "" {
				zr, zErr := zip.NewReader(bytes.NewReader(dlBytes), int64(len(dlBytes)))
				if zErr != nil {
					t.Fatalf("downloaded trace.zip invalid zip: %v", zErr)
				}
				for _, zf := range zr.File {
					rc, oErr := zf.Open()
					if oErr != nil {
						t.Fatalf("open trace entry %s: %v", zf.Name, oErr)
					}
					memberBytes, _ := io.ReadAll(rc)
					_ = rc.Close()
					for _, sec := range forbiddenSecrets {
						if strings.Contains(string(memberBytes), sec) {
							t.Fatalf("downloaded trace.zip entry %s leaked secret %q", zf.Name, sec)
						}
					}
				}
			}
		} else {
			for _, sec := range forbiddenSecrets {
				if strings.Contains(string(dlBytes), sec) {
					t.Fatalf("downloaded artifact %s leaked secret %q: %s", ev.FileName, sec, string(dlBytes))
				}
			}
		}
		if firstDownloadID == "" && ev.EvidenceType == evidence.TypeNetworkHAR {
			firstDownloadID = ev.ID
			_ = ih.db.QueryRowContext(ctx, `SELECT storage_path FROM evidence WHERE id = $1`, ev.ID).Scan(&firstBlobStoragePath)
		}
	}

	// Cross-owner download gets 403.
	dlBRec := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/evidence/"+firstDownloadID+"/download", "", cookieB, origin)
	if dlBRec.Code != http.StatusForbidden {
		t.Fatalf("cross-owner download status = %d, want 403", dlBRec.Code)
	}

	// Disk tamper -> 409 EVIDENCE_INTEGRITY_MISMATCH.
	tamperPath := filepath.Join(ih.evRoot, filepath.FromSlash(firstBlobStoragePath))
	if err := os.WriteFile(tamperPath, []byte(`{"tampered":true}`), 0o600); err != nil {
		t.Fatalf("tamper blob %s: %v", tamperPath, err)
	}
	tamperRec := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/evidence/"+firstDownloadID+"/download", "", cookieA, origin)
	if tamperRec.Code != http.StatusConflict {
		t.Fatalf("tampered download status = %d, want 409; body=%s", tamperRec.Code, tamperRec.Body.String())
	}
}

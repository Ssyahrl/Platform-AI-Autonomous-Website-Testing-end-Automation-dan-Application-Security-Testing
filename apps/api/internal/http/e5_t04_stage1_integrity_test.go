package httpapi_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/user"
)

func TestE5T04Stage1InsertTxAndDownloadRejectStoragePathSHAMismatch(t *testing.T) {
	ih := setupE5T04HTTPTest(t, 256*1024, 1<<20)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	cred := randomAuthCredential(t, "stage1-owner")
	u, err := ih.provSvc.SeedFirstUser(ctx, user.ProvisionInput{
		Email:    "stage1-owner@sentriq.local",
		FullName: "Stage1 Owner",
		Password: cred,
	})
	if err != nil {
		t.Fatalf("SeedFirstUser: %v", err)
	}
	loginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(fmt.Sprintf(`{"email":%q,"password":%q}`, u.Email, cred)))
	loginReq.Header.Set("Origin", origin)
	loginRec := httptest.NewRecorder()
	ih.router.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login status = %d", loginRec.Code)
	}
	cookie := findCookie(loginRec.Result().Cookies(), "sentriq_access_token")

	projID, _, _, app := createApprovedPlanHTTPFixture(t, ih.execHTTPHarness, cookie, origin, "Stage1 Integrity Project")
	execRec := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/approvals/"+app.ID+"/execute", "", cookie, origin)
	if execRec.Code != http.StatusAccepted {
		t.Fatalf("execute status = %d; body=%s", execRec.Code, execRec.Body.String())
	}
	var qResp handlers.ExecutionQueuedResponseDTO
	_ = json.Unmarshal(execRec.Body.Bytes(), &qResp)

	claimed, ok, err := ih.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-stage1-01"})
	if err != nil || !ok {
		t.Fatalf("ClaimNextJob: ok=%v err=%v", ok, err)
	}
	ctr := "ctr-stage1-01"
	if _, err := ih.execSvc.Transition(ctx, claimed.ID, execution.StatusRunning, execution.TransitionOptions{ContainerID: &ctr}); err != nil {
		t.Fatalf("Transition Running: %v", err)
	}
	minted, err := ih.execSvc.IssueWorkerTokenForActiveJob(ctx, claimed.ID, "w-stage1-01")
	if err != nil {
		t.Fatalf("IssueWorkerTokenForActiveJob: %v", err)
	}
	frozen, _ := execution.ValidateFrozenTestCases(claimed.FrozenTestCases)
	tcID := frozen[0].ID

	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 'S', '1'}
	sum := sha256.Sum256(pngBytes)
	digest := hex.EncodeToString(sum[:])

	upRec := doWorkerMultipartUpload(t, ih.router, claimed.ID, minted.Token, evidence.TypeScreenshot, "screenshots/s1.png", "image/png", digest, "s1.png", pngBytes)
	if upRec.Code != http.StatusCreated {
		t.Fatalf("upload status = %d; body=%s", upRec.Code, upRec.Body.String())
	}

	resBody := fmt.Sprintf(`{
		"schema_version":"1.0",
		"execution_id":%q,
		"outcome":"Passed",
		"duration_ms":100,
		"metrics":{"passed":1},
		"items":[{
			"test_case_id":%q,
			"scenario_code":"TC-S1",
			"status":"PASS",
			"actual_result":"ok",
			"expected_result":"ok",
			"assertion_summary":{"passed":1},
			"steps":[]
		}],
		"artifacts":[
			{"evidence_type":"screenshot","relative_path":"screenshots/s1.png","mime_type":"image/png"}
		]
	}`, claimed.ID, tcID)
	resRec := doWorkerJSONRequest(t, ih.router, "/api/v1/internal/executions/"+claimed.ID+"/result", resBody, minted.Token)
	if resRec.Code != http.StatusOK {
		t.Fatalf("/result status = %d; body=%s", resRec.Code, resRec.Body.String())
	}

	var resultID, evID string
	if err := ih.db.QueryRowContext(ctx, `SELECT id::text, execution_result_id::text FROM evidence WHERE project_id = $1::uuid LIMIT 1`, projID).Scan(&evID, &resultID); err != nil {
		t.Fatalf("lookup evidence row: %v", err)
	}

	// 1. InsertTx rejects storage_path != blobs/<proj>/<sha[:2]>/<sha> AND rejects disallowed MIME for evidence_type.
	tx, err := ih.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	wrongDigest := strings.Repeat("b", 64)
	validStorage, _ := evidence.ExpectedBlobStoragePath(projID, digest)
	if _, err := ih.evRepo.InsertTx(ctx, tx, evidence.InsertInput{
		ProjectID:         projID,
		ExecutionResultID: resultID,
		EvidenceType:      evidence.TypeScreenshot,
		FileName:          "badpath.png",
		StoragePath:       validStorage,
		MimeType:          "image/png",
		SizeBytes:         int64(len(pngBytes)),
		SHA256Digest:      wrongDigest,
	}); !errors.Is(err, evidence.ErrUnsafePath) {
		_ = tx.Rollback()
		t.Fatalf("InsertTx storage_path/SHA mismatch err = %v, want ErrUnsafePath", err)
	}
	if _, err := ih.evRepo.InsertTx(ctx, tx, evidence.InsertInput{
		ProjectID:         projID,
		ExecutionResultID: resultID,
		EvidenceType:      evidence.TypeScreenshot,
		FileName:          "badmime.json",
		StoragePath:       validStorage,
		MimeType:          "application/json",
		SizeBytes:         int64(len(pngBytes)),
		SHA256Digest:      digest,
	}); !errors.Is(err, evidence.ErrUnsupportedMediaType) {
		_ = tx.Rollback()
		t.Fatalf("InsertTx disallowed MIME err = %v, want ErrUnsupportedMediaType", err)
	}
	_ = tx.Rollback()

	// 2. OpenDownload rejects DB metadata where storage_path != blobs/<proj>/<sha[:2]>/<sha> and audits rejection.
	mismatchedPath, _ := evidence.ExpectedBlobStoragePath(projID, wrongDigest)
	if _, err := ih.db.ExecContext(ctx, `UPDATE evidence SET storage_path = $1 WHERE id = $2::uuid`, mismatchedPath, evID); err != nil {
		t.Fatalf("simulate DB storage_path mismatch: %v", err)
	}
	dlRec := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/evidence/"+evID+"/download", "", cookie, origin)
	if dlRec.Code != http.StatusConflict {
		t.Fatalf("OpenDownload storage_path mismatch status = %d, want 409; body=%s", dlRec.Code, dlRec.Body.String())
	}
	if bytes.Contains(dlRec.Body.Bytes(), pngBytes) {
		t.Fatalf("mismatched download leaked artifact bytes!")
	}
	evType := "evidence.download_rejected"
	auds, err := ih.auditSvc.List(ctx, auditlog.Filter{
		ProjectID: &projID,
		EventType: &evType,
		EntityID:  &evID,
		Limit:     5,
	})
	if err != nil || len(auds.Items) == 0 {
		t.Fatalf("expected evidence.download_rejected audit entry, err=%v len=%d", err, len(auds.Items))
	}
	if auds.Items[0].Metadata["reason"] != "storage_path_digest_mismatch" {
		t.Fatalf("unexpected audit rejection reason: %+v", auds.Items[0].Metadata)
	}
}

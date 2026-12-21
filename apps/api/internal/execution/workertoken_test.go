package execution_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auth"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
)

func TestWorkerTokenEd25519MintVerifyAndRejectionVectors(t *testing.T) {
	issuer, err := execution.GenerateWorkerSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateWorkerSigningKeyPair: %v", err)
	}
	// Construct a separate verifier holding ONLY the public key (cannot mint).
	verifier, err := execution.NewWorkerTokenVerifier(issuer.PublicKey())
	if err != nil {
		t.Fatalf("NewWorkerTokenVerifier: %v", err)
	}

	baseNow := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	execID := "55555555-5555-4555-8555-555555555555"
	planHash := strings.Repeat("a", 64)

	minted, err := issuer.Mint(execution.WorkerTokenMintInput{
		ExecutionID:      execID,
		WorkerID:         "pw-worker-01",
		AttemptNumber:    1,
		VerifiedPlanHash: planHash,
		TTL:              15 * time.Minute,
	}, baseNow)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}

	claims, err := verifier.ParseAndVerify(minted.Token, baseNow.Add(1*time.Minute))
	if err != nil {
		t.Fatalf("ParseAndVerify valid token: %v", err)
	}
	if claims.ExecutionID != execID || claims.WorkerID != "pw-worker-01" ||
		claims.AttemptNumber != 1 || claims.VerifiedPlanHash != planHash ||
		claims.Role != execution.WorkerTokenRole {
		t.Fatalf("unexpected verified claims: %+v", claims)
	}

	// 1. Expired token rejected.
	if _, err := verifier.ParseAndVerify(minted.Token, baseNow.Add(16*time.Minute)); !errors.Is(err, execution.ErrWorkerTokenExpired) {
		t.Fatalf("expired token err = %v, want ErrWorkerTokenExpired", err)
	}

	// 2. Signature from a different Ed25519 key rejected (worker cannot self-sign!).
	rogueIssuer, err := execution.GenerateWorkerSigningKeyPair()
	if err != nil {
		t.Fatalf("rogue keypair: %v", err)
	}
	rogueToken, _ := rogueIssuer.Mint(execution.WorkerTokenMintInput{
		ExecutionID:      execID,
		WorkerID:         "pw-worker-01",
		AttemptNumber:    1,
		VerifiedPlanHash: planHash,
	}, baseNow)
	if _, err := verifier.ParseAndVerify(rogueToken.Token, baseNow); !errors.Is(err, execution.ErrInvalidWorkerToken) {
		t.Fatalf("rogue Ed25519 token err = %v, want ErrInvalidWorkerToken", err)
	}

	// 3. Algorithm confusion / alg=none / HS256 rejected.
	parts := strings.Split(minted.Token, ".")
	noneHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	if _, err := verifier.ParseAndVerify(noneHdr+"."+parts[1]+"."+parts[2], baseNow); !errors.Is(err, execution.ErrInvalidWorkerToken) {
		t.Fatalf("alg=none err = %v, want ErrInvalidWorkerToken", err)
	}

	// 4. Tampered claims (changing worker_id or execution_id) rejected.
	rawClaims, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var mapClaims map[string]any
	_ = json.Unmarshal(rawClaims, &mapClaims)
	mapClaims["worker_id"] = "pw-worker-hijack"
	tamperedPayloadBytes, _ := json.Marshal(mapClaims)
	tamperedPayload := base64.RawURLEncoding.EncodeToString(tamperedPayloadBytes)
	if _, err := verifier.ParseAndVerify(parts[0]+"."+tamperedPayload+"."+parts[2], baseNow); !errors.Is(err, execution.ErrInvalidWorkerToken) {
		t.Fatalf("tampered payload err = %v, want ErrInvalidWorkerToken", err)
	}

	// 5. Control Plane user HS256 JWT rejected by WorkerTokenVerifier, and worker EdDSA JWT rejected by user auth.TokenManager.
	userSecret := make([]byte, 32)
	_, _ = rand.Read(userSecret)
	userTokMgr, err := auth.NewTokenManager(userSecret)
	if err != nil {
		t.Fatalf("auth.NewTokenManager: %v", err)
	}
	userJWT, err := userTokMgr.MintAccessToken("11111111-1111-4111-8111-111111111111", "qa_engineer", 1, baseNow)
	if err != nil {
		t.Fatalf("MintAccessToken: %v", err)
	}
	if _, err := verifier.ParseAndVerify(userJWT, baseNow); !errors.Is(err, execution.ErrInvalidWorkerToken) {
		t.Fatalf("user HS256 JWT accepted by worker verifier! err=%v", err)
	}
	if _, err := userTokMgr.ParseAndVerifyAccessToken(minted.Token, baseNow); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("worker EdDSA JWT accepted by user token manager! err=%v", err)
	}

	// 6. All-zero seed / key rejected.
	zeroSeed := base64.StdEncoding.EncodeToString(make([]byte, ed25519.SeedSize))
	if _, err := execution.NewWorkerTokenIssuerFromBase64(zeroSeed); !errors.Is(err, execution.ErrInvalidWorkerKey) {
		t.Fatalf("zero seed err = %v, want ErrInvalidWorkerKey", err)
	}
}

func TestWorkerTokenIssueAndSafeRenewalDBIntegration(t *testing.T) {
	h := setupExecutionHarness(t)
	ctx := context.Background()

	issuer, err := execution.GenerateWorkerSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateWorkerSigningKeyPair: %v", err)
	}
	execSvc, err := execution.NewService(
		h.db, h.execRepo, h.auditSvc,
		execution.WithNowFunc(h.clock.Now),
		execution.WithApprovalExpirer(h.approvalSvc),
		execution.WithWorkerTokenIssuer(issuer, 5*time.Minute),
	)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	h.execSvc = execSvc

	bundle := seedApprovedAutomationPlan(t, ctx, h, "wtok-renew")
	job := enqueuePrimaryJob(t, ctx, h, bundle)

	// Cannot issue worker token while Queued (no active worker lease).
	if _, err := execSvc.IssueWorkerTokenForActiveJob(ctx, job.ID, "pw-worker-01"); !errors.Is(err, execution.ErrWorkerUnauthorized) {
		t.Fatalf("issue on Queued err = %v, want ErrWorkerUnauthorized", err)
	}

	// Claim job -> Validating for pw-worker-01.
	if _, ok, err := execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "pw-worker-01"}); err != nil || !ok {
		t.Fatalf("ClaimNextJob: ok=%v err=%v", ok, err)
	}

	// Different worker_id cannot be issued a token.
	if _, err := execSvc.IssueWorkerTokenForActiveJob(ctx, job.ID, "pw-worker-02"); !errors.Is(err, execution.ErrWorkerUnauthorized) {
		t.Fatalf("issue wrong worker err = %v, want ErrWorkerUnauthorized", err)
	}

	// Active assigned worker gets Ed25519 JWT.
	tok1, err := execSvc.IssueWorkerTokenForActiveJob(ctx, job.ID, "pw-worker-01")
	if err != nil {
		t.Fatalf("IssueWorkerTokenForActiveJob: %v", err)
	}
	claims1, err := issuer.Verifier().ParseAndVerify(tok1.Token, h.clock.Now())
	if err != nil {
		t.Fatalf("verify tok1: %v", err)
	}

	// Advance clock by 3 minutes (still within timeout=600s + grace=300s) -> renewal succeeds.
	h.clock.Advance(3 * time.Minute)
	tok2, err := execSvc.RenewWorkerToken(ctx, claims1)
	if err != nil {
		t.Fatalf("RenewWorkerToken mid-execution: %v", err)
	}
	claims2, err := issuer.Verifier().ParseAndVerify(tok2.Token, h.clock.Now())
	if err != nil {
		t.Fatalf("verify tok2: %v", err)
	}
	if claims2.JWTID == claims1.JWTID || claims2.ExpiresAt <= claims1.ExpiresAt {
		t.Fatalf("expected rotated jti and extended exp: c1=%+v c2=%+v", claims1, claims2)
	}

	// Cannot renew past timeout (600s) + ingestion grace (300s).
	h.clock.Advance(14 * time.Minute)
	if _, err := execSvc.RenewWorkerToken(ctx, claims2); !errors.Is(err, execution.ErrWorkerRenewalWindowClosed) {
		t.Fatalf("renewal past ceiling err = %v, want ErrWorkerRenewalWindowClosed", err)
	}

	// Terminal job also blocks renewal.
	h.clock.Advance(-14 * time.Minute)
	if _, err := execSvc.Transition(ctx, job.ID, execution.StatusFailed, execution.TransitionOptions{}); err != nil {
		t.Fatalf("Transition Failed: %v", err)
	}
	if _, err := execSvc.RenewWorkerToken(ctx, claims2); !errors.Is(err, execution.ErrJobTerminal) {
		t.Fatalf("renewal on terminal job err = %v, want ErrJobTerminal", err)
	}
}

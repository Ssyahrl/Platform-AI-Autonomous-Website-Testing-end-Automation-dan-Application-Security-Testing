package execution

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

const (
	// WorkerTokenIssuerName identifies tokens signed by the SENTRIQ Control Plane.
	WorkerTokenIssuerName = "sentriq-control-plane"
	// WorkerTokenAudience identifies the worker ingestion API surface.
	WorkerTokenAudience = "sentriq-worker-ingest"
	// WorkerTokenRole pins the role claim for ephemeral worker credentials.
	WorkerTokenRole = "execution_worker"
	// DefaultWorkerTokenTTL is the default lifetime of a worker ingestion JWT (15 minutes).
	DefaultWorkerTokenTTL = 15 * time.Minute
	// MaxWorkerTokenTTL bounds single token lifetime (1 hour).
	MaxWorkerTokenTTL = 1 * time.Hour
	// WorkerIngestionGraceWindow permits short post-timeout upload/collection grace during active Collecting/Analyzing.
	WorkerIngestionGraceWindow = 5 * time.Minute
)

var (
	// ErrInvalidWorkerKey indicates the Ed25519 signing/verifying key material is malformed or all-zero.
	ErrInvalidWorkerKey = errors.New("execution: invalid Ed25519 worker signing key")
	// ErrInvalidWorkerToken indicates a worker JWT is malformed, unsigned, or bound to wrong claims.
	ErrInvalidWorkerToken = errors.New("execution: invalid worker authentication token")
	// ErrWorkerTokenExpired indicates a worker JWT has passed its expiration timestamp.
	ErrWorkerTokenExpired = errors.New("execution: worker authentication token has expired")
	// ErrWorkerUnauthorized indicates the authenticated worker does not own the execution lease.
	ErrWorkerUnauthorized = errors.New("execution: worker is not authorized for this execution")
	// ErrWorkerRenewalWindowClosed indicates the job exceeded its timeout + ingestion grace window.
	ErrWorkerRenewalWindowClosed = errors.New("execution: worker token renewal window has elapsed")
)

type edJWTHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

// WorkerTokenClaims defines the asymmetric EdDSA JWT payload issued exclusively by the Control Plane.
type WorkerTokenClaims struct {
	Issuer           string `json:"iss"`
	Audience         string `json:"aud"`
	Subject          string `json:"sub"`
	Role             string `json:"role"`
	ExecutionID      string `json:"execution_id"`
	WorkerID         string `json:"worker_id"`
	AttemptNumber    int    `json:"attempt_number"`
	VerifiedPlanHash string `json:"verified_plan_hash"`
	JWTID            string `json:"jti"`
	IssuedAt         int64  `json:"iat"`
	NotBefore        int64  `json:"nbf"`
	ExpiresAt        int64  `json:"exp"`
}

// WorkerTokenMintInput specifies exact execution bindings for a worker token.
type WorkerTokenMintInput struct {
	ExecutionID      string
	WorkerID         string
	AttemptNumber    int
	VerifiedPlanHash string
	TTL              time.Duration
}

// MintedWorkerToken bundles an opaque JWT string with its expiration metadata.
type MintedWorkerToken struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
	ExpiresIn int64     `json:"expires_in"`
}

// WorkerTokenVerifier verifies Ed25519 EdDSA worker JWTs using ONLY the public key.
type WorkerTokenVerifier struct {
	pub ed25519.PublicKey
}

// NewWorkerTokenVerifier constructs a public-key-only verifier (cannot mint tokens).
func NewWorkerTokenVerifier(pub ed25519.PublicKey) (*WorkerTokenVerifier, error) {
	if len(pub) != ed25519.PublicKeySize || isAllZeroBytes(pub) {
		return nil, ErrInvalidWorkerKey
	}
	cp := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(cp, pub)
	return &WorkerTokenVerifier{pub: cp}, nil
}

// ParseAndVerify verifies EdDSA signature pinning, issuer, audience, role, execution bindings, and TTL.
func (v *WorkerTokenVerifier) ParseAndVerify(rawToken string, now time.Time) (WorkerTokenClaims, error) {
	if v == nil || len(v.pub) != ed25519.PublicKeySize {
		return WorkerTokenClaims{}, ErrInvalidWorkerKey
	}
	parts := strings.Split(strings.TrimSpace(rawToken), ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return WorkerTokenClaims{}, ErrInvalidWorkerToken
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return WorkerTokenClaims{}, ErrInvalidWorkerToken
	}
	var hdr edJWTHeader
	hdrDec := json.NewDecoder(bytes.NewReader(headerBytes))
	hdrDec.DisallowUnknownFields()
	if err := hdrDec.Decode(&hdr); err != nil || hdrDec.More() {
		return WorkerTokenClaims{}, ErrInvalidWorkerToken
	}
	// Pin strictly to EdDSA to eliminate HS256 / alg=none confusion attacks.
	if hdr.Alg != "EdDSA" || hdr.Typ != "JWT" {
		return WorkerTokenClaims{}, ErrInvalidWorkerToken
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return WorkerTokenClaims{}, ErrInvalidWorkerToken
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	if !ed25519.Verify(v.pub, signingInput, sig) {
		return WorkerTokenClaims{}, ErrInvalidWorkerToken
	}

	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return WorkerTokenClaims{}, ErrInvalidWorkerToken
	}
	var claims WorkerTokenClaims
	claimsDec := json.NewDecoder(bytes.NewReader(claimsBytes))
	claimsDec.DisallowUnknownFields()
	if err := claimsDec.Decode(&claims); err != nil || claimsDec.More() {
		return WorkerTokenClaims{}, ErrInvalidWorkerToken
	}

	normExecID, ok := project.NormalizeUUID(claims.ExecutionID)
	if !ok {
		return WorkerTokenClaims{}, ErrInvalidWorkerToken
	}
	normWorkerID, err := NormalizeWorkerID(claims.WorkerID)
	if err != nil || claims.Subject != normWorkerID {
		return WorkerTokenClaims{}, ErrInvalidWorkerToken
	}
	if !planhash.IsValidSHA256Hex(claims.VerifiedPlanHash) {
		return WorkerTokenClaims{}, ErrInvalidWorkerToken
	}
	if claims.Issuer != WorkerTokenIssuerName ||
		claims.Audience != WorkerTokenAudience ||
		claims.Role != WorkerTokenRole ||
		(claims.AttemptNumber != 1 && claims.AttemptNumber != 2) ||
		strings.TrimSpace(claims.JWTID) == "" ||
		claims.IssuedAt <= 0 ||
		claims.ExpiresAt <= claims.IssuedAt {
		return WorkerTokenClaims{}, ErrInvalidWorkerToken
	}

	unixNow := now.UTC().Unix()
	if claims.NotBefore > 0 && unixNow < claims.NotBefore {
		return WorkerTokenClaims{}, ErrInvalidWorkerToken
	}
	if unixNow >= claims.ExpiresAt {
		return WorkerTokenClaims{}, ErrWorkerTokenExpired
	}

	claims.ExecutionID = normExecID
	claims.WorkerID = normWorkerID
	return claims, nil
}

// WorkerTokenIssuer mints short-lived Ed25519 JWTs exclusively inside the Control Plane.
type WorkerTokenIssuer struct {
	priv     ed25519.PrivateKey
	verifier *WorkerTokenVerifier
}

// GenerateWorkerSigningKeyPair creates an ephemeral in-memory Ed25519 keypair for Control Plane startup.
func GenerateWorkerSigningKeyPair() (*WorkerTokenIssuer, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate Ed25519 worker signing key: %w", err)
	}
	return NewWorkerTokenIssuer(priv)
}

// DecodeWorkerPrivateKeyBase64 decodes either a 32-byte Ed25519 seed or 64-byte private key.
func DecodeWorkerPrivateKeyBase64(raw string) (ed25519.PrivateKey, error) {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64", ErrInvalidWorkerKey)
	}
	switch len(decoded) {
	case ed25519.SeedSize:
		if isAllZeroBytes(decoded) {
			return nil, fmt.Errorf("%w: all-zero seed rejected", ErrInvalidWorkerKey)
		}
		priv := ed25519.NewKeyFromSeed(decoded)
		for i := range decoded {
			decoded[i] = 0
		}
		return priv, nil
	case ed25519.PrivateKeySize:
		if isAllZeroBytes(decoded) {
			return nil, fmt.Errorf("%w: all-zero private key rejected", ErrInvalidWorkerKey)
		}
		return ed25519.PrivateKey(decoded), nil
	default:
		return nil, fmt.Errorf("%w: expected 32-byte seed or 64-byte private key, got %d bytes", ErrInvalidWorkerKey, len(decoded))
	}
}

// NewWorkerTokenIssuerFromBase64 decodes base64 seed/private key and creates a WorkerTokenIssuer.
func NewWorkerTokenIssuerFromBase64(b64 string) (*WorkerTokenIssuer, error) {
	priv, err := DecodeWorkerPrivateKeyBase64(b64)
	if err != nil {
		return nil, err
	}
	return NewWorkerTokenIssuer(priv)
}

// NewWorkerTokenIssuer constructs a Control Plane Ed25519 token issuer + matching verifier.
func NewWorkerTokenIssuer(priv ed25519.PrivateKey) (*WorkerTokenIssuer, error) {
	if len(priv) != ed25519.PrivateKeySize || isAllZeroBytes(priv) {
		return nil, ErrInvalidWorkerKey
	}
	privCopy := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
	copy(privCopy, priv)

	pub, ok := privCopy.Public().(ed25519.PublicKey)
	if !ok {
		return nil, ErrInvalidWorkerKey
	}
	verifier, err := NewWorkerTokenVerifier(pub)
	if err != nil {
		return nil, err
	}
	return &WorkerTokenIssuer{
		priv:     privCopy,
		verifier: verifier,
	}, nil
}

// Verifier returns the public-key-only WorkerTokenVerifier.
func (i *WorkerTokenIssuer) Verifier() *WorkerTokenVerifier {
	if i == nil {
		return nil
	}
	return i.verifier
}

// PublicKey returns a copy of the Ed25519 public verifying key.
func (i *WorkerTokenIssuer) PublicKey() ed25519.PublicKey {
	if i == nil || i.verifier == nil {
		return nil
	}
	cp := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(cp, i.verifier.pub)
	return cp
}

// Mint signs a short-lived Ed25519 JWT strictly bound to execution_id, worker_id, attempt_number, and verified_plan_hash.
func (i *WorkerTokenIssuer) Mint(in WorkerTokenMintInput, now time.Time) (MintedWorkerToken, error) {
	if i == nil || len(i.priv) != ed25519.PrivateKeySize {
		return MintedWorkerToken{}, ErrInvalidWorkerKey
	}
	execID, ok := project.NormalizeUUID(in.ExecutionID)
	if !ok {
		return MintedWorkerToken{}, fmt.Errorf("%w: invalid execution_id", ErrValidation)
	}
	workerID, err := NormalizeWorkerID(in.WorkerID)
	if err != nil {
		return MintedWorkerToken{}, err
	}
	if in.AttemptNumber != 1 && in.AttemptNumber != 2 {
		return MintedWorkerToken{}, fmt.Errorf("%w: attempt_number must be 1 or 2", ErrValidation)
	}
	planHash := strings.ToLower(strings.TrimSpace(in.VerifiedPlanHash))
	if !planhash.IsValidSHA256Hex(planHash) {
		return MintedWorkerToken{}, fmt.Errorf("%w: invalid verified_plan_hash", ErrValidation)
	}

	ttl := in.TTL
	if ttl <= 0 {
		ttl = DefaultWorkerTokenTTL
	}
	if ttl > MaxWorkerTokenTTL {
		ttl = MaxWorkerTokenTTL
	}

	jtiBytes := make([]byte, 16)
	if _, err := rand.Read(jtiBytes); err != nil {
		return MintedWorkerToken{}, fmt.Errorf("generate worker token jti: %w", err)
	}

	utcNow := now.UTC()
	exp := utcNow.Add(ttl)
	hdrBytes, err := json.Marshal(edJWTHeader{Alg: "EdDSA", Typ: "JWT"})
	if err != nil {
		return MintedWorkerToken{}, err
	}
	claims := WorkerTokenClaims{
		Issuer:           WorkerTokenIssuerName,
		Audience:         WorkerTokenAudience,
		Subject:          workerID,
		Role:             WorkerTokenRole,
		ExecutionID:      execID,
		WorkerID:         workerID,
		AttemptNumber:    in.AttemptNumber,
		VerifiedPlanHash: planHash,
		JWTID:            hex.EncodeToString(jtiBytes),
		IssuedAt:         utcNow.Unix(),
		NotBefore:        utcNow.Unix(),
		ExpiresAt:        exp.Unix(),
	}
	claimsBytes, err := json.Marshal(claims)
	if err != nil {
		return MintedWorkerToken{}, err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." +
		base64.RawURLEncoding.EncodeToString(claimsBytes)
	sig := ed25519.Sign(i.priv, []byte(signingInput))

	return MintedWorkerToken{
		Token:     signingInput + "." + base64.RawURLEncoding.EncodeToString(sig),
		ExpiresAt: exp,
		ExpiresIn: int64(ttl.Seconds()),
	}, nil
}

// WithWorkerTokenIssuer configures asymmetric Ed25519 worker token issuance/renewal on Service.
func WithWorkerTokenIssuer(issuer *WorkerTokenIssuer, ttl time.Duration) ServiceOption {
	return func(s *Service) {
		s.workerTokenIssuer = issuer
		if ttl > 0 {
			s.workerTokenTTL = ttl
		}
	}
}

// IssueWorkerTokenForActiveJob mints a worker token strictly bound to an active job's claimed worker lease.
func (s *Service) IssueWorkerTokenForActiveJob(ctx context.Context, rawJobID, workerID string) (MintedWorkerToken, error) {
	if s.workerTokenIssuer == nil {
		return MintedWorkerToken{}, fmt.Errorf("%w: worker token issuer not configured", ErrValidation)
	}
	jobID, ok := project.NormalizeUUID(rawJobID)
	if !ok {
		return MintedWorkerToken{}, ErrValidation
	}
	normWorker, err := NormalizeWorkerID(workerID)
	if err != nil {
		return MintedWorkerToken{}, err
	}

	txCtx, cancel := s.withTxTimeout(ctx)
	defer cancel()

	tx, err := s.db.BeginTx(txCtx, nil)
	if err != nil {
		return MintedWorkerToken{}, fmt.Errorf("begin issue worker token tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	job, err := s.repo.LockForUpdateTx(txCtx, tx, jobID)
	if err != nil {
		return MintedWorkerToken{}, err
	}
	if err := validateWorkerLeaseBinding(job, normWorker, job.AttemptNumber, job.VerifiedPlanHash); err != nil {
		return MintedWorkerToken{}, err
	}

	now := s.Now()
	ttl := effectiveWorkerTokenTTL(job, now, s.workerTokenTTL)
	if ttl <= 0 {
		return MintedWorkerToken{}, ErrWorkerRenewalWindowClosed
	}

	minted, err := s.workerTokenIssuer.Mint(WorkerTokenMintInput{
		ExecutionID:      job.ID,
		WorkerID:         normWorker,
		AttemptNumber:    job.AttemptNumber,
		VerifiedPlanHash: job.VerifiedPlanHash,
		TTL:              ttl,
	}, now)
	if err != nil {
		return MintedWorkerToken{}, err
	}

	projID := job.ProjectID
	if _, err := s.audit.RecordTx(txCtx, tx, auditlog.EntryInput{
		EventType:  "execution.worker_token_issued",
		EntityType: "execution_jobs",
		EntityID:   job.ID,
		ProjectID:  &projID,
		Metadata: map[string]any{
			"worker_id":      normWorker,
			"attempt_number": job.AttemptNumber,
			"expires_at":     minted.ExpiresAt.UTC().Format(time.RFC3339),
		},
	}); err != nil {
		return MintedWorkerToken{}, fmt.Errorf("record execution.worker_token_issued audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return MintedWorkerToken{}, fmt.Errorf("commit issue worker token tx: %w", err)
	}
	return minted, nil
}

// RenewWorkerToken issues a fresh short-lived Ed25519 JWT only while the worker holds an active lease
// and the job has not exceeded its timeout + WorkerIngestionGraceWindow ceiling.
func (s *Service) RenewWorkerToken(ctx context.Context, claims WorkerTokenClaims) (MintedWorkerToken, error) {
	if s.workerTokenIssuer == nil {
		return MintedWorkerToken{}, fmt.Errorf("%w: worker token issuer not configured", ErrValidation)
	}
	jobID, ok := project.NormalizeUUID(claims.ExecutionID)
	if !ok {
		return MintedWorkerToken{}, ErrValidation
	}

	txCtx, cancel := s.withTxTimeout(ctx)
	defer cancel()

	tx, err := s.db.BeginTx(txCtx, nil)
	if err != nil {
		return MintedWorkerToken{}, fmt.Errorf("begin renew worker token tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	job, err := s.repo.LockForUpdateTx(txCtx, tx, jobID)
	if err != nil {
		return MintedWorkerToken{}, err
	}
	if err := validateWorkerLeaseBinding(job, claims.WorkerID, claims.AttemptNumber, claims.VerifiedPlanHash); err != nil {
		return MintedWorkerToken{}, err
	}

	now := s.Now()
	ttl := effectiveWorkerTokenTTL(job, now, s.workerTokenTTL)
	if ttl <= 0 {
		return MintedWorkerToken{}, ErrWorkerRenewalWindowClosed
	}

	minted, err := s.workerTokenIssuer.Mint(WorkerTokenMintInput{
		ExecutionID:      job.ID,
		WorkerID:         claims.WorkerID,
		AttemptNumber:    job.AttemptNumber,
		VerifiedPlanHash: job.VerifiedPlanHash,
		TTL:              ttl,
	}, now)
	if err != nil {
		return MintedWorkerToken{}, err
	}

	projID := job.ProjectID
	if _, err := s.audit.RecordTx(txCtx, tx, auditlog.EntryInput{
		EventType:  "execution.worker_token_renewed",
		EntityType: "execution_jobs",
		EntityID:   job.ID,
		ProjectID:  &projID,
		Metadata: map[string]any{
			"worker_id":      claims.WorkerID,
			"attempt_number": job.AttemptNumber,
			"previous_jti":   claims.JWTID,
			"expires_at":     minted.ExpiresAt.UTC().Format(time.RFC3339),
		},
	}); err != nil {
		return MintedWorkerToken{}, fmt.Errorf("record execution.worker_token_renewed audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return MintedWorkerToken{}, fmt.Errorf("commit renew worker token tx: %w", err)
	}
	return minted, nil
}

func validateWorkerLeaseBinding(job Job, workerID string, attemptNumber int, planHash string) error {
	if IsTerminal(job.Status) {
		return fmt.Errorf("%w: %w (status=%s)", ErrInvalidTransition, ErrJobTerminal, job.Status)
	}
	if !IsActive(job.Status) {
		return fmt.Errorf("%w: job status %q does not hold an active worker lease", ErrWorkerUnauthorized, job.Status)
	}
	if job.WorkerID == nil || *job.WorkerID != workerID {
		return fmt.Errorf("%w: worker identity mismatch", ErrWorkerUnauthorized)
	}
	if job.AttemptNumber != attemptNumber {
		return fmt.Errorf("%w: attempt number mismatch", ErrWorkerUnauthorized)
	}
	if !strings.EqualFold(job.VerifiedPlanHash, planHash) {
		return fmt.Errorf("%w: plan hash mismatch", ErrWorkerUnauthorized)
	}
	return nil
}

func effectiveWorkerTokenTTL(job Job, now time.Time, configuredTTL time.Duration) time.Duration {
	if configuredTTL <= 0 {
		configuredTTL = DefaultWorkerTokenTTL
	}
	if configuredTTL > MaxWorkerTokenTTL {
		configuredTTL = MaxWorkerTokenTTL
	}

	anchor := job.QueuedAt.UTC()
	if job.StartedAt != nil {
		anchor = job.StartedAt.UTC()
	}
	hardCeiling := anchor.Add(time.Duration(job.TimeoutSeconds)*time.Second + WorkerIngestionGraceWindow)
	remaining := hardCeiling.Sub(now.UTC())
	if remaining < time.Second {
		return 0
	}
	if remaining < configuredTTL {
		return remaining
	}
	return configuredTTL
}

func isAllZeroBytes(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}

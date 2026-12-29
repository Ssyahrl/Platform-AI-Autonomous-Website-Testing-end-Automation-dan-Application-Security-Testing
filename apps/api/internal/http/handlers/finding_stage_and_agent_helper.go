package handlers

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
	"github.com/sentriq/sentriq/apps/api/internal/secassessment"
	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
	"github.com/sentriq/sentriq/services/ai-orchestrator/agents"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
	"github.com/sentriq/sentriq/services/ai-orchestrator/vulnintel"
)

// ValidateEvidenceRequestDTO drives Stage 3 Proof of Impact assessment.
type ValidateEvidenceRequestDTO struct {
	ValidationMode          string                        `json:"validation_mode"`
	AuthorizedScopeVerified bool                          `json:"authorized_scope_verified"`
	ApprovalVerified        bool                          `json:"approval_verified"`
	NonDestructiveOnly      *bool                         `json:"non_destructive_only"`
	ExpectedBehavior        string                        `json:"expected_behavior"`
	ObservedBehavior        string                        `json:"observed_behavior"`
	ReproAttempts           int                           `json:"repro_attempts"`
	ReproSucceeded          int                           `json:"repro_succeeded"`
	ExpectedArtifactDigests map[string]string             `json:"expected_artifact_digests"`
	DeterministicValidator  *secassessment.ValidatorInput `json:"deterministic_validator,omitempty"`
	IdempotencyKey          *string                       `json:"idempotency_key"`
}

// ValidateEvidenceResponseDTO returns both the PoI report and the appended Stage 3 record.
type ValidateEvidenceResponseDTO struct {
	Idempotent              bool                              `json:"idempotent"`
	Report                  secassessment.ProofOfImpactReport `json:"report"`
	Verification            FindingVerificationDTO            `json:"verification"`
	DeterministicValidation *secassessment.ValidatorOutput    `json:"deterministic_validation,omitempty"`
}

// HumanConfirmRequestDTO drives Stage 4 human confirmation (actor always from auth context).
type HumanConfirmRequestDTO struct {
	DemonstratedImpact string   `json:"demonstrated_impact"`
	EvidenceRefs       []string `json:"evidence_refs"`
	IdempotencyKey     *string  `json:"idempotency_key"`
}

// StatusOverrideRequestDTO drives authorized Stage 4 status override (actor always from auth context).
type StatusOverrideRequestDTO struct {
	TargetStatus       string   `json:"target_status"`
	DemonstratedImpact string   `json:"demonstrated_impact"`
	EvidenceRefs       []string `json:"evidence_refs"`
	IdempotencyKey     *string  `json:"idempotency_key"`
}

// AITriageRequestDTO optionally specifies a user-owned model config ID or confidentiality flag.
type AITriageRequestDTO struct {
	ModelConfigID *string `json:"model_config_id"`
	Confidential  *bool   `json:"confidential"`
}

// completerProviderAdapter adapts secassessment.AICompleter to orch.Provider for SecurityAgent / SourceAuditAgent.
type completerProviderAdapter struct {
	completer secassessment.AICompleter
	caller    router.Caller
	modelID   string
	conf      bool
	task      string
}

func (a completerProviderAdapter) Check(context.Context) orch.CheckResult {
	return orch.CheckResult{Status: orch.StatusConnected}
}

func (a completerProviderAdapter) Chat(ctx context.Context, req orch.ChatRequest) (orch.ChatResponse, error) {
	if a.completer == nil {
		return orch.ChatResponse{}, errors.New("AI completer unavailable")
	}
	sel := router.Selection{
		ConfigID:     a.modelID,
		Task:         a.task,
		Confidential: a.conf,
	}
	resp, _, err := a.completer.Complete(ctx, a.caller, sel, req)
	if err != nil {
		return orch.ChatResponse{}, err
	}
	return resp, nil
}

func resolveIdempKey(r *http.Request, bodyKey *string) (string, bool) {
	k := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if bodyKey != nil && strings.TrimSpace(*bodyKey) != "" {
		k = strings.TrimSpace(*bodyKey)
	}
	if k == "" {
		return generateDefaultIdempKey(), true
	}
	return k, isValidIdempotencyKey(k)
}

func writeStageError(w http.ResponseWriter, r *http.Request, logger *slog.Logger, logEvent string, err error) {
	switch {
	case errors.Is(err, secassessment.ErrParentFindingNotFound), errors.Is(err, secassessment.ErrVerificationNotFound):
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Finding or prior verification record not found", nil)
	case errors.Is(err, secassessment.ErrRawFindingDigestMismatch):
		httpx.WriteError(w, r, http.StatusConflict, "RAW_FINDING_DIGEST_MISMATCH", "Raw scanner finding digest mismatch detected; operation rejected fail-closed", nil)
	case errors.Is(err, secassessment.ErrLLMCannotConfirm), errors.Is(err, secassessment.ErrPolicyDenied):
		httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "Actor is not permitted to perform this lifecycle transition", nil)
	case errors.Is(err, secassessment.ErrEvidenceRequired), errors.Is(err, secassessment.ErrInvalidAssessmentOp):
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", err.Error(), nil)
	default:
		logger.Error(logEvent, slog.Any("error", err))
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Stage lifecycle operation failed", nil)
	}
}

func serveValidateEvidence(
	w http.ResponseWriter,
	r *http.Request,
	store *secassessment.VerificationStore,
	reg *vulnintel.Registry,
	blobVerifier secassessment.BlobIntegrityVerifier,
	projectID, sourceTable, findingID string,
	logger *slog.Logger,
) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if store == nil || reg == nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "VERIFICATION_STORE_UNAVAILABLE", "Stage 3 Proof of Impact service unavailable", nil)
		return
	}
	var req ValidateEvidenceRequestDTO
	if r.Body != nil && r.ContentLength != 0 {
		status, code, msg, decOK := httpx.DecodeStrictJSON(w, r, &req)
		if !decOK {
			httpx.WriteError(w, r, status, code, msg, nil)
			return
		}
	}
	idempKey, validKey := resolveIdempKey(r, req.IdempotencyKey)
	if !validKey {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid Idempotency-Key", nil)
		return
	}
	mode := secassessment.ValidationModePassive
	if strings.EqualFold(strings.TrimSpace(req.ValidationMode), string(secassessment.ValidationModeAuthorizedLab)) {
		mode = secassessment.ValidationModeAuthorizedLab
	}
	nonDestructive := true
	if req.NonDestructiveOnly != nil {
		nonDestructive = *req.NonDestructiveOnly
	}
	expectedBehavior := req.ExpectedBehavior
	observedBehavior := req.ObservedBehavior
	reproAttempts := req.ReproAttempts
	reproSucceeded := req.ReproSucceeded
	var detValOut *secassessment.ValidatorOutput
	if req.DeterministicValidator != nil {
		detIn := *req.DeterministicValidator
		// Enforce authorization preconditions from the Stage 3 request; never let nested input bypass them.
		detIn.ScopeVerified = req.AuthorizedScopeVerified
		detIn.ApprovalVerified = req.ApprovalVerified
		if mode == secassessment.ValidationModeAuthorizedLab {
			detIn.IsPrivateLab = true
		}
		out := secassessment.RunDeterministicValidator(detIn)
		if out.ImplementationStatus == "UNSUPPORTED" {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", out.ActualBehavior, nil)
			return
		}
		detValOut = &out
		expectedBehavior = out.ExpectedBehavior
		observedBehavior = out.ActualBehavior
		if reproAttempts < 1 {
			reproAttempts = 1
		}
		if out.ValidationStatus == secassessment.DetStatusValidated && reproSucceeded < 1 {
			reproSucceeded = 1
		}
		if out.ValidationStatus == secassessment.DetStatusNotValidated {
			reproSucceeded = 0
		}
	}

	uid := u.ID
	report, rec, idempotent, err := store.AssessAndPersistEvidenceValidation(r.Context(), reg, secassessment.AssessAndPersistProofOfImpactInput{
		ProjectID:               projectID,
		SourceTable:             sourceTable,
		FindingID:               findingID,
		ValidatorActor:          "human:" + u.ID,
		UserID:                  &uid,
		ValidationMode:          mode,
		AuthorizedScopeVerified: req.AuthorizedScopeVerified,
		ApprovalVerified:        req.ApprovalVerified,
		NonDestructiveOnly:      nonDestructive,
		ExpectedBehavior:        expectedBehavior,
		ObservedBehavior:        observedBehavior,
		ReproAttempts:           reproAttempts,
		ReproSucceeded:          reproSucceeded,
		ExpectedArtifactDigests: req.ExpectedArtifactDigests,
		BlobVerifier:            blobVerifier,
		DeterministicValidation: detValOut,
		IdempotencyKey:          &idempKey,
	})
	if err != nil {
		writeStageError(w, r, logger, "stage3_validate_evidence_failed", err)
		return
	}
	code := http.StatusCreated
	if idempotent {
		code = http.StatusOK
	}
	httpx.WriteJSON(w, code, ValidateEvidenceResponseDTO{
		Idempotent:              idempotent,
		Report:                  report,
		Verification:            toFindingVerificationDTO(rec),
		DeterministicValidation: detValOut,
	})
}

func serveConfirmFinding(
	w http.ResponseWriter,
	r *http.Request,
	store *secassessment.VerificationStore,
	projectID, sourceTable, findingID string,
	logger *slog.Logger,
) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if store == nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "VERIFICATION_STORE_UNAVAILABLE", "Verification store unavailable", nil)
		return
	}
	var req HumanConfirmRequestDTO
	status, code, msg, decOK := httpx.DecodeStrictJSON(w, r, &req)
	if !decOK {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	idempKey, validKey := resolveIdempKey(r, req.IdempotencyKey)
	if !validKey {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid Idempotency-Key", nil)
		return
	}
	actor := "human:" + u.ID
	rec, idempotent, err := store.PersistHumanConfirmation(r.Context(), secassessment.HumanConfirmationInput{
		ProjectID:          projectID,
		SourceTable:        sourceTable,
		FindingID:          findingID,
		UserID:             u.ID,
		ActorIdentity:      actor,
		DemonstratedImpact: strings.TrimSpace(req.DemonstratedImpact),
		IdempotencyKey:     &idempKey,
	})
	if err != nil {
		writeStageError(w, r, logger, "stage4_confirm_failed", err)
		return
	}
	httpCode := http.StatusCreated
	if idempotent {
		httpCode = http.StatusOK
	}
	httpx.WriteJSON(w, httpCode, VerifyIdentifiersResponseDTO{
		Idempotent:   idempotent,
		Verification: toFindingVerificationDTO(rec),
	})
}

func serveStatusOverride(
	w http.ResponseWriter,
	r *http.Request,
	store *secassessment.VerificationStore,
	projectID, sourceTable, findingID string,
	logger *slog.Logger,
) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if store == nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "VERIFICATION_STORE_UNAVAILABLE", "Verification store unavailable", nil)
		return
	}
	var req StatusOverrideRequestDTO
	status, code, msg, decOK := httpx.DecodeStrictJSON(w, r, &req)
	if !decOK {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	idempKey, validKey := resolveIdempKey(r, req.IdempotencyKey)
	if !validKey {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid Idempotency-Key", nil)
		return
	}
	actor := "human:" + u.ID
	targetStatus := secassessment.ConfirmationStageStatus(strings.ToUpper(strings.TrimSpace(req.TargetStatus)))
	rec, idempotent, err := store.PersistStatusOverride(r.Context(), secassessment.StatusOverrideInput{
		ProjectID:      projectID,
		SourceTable:    sourceTable,
		FindingID:      findingID,
		UserID:         u.ID,
		ActorIdentity:  actor,
		Status:         targetStatus,
		Reason:         strings.TrimSpace(req.DemonstratedImpact),
		IdempotencyKey: &idempKey,
	})
	if err != nil {
		writeStageError(w, r, logger, "stage4_status_override_failed", err)
		return
	}
	httpCode := http.StatusCreated
	if idempotent {
		httpCode = http.StatusOK
	}
	httpx.WriteJSON(w, httpCode, VerifyIdentifiersResponseDTO{
		Idempotent:   idempotent,
		Verification: toFindingVerificationDTO(rec),
	})
}

func serveTriageSecurityFinding(
	w http.ResponseWriter,
	r *http.Request,
	verifier *secassessment.AIIdentifierVerifier,
	in agents.SecurityFindingInput,
	timeout time.Duration,
) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if dl, hasDL := r.Context().Deadline(); hasDL {
		_ = http.NewResponseController(w).SetWriteDeadline(dl.Add(2 * time.Second))
	}
	var req AITriageRequestDTO
	if r.Body != nil && r.ContentLength != 0 {
		status, code, msg, decOK := httpx.DecodeStrictJSON(w, r, &req)
		if !decOK {
			httpx.WriteError(w, r, status, code, msg, nil)
			return
		}
	}
	modelID := ""
	if req.ModelConfigID != nil {
		modelID = strings.TrimSpace(*req.ModelConfigID)
	}
	conf := false
	if req.Confidential != nil {
		conf = *req.Confidential
	}
	var provider orch.Provider
	if verifier != nil && verifier.Completer != nil {
		provider = completerProviderAdapter{
			completer: verifier.Completer,
			caller:    router.Caller{UserID: u.ID, IsOwner: u.IsOwner},
			modelID:   modelID,
			conf:      conf,
			task:      "security_triage",
		}
	}
	agent := &agents.SecurityAgent{Provider: provider, Timeout: timeout}
	httpx.WriteJSON(w, http.StatusOK, agent.Analyze(r.Context(), in))
}

func serveReviewSourceAuditFinding(
	w http.ResponseWriter,
	r *http.Request,
	verifier *secassessment.AIIdentifierVerifier,
	in agents.SourceAuditFindingInput,
	verifyLine agents.RepoLineVerifier,
	timeout time.Duration,
) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if dl, hasDL := r.Context().Deadline(); hasDL {
		_ = http.NewResponseController(w).SetWriteDeadline(dl.Add(2 * time.Second))
	}
	var req AITriageRequestDTO
	if r.Body != nil && r.ContentLength != 0 {
		status, code, msg, decOK := httpx.DecodeStrictJSON(w, r, &req)
		if !decOK {
			httpx.WriteError(w, r, status, code, msg, nil)
			return
		}
	}
	modelID := ""
	if req.ModelConfigID != nil {
		modelID = strings.TrimSpace(*req.ModelConfigID)
	}
	conf := true // Source audit defaults to confidential (fail-closed local-only routing).
	if req.Confidential != nil {
		conf = *req.Confidential
	}
	if conf {
		in.PrivacyLevel = agents.PrivacyConfidential
	}
	var provider orch.Provider
	providerKind := ""
	if verifier != nil && verifier.Completer != nil {
		isLocal := true
		if insp, ok := verifier.Completer.(secassessment.CandidateLocalityInspector); ok && modelID != "" {
			if localFlag, known := insp.IsLocalSelection(r.Context(), router.Caller{UserID: u.ID, IsOwner: u.IsOwner}, router.Selection{ConfigID: modelID, Confidential: conf}); known {
				isLocal = localFlag
			}
		}
		if isLocal {
			providerKind = orch.KindOllama
		} else {
			providerKind = orch.KindOpenAI
		}
		provider = completerProviderAdapter{
			completer: verifier.Completer,
			caller:    router.Caller{UserID: u.ID, IsOwner: u.IsOwner},
			modelID:   modelID,
			conf:      conf,
			task:      "source_audit",
		}
	}
	agent := &agents.SourceAuditAgent{
		Provider:     provider,
		ProviderKind: providerKind,
		VerifyLine:   verifyLine,
		Timeout:      timeout,
	}
	httpx.WriteJSON(w, http.StatusOK, agent.Review(r.Context(), in))
}

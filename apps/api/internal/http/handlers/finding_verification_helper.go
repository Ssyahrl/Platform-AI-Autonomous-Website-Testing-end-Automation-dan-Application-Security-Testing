package handlers

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
	"github.com/sentriq/sentriq/apps/api/internal/secassessment"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
)

// VerifyIdentifiersRequestDTO defines the strict request payload for on-demand AI identifier verification.
// Actor identity is ALWAYS resolved server-side from authenticated context — never from request body.
type VerifyIdentifiersRequestDTO struct {
	ModelConfigID  *string  `json:"model_config_id"`
	Confidential   *bool    `json:"confidential"`
	ProposedIDs    []string `json:"proposed_ids"`
	IdempotencyKey *string  `json:"idempotency_key"`
}

// FindingVerificationDTO exposes append-only E7-T04-2A verification state without prompts or secrets.
type FindingVerificationDTO struct {
	ID                       string                               `json:"id"`
	ProjectID                string                               `json:"project_id"`
	SourceTable              string                               `json:"source_table"`
	FindingID                string                               `json:"finding_id"`
	VerificationSeq          int64                                `json:"verification_seq"`
	PriorVerificationSeq     *int64                               `json:"prior_verification_seq"`
	RecordKind               string                               `json:"record_kind"`
	RawFindingDigestVersion  string                               `json:"raw_finding_digest_version"`
	RawFindingDigest         string                               `json:"raw_finding_digest"`
	RawFindingIntegrity      string                               `json:"raw_finding_integrity,omitempty"`
	TaxonomyVersion          string                               `json:"taxonomy_version"`
	RegistryVulnerabilityID  *string                              `json:"registry_vulnerability_id"`
	RegistryMatched          bool                                 `json:"registry_matched"`
	RegistryDomain           *string                              `json:"registry_domain"`
	MappingStatus            string                               `json:"mapping_status"`
	DetectionStatus          string                               `json:"detection_status"`
	AIVerificationStatus     string                               `json:"ai_verification_status"`
	EvidenceValidationStatus string                               `json:"evidence_validation_status"`
	ConfirmationStatus       string                               `json:"confirmation_status"`
	EvidenceRefs             []string                             `json:"evidence_refs"`
	MappedIdentifiers        []secassessment.IdentifierProvenance `json:"mapped_identifiers"`
	InvalidIdentifiers       []secassessment.IdentifierProvenance `json:"invalid_identifiers"`
	TaxonomyConflicts        []string                             `json:"taxonomy_conflicts"`
	DemonstratedImpact       *string                              `json:"demonstrated_impact"`
	AISchemaVersion          *string                              `json:"ai_schema_version"`
	AIPromptVersion          *string                              `json:"ai_prompt_version"`
	AIVerdict                *string                              `json:"ai_verdict"`
	AIAcceptedIdentifiers    []string                             `json:"ai_accepted_identifiers"`
	AIRejectedIdentifiers    []string                             `json:"ai_rejected_identifiers"`
	AITaxonomyMatches        *bool                                `json:"ai_taxonomy_matches"`
	AIConfidence             *string                              `json:"ai_confidence"`
	AIConfidenceScore        *float64                             `json:"ai_confidence_score"`
	AIRationaleRedacted      *string                              `json:"ai_rationale_redacted"`
	DeterministicFallback    bool                                 `json:"deterministic_fallback"`
	AIFallbackReason         *string                              `json:"ai_fallback_reason"`
	AIProviderUsed           *string                              `json:"ai_provider_used"`
	AIModelUsed              *string                              `json:"ai_model_used"`
	AITokensIn               int                                  `json:"ai_tokens_in"`
	AITokensOut              int                                  `json:"ai_tokens_out"`
	AIAttempts               int                                  `json:"ai_attempts"`
	VerificationActor        string                               `json:"verification_actor"`
	RequestedByUserID        *string                              `json:"requested_by_user_id"`
	EvidenceValidatedBy      *string                              `json:"evidence_validated_by"`
	EvidenceValidatedAt      *string                              `json:"evidence_validated_at"`
	ConfirmedByIdentity      *string                              `json:"confirmed_by_identity"`
	ConfirmedByUserID        *string                              `json:"confirmed_by_user_id"`
	ConfirmedAt              *string                              `json:"confirmed_at"`
	VerifiedAt               string                               `json:"verified_at"`
	CreatedAt                string                               `json:"created_at"`
}

// FindingVerificationLatestResponseDTO matches OpenAPI FindingVerificationLatestResponse.
type FindingVerificationLatestResponseDTO struct {
	SourceTable             string                         `json:"source_table"`
	FindingID               string                         `json:"finding_id"`
	ProjectID               string                         `json:"project_id"`
	Latest                  *FindingVerificationDTO        `json:"latest"`
	HistoryCount            int                            `json:"history_count"`
	DeterministicValidation *secassessment.ValidatorOutput `json:"deterministic_validation,omitempty"`
}

// FindingVerificationHistoryResponseDTO matches OpenAPI FindingVerificationHistoryResponse.
type FindingVerificationHistoryResponseDTO struct {
	SourceTable string                   `json:"source_table"`
	FindingID   string                   `json:"finding_id"`
	ProjectID   string                   `json:"project_id"`
	Items       []FindingVerificationDTO `json:"items"`
	Total       int                      `json:"total"`
}

// VerifyIdentifiersResponseDTO matches OpenAPI VerifyIdentifiersResponse.
type VerifyIdentifiersResponseDTO struct {
	Idempotent   bool                   `json:"idempotent"`
	Verification FindingVerificationDTO `json:"verification"`
}

func toFindingVerificationDTO(r secassessment.VerificationRecord) FindingVerificationDTO {
	var evAt, cfmAt *string
	if r.EvidenceValidatedAt != nil {
		s := r.EvidenceValidatedAt.UTC().Format(time.RFC3339Nano)
		evAt = &s
	}
	if r.ConfirmedAt != nil {
		s := r.ConfirmedAt.UTC().Format(time.RFC3339Nano)
		cfmAt = &s
	}
	evRefs := r.EvidenceRefs
	if evRefs == nil {
		evRefs = []string{}
	}
	mapped := r.MappedIdentifiers
	if mapped == nil {
		mapped = []secassessment.IdentifierProvenance{}
	}
	invalid := r.InvalidIdentifiers
	if invalid == nil {
		invalid = []secassessment.IdentifierProvenance{}
	}
	conflicts := r.TaxonomyConflicts
	if conflicts == nil {
		conflicts = []string{}
	}
	aiAcc := r.AIAcceptedIdentifiers
	if aiAcc == nil {
		aiAcc = []string{}
	}
	aiRej := r.AIRejectedIdentifiers
	if aiRej == nil {
		aiRej = []string{}
	}
	return FindingVerificationDTO{
		ID:                       r.ID,
		ProjectID:                r.ProjectID,
		SourceTable:              r.SourceTable,
		FindingID:                r.FindingID,
		VerificationSeq:          r.VerificationSeq,
		PriorVerificationSeq:     r.PriorVerificationSeq,
		RecordKind:               r.RecordKind,
		RawFindingDigestVersion:  r.RawFindingDigestVersion,
		RawFindingDigest:         r.RawFindingDigest,
		RawFindingIntegrity:      string(r.RawFindingIntegrity),
		TaxonomyVersion:          r.TaxonomyVersion,
		RegistryVulnerabilityID:  r.RegistryVulnerabilityID,
		RegistryMatched:          r.RegistryMatched,
		RegistryDomain:           r.RegistryDomain,
		MappingStatus:            string(r.MappingStatus),
		DetectionStatus:          string(r.DetectionStatus),
		AIVerificationStatus:     string(r.AIVerificationStatus),
		EvidenceValidationStatus: string(r.EvidenceValidationStatus),
		ConfirmationStatus:       string(r.ConfirmationStatus),
		EvidenceRefs:             evRefs,
		MappedIdentifiers:        mapped,
		InvalidIdentifiers:       invalid,
		TaxonomyConflicts:        conflicts,
		DemonstratedImpact:       r.DemonstratedImpact,
		AISchemaVersion:          r.AISchemaVersion,
		AIPromptVersion:          r.AIPromptVersion,
		AIVerdict:                r.AIVerdict,
		AIAcceptedIdentifiers:    aiAcc,
		AIRejectedIdentifiers:    aiRej,
		AITaxonomyMatches:        r.AITaxonomyMatches,
		AIConfidence:             r.AIConfidence,
		AIConfidenceScore:        r.AIConfidenceScore,
		AIRationaleRedacted:      r.AIRationaleRedacted,
		DeterministicFallback:    r.DeterministicFallback,
		AIFallbackReason:         r.AIFallbackReason,
		AIProviderUsed:           r.AIProviderUsed,
		AIModelUsed:              r.AIModelUsed,
		AITokensIn:               r.AITokensIn,
		AITokensOut:              r.AITokensOut,
		AIAttempts:               r.AIAttempts,
		VerificationActor:        r.VerificationActor,
		RequestedByUserID:        r.RequestedByUserID,
		EvidenceValidatedBy:      r.EvidenceValidatedBy,
		EvidenceValidatedAt:      evAt,
		ConfirmedByIdentity:      r.ConfirmedByIdentity,
		ConfirmedByUserID:        r.ConfirmedByUserID,
		ConfirmedAt:              cfmAt,
		VerifiedAt:               r.VerifiedAt.UTC().Format(time.RFC3339Nano),
		CreatedAt:                r.CreatedAt.UTC().Format(time.RFC3339Nano),
	}
}

func isValidIdempotencyKey(k string) bool {
	if len(k) == 0 || len(k) > 128 {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == ':' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func generateDefaultIdempKey() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "reverify-" + hex.EncodeToString(b[:])
}

func serveGetLatestVerification(
	w http.ResponseWriter,
	r *http.Request,
	store *secassessment.VerificationStore,
	projectID, sourceTable, findingID string,
	logger *slog.Logger,
) {
	if store == nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "VERIFICATION_STORE_UNAVAILABLE", "Verification store is not configured", nil)
		return
	}
	rec, err := store.GetLatestVerification(r.Context(), projectID, sourceTable, findingID)
	if errors.Is(err, secassessment.ErrVerificationNotFound) {
		httpx.WriteJSON(w, http.StatusOK, FindingVerificationLatestResponseDTO{
			SourceTable:  sourceTable,
			FindingID:    findingID,
			ProjectID:    projectID,
			Latest:       nil,
			HistoryCount: 0,
		})
		return
	}
	if err != nil {
		if errors.Is(err, secassessment.ErrParentFindingNotFound) {
			httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Finding not found", nil)
			return
		}
		logger.Error("finding_verification_latest_failed", slog.String("source_table", sourceTable), slog.String("error", err.Error()))
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load verification status", nil)
		return
	}
	dto := toFindingVerificationDTO(rec)
	detVal, _ := store.GetLatestDeterministicValidation(r.Context(), projectID, sourceTable, findingID)
	httpx.WriteJSON(w, http.StatusOK, FindingVerificationLatestResponseDTO{
		SourceTable:             sourceTable,
		FindingID:               findingID,
		ProjectID:               projectID,
		Latest:                  &dto,
		HistoryCount:            int(rec.VerificationSeq),
		DeterministicValidation: detVal,
	})
}

func serveListVerificationHistory(
	w http.ResponseWriter,
	r *http.Request,
	store *secassessment.VerificationStore,
	projectID, sourceTable, findingID string,
	logger *slog.Logger,
) {
	if store == nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "VERIFICATION_STORE_UNAVAILABLE", "Verification store is not configured", nil)
		return
	}
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 200 {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Query parameter 'limit' must be between 1 and 200", nil)
			return
		}
		limit = n
	}
	rows, err := store.ListVerificationHistory(r.Context(), projectID, sourceTable, findingID, limit)
	if err != nil {
		logger.Error("finding_verification_history_failed", slog.String("source_table", sourceTable), slog.String("error", err.Error()))
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load verification history", nil)
		return
	}
	items := make([]FindingVerificationDTO, 0, len(rows))
	for _, rec := range rows {
		items = append(items, toFindingVerificationDTO(rec))
	}
	httpx.WriteJSON(w, http.StatusOK, FindingVerificationHistoryResponseDTO{
		SourceTable: sourceTable,
		FindingID:   findingID,
		ProjectID:   projectID,
		Items:       items,
		Total:       len(items),
	})
}

func serveVerifyIdentifiers(
	w http.ResponseWriter,
	r *http.Request,
	store *secassessment.VerificationStore,
	verifier *secassessment.AIIdentifierVerifier,
	projectID, sourceTable, findingID string,
	logger *slog.Logger,
) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if store == nil || verifier == nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "VERIFICATION_STORE_UNAVAILABLE", "Identifier verification service is not configured", nil)
		return
	}
	// Extend ONLY this response's write deadline to match the bounded route context deadline
	// (never disabling WriteTimeout) so local model cold-load responses serialize cleanly.
	if dl, ok := r.Context().Deadline(); ok {
		_ = http.NewResponseController(w).SetWriteDeadline(dl.Add(2 * time.Second))
	}

	var req VerifyIdentifiersRequestDTO
	if r.Body != nil && r.ContentLength != 0 {
		status, code, msg, decOK := httpx.DecodeStrictJSON(w, r, &req)
		if !decOK {
			httpx.WriteError(w, r, status, code, msg, nil)
			return
		}
	}

	modelCfgID := ""
	if req.ModelConfigID != nil {
		modelCfgID = strings.TrimSpace(*req.ModelConfigID)
	}
	confidential := false
	if req.Confidential != nil {
		confidential = *req.Confidential
	}
	if len(req.ProposedIDs) > 25 {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Field 'proposed_ids' cannot exceed 25 entries", nil)
		return
	}

	idempKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if req.IdempotencyKey != nil && strings.TrimSpace(*req.IdempotencyKey) != "" {
		idempKey = strings.TrimSpace(*req.IdempotencyKey)
	}
	if idempKey == "" {
		idempKey = generateDefaultIdempKey()
	} else if !isValidIdempotencyKey(idempKey) {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Idempotency key must match ^[A-Za-z0-9._:-]+$ (1..128 chars)", nil)
		return
	}

	rec, idempotent, err := store.VerifyAndPersistAIIdentifiers(
		r.Context(),
		verifier,
		router.Caller{UserID: u.ID, IsOwner: u.IsOwner},
		projectID,
		sourceTable,
		findingID,
		modelCfgID,
		confidential,
		req.ProposedIDs,
		&idempKey,
	)
	if err != nil {
		switch {
		case errors.Is(err, secassessment.ErrParentFindingNotFound):
			httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Finding not found", nil)
		case errors.Is(err, secassessment.ErrRawFindingDigestMismatch):
			httpx.WriteError(w, r, http.StatusConflict, "RAW_FINDING_DIGEST_MISMATCH", "Raw scanner finding digest mismatch detected; verification rejected fail-closed", nil)
		case errors.Is(err, secassessment.ErrPolicyDenied):
			httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "Caller is not permitted to verify this finding", nil)
		case errors.Is(err, secassessment.ErrInvalidAssessmentOp):
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid verification request", nil)
		default:
			logger.Error("finding_verify_identifiers_failed", slog.String("source_table", sourceTable), slog.String("error", err.Error()))
			httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to verify finding identifiers", nil)
		}
		return
	}

	statusCode := http.StatusOK
	if !idempotent {
		statusCode = http.StatusCreated
	}
	httpx.WriteJSON(w, statusCode, VerifyIdentifiersResponseDTO{
		Idempotent:   idempotent,
		Verification: toFindingVerificationDTO(rec),
	})
}

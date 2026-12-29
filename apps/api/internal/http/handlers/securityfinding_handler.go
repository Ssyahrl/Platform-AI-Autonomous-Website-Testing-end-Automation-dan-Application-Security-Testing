package handlers

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/sentriq/sentriq/apps/api/internal/export"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/secassessment"
	"github.com/sentriq/sentriq/apps/api/internal/securityfinding"
	"github.com/sentriq/sentriq/services/ai-orchestrator/agents"
	"github.com/sentriq/sentriq/services/ai-orchestrator/vulnintel"
)

// SecurityFindingHandler serves /projects/{projectId}/security-findings* and /security-findings/{findingId} endpoints.
type SecurityFindingHandler struct {
	svc          *securityfinding.Service
	verStore     *secassessment.VerificationStore
	verifier     *secassessment.AIIdentifierVerifier
	blobVerifier secassessment.BlobIntegrityVerifier
	logger       *slog.Logger
}

// WithBlobVerifier attaches optional physical LocalFSStore re-hashing for Stage 3 Proof of Impact.
func (h *SecurityFindingHandler) WithBlobVerifier(bv secassessment.BlobIntegrityVerifier) *SecurityFindingHandler {
	h.blobVerifier = bv
	return h
}

// WithVerification attaches the append-only VerificationStore and AIIdentifierVerifier.
func (h *SecurityFindingHandler) WithVerification(store *secassessment.VerificationStore, verifier *secassessment.AIIdentifierVerifier) *SecurityFindingHandler {
	h.verStore = store
	h.verifier = verifier
	return h
}

func NewSecurityFindingHandler(svc *securityfinding.Service, logger *slog.Logger) *SecurityFindingHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &SecurityFindingHandler{svc: svc, logger: logger}
}

type UpdateSecurityFindingRequestDTO struct {
	Status     *string `json:"status"`
	Confidence *string `json:"confidence"`
	TriageNote *string `json:"triage_note"`
}

type SecurityFindingDTO struct {
	ID                string  `json:"id"`
	ProjectID         string  `json:"project_id"`
	ExecutionResultID string  `json:"execution_result_id"`
	ToolSource        string  `json:"tool_source"`
	RuleOrTemplateID  string  `json:"rule_or_template_id"`
	Title             string  `json:"title"`
	Description       string  `json:"description"`
	Severity          string  `json:"severity"`
	Confidence        string  `json:"confidence"`
	CWEID             *string `json:"cwe_id"`
	OWASPCategory     *string `json:"owasp_category"`
	AffectedURL       string  `json:"affected_url"`
	HTTPMethod        *string `json:"http_method"`
	AffectedParameter *string `json:"affected_parameter"`
	EvidenceSnippet   string  `json:"evidence_snippet"`
	Remediation       string  `json:"remediation"`
	Status            string  `json:"status"`
	TriageNote        string  `json:"triage_note"`
	Fingerprint       *string `json:"fingerprint"`
	CreatedAt         string  `json:"created_at"`
	UpdatedAt         string  `json:"updated_at"`
}

type SecurityFindingDetailDTO struct {
	SecurityFindingDTO
	Evidence []EvidenceItemDTO `json:"evidence"`
}

type PaginatedSecurityFindingsDTO struct {
	Items      []SecurityFindingDTO       `json:"items"`
	Summary    map[string]int             `json:"summary"`
	Pagination securityfinding.Pagination `json:"pagination"`
}

func (h *SecurityFindingHandler) RequireValidFindingID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := project.NormalizeUUID(chi.URLParam(r, "findingId")); !ok {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Path parameter 'findingId' must be a valid UUID", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *SecurityFindingHandler) LookupOwner(ctx context.Context, r *http.Request) (string, error) {
	if h.svc == nil {
		return "", errors.New("securityfinding service unavailable")
	}
	ownerID, err := h.svc.LookupFindingOwnerID(ctx, chi.URLParam(r, "findingId"))
	if errors.Is(err, securityfinding.ErrNotFound) {
		return "", middleware.ErrResourceNotFound
	}
	return ownerID, err
}

func (h *SecurityFindingHandler) HandleList(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Security finding service unavailable", nil)
		return
	}
	filter, msg, ok := parseSecurityFindingListFilter(r)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", msg, nil)
		return
	}
	res, err := h.svc.List(r.Context(), u.ID, chi.URLParam(r, "projectId"), filter)
	if err != nil {
		h.writeError(w, r, "security_finding_list_failed_internal", err)
		return
	}
	items := make([]SecurityFindingDTO, 0, len(res.Items))
	for _, it := range res.Items {
		items = append(items, toSecurityFindingDTO(it))
	}
	httpx.WriteJSON(w, http.StatusOK, PaginatedSecurityFindingsDTO{
		Items:      items,
		Summary:    res.Summary,
		Pagination: res.Pagination,
	})
}

func (h *SecurityFindingHandler) HandleGetDetail(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Security finding service unavailable", nil)
		return
	}
	det, err := h.svc.GetDetail(r.Context(), u.ID, chi.URLParam(r, "findingId"))
	if err != nil {
		h.writeError(w, r, "security_finding_detail_failed_internal", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toSecurityFindingDetailDTO(det))
}

// HandleGetLatestVerification serves GET /api/v1/security-findings/{findingId}/verification.
func (h *SecurityFindingHandler) HandleGetLatestVerification(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Security finding service unavailable", nil)
		return
	}
	det, err := h.svc.GetDetail(r.Context(), u.ID, chi.URLParam(r, "findingId"))
	if err != nil {
		h.writeError(w, r, "security_finding_verification_lookup_failed", err)
		return
	}
	serveGetLatestVerification(w, r, h.verStore, det.ProjectID, secassessment.SourceTableSecurityFindings, det.ID, h.logger)
}

// HandleListVerificationHistory serves GET /api/v1/security-findings/{findingId}/verification/history.
func (h *SecurityFindingHandler) HandleListVerificationHistory(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Security finding service unavailable", nil)
		return
	}
	det, err := h.svc.GetDetail(r.Context(), u.ID, chi.URLParam(r, "findingId"))
	if err != nil {
		h.writeError(w, r, "security_finding_verification_history_lookup_failed", err)
		return
	}
	serveListVerificationHistory(w, r, h.verStore, det.ProjectID, secassessment.SourceTableSecurityFindings, det.ID, h.logger)
}

// HandleVerifyIdentifiers serves POST /api/v1/security-findings/{findingId}/verify-identifiers.
func (h *SecurityFindingHandler) HandleVerifyIdentifiers(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Security finding service unavailable", nil)
		return
	}
	det, err := h.svc.GetDetail(r.Context(), u.ID, chi.URLParam(r, "findingId"))
	if err != nil {
		h.writeError(w, r, "security_finding_verify_identifiers_lookup_failed", err)
		return
	}
	serveVerifyIdentifiers(w, r, h.verStore, h.verifier, det.ProjectID, secassessment.SourceTableSecurityFindings, det.ID, h.logger)
}

// HandleListValidators serves GET /api/v1/security/validators (read-only catalog of deterministic validators).
func (h *SecurityFindingHandler) HandleListValidators(w http.ResponseWriter, r *http.Request) {
	if _, ok := middleware.AuthenticatedUserFromContext(r.Context()); !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"validators": secassessment.DeterministicValidatorCatalog(),
	})
}

// HandleValidateEvidence serves POST /api/v1/security-findings/{findingId}/validate-evidence (Stage 3 PoI).
func (h *SecurityFindingHandler) HandleValidateEvidence(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	det, err := h.svc.GetDetail(r.Context(), u.ID, chi.URLParam(r, "findingId"))
	if err != nil {
		h.writeError(w, r, "security_finding_stage3_lookup_failed", err)
		return
	}
	var reg *vulnintel.Registry
	if h.verifier != nil {
		reg = h.verifier.Registry
	}
	serveValidateEvidence(w, r, h.verStore, reg, h.blobVerifier, det.ProjectID, secassessment.SourceTableSecurityFindings, det.ID, h.logger)
}

// HandleConfirm serves POST /api/v1/security-findings/{findingId}/confirm (Stage 4 human confirmation).
func (h *SecurityFindingHandler) HandleConfirm(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	det, err := h.svc.GetDetail(r.Context(), u.ID, chi.URLParam(r, "findingId"))
	if err != nil {
		h.writeError(w, r, "security_finding_confirm_lookup_failed", err)
		return
	}
	serveConfirmFinding(w, r, h.verStore, det.ProjectID, secassessment.SourceTableSecurityFindings, det.ID, h.logger)
}

// HandleStatusOverride serves POST /api/v1/security-findings/{findingId}/status-override (Stage 4 human override).
func (h *SecurityFindingHandler) HandleStatusOverride(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	det, err := h.svc.GetDetail(r.Context(), u.ID, chi.URLParam(r, "findingId"))
	if err != nil {
		h.writeError(w, r, "security_finding_override_lookup_failed", err)
		return
	}
	serveStatusOverride(w, r, h.verStore, det.ProjectID, secassessment.SourceTableSecurityFindings, det.ID, h.logger)
}

// HandleTriage serves POST /api/v1/security-findings/{findingId}/triage (E8-D02 SecurityAgent).
func (h *SecurityFindingHandler) HandleTriage(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	det, err := h.svc.GetDetail(r.Context(), u.ID, chi.URLParam(r, "findingId"))
	if err != nil {
		h.writeError(w, r, "security_finding_triage_lookup_failed", err)
		return
	}
	evRefs := make([]string, 0, len(det.Evidence))
	for _, ev := range det.Evidence {
		evRefs = append(evRefs, ev.ID)
	}
	cwe, owasp, httpMethod := "", "", ""
	if det.CWEID != nil {
		cwe = *det.CWEID
	}
	if det.OWASPCategory != nil {
		owasp = *det.OWASPCategory
	}
	if det.HTTPMethod != nil {
		httpMethod = *det.HTTPMethod
	}
	in := agents.SecurityFindingInput{
		FindingID:        det.ID,
		Tool:             det.ToolSource,
		RuleOrTemplateID: det.RuleOrTemplateID,
		Title:            det.Title,
		AffectedURL:      det.AffectedURL,
		HTTPMethod:       httpMethod,
		Severity:         det.Severity,
		Confidence:       det.Confidence,
		CWEID:            cwe,
		OWASPCategory:    owasp,
		EvidenceRefs:     evRefs,
		EvidenceSnippet:  det.EvidenceSnippet,
		Description:      det.Description,
		Remediation:      det.Remediation,
	}
	timeout := agents.DefaultSecurityAgentTimeout
	if h.verifier != nil && h.verifier.LocalTimeout > 0 {
		timeout = h.verifier.LocalTimeout
	}
	serveTriageSecurityFinding(w, r, h.verifier, in, timeout)
}

func (h *SecurityFindingHandler) HandleUpdate(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Security finding service unavailable", nil)
		return
	}
	var req UpdateSecurityFindingRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	updated, err := h.svc.Update(r.Context(), securityfinding.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, chi.URLParam(r, "findingId"), securityfinding.UpdateInput{
		Status:     req.Status,
		Confidence: req.Confidence,
		TriageNote: req.TriageNote,
	})
	if err != nil {
		h.writeError(w, r, "security_finding_update_failed_internal", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toSecurityFindingDetailDTO(updated))
}

func (h *SecurityFindingHandler) HandleExport(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Security finding service unavailable", nil)
		return
	}
	format, ok := parseExportFormat(r)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Query parameter 'format' must be 'csv' or 'xlsx'", nil)
		return
	}
	filter, msg, ok := parseSecurityFindingListFilter(r)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", msg, nil)
		return
	}
	qCtx, cancel := context.WithTimeout(r.Context(), export.DefaultExportQueryTimeout)
	defer cancel()

	projectID := chi.URLParam(r, "projectId")
	items, truncated, err := h.svc.ListForExport(qCtx, u.ID, projectID, filter, export.DefaultMaxExportRows)
	if err != nil {
		h.writeError(w, r, "security_finding_export_failed_internal", err)
		return
	}
	writeTableExport(w, r, h.logger, format, "security-findings-"+projectID, export.BuildSecurityFindingsTable(items), truncated)
}

func parseSecurityFindingListFilter(r *http.Request) (securityfinding.ListFilter, string, bool) {
	q := r.URL.Query()
	filter := securityfinding.ListFilter{Page: securityfinding.DefaultPage, Limit: securityfinding.DefaultLimit}

	if q.Has("execution_result_id") {
		val := strings.TrimSpace(q.Get("execution_result_id"))
		if _, ok := project.NormalizeUUID(val); !ok {
			return securityfinding.ListFilter{}, "Query parameter 'execution_result_id' must be a valid UUID", false
		}
		filter.ExecutionResultID = &val
	}
	if q.Has("severity") {
		v := strings.TrimSpace(q.Get("severity"))
		if !securityfinding.IsValidSeverity(v) {
			return securityfinding.ListFilter{}, "Invalid severity filter", false
		}
		filter.Severity = &v
	}
	if q.Has("tool_source") {
		v := strings.TrimSpace(q.Get("tool_source"))
		if !securityfinding.IsValidToolSource(v) {
			return securityfinding.ListFilter{}, "Invalid tool_source filter", false
		}
		filter.ToolSource = &v
	}
	if q.Has("status") {
		v := strings.TrimSpace(q.Get("status"))
		if !securityfinding.IsValidStatus(v) {
			return securityfinding.ListFilter{}, "Invalid status filter", false
		}
		filter.Status = &v
	}
	if q.Has("confidence") {
		v := strings.TrimSpace(q.Get("confidence"))
		if !securityfinding.IsValidConfidence(v) {
			return securityfinding.ListFilter{}, "Invalid confidence filter", false
		}
		filter.Confidence = &v
	}
	if q.Has("search") {
		v := q.Get("search")
		filter.Search = &v
	}
	if q.Has("page") {
		p, err := strconv.Atoi(strings.TrimSpace(q.Get("page")))
		if err != nil || p < 1 {
			return securityfinding.ListFilter{}, "Query parameter 'page' must be >= 1", false
		}
		filter.Page = p
	}
	if q.Has("limit") {
		l, err := strconv.Atoi(strings.TrimSpace(q.Get("limit")))
		if err != nil || l < 1 || l > securityfinding.MaxLimit {
			return securityfinding.ListFilter{}, "Query parameter 'limit' must be 1..100", false
		}
		filter.Limit = l
	}
	if _, err := securityfinding.NormalizeListFilter(filter); err != nil {
		return securityfinding.ListFilter{}, "Invalid security finding query parameters", false
	}
	return filter, "", true
}

func (h *SecurityFindingHandler) writeError(w http.ResponseWriter, r *http.Request, logEvent string, err error) {
	switch {
	case errors.Is(err, securityfinding.ErrValidation):
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid security finding payload or parameters", nil)
	case errors.Is(err, securityfinding.ErrNotFound):
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Project or security finding not found", nil)
	case errors.Is(err, securityfinding.ErrForbidden):
		httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have permission to access this security finding", nil)
	case errors.Is(err, securityfinding.ErrProjectArchived):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "Security findings cannot be modified on an archived project", nil)
	default:
		h.logger.Error(logEvent, slog.String("request_id", chimw.GetReqID(r.Context())), slog.Any("error", err))
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal security finding operation error", nil)
	}
}

func toSecurityFindingDTO(sf securityfinding.Finding) SecurityFindingDTO {
	return SecurityFindingDTO{
		ID:                sf.ID,
		ProjectID:         sf.ProjectID,
		ExecutionResultID: sf.ExecutionResultID,
		ToolSource:        sf.ToolSource,
		RuleOrTemplateID:  sf.RuleOrTemplateID,
		Title:             sf.Title,
		Description:       sf.Description,
		Severity:          sf.Severity,
		Confidence:        sf.Confidence,
		CWEID:             sf.CWEID,
		OWASPCategory:     sf.OWASPCategory,
		AffectedURL:       sf.AffectedURL,
		HTTPMethod:        sf.HTTPMethod,
		AffectedParameter: sf.AffectedParameter,
		EvidenceSnippet:   sf.EvidenceSnippet,
		Remediation:       sf.Remediation,
		Status:            sf.Status,
		TriageNote:        sf.TriageNote,
		Fingerprint:       sf.Fingerprint,
		CreatedAt:         sf.CreatedAt.UTC().Format(time.RFC3339Nano),
		UpdatedAt:         sf.UpdatedAt.UTC().Format(time.RFC3339Nano),
	}
}

func toSecurityFindingDetailDTO(d securityfinding.Detail) SecurityFindingDetailDTO {
	ev := make([]EvidenceItemDTO, 0, len(d.Evidence))
	for _, it := range d.Evidence {
		ev = append(ev, toEvidenceItemDTO(it))
	}
	return SecurityFindingDetailDTO{
		SecurityFindingDTO: toSecurityFindingDTO(d.Finding),
		Evidence:           ev,
	}
}

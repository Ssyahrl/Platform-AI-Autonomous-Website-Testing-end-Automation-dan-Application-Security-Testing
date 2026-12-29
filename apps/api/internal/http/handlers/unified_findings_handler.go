package handlers

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/securityfinding"
	"github.com/sentriq/sentriq/apps/api/internal/sourceaudit"
)

const (
	defaultUnifiedLimit = 50
	maxUnifiedLimit     = 100
)

// UnifiedFindingsHandler serves a unified read-only security findings view across
// security_findings (ZAP, Nuclei) and source_audit_findings (Gitleaks, Semgrep)
// using global PostgreSQL UNION ALL pagination, filtering, sorting, and aggregation
// without merging underlying tables or altering migrations.
type UnifiedFindingsHandler struct {
	db     *sql.DB
	secSvc *securityfinding.Service
	saSvc  *sourceaudit.Service
	logger *slog.Logger
}

// NewUnifiedFindingsHandler constructs a UnifiedFindingsHandler preserving legacy signature.
func NewUnifiedFindingsHandler(secSvc *securityfinding.Service, saSvc *sourceaudit.Service, logger *slog.Logger) *UnifiedFindingsHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &UnifiedFindingsHandler{secSvc: secSvc, saSvc: saSvc, logger: logger}
}

// WithDB attaches the PostgreSQL handle used for global UNION ALL pagination and summary aggregation.
func (h *UnifiedFindingsHandler) WithDB(db *sql.DB) *UnifiedFindingsHandler {
	h.db = db
	return h
}

type UnifiedFindingDTO struct {
	ID                      string  `json:"id"`
	SourceTable             string  `json:"source_table"`
	ExecutionResultID       string  `json:"execution_result_id"`
	ExecutionJobID          *string `json:"execution_job_id,omitempty"`
	ApprovalID              *string `json:"approval_id,omitempty"`
	ExecutionStatus         *string `json:"execution_status,omitempty"`
	ApprovalStatus          *string `json:"approval_status,omitempty"`
	Tool                    string  `json:"tool"`
	RuleID                  string  `json:"rule_id"`
	Category                string  `json:"category"`
	Title                   string  `json:"title"`
	Description             string  `json:"description"`
	Severity                string  `json:"severity"`
	Confidence              string  `json:"confidence"`
	VerificationStatus      string  `json:"verification_status"`
	AffectedAsset           string  `json:"affected_asset"`
	Location                string  `json:"location,omitempty"`
	CWEID                   *string `json:"cwe_id,omitempty"`
	OWASPCategory           *string `json:"owasp_category,omitempty"`
	EvidenceSnippetRedacted string  `json:"evidence_snippet_redacted"`
	Remediation             string  `json:"remediation"`
	Status                  string  `json:"status"`
	Fingerprint             *string `json:"fingerprint,omitempty"`
	DuplicateCount          int     `json:"duplicate_count"`
	MappingStatus           *string `json:"mapping_status,omitempty"`
	AIVerificationStatus    *string `json:"ai_verification_status,omitempty"`
	EvidenceValidationState *string `json:"evidence_validation_status,omitempty"`
	ConfirmationStatus      *string `json:"confirmation_status,omitempty"`
	DeterministicFallback   *bool   `json:"deterministic_fallback,omitempty"`
	RegistryVulnerabilityID *string `json:"registry_vulnerability_id,omitempty"`
	VerifiedAt              *string `json:"verified_at,omitempty"`
	CreatedAt               string  `json:"created_at"`
}

type UnifiedFindingsSummaryDTO struct {
	Total                int            `json:"total"`
	UnverifiedCount      int            `json:"unverified_count"`
	DuplicateGroups      int            `json:"duplicate_groups"`
	BySeverity           map[string]int `json:"by_severity"`
	ByTool               map[string]int `json:"by_tool"`
	ByStatus             map[string]int `json:"by_status"`
	ByVerificationStatus map[string]int `json:"by_verification_status"`
}

type UnifiedFindingsResponseDTO struct {
	Items      []UnifiedFindingDTO       `json:"items"`
	Summary    UnifiedFindingsSummaryDTO `json:"summary"`
	Pagination struct {
		Page       int `json:"page"`
		Limit      int `json:"limit"`
		Total      int `json:"total"`
		TotalPages int `json:"total_pages"`
	} `json:"pagination"`
}

// Strict allowlist for ORDER BY expressions (zero raw SQL identifiers from user input).
var unifiedSortExprs = map[string]string{
	"created_at":          "f.created_at",
	"severity":            "f.severity_rank",
	"tool":                "f.tool",
	"status":              "f.status",
	"title":               "LOWER(f.title)",
	"verification_status": "f.verification_status",
}

const unifiedBaseCTE = `
WITH unified AS (
    SELECT
        sf.id::text AS id,
        'security_findings'::text AS source_table,
        sf.project_id::text AS project_id,
        sf.execution_result_id::text AS execution_result_id,
        ej.id::text AS execution_job_id,
        ej.approval_id::text AS approval_id,
        ej.status::text AS execution_status,
        COALESCE(ap.status, '')::text AS approval_status,
        LOWER(sf.tool_source)::text AS tool,
        sf.rule_or_template_id::text AS rule_id,
        'dast_passive'::text AS category,
        sf.title::text AS title,
        sf.description::text AS description,
        sf.severity::text AS severity,
        CASE sf.severity
            WHEN 'Critical' THEN 5
            WHEN 'High' THEN 4
            WHEN 'Medium' THEN 3
            WHEN 'Low' THEN 2
            WHEN 'Informational' THEN 1
            ELSE 0
        END AS severity_rank,
        sf.confidence::text AS confidence,
        CASE
            WHEN LOWER(sf.status) = 'confirmed' AND LOWER(sf.confidence) = 'confirmed' THEN 'CONFIRMED'
            WHEN LOWER(sf.status) = 'false_positive' THEN 'NOT_REPRODUCIBLE'
            ELSE 'POTENTIAL'
        END::text AS verification_status,
        sf.affected_url::text AS affected_asset,
        sf.affected_url::text AS location,
        sf.cwe_id::text AS cwe_id,
        sf.owasp_category::text AS owasp_category,
        sf.evidence_snippet::text AS evidence_snippet_redacted,
        sf.remediation::text AS remediation,
        sf.status::text AS status,
        NULLIF(BTRIM(sf.fingerprint), '')::text AS fingerprint,
        latest_v.mapping_status::text AS mapping_status,
        latest_v.ai_verification_status::text AS ai_verification_status,
        latest_v.evidence_validation_status::text AS evidence_validation_status,
        latest_v.confirmation_status::text AS confirmation_status,
        latest_v.deterministic_fallback AS deterministic_fallback,
        latest_v.registry_vulnerability_id::text AS registry_vulnerability_id,
        latest_v.verified_at AS verified_at,
        sf.created_at AS created_at
    FROM security_findings sf
    JOIN execution_results er ON er.id = sf.execution_result_id AND er.project_id = sf.project_id
    JOIN execution_jobs ej ON ej.id = er.execution_job_id AND ej.project_id = er.project_id
    LEFT JOIN approvals ap ON ap.id = ej.approval_id AND ap.project_id = ej.project_id
    LEFT JOIN LATERAL (
        SELECT fiv.mapping_status, fiv.ai_verification_status, fiv.evidence_validation_status,
               fiv.confirmation_status, fiv.deterministic_fallback, fiv.registry_vulnerability_id,
               fiv.verified_at
          FROM finding_intel_verifications fiv
         WHERE fiv.project_id = sf.project_id AND fiv.security_finding_id = sf.id
         ORDER BY fiv.verification_seq DESC
         LIMIT 1
    ) latest_v ON TRUE
    WHERE sf.project_id = $1::uuid

    UNION ALL

    SELECT
        saf.id::text AS id,
        'source_audit_findings'::text AS source_table,
        saf.project_id::text AS project_id,
        saf.execution_result_id::text AS execution_result_id,
        ej.id::text AS execution_job_id,
        ej.approval_id::text AS approval_id,
        ej.status::text AS execution_status,
        COALESCE(ap.status, '')::text AS approval_status,
        LOWER(saf.analyzer_source)::text AS tool,
        saf.finding_category::text AS rule_id,
        saf.finding_category::text AS category,
        saf.title::text AS title,
        saf.rationale::text AS description,
        COALESCE(NULLIF(BTRIM(saf.severity), ''), 'Unassigned')::text AS severity,
        CASE saf.severity
            WHEN 'Critical' THEN 5
            WHEN 'High' THEN 4
            WHEN 'Medium' THEN 3
            WHEN 'Low' THEN 2
            WHEN 'Informational' THEN 1
            ELSE 0
        END AS severity_rank,
        saf.verdict::text AS confidence,
        CASE
            WHEN LOWER(saf.verdict) = 'confirmed' THEN 'CONFIRMED'
            WHEN LOWER(saf.verdict) = 'rejected' THEN 'NOT_REPRODUCIBLE'
            ELSE 'POTENTIAL'
        END::text AS verification_status,
        saf.file_path::text AS affected_asset,
        CASE
            WHEN saf.line_start IS NOT NULL THEN saf.file_path || ':' || saf.line_start::text
            ELSE saf.file_path
        END::text AS location,
        NULL::text AS cwe_id,
        NULL::text AS owasp_category,
        saf.code_snippet_redacted::text AS evidence_snippet_redacted,
        saf.remediation::text AS remediation,
        saf.status::text AS status,
        NULLIF(BTRIM(saf.fingerprint), '')::text AS fingerprint,
        latest_v.mapping_status::text AS mapping_status,
        latest_v.ai_verification_status::text AS ai_verification_status,
        latest_v.evidence_validation_status::text AS evidence_validation_status,
        latest_v.confirmation_status::text AS confirmation_status,
        latest_v.deterministic_fallback AS deterministic_fallback,
        latest_v.registry_vulnerability_id::text AS registry_vulnerability_id,
        latest_v.verified_at AS verified_at,
        saf.created_at AS created_at
    FROM source_audit_findings saf
    JOIN execution_results er ON er.id = saf.execution_result_id AND er.project_id = saf.project_id
    JOIN execution_jobs ej ON ej.id = er.execution_job_id AND ej.project_id = er.project_id
    LEFT JOIN approvals ap ON ap.id = ej.approval_id AND ap.project_id = ej.project_id
    LEFT JOIN LATERAL (
        SELECT fiv.mapping_status, fiv.ai_verification_status, fiv.evidence_validation_status,
               fiv.confirmation_status, fiv.deterministic_fallback, fiv.registry_vulnerability_id,
               fiv.verified_at
          FROM finding_intel_verifications fiv
         WHERE fiv.project_id = saf.project_id AND fiv.source_audit_finding_id = saf.id
         ORDER BY fiv.verification_seq DESC
         LIMIT 1
    ) latest_v ON TRUE
    WHERE saf.project_id = $1::uuid
),
filtered AS (
    SELECT u.*
    FROM unified u
    WHERE ($2::text IS NULL OR LOWER(u.severity) = LOWER($2))
      AND ($3::text IS NULL OR u.tool = LOWER($3))
      AND ($4::text IS NULL OR LOWER(u.category) = LOWER($4))
      AND ($5::text IS NULL OR u.verification_status = UPPER($5))
      AND ($6::text IS NULL OR LOWER(u.status) = LOWER($6))
      AND ($7::text IS NULL OR u.execution_result_id = $7)
      AND ($8::text IS NULL OR (
          u.title ILIKE $8 ESCAPE '\'
          OR u.description ILIKE $8 ESCAPE '\'
          OR u.affected_asset ILIKE $8 ESCAPE '\'
          OR u.tool ILIKE $8 ESCAPE '\'
          OR u.rule_id ILIKE $8 ESCAPE '\'
      ))
)
`

type unifiedQueryParams struct {
	severity          *string
	tool              *string
	category          *string
	verification      *string
	status            *string
	executionResultID *string
	searchPattern     *string
	sortBy            string
	sortDir           string
	page              int
	limit             int
}

func parseUnifiedQueryParams(r *http.Request) (unifiedQueryParams, string, bool) {
	out := unifiedQueryParams{
		sortBy:  "created_at",
		sortDir: "DESC",
		page:    1,
		limit:   defaultUnifiedLimit,
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return out, "Malformed query string", false
	}
	if raw := strings.TrimSpace(q.Get("page")); raw != "" {
		p, err := strconv.Atoi(raw)
		if err != nil || p < 1 {
			return out, "Query parameter 'page' must be an integer >= 1", false
		}
		out.page = p
	}
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		l, err := strconv.Atoi(raw)
		if err != nil || l < 1 || l > maxUnifiedLimit {
			return out, fmt.Sprintf("Query parameter 'limit' must be an integer between 1 and %d", maxUnifiedLimit), false
		}
		out.limit = l
	}
	if raw := strings.ToLower(strings.TrimSpace(q.Get("sort_by"))); raw != "" {
		if _, ok := unifiedSortExprs[raw]; !ok {
			return out, "Invalid 'sort_by'; allowed: created_at, severity, tool, status, title, verification_status", false
		}
		out.sortBy = raw
	}
	if raw := strings.ToUpper(strings.TrimSpace(q.Get("sort_dir"))); raw != "" {
		if raw != "ASC" && raw != "DESC" {
			return out, "Invalid 'sort_dir'; allowed: ASC, DESC", false
		}
		out.sortDir = raw
	}
	if v := strings.TrimSpace(q.Get("severity")); v != "" {
		out.severity = &v
	}
	toolVal := strings.ToLower(strings.TrimSpace(q.Get("tool")))
	if toolVal == "" {
		toolVal = strings.ToLower(strings.TrimSpace(q.Get("source")))
	}
	if toolVal != "" {
		out.tool = &toolVal
	}
	if v := strings.ToLower(strings.TrimSpace(q.Get("category"))); v != "" {
		out.category = &v
	}
	if v := strings.ToUpper(strings.TrimSpace(q.Get("verification_status"))); v != "" {
		out.verification = &v
	}
	if v := strings.ToLower(strings.TrimSpace(q.Get("status"))); v != "" {
		out.status = &v
	}
	if v := strings.TrimSpace(q.Get("execution_result_id")); v != "" {
		norm, ok := project.NormalizeUUID(v)
		if !ok {
			return out, "Query parameter 'execution_result_id' must be a valid UUID", false
		}
		out.executionResultID = &norm
	}
	searchRaw := strings.TrimSpace(q.Get("search"))
	if searchRaw == "" {
		searchRaw = strings.TrimSpace(q.Get("q"))
	}
	if searchRaw != "" {
		pat := securityfinding.EscapeLikePattern(searchRaw)
		out.searchPattern = &pat
	}
	return out, "", true
}

func (h *UnifiedFindingsHandler) verifyProjectOwnership(ctx context.Context, userID, projectID string) error {
	if h.db == nil {
		return errors.New("unified findings handler: nil database")
	}
	var ownerID string
	err := h.db.QueryRowContext(ctx, `SELECT created_by::text FROM projects WHERE id = $1::uuid`, projectID).Scan(&ownerID)
	if errors.Is(err, sql.ErrNoRows) {
		return securityfinding.ErrNotFound
	}
	if err != nil {
		return err
	}
	if ownerID != userID {
		return securityfinding.ErrForbidden
	}
	return nil
}

func (h *UnifiedFindingsHandler) HandleList(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	projectID, ok := project.NormalizeUUID(chi.URLParam(r, "projectId"))
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Path parameter 'projectId' must be a valid UUID", nil)
		return
	}
	qp, errMsg, ok := parseUnifiedQueryParams(r)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", errMsg, nil)
		return
	}
	if h.db == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Unified findings database handle not configured", nil)
		return
	}
	if err := h.verifyProjectOwnership(r.Context(), u.ID, projectID); err != nil {
		writeUnifiedErr(w, r, err)
		return
	}

	args := []any{
		projectID,
		qp.severity,
		qp.tool,
		qp.category,
		qp.verification,
		qp.status,
		qp.executionResultID,
		qp.searchPattern,
	}

	// 1. Global summary computed strictly over the FULL filtered dataset in PostgreSQL.
	summary := UnifiedFindingsSummaryDTO{
		BySeverity:           map[string]int{},
		ByTool:               map[string]int{},
		ByStatus:             map[string]int{},
		ByVerificationStatus: map[string]int{},
	}
	if err := h.db.QueryRowContext(r.Context(), unifiedBaseCTE+`
		SELECT
			COUNT(*)::int,
			COUNT(*) FILTER (WHERE verification_status <> 'CONFIRMED')::int,
			(SELECT COUNT(*)::int FROM (
				SELECT fingerprint FROM filtered
				 WHERE fingerprint IS NOT NULL
				 GROUP BY fingerprint
				HAVING COUNT(*) > 1
			) dg)
		FROM filtered`, args...).Scan(&summary.Total, &summary.UnverifiedCount, &summary.DuplicateGroups); err != nil {
		h.logger.Error("unified_findings_summary_query_failed", slog.String("error", err.Error()))
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to compute unified findings summary", nil)
		return
	}

	// Breakdown maps from the exact same filtered dataset.
	for _, b := range []struct {
		col    string
		target map[string]int
	}{
		{"severity", summary.BySeverity},
		{"tool", summary.ByTool},
		{"status", summary.ByStatus},
		{"verification_status", summary.ByVerificationStatus},
	} {
		// b.col is strictly hardcoded above (never user input).
		rows, err := h.db.QueryContext(r.Context(), unifiedBaseCTE+
			fmt.Sprintf(` SELECT %s, COUNT(*)::int FROM filtered GROUP BY %s`, b.col, b.col), args...)
		if err != nil {
			h.logger.Error("unified_findings_breakdown_failed", slog.String("dimension", b.col), slog.String("error", err.Error()))
			httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to compute findings breakdown", nil)
			return
		}
		for rows.Next() {
			var k string
			var cnt int
			if sErr := rows.Scan(&k, &cnt); sErr != nil {
				_ = rows.Close()
				h.logger.Error("unified_findings_breakdown_scan_failed", slog.String("dimension", b.col), slog.String("error", sErr.Error()))
				httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to scan findings breakdown", nil)
				return
			}
			b.target[k] = cnt
		}
		if rErr := rows.Err(); rErr != nil {
			_ = rows.Close()
			h.logger.Error("unified_findings_breakdown_iter_failed", slog.String("dimension", b.col), slog.String("error", rErr.Error()))
			httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to iterate findings breakdown", nil)
			return
		}
		_ = rows.Close()
	}

	// 2. Paginated page slice with deterministic tie-breaker (created_at, source_table, id).
	sortExpr := unifiedSortExprs[qp.sortBy]
	orderClause := fmt.Sprintf("%s %s, f.created_at %s, f.source_table ASC, f.id ASC", sortExpr, qp.sortDir, qp.sortDir)
	if qp.sortBy == "created_at" {
		orderClause = fmt.Sprintf("f.created_at %s, f.source_table ASC, f.id ASC", qp.sortDir)
	}
	offset := (qp.page - 1) * qp.limit
	pageArgs := append(append([]any(nil), args...), qp.limit, offset)

	pageSQL := unifiedBaseCTE + fmt.Sprintf(`,
counted AS (
    SELECT
        fl.*,
        CASE WHEN fl.fingerprint IS NOT NULL
             THEN COUNT(*) OVER (PARTITION BY fl.fingerprint)::int
             ELSE 1
        END AS duplicate_count
    FROM filtered fl
)
SELECT
    f.id, f.source_table, f.execution_result_id, f.execution_job_id, f.approval_id,
    f.execution_status, f.approval_status, f.tool, f.rule_id, f.category,
    f.title, f.description, f.severity, f.confidence, f.verification_status,
    f.affected_asset, f.location, f.cwe_id, f.owasp_category,
    f.evidence_snippet_redacted, f.remediation, f.status, f.fingerprint,
    f.duplicate_count,
    f.mapping_status, f.ai_verification_status, f.evidence_validation_status,
    f.confirmation_status, f.deterministic_fallback, f.registry_vulnerability_id,
    f.verified_at, f.created_at
FROM counted f
ORDER BY %s
LIMIT $9 OFFSET $10`, orderClause)

	rows, err := h.db.QueryContext(r.Context(), pageSQL, pageArgs...)
	if err != nil {
		h.logger.Error("unified_findings_page_query_failed", slog.String("error", err.Error()))
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load unified security findings", nil)
		return
	}
	defer func() { _ = rows.Close() }()

	items := make([]UnifiedFindingDTO, 0)
	for rows.Next() {
		var it UnifiedFindingDTO
		var execJobID, approvalID, execStatus, approvalStatus, cweID, owaspCat, fp sql.NullString
		var mapStatus, aiStatus, evStatus, cfmStatus, regVulnID sql.NullString
		var detFB sql.NullBool
		var verifiedAt sql.NullTime
		var createdAt time.Time
		if err := rows.Scan(
			&it.ID, &it.SourceTable, &it.ExecutionResultID, &execJobID, &approvalID,
			&execStatus, &approvalStatus, &it.Tool, &it.RuleID, &it.Category,
			&it.Title, &it.Description, &it.Severity, &it.Confidence, &it.VerificationStatus,
			&it.AffectedAsset, &it.Location, &cweID, &owaspCat,
			&it.EvidenceSnippetRedacted, &it.Remediation, &it.Status, &fp,
			&it.DuplicateCount,
			&mapStatus, &aiStatus, &evStatus, &cfmStatus, &detFB, &regVulnID, &verifiedAt,
			&createdAt,
		); err != nil {
			httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to scan unified finding", nil)
			return
		}
		if mapStatus.Valid && mapStatus.String != "" {
			v := mapStatus.String
			it.MappingStatus = &v
		}
		if aiStatus.Valid && aiStatus.String != "" {
			v := aiStatus.String
			it.AIVerificationStatus = &v
		}
		if evStatus.Valid && evStatus.String != "" {
			v := evStatus.String
			it.EvidenceValidationState = &v
		}
		if cfmStatus.Valid && cfmStatus.String != "" {
			v := cfmStatus.String
			it.ConfirmationStatus = &v
		}
		if detFB.Valid {
			v := detFB.Bool
			it.DeterministicFallback = &v
		}
		if regVulnID.Valid && regVulnID.String != "" {
			v := regVulnID.String
			it.RegistryVulnerabilityID = &v
		}
		if verifiedAt.Valid {
			s := verifiedAt.Time.UTC().Format(time.RFC3339Nano)
			it.VerifiedAt = &s
		}
		if execJobID.Valid && execJobID.String != "" {
			v := execJobID.String
			it.ExecutionJobID = &v
		}
		if approvalID.Valid && approvalID.String != "" {
			v := approvalID.String
			it.ApprovalID = &v
		}
		if execStatus.Valid && execStatus.String != "" {
			v := execStatus.String
			it.ExecutionStatus = &v
		}
		if approvalStatus.Valid && approvalStatus.String != "" {
			v := approvalStatus.String
			it.ApprovalStatus = &v
		}
		if cweID.Valid {
			v := cweID.String
			it.CWEID = &v
		}
		if owaspCat.Valid {
			v := owaspCat.String
			it.OWASPCategory = &v
		}
		if fp.Valid {
			v := fp.String
			it.Fingerprint = &v
		}
		// Defense-in-depth redaction on all user-visible text fields.
		it.Title = evidence.RedactText(it.Title)
		it.Description = evidence.RedactText(it.Description)
		it.AffectedAsset = evidence.RedactText(it.AffectedAsset)
		it.Location = evidence.RedactText(it.Location)
		it.EvidenceSnippetRedacted = evidence.RedactText(it.EvidenceSnippetRedacted)
		it.Remediation = evidence.RedactText(it.Remediation)
		it.CreatedAt = createdAt.UTC().Format(time.RFC3339)
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to iterate unified findings", nil)
		return
	}

	totalPages := 0
	if summary.Total > 0 {
		totalPages = (summary.Total + qp.limit - 1) / qp.limit
	}
	var resp UnifiedFindingsResponseDTO
	resp.Items = items
	resp.Summary = summary
	resp.Pagination.Page = qp.page
	resp.Pagination.Limit = qp.limit
	resp.Pagination.Total = summary.Total
	resp.Pagination.TotalPages = totalPages

	httpx.WriteJSON(w, http.StatusOK, resp)
}

func writeUnifiedErr(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, securityfinding.ErrForbidden), errors.Is(err, sourceaudit.ErrForbidden):
		httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "Caller does not own this project", nil)
	case errors.Is(err, securityfinding.ErrNotFound), errors.Is(err, sourceaudit.ErrNotFound):
		httpx.WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Project not found", nil)
	case errors.Is(err, securityfinding.ErrValidation), errors.Is(err, sourceaudit.ErrValidation):
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid query parameters", nil)
	default:
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load unified security findings", nil)
	}
}

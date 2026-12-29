package secassessment

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/securityfinding"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
	"github.com/sentriq/sentriq/services/ai-orchestrator/vulnintel"
)

const (
	SourceTableSecurityFindings    = "security_findings"
	SourceTableSourceAuditFindings = "source_audit_findings"

	RecordKindInitialIngest      = "INITIAL_INGEST"
	RecordKindAIReverify         = "AI_REVERIFY"
	RecordKindEvidenceValidation = "EVIDENCE_VALIDATION"
	RecordKindHumanConfirmation  = "HUMAN_CONFIRMATION"
	RecordKindStatusOverride     = "STATUS_OVERRIDE"

	maxPersistRetries = 2
	defaultTxTimeout  = 15 * time.Second
)

var (
	ErrVerificationNotFound    = errors.New("secassessment: finding verification record not found")
	ErrRawFindingDigestMismatch = errors.New("secassessment: raw finding digest mismatch")
	ErrUnknownDigestVersion    = errors.New("secassessment: unknown raw finding digest version")
	ErrParentFindingNotFound   = errors.New("secassessment: parent finding not found in project")
)

// VerificationRecord mirrors one append-only row in finding_intel_verifications (00016).
// Raw prompts, API keys, and decrypted secrets are never stored.
type VerificationRecord struct {
	ID                         string                        `json:"id"`
	ProjectID                  string                        `json:"project_id"`
	SourceTable                string                        `json:"source_table"`
	FindingID                  string                        `json:"finding_id"`
	VerificationSeq            int64                         `json:"verification_seq"`
	PriorVerificationSeq       *int64                        `json:"prior_verification_seq"`
	RecordKind                 string                        `json:"record_kind"`
	IdempotencyKey             *string                       `json:"idempotency_key,omitempty"`
	RawFindingDigestVersion    string                        `json:"raw_finding_digest_version"`
	RawFindingDigest           string                        `json:"raw_finding_digest"`
	RawFindingIntegrity        DigestIntegrityStatus         `json:"raw_finding_integrity,omitempty"`
	TaxonomyVersion            string                        `json:"taxonomy_version"`
	RegistryVulnerabilityID    *string                       `json:"registry_vulnerability_id"`
	RegistryMatched            bool                          `json:"registry_matched"`
	RegistryDomain             *string                       `json:"registry_domain"`
	MappingStatus              MappingStatus                 `json:"mapping_status"`
	DetectionStatus            DetectionStageStatus          `json:"detection_status"`
	AIVerificationStatus       AIVerificationStageStatus     `json:"ai_verification_status"`
	EvidenceValidationStatus   EvidenceValidationStageStatus `json:"evidence_validation_status"`
	ConfirmationStatus         ConfirmationStageStatus       `json:"confirmation_status"`
	EvidenceRefs               []string                      `json:"evidence_refs"`
	MappedIdentifiers          []IdentifierProvenance        `json:"mapped_identifiers"`
	InvalidIdentifiers         []IdentifierProvenance        `json:"invalid_identifiers"`
	TaxonomyConflicts          []string                      `json:"taxonomy_conflicts"`
	DemonstratedImpact         *string                       `json:"demonstrated_impact"`
	AISchemaVersion            *string                       `json:"ai_schema_version"`
	AIPromptVersion            *string                       `json:"ai_prompt_version"`
	AIVerdict                  *string                       `json:"ai_verdict"`
	AIAcceptedIdentifiers      []string                      `json:"ai_accepted_identifiers"`
	AIRejectedIdentifiers      []string                      `json:"ai_rejected_identifiers"`
	AITaxonomyMatches          *bool                         `json:"ai_taxonomy_matches"`
	AIConfidence               *string                       `json:"ai_confidence"`
	AIConfidenceScore          *float64                      `json:"ai_confidence_score"`
	AIRationaleRedacted        *string                       `json:"ai_rationale_redacted"`
	DeterministicFallback      bool                          `json:"deterministic_fallback"`
	AIFallbackReason           *string                       `json:"ai_fallback_reason"`
	AIProviderUsed             *string                       `json:"ai_provider_used"`
	AIModelUsed                *string                       `json:"ai_model_used"`
	AITokensIn                 int                           `json:"ai_tokens_in"`
	AITokensOut                int                           `json:"ai_tokens_out"`
	AIAttempts                 int                           `json:"ai_attempts"`
	VerificationActor          string                        `json:"verification_actor"`
	RequestedByUserID          *string                       `json:"requested_by_user_id"`
	EvidenceValidatedBy        *string                       `json:"evidence_validated_by"`
	EvidenceValidatedAt        *time.Time                    `json:"evidence_validated_at"`
	ConfirmedByIdentity        *string                       `json:"confirmed_by_identity"`
	ConfirmedByUserID          *string                       `json:"confirmed_by_user_id"`
	ConfirmedAt                *time.Time                    `json:"confirmed_at"`
	VerifiedAt                 time.Time                     `json:"verified_at"`
	CreatedAt                  time.Time                     `json:"created_at"`
}

// LoadedParentFinding captures the immutable canonical fields, current digest, and linked evidence IDs.
type LoadedParentFinding struct {
	ProjectID         string
	SourceTable       string
	FindingID         string
	Digest            string
	AssessmentFinding AssessmentFinding
	EvidenceRefs      []string
}

// AuditTxRecorder matches *auditlog.Service.
type AuditTxRecorder interface {
	RecordTx(ctx context.Context, tx *sql.Tx, input auditlog.EntryInput) (auditlog.Entry, error)
}

// VerificationStore persists and queries append-only E7-T04-2A records in PostgreSQL.
type VerificationStore struct {
	db    *sql.DB
	audit AuditTxRecorder
	nowFn func() time.Time
}

// NewVerificationStore constructs a PostgreSQL-backed append-only verification store.
func NewVerificationStore(db *sql.DB, audit AuditTxRecorder) (*VerificationStore, error) {
	if db == nil {
		return nil, errors.New("secassessment: nil database handle for VerificationStore")
	}
	return &VerificationStore{db: db, audit: audit, nowFn: func() time.Time { return time.Now().UTC() }}, nil
}

func (s *VerificationStore) now() time.Time {
	if s != nil && s.nowFn != nil {
		return s.nowFn().UTC()
	}
	return time.Now().UTC()
}

func normalizeTarget(projectID, sourceTable, findingID string) (string, string, string, error) {
	normProj, ok := project.NormalizeUUID(projectID)
	if !ok {
		return "", "", "", fmt.Errorf("%w: invalid project_id %q", ErrInvalidAssessmentOp, projectID)
	}
	normFinding, ok := project.NormalizeUUID(findingID)
	if !ok {
		return "", "", "", fmt.Errorf("%w: invalid finding_id %q", ErrInvalidAssessmentOp, findingID)
	}
	tbl := strings.TrimSpace(sourceTable)
	if tbl != SourceTableSecurityFindings && tbl != SourceTableSourceAuditFindings {
		return "", "", "", fmt.Errorf("%w: unsupported source_table %q", ErrInvalidAssessmentOp, sourceTable)
	}
	return normProj, tbl, normFinding, nil
}

func ptrIfNonEmpty(s string) *string {
	t := strings.TrimSpace(s)
	if t == "" {
		return nil
	}
	return &t
}

func redactOpt(s *string, maxLen int) *string {
	if s == nil {
		return nil
	}
	clean := strings.TrimSpace(evidence.RedactText(*s))
	if clean == "" {
		return nil
	}
	r := []rune(clean)
	if maxLen > 0 && len(r) > maxLen {
		clean = string(r[:maxLen])
	}
	return &clean
}

func cleanStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return out
}

func marshalArrayOrEmpty(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if string(b) == "null" {
		return []byte("[]"), nil
	}
	return b, nil
}

func isRetryablePGError(err error) (isIdempDup bool, retryable bool) {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return false, false
	}
	switch pgErr.Code {
	case "23505":
		if pgErr.ConstraintName == "uq_fiv_sec_idemp" || pgErr.ConstraintName == "uq_fiv_sa_idemp" {
			return true, false
		}
		if pgErr.ConstraintName == "uq_fiv_sec_seq" || pgErr.ConstraintName == "uq_fiv_sa_seq" {
			return false, true
		}
	case "40001", "40P01":
		return false, true
	}
	return false, false
}

// loadParentTx loads raw finding fields, linked evidence refs, and computes canonical RFC 8785 digest.
func (s *VerificationStore) loadParentFindingQ(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, projectID, sourceTable, findingID string, lock bool) (LoadedParentFinding, error) {
	lockClause := ""
	if lock {
		lockClause = " FOR NO KEY UPDATE"
	}

	var out LoadedParentFinding
	out.ProjectID = projectID
	out.SourceTable = sourceTable
	out.FindingID = findingID
	var execResultID string

	if sourceTable == SourceTableSecurityFindings {
		var c CanonicalSecurityFindingV1
		var cwe, owasp, method, param, fp sql.NullString
		err := q.QueryRowContext(ctx, `
			SELECT id::text, project_id::text, execution_result_id::text,
			       tool_source, rule_or_template_id, title, description,
			       severity, confidence, cwe_id, owasp_category,
			       affected_url, http_method, affected_parameter,
			       evidence_snippet, remediation, fingerprint
			  FROM security_findings
			 WHERE id = $1::uuid AND project_id = $2::uuid`+lockClause,
			findingID, projectID,
		).Scan(&c.ID, &c.ProjectID, &execResultID,
			&c.ToolSource, &c.RuleOrTemplateID, &c.Title, &c.Description,
			&c.Severity, &c.Confidence, &cwe, &owasp,
			&c.AffectedURL, &method, &param,
			&c.EvidenceSnippet, &c.Remediation, &fp)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return LoadedParentFinding{}, ErrParentFindingNotFound
			}
			return LoadedParentFinding{}, err
		}
		c.ExecutionResultID = execResultID
		if cwe.Valid {
			v := cwe.String
			c.CWEID = &v
		}
		if owasp.Valid {
			v := owasp.String
			c.OWASPCategory = &v
		}
		if method.Valid {
			v := method.String
			c.HTTPMethod = &v
		}
		if param.Valid {
			v := param.String
			c.AffectedParameter = &v
		}
		if fp.Valid {
			v := fp.String
			c.Fingerprint = &v
		}
		digest, err := ComputeSecurityFindingDigest(c)
		if err != nil {
			return LoadedParentFinding{}, err
		}
		out.Digest = digest

		var tax []FrameworkReference
		if c.CWEID != nil {
			tax = append(tax, FrameworkReference{Framework: FrameworkMITRECWE, Code: *c.CWEID})
		}
		if c.OWASPCategory != nil {
			tax = append(tax, FrameworkReference{Framework: FrameworkOWASPTop10, Code: *c.OWASPCategory})
		}
		httpMethod := ""
		if c.HTTPMethod != nil {
			httpMethod = *c.HTTPMethod
		}
		affParam := ""
		if c.AffectedParameter != nil {
			affParam = *c.AffectedParameter
		}
		fpStr := ""
		if c.Fingerprint != nil {
			fpStr = *c.Fingerprint
		}
		out.AssessmentFinding = AssessmentFinding{
			ID:                 c.ID,
			ProjectID:          c.ProjectID,
			ExecutionResultID:  c.ExecutionResultID,
			CategoryID:         "security",
			TaxonomyRefs:       tax,
			ToolID:             c.ToolSource,
			RuleOrTemplateID:   c.RuleOrTemplateID,
			Title:              c.Title,
			Description:        c.Description,
			AffectedAsset:      c.AffectedURL,
			HTTPMethod:         httpMethod,
			AffectedParameter:  affParam,
			Severity:           c.Severity,
			Confidence:         c.Confidence,
			EvidenceSnippet:    c.EvidenceSnippet,
			Remediation:        c.Remediation,
			VerificationStatus: VerificationPotential,
			Fingerprint:        fpStr,
		}
	} else {
		var c CanonicalSourceAuditFindingV1
		var targetID, sev, fp sql.NullString
		var lineStart, lineEnd sql.NullInt64
		err := q.QueryRowContext(ctx, `
			SELECT id::text, project_id::text, execution_result_id::text, target_id::text,
			       commit_sha, analyzer_source, finding_category, verdict, severity,
			       title, rationale, file_path, line_start, line_end,
			       code_snippet_redacted, remediation, fingerprint
			  FROM source_audit_findings
			 WHERE id = $1::uuid AND project_id = $2::uuid`+lockClause,
			findingID, projectID,
		).Scan(&c.ID, &c.ProjectID, &execResultID, &targetID,
			&c.CommitSHA, &c.AnalyzerSource, &c.FindingCategory, &c.Verdict, &sev,
			&c.Title, &c.Rationale, &c.FilePath, &lineStart, &lineEnd,
			&c.CodeSnippetRedacted, &c.Remediation, &fp)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return LoadedParentFinding{}, ErrParentFindingNotFound
			}
			return LoadedParentFinding{}, err
		}
		c.ExecutionResultID = execResultID
		if targetID.Valid {
			v := targetID.String
			c.TargetID = &v
		}
		if sev.Valid {
			v := sev.String
			c.Severity = &v
		}
		if lineStart.Valid {
			v := int(lineStart.Int64)
			c.LineStart = &v
		}
		if lineEnd.Valid {
			v := int(lineEnd.Int64)
			c.LineEnd = &v
		}
		if fp.Valid {
			v := fp.String
			c.Fingerprint = &v
		}
		digest, err := ComputeSourceAuditFindingDigest(c)
		if err != nil {
			return LoadedParentFinding{}, err
		}
		out.Digest = digest

		sevStr := securityfinding.SeverityMedium
		if c.Severity != nil && securityfinding.IsValidSeverity(*c.Severity) {
			sevStr = *c.Severity
		}
		fpStr := ""
		if c.Fingerprint != nil {
			fpStr = *c.Fingerprint
		}
		out.AssessmentFinding = AssessmentFinding{
			ID:                 c.ID,
			ProjectID:          c.ProjectID,
			ExecutionResultID:  c.ExecutionResultID,
			CategoryID:         c.FindingCategory,
			ToolID:             c.AnalyzerSource,
			RuleOrTemplateID:   c.FindingCategory,
			Title:              c.Title,
			Description:        c.Rationale,
			AffectedAsset:      c.FilePath,
			Severity:           sevStr,
			Confidence:         securityfinding.ConfidenceMedium,
			EvidenceSnippet:    c.CodeSnippetRedacted,
			Remediation:        c.Remediation,
			VerificationStatus: VerificationPotential,
			Fingerprint:        fpStr,
		}
	}

	evType := "static_scan_json"
	if sourceTable == SourceTableSecurityFindings {
		if strings.EqualFold(out.AssessmentFinding.ToolID, "zap") {
			evType = "zap_report"
		} else {
			evType = "nuclei_jsonl"
		}
	}
	rows, err := q.QueryContext(ctx, `
		SELECT id::text
		  FROM evidence
		 WHERE project_id = $1::uuid AND execution_result_id = $2::uuid AND evidence_type = $3
		 ORDER BY created_at ASC`,
		projectID, execResultID, evType,
	)
	if err != nil {
		return LoadedParentFinding{}, err
	}
	defer func() { _ = rows.Close() }()
	var refs []string
	for rows.Next() {
		var id string
		if sErr := rows.Scan(&id); sErr == nil && id != "" {
			refs = append(refs, id)
		}
	}
	if err := rows.Err(); err != nil {
		return LoadedParentFinding{}, err
	}
	out.EvidenceRefs = cleanStrings(refs)
	out.AssessmentFinding.EvidenceRefs = append([]string(nil), out.EvidenceRefs...)
	return out, nil
}

func (s *VerificationStore) scanLatestTx(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, projectID, sourceTable, findingID string) (VerificationRecord, bool, error) {
	col := "security_finding_id"
	if sourceTable == SourceTableSourceAuditFindings {
		col = "source_audit_finding_id"
	}
	query := fmt.Sprintf(`
		SELECT id::text, project_id::text, source_table, %s::text,
		       verification_seq, prior_verification_seq, record_kind, idempotency_key,
		       raw_finding_digest_version, raw_finding_digest,
		       taxonomy_version, registry_vulnerability_id, registry_matched, registry_domain, mapping_status,
		       detection_status, ai_verification_status, evidence_validation_status, confirmation_status,
		       evidence_refs, mapped_identifiers, invalid_identifiers, taxonomy_conflicts, demonstrated_impact,
		       ai_schema_version, ai_prompt_version, ai_verdict,
		       ai_accepted_identifiers, ai_rejected_identifiers, ai_taxonomy_matches,
		       ai_confidence, ai_confidence_score, ai_rationale_redacted,
		       deterministic_fallback, ai_fallback_reason, ai_provider_used, ai_model_used,
		       ai_tokens_in, ai_tokens_out, ai_attempts,
		       verification_actor, requested_by_user_id::text,
		       evidence_validated_by, evidence_validated_at,
		       confirmed_by_identity, confirmed_by_user_id::text, confirmed_at,
		       verified_at, created_at
		  FROM finding_intel_verifications
		 WHERE project_id = $1::uuid AND %s = $2::uuid
		 ORDER BY verification_seq DESC
		 LIMIT 1`, col, col)
	rec, err := scanVerificationRow(q.QueryRowContext(ctx, query, projectID, findingID))
	if errors.Is(err, sql.ErrNoRows) {
		return VerificationRecord{}, false, nil
	}
	if err != nil {
		return VerificationRecord{}, false, err
	}
	return rec, true, nil
}

func (s *VerificationStore) scanByIdempotencyTx(ctx context.Context, tx *sql.Tx, projectID, sourceTable, findingID, idempKey string) (VerificationRecord, bool, error) {
	col := "security_finding_id"
	if sourceTable == SourceTableSourceAuditFindings {
		col = "source_audit_finding_id"
	}
	query := fmt.Sprintf(`
		SELECT id::text, project_id::text, source_table, %s::text,
		       verification_seq, prior_verification_seq, record_kind, idempotency_key,
		       raw_finding_digest_version, raw_finding_digest,
		       taxonomy_version, registry_vulnerability_id, registry_matched, registry_domain, mapping_status,
		       detection_status, ai_verification_status, evidence_validation_status, confirmation_status,
		       evidence_refs, mapped_identifiers, invalid_identifiers, taxonomy_conflicts, demonstrated_impact,
		       ai_schema_version, ai_prompt_version, ai_verdict,
		       ai_accepted_identifiers, ai_rejected_identifiers, ai_taxonomy_matches,
		       ai_confidence, ai_confidence_score, ai_rationale_redacted,
		       deterministic_fallback, ai_fallback_reason, ai_provider_used, ai_model_used,
		       ai_tokens_in, ai_tokens_out, ai_attempts,
		       verification_actor, requested_by_user_id::text,
		       evidence_validated_by, evidence_validated_at,
		       confirmed_by_identity, confirmed_by_user_id::text, confirmed_at,
		       verified_at, created_at
		  FROM finding_intel_verifications
		 WHERE project_id = $1::uuid AND %s = $2::uuid AND idempotency_key = $3`, col, col)
	rec, err := scanVerificationRow(tx.QueryRowContext(ctx, query, projectID, findingID, idempKey))
	if errors.Is(err, sql.ErrNoRows) {
		return VerificationRecord{}, false, nil
	}
	if err != nil {
		return VerificationRecord{}, false, err
	}
	return rec, true, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanVerificationRow(row rowScanner) (VerificationRecord, error) {
	var r VerificationRecord
	var priorSeq sql.NullInt64
	var idemp, vulnID, dom, impact, schemaVer, promptVer, verdict, conf, rationale, fbReason, prov, model, reqUser, evBy, confBy, confUser sql.NullString
	var evAt, confAt sql.NullTime
	var taxMatch sql.NullBool
	var confScore sql.NullFloat64
	var evRefsRaw, mappedRaw, invalidRaw, conflictRaw, aiAccRaw, aiRejRaw []byte
	var mapStatus, detStatus, aiStatus, evStatus, cfmStatus string

	if err := row.Scan(
		&r.ID, &r.ProjectID, &r.SourceTable, &r.FindingID,
		&r.VerificationSeq, &priorSeq, &r.RecordKind, &idemp,
		&r.RawFindingDigestVersion, &r.RawFindingDigest,
		&r.TaxonomyVersion, &vulnID, &r.RegistryMatched, &dom, &mapStatus,
		&detStatus, &aiStatus, &evStatus, &cfmStatus,
		&evRefsRaw, &mappedRaw, &invalidRaw, &conflictRaw, &impact,
		&schemaVer, &promptVer, &verdict,
		&aiAccRaw, &aiRejRaw, &taxMatch,
		&conf, &confScore, &rationale,
		&r.DeterministicFallback, &fbReason, &prov, &model,
		&r.AITokensIn, &r.AITokensOut, &r.AIAttempts,
		&r.VerificationActor, &reqUser,
		&evBy, &evAt,
		&confBy, &confUser, &confAt,
		&r.VerifiedAt, &r.CreatedAt,
	); err != nil {
		return VerificationRecord{}, err
	}
	r.MappingStatus = MappingStatus(mapStatus)
	r.DetectionStatus = DetectionStageStatus(detStatus)
	r.AIVerificationStatus = AIVerificationStageStatus(aiStatus)
	r.EvidenceValidationStatus = EvidenceValidationStageStatus(evStatus)
	r.ConfirmationStatus = ConfirmationStageStatus(cfmStatus)
	if priorSeq.Valid {
		v := priorSeq.Int64
		r.PriorVerificationSeq = &v
	}
	if idemp.Valid {
		v := idemp.String
		r.IdempotencyKey = &v
	}
	if vulnID.Valid {
		v := vulnID.String
		r.RegistryVulnerabilityID = &v
	}
	if dom.Valid {
		v := dom.String
		r.RegistryDomain = &v
	}
	if impact.Valid {
		v := impact.String
		r.DemonstratedImpact = &v
	}
	if schemaVer.Valid {
		v := schemaVer.String
		r.AISchemaVersion = &v
	}
	if promptVer.Valid {
		v := promptVer.String
		r.AIPromptVersion = &v
	}
	if verdict.Valid {
		v := verdict.String
		r.AIVerdict = &v
	}
	if taxMatch.Valid {
		v := taxMatch.Bool
		r.AITaxonomyMatches = &v
	}
	if conf.Valid {
		v := conf.String
		r.AIConfidence = &v
	}
	if confScore.Valid {
		v := confScore.Float64
		r.AIConfidenceScore = &v
	}
	if rationale.Valid {
		v := rationale.String
		r.AIRationaleRedacted = &v
	}
	if fbReason.Valid {
		v := fbReason.String
		r.AIFallbackReason = &v
	}
	if prov.Valid {
		v := prov.String
		r.AIProviderUsed = &v
	}
	if model.Valid {
		v := model.String
		r.AIModelUsed = &v
	}
	if reqUser.Valid {
		v := reqUser.String
		r.RequestedByUserID = &v
	}
	if evBy.Valid {
		v := evBy.String
		r.EvidenceValidatedBy = &v
	}
	if evAt.Valid {
		t := evAt.Time.UTC()
		r.EvidenceValidatedAt = &t
	}
	if confBy.Valid {
		v := confBy.String
		r.ConfirmedByIdentity = &v
	}
	if confUser.Valid {
		v := confUser.String
		r.ConfirmedByUserID = &v
	}
	if confAt.Valid {
		t := confAt.Time.UTC()
		r.ConfirmedAt = &t
	}
	_ = json.Unmarshal(evRefsRaw, &r.EvidenceRefs)
	_ = json.Unmarshal(mappedRaw, &r.MappedIdentifiers)
	_ = json.Unmarshal(invalidRaw, &r.InvalidIdentifiers)
	_ = json.Unmarshal(conflictRaw, &r.TaxonomyConflicts)
	_ = json.Unmarshal(aiAccRaw, &r.AIAcceptedIdentifiers)
	_ = json.Unmarshal(aiRejRaw, &r.AIRejectedIdentifiers)
	return r, nil
}

type insertVerificationSpec struct {
	ProjectID                string
	SourceTable              string
	FindingID                string
	RecordKind               string
	IdempotencyKey           *string
	ExpectedDigest           string // Optional pre-computed digest; verified against current parent row.
	TaxonomyVersion          string
	RegistryVulnerabilityID  *string
	RegistryMatched          bool
	RegistryDomain           *string
	MappingStatus            MappingStatus
	AIVerificationStatus     AIVerificationStageStatus
	EvidenceValidationStatus EvidenceValidationStageStatus
	ConfirmationStatus       ConfirmationStageStatus
	EvidenceRefs             []string
	MappedIdentifiers        []IdentifierProvenance
	InvalidIdentifiers       []IdentifierProvenance
	TaxonomyConflicts        []string
	DemonstratedImpact       *string
	AI                       *AIVerificationResult
	VerificationActor        string
	RequestedByUserID        *string
	EvidenceValidatedBy      *string
	EvidenceValidatedAt      *time.Time
	ConfirmedByIdentity      *string
	ConfirmedByUserID        *string
	ConfirmedAt              *time.Time
	VerifiedAt               time.Time
	CarryForwardFromPrev     bool
}

func (s *VerificationStore) recordDigestMismatchAudit(ctx context.Context, projectID, sourceTable, findingID, expected, actual string) {
	if s.audit == nil {
		return
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	pid := projectID
	_, _ = s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		EventType:  "secassessment.finding_digest_mismatch",
		EntityType: sourceTable,
		EntityID:   findingID,
		ProjectID:  &pid,
		Metadata: map[string]any{
			"expected_digest": expected,
			"actual_digest":   actual,
		},
	})
	_ = tx.Commit()
}

// appendRecordWithRetry executes ONLY the short PostgreSQL insert transaction with bounded retry
// on READ COMMITTED sequence contention / serialization failure. NEVER invokes any LLM.
func (s *VerificationStore) appendRecordWithRetry(ctx context.Context, spec insertVerificationSpec) (VerificationRecord, bool, error) {
	normProj, tbl, normFinding, err := normalizeTarget(spec.ProjectID, spec.SourceTable, spec.FindingID)
	if err != nil {
		return VerificationRecord{}, false, err
	}
	if spec.VerifiedAt.IsZero() {
		spec.VerifiedAt = s.now()
	}

	for attempt := 0; attempt <= maxPersistRetries; attempt++ {
		rec, idempotent, err := s.appendOnce(ctx, normProj, tbl, normFinding, spec)
		if err == nil {
			return rec, idempotent, nil
		}
		if errors.Is(err, ErrRawFindingDigestMismatch) {
			return VerificationRecord{}, false, err
		}
		isIdempDup, retryable := isRetryablePGError(err)
		if isIdempDup && spec.IdempotencyKey != nil {
			txCtx, cancel := context.WithTimeout(ctx, defaultTxTimeout)
			tx, bErr := s.db.BeginTx(txCtx, nil)
			if bErr == nil {
				existing, found, _ := s.scanByIdempotencyTx(txCtx, tx, normProj, tbl, normFinding, *spec.IdempotencyKey)
				_ = tx.Rollback()
				cancel()
				if found {
					existing.RawFindingIntegrity = DigestIntegrityMatch
					return existing, true, nil
				}
			} else {
				cancel()
			}
		}
		if retryable && attempt < maxPersistRetries {
			continue
		}
		return VerificationRecord{}, false, err
	}
	return VerificationRecord{}, false, errors.New("secassessment: exhausted verification persistence retries")
}

func (s *VerificationStore) appendOnce(ctx context.Context, projID, tbl, findingID string, spec insertVerificationSpec) (VerificationRecord, bool, error) {
	txCtx, cancel := context.WithTimeout(ctx, defaultTxTimeout)
	defer cancel()
	tx, err := s.db.BeginTx(txCtx, nil)
	if err != nil {
		return VerificationRecord{}, false, err
	}
	defer func() { _ = tx.Rollback() }()

	// Lock parent row (non-mutating) to serialize sequence, idempotency, and lineage on READ COMMITTED.
	parent, err := s.loadParentFindingQ(txCtx, tx, projID, tbl, findingID, true)
	if err != nil {
		return VerificationRecord{}, false, err
	}

	// Verify raw finding digest BEFORE accepting any write.
	if spec.ExpectedDigest != "" && spec.ExpectedDigest != parent.Digest {
		_ = tx.Rollback()
		s.recordDigestMismatchAudit(ctx, projID, tbl, findingID, spec.ExpectedDigest, parent.Digest)
		return VerificationRecord{}, false, fmt.Errorf("%w: expected=%s actual=%s", ErrRawFindingDigestMismatch, spec.ExpectedDigest, parent.Digest)
	}

	if spec.IdempotencyKey != nil && strings.TrimSpace(*spec.IdempotencyKey) != "" {
		existing, found, err := s.scanByIdempotencyTx(txCtx, tx, projID, tbl, findingID, *spec.IdempotencyKey)
		if err != nil {
			return VerificationRecord{}, false, err
		}
		if found {
			existing.RawFindingIntegrity = DigestIntegrityMatch
			return existing, true, nil
		}
	}

	prev, hasPrev, err := s.scanLatestTx(txCtx, tx, projID, tbl, findingID)
	if err != nil {
		return VerificationRecord{}, false, err
	}

	nextSeq := int64(1)
	var priorSeq *int64
	if hasPrev {
		nextSeq = prev.VerificationSeq + 1
		p := prev.VerificationSeq
		priorSeq = &p
	}

	evStatus := spec.EvidenceValidationStatus
	evBy := spec.EvidenceValidatedBy
	evAt := spec.EvidenceValidatedAt
	cfmStatus := spec.ConfirmationStatus
	impact := redactOpt(spec.DemonstratedImpact, 4000)
	cfmBy := spec.ConfirmedByIdentity
	cfmUser := spec.ConfirmedByUserID
	cfmAt := spec.ConfirmedAt
	evRefs := cleanStrings(spec.EvidenceRefs)
	if len(evRefs) == 0 {
		evRefs = parent.EvidenceRefs
	}

	// Enforce carry-forward semantics safely for AI_REVERIFY & INITIAL_INGEST / EVIDENCE_VALIDATION.
	if spec.CarryForwardFromPrev && hasPrev {
		if spec.RecordKind == RecordKindAIReverify {
			evStatus = prev.EvidenceValidationStatus
			evBy = prev.EvidenceValidatedBy
			evAt = prev.EvidenceValidatedAt
		}
		if prev.ConfirmationStatus == StageConfirmConfirmed && (spec.RecordKind == RecordKindAIReverify || spec.RecordKind == RecordKindInitialIngest || spec.RecordKind == RecordKindEvidenceValidation) {
			cfmStatus = prev.ConfirmationStatus
			impact = prev.DemonstratedImpact
			cfmBy = prev.ConfirmedByIdentity
			cfmUser = prev.ConfirmedByUserID
			cfmAt = prev.ConfirmedAt
		}
	}
	if !hasPrev && (spec.RecordKind == RecordKindInitialIngest || spec.RecordKind == RecordKindAIReverify) {
		if len(evRefs) == 0 {
			evStatus = StageEvidenceInsufficient
		} else {
			evStatus = StageEvidenceNotValidated
		}
		evBy = nil
		evAt = nil
	}

	var aiSchema, aiPrompt, aiVerdict, aiConf, aiRat, aiFB, aiProv, aiModel *string
	var aiTaxMatch *bool
	var aiScore *float64
	var aiAcc, aiRej []string
	var aiIn, aiOut, aiAttempts int
	var detFallback bool
	if spec.AI != nil {
		aiSchema = ptrIfNonEmpty(spec.AI.SchemaVersion)
		aiPrompt = ptrIfNonEmpty(spec.AI.PromptVersion)
		aiVerdict = ptrIfNonEmpty(string(spec.AI.Verdict))
		aiAcc = cleanStrings(spec.AI.AcceptedIdentifiers)
		aiRej = cleanStrings(spec.AI.RejectedIdentifiers)
		tm := spec.AI.TaxonomyMatches
		aiTaxMatch = &tm
		aiConf = ptrIfNonEmpty(spec.AI.Confidence)
		sc := spec.AI.ConfidenceScore
		aiScore = &sc
		aiRat = redactOpt(ptrIfNonEmpty(spec.AI.Rationale), 4000)
		detFallback = spec.AI.DeterministicOnly
		aiFB = redactOpt(ptrIfNonEmpty(spec.AI.FallbackReason), 1000)
		aiProv = ptrIfNonEmpty(spec.AI.ProviderUsed)
		aiModel = ptrIfNonEmpty(spec.AI.ModelUsed)
		aiIn = spec.AI.TokensIn
		aiOut = spec.AI.TokensOut
		aiAttempts = spec.AI.Attempts
	}

	evRefsJSON, err := marshalArrayOrEmpty(evRefs)
	if err != nil {
		return VerificationRecord{}, false, err
	}
	mappedJSON, err := marshalArrayOrEmpty(spec.MappedIdentifiers)
	if err != nil {
		return VerificationRecord{}, false, err
	}
	invalidJSON, err := marshalArrayOrEmpty(spec.InvalidIdentifiers)
	if err != nil {
		return VerificationRecord{}, false, err
	}
	conflictJSON, err := marshalArrayOrEmpty(cleanStrings(spec.TaxonomyConflicts))
	if err != nil {
		return VerificationRecord{}, false, err
	}
	aiAccJSON, err := marshalArrayOrEmpty(aiAcc)
	if err != nil {
		return VerificationRecord{}, false, err
	}
	aiRejJSON, err := marshalArrayOrEmpty(aiRej)
	if err != nil {
		return VerificationRecord{}, false, err
	}

	var secID, saID *string
	if tbl == SourceTableSecurityFindings {
		secID = &findingID
	} else {
		saID = &findingID
	}
	taxVer := strings.TrimSpace(spec.TaxonomyVersion)
	if taxVer == "" {
		taxVer = vulnintel.TaxonomyVersion
	}

	var recID string
	var createdAt time.Time
	if err := tx.QueryRowContext(txCtx, `
		INSERT INTO finding_intel_verifications (
			project_id, source_table, security_finding_id, source_audit_finding_id,
			verification_seq, prior_verification_seq, record_kind, idempotency_key,
			raw_finding_digest_version, raw_finding_digest,
			taxonomy_version, registry_vulnerability_id, registry_matched, registry_domain, mapping_status,
			detection_status, ai_verification_status, evidence_validation_status, confirmation_status,
			evidence_refs, mapped_identifiers, invalid_identifiers, taxonomy_conflicts, demonstrated_impact,
			ai_schema_version, ai_prompt_version, ai_verdict,
			ai_accepted_identifiers, ai_rejected_identifiers, ai_taxonomy_matches,
			ai_confidence, ai_confidence_score, ai_rationale_redacted,
			deterministic_fallback, ai_fallback_reason, ai_provider_used, ai_model_used,
			ai_tokens_in, ai_tokens_out, ai_attempts,
			verification_actor, requested_by_user_id,
			evidence_validated_by, evidence_validated_at,
			confirmed_by_identity, confirmed_by_user_id, confirmed_at,
			verified_at
		) VALUES (
			$1::uuid, $2, $3::uuid, $4::uuid,
			$5, $6, $7, $8,
			$9, $10,
			$11, $12, $13, $14, $15,
			'DETECTED', $16, $17, $18,
			$19::jsonb, $20::jsonb, $21::jsonb, $22::jsonb, $23,
			$24, $25, $26,
			$27::jsonb, $28::jsonb, $29,
			$30, $31, $32,
			$33, $34, $35, $36,
			$37, $38, $39,
			$40, $41::uuid,
			$42, $43,
			$44, $45::uuid, $46,
			$47
		) RETURNING id::text, created_at`,
		projID, tbl, secID, saID,
		nextSeq, priorSeq, spec.RecordKind, spec.IdempotencyKey,
		RawFindingDigestVersionV1, parent.Digest,
		taxVer, spec.RegistryVulnerabilityID, spec.RegistryMatched, spec.RegistryDomain, string(spec.MappingStatus),
		string(spec.AIVerificationStatus), string(evStatus), string(cfmStatus),
		string(evRefsJSON), string(mappedJSON), string(invalidJSON), string(conflictJSON), impact,
		aiSchema, aiPrompt, aiVerdict,
		string(aiAccJSON), string(aiRejJSON), aiTaxMatch,
		aiConf, aiScore, aiRat,
		detFallback, aiFB, aiProv, aiModel,
		aiIn, aiOut, aiAttempts,
		spec.VerificationActor, spec.RequestedByUserID,
		evBy, evAt,
		cfmBy, cfmUser, cfmAt,
		spec.VerifiedAt.UTC(),
	).Scan(&recID, &createdAt); err != nil {
		return VerificationRecord{}, false, err
	}

	if s.audit != nil {
		pid := projID
		if _, err := s.audit.RecordTx(txCtx, tx, auditlog.EntryInput{
			EventType:  "secassessment.finding_verification_recorded",
			EntityType: tbl,
			EntityID:   findingID,
			ActorID:    spec.RequestedByUserID,
			ProjectID:  &pid,
			Metadata: map[string]any{
				"verification_id":            recID,
				"verification_seq":           nextSeq,
				"record_kind":                spec.RecordKind,
				"mapping_status":             string(spec.MappingStatus),
				"ai_verification_status":     string(spec.AIVerificationStatus),
				"evidence_validation_status": string(evStatus),
				"confirmation_status":        string(cfmStatus),
				"deterministic_fallback":     detFallback,
			},
		}); err != nil {
			return VerificationRecord{}, false, err
		}
	}

	if err := tx.Commit(); err != nil {
		return VerificationRecord{}, false, err
	}

	return VerificationRecord{
		ID:                       recID,
		ProjectID:                projID,
		SourceTable:              tbl,
		FindingID:                findingID,
		VerificationSeq:          nextSeq,
		PriorVerificationSeq:     priorSeq,
		RecordKind:               spec.RecordKind,
		IdempotencyKey:           spec.IdempotencyKey,
		RawFindingDigestVersion:  RawFindingDigestVersionV1,
		RawFindingDigest:         parent.Digest,
		RawFindingIntegrity:      DigestIntegrityMatch,
		TaxonomyVersion:          taxVer,
		RegistryVulnerabilityID:  spec.RegistryVulnerabilityID,
		RegistryMatched:          spec.RegistryMatched,
		RegistryDomain:           spec.RegistryDomain,
		MappingStatus:            spec.MappingStatus,
		DetectionStatus:          StageDetectionDetected,
		AIVerificationStatus:     spec.AIVerificationStatus,
		EvidenceValidationStatus: evStatus,
		ConfirmationStatus:       cfmStatus,
		EvidenceRefs:             evRefs,
		MappedIdentifiers:        spec.MappedIdentifiers,
		InvalidIdentifiers:       spec.InvalidIdentifiers,
		TaxonomyConflicts:        cleanStrings(spec.TaxonomyConflicts),
		DemonstratedImpact:       impact,
		AISchemaVersion:          aiSchema,
		AIPromptVersion:          aiPrompt,
		AIVerdict:                aiVerdict,
		AIAcceptedIdentifiers:    aiAcc,
		AIRejectedIdentifiers:    aiRej,
		AITaxonomyMatches:        aiTaxMatch,
		AIConfidence:             aiConf,
		AIConfidenceScore:        aiScore,
		AIRationaleRedacted:      aiRat,
		DeterministicFallback:    detFallback,
		AIFallbackReason:         aiFB,
		AIProviderUsed:           aiProv,
		AIModelUsed:              aiModel,
		AITokensIn:               aiIn,
		AITokensOut:              aiOut,
		AIAttempts:               aiAttempts,
		VerificationActor:        spec.VerificationActor,
		RequestedByUserID:        spec.RequestedByUserID,
		EvidenceValidatedBy:      evBy,
		EvidenceValidatedAt:      evAt,
		ConfirmedByIdentity:      cfmBy,
		ConfirmedByUserID:        cfmUser,
		ConfirmedAt:              cfmAt,
		VerifiedAt:               spec.VerifiedAt.UTC(),
		CreatedAt:                createdAt.UTC(),
	}, false, nil
}

// PersistInitialIngest writes a deterministic INITIAL_INGEST record (never validates evidence or confirms).
func (s *VerificationStore) PersistInitialIngest(ctx context.Context, projectID, sourceTable, findingID string, ef EnrichedFinding, idempKey *string) (VerificationRecord, bool, error) {
	dom := string(ef.RegistryClassification.Domain)
	return s.appendRecordWithRetry(ctx, insertVerificationSpec{
		ProjectID:                projectID,
		SourceTable:              sourceTable,
		FindingID:                findingID,
		RecordKind:               RecordKindInitialIngest,
		IdempotencyKey:           idempKey,
		TaxonomyVersion:          ef.TaxonomyVersion,
		RegistryVulnerabilityID:  ptrIfNonEmpty(ef.RegistryClassification.VulnerabilityID),
		RegistryMatched:          ef.RegistryClassification.Matched,
		RegistryDomain:           ptrIfNonEmpty(dom),
		MappingStatus:            ef.MappingStatus,
		AIVerificationStatus:     ef.Lifecycle.AIVerification,
		EvidenceValidationStatus: StageEvidenceNotValidated,
		ConfirmationStatus:       StageConfirmPotential,
		EvidenceRefs:             ef.RawFinding.EvidenceRefs,
		MappedIdentifiers:        ef.MappedIdentifiers,
		InvalidIdentifiers:       ef.InvalidIdentifiers,
		TaxonomyConflicts:        ef.TaxonomyConflicts,
		VerificationActor:        "scanner_ingestion",
		VerifiedAt:               s.now(),
		CarryForwardFromPrev:     true,
	})
}

// VerifyAndPersistAIIdentifiers loads the raw finding read-only, runs AIIdentifierVerifier
// strictly OUTSIDE any DB transaction (exactly once), and persists the AI_REVERIFY record
// with retry/idempotency while carrying forward prior evidence validation & human confirmation.
func (s *VerificationStore) VerifyAndPersistAIIdentifiers(
	ctx context.Context,
	verifier *AIIdentifierVerifier,
	caller router.Caller,
	projectID, sourceTable, findingID string,
	modelConfigID string,
	confidential bool,
	proposedIDs []string,
	idempKey *string,
) (VerificationRecord, bool, error) {
	if verifier == nil || verifier.Registry == nil {
		return VerificationRecord{}, false, ErrNilVulnIntelRegistry
	}
	normProj, tbl, normFinding, err := normalizeTarget(projectID, sourceTable, findingID)
	if err != nil {
		return VerificationRecord{}, false, err
	}
	// Read-only load outside write transaction.
	parent, err := s.loadParentFindingQ(ctx, s.db, normProj, tbl, normFinding, false)
	if err != nil {
		return VerificationRecord{}, false, err
	}

	// Check existing idempotency key BEFORE invoking the LLM so retries never spend tokens.
	if idempKey != nil && strings.TrimSpace(*idempKey) != "" {
		tx, bErr := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if bErr == nil {
			existing, found, _ := s.scanByIdempotencyTx(ctx, tx, normProj, tbl, normFinding, *idempKey)
			_ = tx.Rollback()
			if found {
				existing.RawFindingIntegrity, _, _ = VerifyRawFindingDigest(existing.RawFindingDigestVersion, existing.RawFindingDigest, func() (string, error) {
					return parent.Digest, nil
				})
				return existing, true, nil
			}
		}
	}

	// Fail closed BEFORE invoking AI if the raw scanner finding drifted from the prior verified digest.
	expectedDigest := parent.Digest
	prev, hasPrev, err := s.scanLatestTx(ctx, s.db, normProj, tbl, normFinding)
	if err != nil {
		return VerificationRecord{}, false, err
	}
	if hasPrev {
		integrity, _, vErr := VerifyRawFindingDigest(prev.RawFindingDigestVersion, prev.RawFindingDigest, func() (string, error) {
			return parent.Digest, nil
		})
		if vErr != nil {
			return VerificationRecord{}, false, vErr
		}
		if integrity == DigestIntegrityUnknownVersion {
			return VerificationRecord{}, false, fmt.Errorf("%w: %s", ErrUnknownDigestVersion, prev.RawFindingDigestVersion)
		}
		if integrity == DigestIntegrityMismatch {
			s.recordDigestMismatchAudit(ctx, normProj, tbl, normFinding, prev.RawFindingDigest, parent.Digest)
			return VerificationRecord{}, false, fmt.Errorf("%w: parent finding %s drifted from prior verification digest", ErrRawFindingDigestMismatch, normFinding)
		}
		expectedDigest = prev.RawFindingDigest
	}

	enriched, err := EnrichFindingWithRegistry(verifier.Registry, parent.AssessmentFinding)
	if err != nil {
		return VerificationRecord{}, false, err
	}

	// Invoke AI strictly OUTSIDE database transactions (exactly once; DB retries reuse result).
	verified, aiRes, err := verifier.Verify(ctx, VerifyIdentifierRequest{
		Caller:          caller,
		ModelConfigID:   modelConfigID,
		Confidential:    confidential,
		ProjectID:       normProj,
		Finding:         enriched,
		ProposedIDs:     proposedIDs,
		EvidencePresent: len(parent.EvidenceRefs) > 0,
	})
	if err != nil {
		return VerificationRecord{}, false, err
	}

	dom := string(verified.RegistryClassification.Domain)
	reqUser := ptrIfNonEmpty(caller.UserID)
	return s.appendRecordWithRetry(ctx, insertVerificationSpec{
		ProjectID:                normProj,
		SourceTable:              tbl,
		FindingID:                normFinding,
		RecordKind:               RecordKindAIReverify,
		IdempotencyKey:           idempKey,
		ExpectedDigest:           expectedDigest,
		TaxonomyVersion:          verified.TaxonomyVersion,
		RegistryVulnerabilityID:  ptrIfNonEmpty(verified.RegistryClassification.VulnerabilityID),
		RegistryMatched:          verified.RegistryClassification.Matched,
		RegistryDomain:           ptrIfNonEmpty(dom),
		MappingStatus:            verified.MappingStatus,
		AIVerificationStatus:     verified.Lifecycle.AIVerification,
		EvidenceValidationStatus: verified.Lifecycle.EvidenceValidation,
		ConfirmationStatus:       verified.Lifecycle.Confirmation,
		EvidenceRefs:             parent.EvidenceRefs,
		MappedIdentifiers:        verified.MappedIdentifiers,
		InvalidIdentifiers:       verified.InvalidIdentifiers,
		TaxonomyConflicts:        verified.TaxonomyConflicts,
		AI:                       &aiRes,
		VerificationActor:        "ai_identifier_verifier",
		RequestedByUserID:        reqUser,
		VerifiedAt:               aiRes.VerifiedAt,
		CarryForwardFromPrev:     true,
	})
}

// EvidenceValidationInput specifies an authorized Stage 3 evidence validation transition.
type EvidenceValidationInput struct {
	ProjectID      string
	SourceTable    string
	FindingID      string
	Status         EvidenceValidationStageStatus
	ValidatorActor string
	UserID         *string
	EvidenceRefs   []string
	IdempotencyKey *string
}

// PersistEvidenceValidation appends an EVIDENCE_VALIDATION row (only record_kind allowed to alter Stage 3).
func (s *VerificationStore) PersistEvidenceValidation(ctx context.Context, in EvidenceValidationInput) (VerificationRecord, bool, error) {
	normProj, tbl, normFinding, err := normalizeTarget(in.ProjectID, in.SourceTable, in.FindingID)
	if err != nil {
		return VerificationRecord{}, false, err
	}
	prev, hasPrev, err := s.scanLatestTx(ctx, s.db, normProj, tbl, normFinding)
	if err != nil {
		return VerificationRecord{}, false, err
	}
	if !hasPrev {
		return VerificationRecord{}, false, ErrVerificationNotFound
	}
	now := s.now()
	var evBy *string
	var evAt *time.Time
	if in.Status == StageEvidencePartial || in.Status == StageEvidenceValidated {
		evBy = ptrIfNonEmpty(in.ValidatorActor)
		evAt = &now
	}
	refs := prev.EvidenceRefs
	if len(in.EvidenceRefs) > 0 {
		refs = cleanStrings(in.EvidenceRefs)
	}
	return s.appendRecordWithRetry(ctx, insertVerificationSpec{
		ProjectID:                normProj,
		SourceTable:              tbl,
		FindingID:                normFinding,
		RecordKind:               RecordKindEvidenceValidation,
		IdempotencyKey:           in.IdempotencyKey,
		ExpectedDigest:           prev.RawFindingDigest,
		TaxonomyVersion:          prev.TaxonomyVersion,
		RegistryVulnerabilityID:  prev.RegistryVulnerabilityID,
		RegistryMatched:          prev.RegistryMatched,
		RegistryDomain:           prev.RegistryDomain,
		MappingStatus:            prev.MappingStatus,
		AIVerificationStatus:     prev.AIVerificationStatus,
		EvidenceValidationStatus: in.Status,
		ConfirmationStatus:       prev.ConfirmationStatus,
		EvidenceRefs:             refs,
		MappedIdentifiers:        prev.MappedIdentifiers,
		InvalidIdentifiers:       prev.InvalidIdentifiers,
		TaxonomyConflicts:        prev.TaxonomyConflicts,
		DemonstratedImpact:       prev.DemonstratedImpact,
		VerificationActor:        strings.TrimSpace(in.ValidatorActor),
		RequestedByUserID:        in.UserID,
		EvidenceValidatedBy:      evBy,
		EvidenceValidatedAt:      evAt,
		ConfirmedByIdentity:      prev.ConfirmedByIdentity,
		ConfirmedByUserID:        prev.ConfirmedByUserID,
		ConfirmedAt:              prev.ConfirmedAt,
		VerifiedAt:               now,
		CarryForwardFromPrev:     true,
	})
}

// HumanConfirmationInput specifies an authorized Stage 4 human confirmation transition.
type HumanConfirmationInput struct {
	ProjectID          string
	SourceTable        string
	FindingID          string
	UserID             string
	ActorIdentity      string
	DemonstratedImpact string
	IdempotencyKey     *string
}

// PersistHumanConfirmation appends a HUMAN_CONFIRMATION row after verifying digest integrity and preconditions.
func (s *VerificationStore) PersistHumanConfirmation(ctx context.Context, in HumanConfirmationInput) (VerificationRecord, bool, error) {
	normProj, tbl, normFinding, err := normalizeTarget(in.ProjectID, in.SourceTable, in.FindingID)
	if err != nil {
		return VerificationRecord{}, false, err
	}
	userID, ok := project.NormalizeUUID(in.UserID)
	if !ok {
		return VerificationRecord{}, false, fmt.Errorf("%w: valid confirmed_by_user_id required", ErrInvalidAssessmentOp)
	}
	prev, hasPrev, err := s.scanLatestTx(ctx, s.db, normProj, tbl, normFinding)
	if err != nil {
		return VerificationRecord{}, false, err
	}
	if !hasPrev {
		return VerificationRecord{}, false, ErrVerificationNotFound
	}
	now := s.now()
	actor := strings.TrimSpace(in.ActorIdentity)
	return s.appendRecordWithRetry(ctx, insertVerificationSpec{
		ProjectID:                normProj,
		SourceTable:              tbl,
		FindingID:                normFinding,
		RecordKind:               RecordKindHumanConfirmation,
		IdempotencyKey:           in.IdempotencyKey,
		ExpectedDigest:           prev.RawFindingDigest,
		TaxonomyVersion:          prev.TaxonomyVersion,
		RegistryVulnerabilityID:  prev.RegistryVulnerabilityID,
		RegistryMatched:          prev.RegistryMatched,
		RegistryDomain:           prev.RegistryDomain,
		MappingStatus:            prev.MappingStatus,
		AIVerificationStatus:     prev.AIVerificationStatus,
		EvidenceValidationStatus: prev.EvidenceValidationStatus,
		ConfirmationStatus:       StageConfirmConfirmed,
		EvidenceRefs:             prev.EvidenceRefs,
		MappedIdentifiers:        prev.MappedIdentifiers,
		InvalidIdentifiers:       prev.InvalidIdentifiers,
		TaxonomyConflicts:        prev.TaxonomyConflicts,
		DemonstratedImpact:       ptrIfNonEmpty(in.DemonstratedImpact),
		VerificationActor:        actor,
		RequestedByUserID:        &userID,
		EvidenceValidatedBy:      prev.EvidenceValidatedBy,
		EvidenceValidatedAt:      prev.EvidenceValidatedAt,
		ConfirmedByIdentity:      &actor,
		ConfirmedByUserID:        &userID,
		ConfirmedAt:              &now,
		VerifiedAt:               now,
	})
}

// StatusOverrideInput specifies an authorized human override to INCONCLUSIVE, FALSE_POSITIVE, or UNCONFIRMED.
type StatusOverrideInput struct {
	ProjectID      string
	SourceTable    string
	FindingID      string
	UserID         string
	ActorIdentity  string
	Status         ConfirmationStageStatus
	Reason         string
	IdempotencyKey *string
}

// PersistStatusOverride appends a STATUS_OVERRIDE row (non-LLM human actor; cannot mint CONFIRMED).
func (s *VerificationStore) PersistStatusOverride(ctx context.Context, in StatusOverrideInput) (VerificationRecord, bool, error) {
	normProj, tbl, normFinding, err := normalizeTarget(in.ProjectID, in.SourceTable, in.FindingID)
	if err != nil {
		return VerificationRecord{}, false, err
	}
	userID, ok := project.NormalizeUUID(in.UserID)
	if !ok {
		return VerificationRecord{}, false, fmt.Errorf("%w: valid requested_by_user_id required", ErrInvalidAssessmentOp)
	}
	prev, hasPrev, err := s.scanLatestTx(ctx, s.db, normProj, tbl, normFinding)
	if err != nil {
		return VerificationRecord{}, false, err
	}
	if !hasPrev {
		return VerificationRecord{}, false, ErrVerificationNotFound
	}
	now := s.now()
	actor := strings.TrimSpace(in.ActorIdentity)
	return s.appendRecordWithRetry(ctx, insertVerificationSpec{
		ProjectID:                normProj,
		SourceTable:              tbl,
		FindingID:                normFinding,
		RecordKind:               RecordKindStatusOverride,
		IdempotencyKey:           in.IdempotencyKey,
		TaxonomyVersion:          prev.TaxonomyVersion,
		RegistryVulnerabilityID:  prev.RegistryVulnerabilityID,
		RegistryMatched:          prev.RegistryMatched,
		RegistryDomain:           prev.RegistryDomain,
		MappingStatus:            prev.MappingStatus,
		AIVerificationStatus:     prev.AIVerificationStatus,
		EvidenceValidationStatus: prev.EvidenceValidationStatus,
		ConfirmationStatus:       in.Status,
		EvidenceRefs:             prev.EvidenceRefs,
		MappedIdentifiers:        prev.MappedIdentifiers,
		InvalidIdentifiers:       prev.InvalidIdentifiers,
		TaxonomyConflicts:        prev.TaxonomyConflicts,
		DemonstratedImpact:       ptrIfNonEmpty(in.Reason),
		VerificationActor:        actor,
		RequestedByUserID:        &userID,
		EvidenceValidatedBy:      prev.EvidenceValidatedBy,
		EvidenceValidatedAt:      prev.EvidenceValidatedAt,
		VerifiedAt:               now,
	})
}

// GetLatestVerification fetches the latest append-only row and recomputes raw_finding_integrity.
func (s *VerificationStore) GetLatestVerification(ctx context.Context, projectID, sourceTable, findingID string) (VerificationRecord, error) {
	normProj, tbl, normFinding, err := normalizeTarget(projectID, sourceTable, findingID)
	if err != nil {
		return VerificationRecord{}, err
	}
	rec, found, err := s.scanLatestTx(ctx, s.db, normProj, tbl, normFinding)
	if err != nil {
		return VerificationRecord{}, err
	}
	if !found {
		return VerificationRecord{}, ErrVerificationNotFound
	}
	status, _, err := VerifyRawFindingDigest(rec.RawFindingDigestVersion, rec.RawFindingDigest, func() (string, error) {
		parent, pErr := s.loadParentFindingQ(ctx, s.db, normProj, tbl, normFinding, false)
		if pErr != nil {
			return "", pErr
		}
		return parent.Digest, nil
	})
	if err != nil && status != DigestIntegrityUnknownVersion {
		return VerificationRecord{}, err
	}
	rec.RawFindingIntegrity = status
	return rec, nil
}

// ListVerificationHistory returns append-only verification history ordered newest-first.
func (s *VerificationStore) ListVerificationHistory(ctx context.Context, projectID, sourceTable, findingID string, limit int) ([]VerificationRecord, error) {
	normProj, tbl, normFinding, err := normalizeTarget(projectID, sourceTable, findingID)
	if err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	col := "security_finding_id"
	if tbl == SourceTableSourceAuditFindings {
		col = "source_audit_finding_id"
	}
	query := fmt.Sprintf(`
		SELECT id::text, project_id::text, source_table, %s::text,
		       verification_seq, prior_verification_seq, record_kind, idempotency_key,
		       raw_finding_digest_version, raw_finding_digest,
		       taxonomy_version, registry_vulnerability_id, registry_matched, registry_domain, mapping_status,
		       detection_status, ai_verification_status, evidence_validation_status, confirmation_status,
		       evidence_refs, mapped_identifiers, invalid_identifiers, taxonomy_conflicts, demonstrated_impact,
		       ai_schema_version, ai_prompt_version, ai_verdict,
		       ai_accepted_identifiers, ai_rejected_identifiers, ai_taxonomy_matches,
		       ai_confidence, ai_confidence_score, ai_rationale_redacted,
		       deterministic_fallback, ai_fallback_reason, ai_provider_used, ai_model_used,
		       ai_tokens_in, ai_tokens_out, ai_attempts,
		       verification_actor, requested_by_user_id::text,
		       evidence_validated_by, evidence_validated_at,
		       confirmed_by_identity, confirmed_by_user_id::text, confirmed_at,
		       verified_at, created_at
		  FROM finding_intel_verifications
		 WHERE project_id = $1::uuid AND %s = $2::uuid
		 ORDER BY verification_seq DESC
		 LIMIT $3`, col, col)
	rows, err := s.db.QueryContext(ctx, query, normProj, normFinding, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []VerificationRecord
	for rows.Next() {
		rec, sErr := scanVerificationRow(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

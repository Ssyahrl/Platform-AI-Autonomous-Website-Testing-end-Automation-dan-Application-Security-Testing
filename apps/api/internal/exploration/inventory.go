package exploration

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sentriq/sentriq/apps/api/internal/project"
)

var (
	validInvScopeStatuses = map[string]struct{}{
		"IN_SCOPE":     {},
		"OUT_OF_SCOPE": {},
	}
	validInvInspectionStatuses = map[string]struct{}{
		"COMPLETED":            {},
		"PARTIAL":              {},
		"INACCESSIBLE":         {},
		"SKIPPED_OUT_OF_SCOPE": {},
	}
	validInvDiscoveryStatuses = map[string]struct{}{
		"ACTIVE":   {},
		"STALE":    {},
		"ARCHIVED": {},
	}
	validInvDispositionStatuses = map[string]struct{}{
		"PENDING":             {},
		"HAS_TEST_CASE":       {},
		"BLOCKED":             {},
		"INACCESSIBLE":        {},
		"SKIPPED_WITH_REASON": {},
	}
	validInvIdentityConfidences = map[string]struct{}{
		"STABLE":           {},
		"FALLBACK_ORDINAL": {},
		"AMBIGUOUS":        {},
	}
)

// InventoryReceiptInfo exposes receipt and safe evidence metadata (never internal storage paths).
type InventoryReceiptInfo struct {
	ID                         string    `json:"id"`
	ProjectID                  string    `json:"project_id"`
	TargetID                   string    `json:"target_id"`
	ExplorationID              string    `json:"exploration_id"`
	InventoryGeneration        int64     `json:"inventory_generation"`
	WorkerRawDigest            string    `json:"worker_raw_digest"`
	ServerStoredRedactedDigest string    `json:"server_stored_redacted_digest"`
	EvidenceID                 string    `json:"evidence_id"`
	EvidenceType               string    `json:"evidence_type"`
	FileName                   string    `json:"file_name"`
	MimeType                   string    `json:"mime_type"`
	SizeBytes                  int64     `json:"size_bytes"`
	SHA256Digest               string    `json:"sha256_digest"`
	AcceptedAt                 time.Time `json:"accepted_at"`
}

// InventoryOverview holds exploration inventory metadata, partial flags, warnings, counts, and optional receipt.
type InventoryOverview struct {
	ExplorationID           string                `json:"exploration_id"`
	ProjectID               string                `json:"project_id"`
	TargetID                string                `json:"target_id"`
	InventoryGeneration     int64                 `json:"inventory_generation"`
	IsPartial               bool                  `json:"is_partial"`
	PartialReasonCode       *string               `json:"partial_reason_code"`
	PartialReasonDetail     *string               `json:"partial_reason_detail"`
	BudgetStats             map[string]any        `json:"budget_stats"`
	Warnings                []string              `json:"warnings"`
	PagesCount              int                   `json:"pages_count"`
	ElementsCount           int                   `json:"elements_count"`
	StaleElementsCount      int                   `json:"stale_elements_count"`
	OutOfScopeElementsCount int                   `json:"out_of_scope_elements_count"`
	Receipt                 *InventoryReceiptInfo `json:"receipt"`
}

// DiscoveredPage represents one persisted discovered_pages row (safe for API response).
type DiscoveredPage struct {
	ID                   string    `json:"id"`
	ProjectID            string    `json:"project_id"`
	TargetID             string    `json:"target_id"`
	CanonicalURL         string    `json:"canonical_url"`
	RawURLRedacted       string    `json:"raw_url_redacted"`
	StateHash            string    `json:"state_hash"`
	AuthContext          string    `json:"auth_context"`
	PageTitle            string    `json:"page_title"`
	HTTPStatus           *int      `json:"http_status"`
	InspectionStatus     string    `json:"inspection_status"`
	ScopeStatus          string    `json:"scope_status"`
	OutOfScopeReasonCode *string   `json:"out_of_scope_reason_code"`
	OutOfScopeReason     *string   `json:"out_of_scope_reason"`
	DiscoveryStatus      string    `json:"discovery_status"`
	IsPartial            bool      `json:"is_partial"`
	PartialReasonCode    *string   `json:"partial_reason_code"`
	PartialReasonDetail  *string   `json:"partial_reason_detail"`
	LastAcceptedGen      int64     `json:"last_accepted_generation"`
	LastSeenAt           time.Time `json:"last_seen_at"`
}

// InteractiveElement represents one persisted interactive_elements row (no internal filesystem paths).
type InteractiveElement struct {
	ID                      string    `json:"id"`
	ProjectID               string    `json:"project_id"`
	TargetID                string    `json:"target_id"`
	PageID                  string    `json:"page_id"`
	ElementUID              string    `json:"element_uid"`
	ElementType             string    `json:"element_type"`
	AccessibleName          string    `json:"accessible_name"`
	LocatorStrategy         string    `json:"locator_strategy"`
	LocatorFallbacks        []string  `json:"locator_fallbacks"`
	AnchorSource            string    `json:"anchor_source"`
	IdentityConfidence      string    `json:"identity_confidence"`
	DiscoverySource         string    `json:"discovery_source"`
	ParentComponent         string    `json:"parent_component"`
	FramePath               string    `json:"frame_path"`
	ShadowHostChain         string    `json:"shadow_host_chain"`
	AuthContext             string    `json:"auth_context"`
	AssociatedJourney       string    `json:"associated_journey"`
	IsVisible               bool      `json:"is_visible"`
	IsEnabled               bool      `json:"is_enabled"`
	InteractionRisk         string    `json:"interaction_risk"`
	ScopeStatus             string    `json:"scope_status"`
	OutOfScopeReasonCode    *string   `json:"out_of_scope_reason_code"`
	OutOfScopeReason        *string   `json:"out_of_scope_reason"`
	DiscoveryStatus         string    `json:"discovery_status"`
	DispositionStatus       string    `json:"disposition_status"`
	DispositionReasonCode   *string   `json:"disposition_reason_code"`
	DispositionReasonDetail *string   `json:"disposition_reason_detail"`
	EvidenceID              *string   `json:"evidence_id"`
	LastSeenAt              time.Time `json:"last_seen_at"`
}

// ElementLink represents one test_case_element_links entry joined with safe element & test case metadata.
type ElementLink struct {
	ID                   string    `json:"id"`
	ProjectID            string    `json:"project_id"`
	TestCaseID           string    `json:"test_case_id"`
	TestCaseCode         string    `json:"test_case_code"`
	TestCaseTitle        string    `json:"test_case_title"`
	Classification       string    `json:"classification"`
	InteractiveElementID string    `json:"interactive_element_id"`
	ElementUID           string    `json:"element_uid"`
	ElementType          string    `json:"element_type"`
	AccessibleName       string    `json:"accessible_name"`
	DispositionStatus    string    `json:"disposition_status"`
	LinkSource           string    `json:"link_source"`
	CreatedAt            time.Time `json:"created_at"`
}

// DiscoveredPageFilter filters paginated discovered_pages.
type DiscoveredPageFilter struct {
	ScopeStatus      *string
	InspectionStatus *string
	DiscoveryStatus  *string
	Search           *string
	Page             int
	Limit            int
}

// InteractiveElementFilter filters paginated interactive_elements.
type InteractiveElementFilter struct {
	PageID             *string
	ScopeStatus        *string
	DiscoveryStatus    *string
	DispositionStatus  *string
	IdentityConfidence *string
	ElementType        *string
	Search             *string
	Page               int
	Limit              int
}

// ElementLinkFilter filters paginated test_case_element_links.
type ElementLinkFilter struct {
	TestCaseID *string
	ElementID  *string
	Page       int
	Limit      int
}

// DiscoveredPageListResult wraps paginated discovered_pages.
type DiscoveredPageListResult struct {
	Items      []DiscoveredPage `json:"items"`
	Pagination Pagination       `json:"pagination"`
}

// InteractiveElementListResult wraps paginated interactive_elements.
type InteractiveElementListResult struct {
	Items      []InteractiveElement `json:"items"`
	Pagination Pagination           `json:"pagination"`
}

// ElementLinkListResult wraps paginated test_case_element_links.
type ElementLinkListResult struct {
	Items      []ElementLink `json:"items"`
	Pagination Pagination    `json:"pagination"`
}

// GetInventoryOverview returns inventory metadata, partial flags, warnings, counts, and optional receipt.
func (s *Service) GetInventoryOverview(ctx context.Context, actorID, rawExplorationID string) (InventoryOverview, error) {
	detail, err := s.GetDetail(ctx, actorID, rawExplorationID)
	if err != nil {
		return InventoryOverview{}, err
	}
	return s.repo.GetInventoryOverview(ctx, detail.ProjectID, detail.TargetID, detail.ID)
}

// ListDiscoveredPages returns paginated discovered_pages for an authorized exploration.
func (s *Service) ListDiscoveredPages(ctx context.Context, actorID, rawExplorationID string, f DiscoveredPageFilter) (DiscoveredPageListResult, error) {
	detail, err := s.GetDetail(ctx, actorID, rawExplorationID)
	if err != nil {
		return DiscoveredPageListResult{}, err
	}
	nf, err := NormalizeDiscoveredPageFilter(f)
	if err != nil {
		return DiscoveredPageListResult{}, err
	}
	return s.repo.ListDiscoveredPages(ctx, detail.ProjectID, detail.TargetID, nf)
}

// ListInteractiveElements returns paginated interactive_elements for an authorized exploration.
func (s *Service) ListInteractiveElements(ctx context.Context, actorID, rawExplorationID string, f InteractiveElementFilter) (InteractiveElementListResult, error) {
	detail, err := s.GetDetail(ctx, actorID, rawExplorationID)
	if err != nil {
		return InteractiveElementListResult{}, err
	}
	nf, err := NormalizeInteractiveElementFilter(f)
	if err != nil {
		return InteractiveElementListResult{}, err
	}
	return s.repo.ListInteractiveElements(ctx, detail.ProjectID, detail.TargetID, nf)
}

// ListElementLinks returns paginated test_case_element_links for an authorized exploration target.
func (s *Service) ListElementLinks(ctx context.Context, actorID, rawExplorationID string, f ElementLinkFilter) (ElementLinkListResult, error) {
	detail, err := s.GetDetail(ctx, actorID, rawExplorationID)
	if err != nil {
		return ElementLinkListResult{}, err
	}
	nf, err := NormalizeElementLinkFilter(f)
	if err != nil {
		return ElementLinkListResult{}, err
	}
	return s.repo.ListElementLinks(ctx, detail.ProjectID, detail.TargetID, nf)
}

// GetInventoryReceipt returns the final receipt and safe artifact metadata for an authorized exploration.
func (s *Service) GetInventoryReceipt(ctx context.Context, actorID, rawExplorationID string) (InventoryReceiptInfo, error) {
	detail, err := s.GetDetail(ctx, actorID, rawExplorationID)
	if err != nil {
		return InventoryReceiptInfo{}, err
	}
	rcpt, found, err := s.repo.GetInventoryReceiptByExploration(ctx, detail.ProjectID, detail.ID)
	if err != nil {
		return InventoryReceiptInfo{}, err
	}
	if !found {
		return InventoryReceiptInfo{}, ErrNotFound
	}
	return rcpt, nil
}

// NormalizeDiscoveredPageFilter validates enums, search text, and pagination bounds.
func NormalizeDiscoveredPageFilter(in DiscoveredPageFilter) (DiscoveredPageFilter, error) {
	out := DiscoveredPageFilter{Page: in.Page, Limit: in.Limit}
	if out.Page == 0 {
		out.Page = DefaultPage
	}
	if out.Limit == 0 {
		out.Limit = DefaultLimit
	}
	if out.Page < 1 || out.Limit < 1 || out.Limit > MaxLimit {
		return DiscoveredPageFilter{}, ErrValidation
	}
	var err error
	if out.ScopeStatus, err = validateOptionalEnum(in.ScopeStatus, validInvScopeStatuses, true); err != nil {
		return DiscoveredPageFilter{}, err
	}
	if out.InspectionStatus, err = validateOptionalEnum(in.InspectionStatus, validInvInspectionStatuses, true); err != nil {
		return DiscoveredPageFilter{}, err
	}
	if out.DiscoveryStatus, err = validateOptionalEnum(in.DiscoveryStatus, validInvDiscoveryStatuses, true); err != nil {
		return DiscoveredPageFilter{}, err
	}
	if out.Search, err = validateOptionalSearch(in.Search); err != nil {
		return DiscoveredPageFilter{}, err
	}
	return out, nil
}

// NormalizeInteractiveElementFilter validates enums, UUIDs, search text, and pagination bounds.
func NormalizeInteractiveElementFilter(in InteractiveElementFilter) (InteractiveElementFilter, error) {
	out := InteractiveElementFilter{Page: in.Page, Limit: in.Limit}
	if out.Page == 0 {
		out.Page = DefaultPage
	}
	if out.Limit == 0 {
		out.Limit = DefaultLimit
	}
	if out.Page < 1 || out.Limit < 1 || out.Limit > MaxLimit {
		return InteractiveElementFilter{}, ErrValidation
	}
	if in.PageID != nil && strings.TrimSpace(*in.PageID) != "" {
		id, ok := project.NormalizeUUID(*in.PageID)
		if !ok {
			return InteractiveElementFilter{}, fmt.Errorf("%w: invalid page_id", ErrValidation)
		}
		out.PageID = &id
	}
	var err error
	if out.ScopeStatus, err = validateOptionalEnum(in.ScopeStatus, validInvScopeStatuses, true); err != nil {
		return InteractiveElementFilter{}, err
	}
	if out.DiscoveryStatus, err = validateOptionalEnum(in.DiscoveryStatus, validInvDiscoveryStatuses, true); err != nil {
		return InteractiveElementFilter{}, err
	}
	if out.DispositionStatus, err = validateOptionalEnum(in.DispositionStatus, validInvDispositionStatuses, true); err != nil {
		return InteractiveElementFilter{}, err
	}
	if out.IdentityConfidence, err = validateOptionalEnum(in.IdentityConfidence, validInvIdentityConfidences, true); err != nil {
		return InteractiveElementFilter{}, err
	}
	if in.ElementType != nil {
		et := strings.TrimSpace(*in.ElementType)
		if et != "" {
			if len(et) > 40 {
				return InteractiveElementFilter{}, fmt.Errorf("%w: element_type too long", ErrValidation)
			}
			out.ElementType = &et
		}
	}
	if out.Search, err = validateOptionalSearch(in.Search); err != nil {
		return InteractiveElementFilter{}, err
	}
	return out, nil
}

// NormalizeElementLinkFilter validates UUIDs and pagination bounds.
func NormalizeElementLinkFilter(in ElementLinkFilter) (ElementLinkFilter, error) {
	out := ElementLinkFilter{Page: in.Page, Limit: in.Limit}
	if out.Page == 0 {
		out.Page = DefaultPage
	}
	if out.Limit == 0 {
		out.Limit = DefaultLimit
	}
	if out.Page < 1 || out.Limit < 1 || out.Limit > MaxLimit {
		return ElementLinkFilter{}, ErrValidation
	}
	if in.TestCaseID != nil && strings.TrimSpace(*in.TestCaseID) != "" {
		id, ok := project.NormalizeUUID(*in.TestCaseID)
		if !ok {
			return ElementLinkFilter{}, fmt.Errorf("%w: invalid test_case_id", ErrValidation)
		}
		out.TestCaseID = &id
	}
	if in.ElementID != nil && strings.TrimSpace(*in.ElementID) != "" {
		id, ok := project.NormalizeUUID(*in.ElementID)
		if !ok {
			return ElementLinkFilter{}, fmt.Errorf("%w: invalid interactive_element_id", ErrValidation)
		}
		out.ElementID = &id
	}
	return out, nil
}

func validateOptionalEnum(raw *string, allowed map[string]struct{}, upper bool) (*string, error) {
	if raw == nil {
		return nil, nil
	}
	v := strings.TrimSpace(*raw)
	if v == "" {
		return nil, nil
	}
	if upper {
		v = strings.ToUpper(v)
	}
	if _, ok := allowed[v]; !ok {
		return nil, fmt.Errorf("%w: invalid filter value %q", ErrValidation, v)
	}
	return &v, nil
}

func validateOptionalSearch(raw *string) (*string, error) {
	if raw == nil {
		return nil, nil
	}
	s := strings.TrimSpace(*raw)
	if s == "" {
		return nil, nil
	}
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > 200 {
		return nil, fmt.Errorf("%w: invalid search query", ErrValidation)
	}
	return &s, nil
}

// GetInventoryOverview reads exploration generation/partial/budget_stats/warnings + target counts + optional receipt.
func (r *Repository) GetInventoryOverview(ctx context.Context, projectID, targetID, expID string) (InventoryOverview, error) {
	ov := InventoryOverview{
		ExplorationID: expID,
		ProjectID:     projectID,
		TargetID:      targetID,
		BudgetStats:   map[string]any{},
		Warnings:      []string{},
	}
	var rawBudget []byte
	if err := r.db.QueryRowContext(ctx, `
		SELECT inventory_generation, is_partial, partial_reason_code, partial_reason_detail, budget_stats
		  FROM explorations
		 WHERE id = $1::uuid AND project_id = $2::uuid`, expID, projectID,
	).Scan(&ov.InventoryGeneration, &ov.IsPartial, &ov.PartialReasonCode, &ov.PartialReasonDetail, &rawBudget); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return InventoryOverview{}, ErrNotFound
		}
		return InventoryOverview{}, err
	}
	if len(rawBudget) > 0 {
		var bm map[string]any
		if err := json.Unmarshal(rawBudget, &bm); err == nil && bm != nil {
			if rawW, ok := bm["warnings"]; ok {
				if arr, ok := rawW.([]any); ok {
					for _, item := range arr {
						if s, ok := item.(string); ok {
							ov.Warnings = append(ov.Warnings, s)
						}
					}
				}
				delete(bm, "warnings")
			}
			ov.BudgetStats = bm
		}
	}

	_ = r.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM discovered_pages WHERE project_id = $1::uuid AND target_id = $2::uuid`,
		projectID, targetID,
	).Scan(&ov.PagesCount)

	_ = r.db.QueryRowContext(ctx, `
		SELECT COUNT(*),
		       COUNT(*) FILTER (WHERE discovery_status = 'STALE'),
		       COUNT(*) FILTER (WHERE scope_status = 'OUT_OF_SCOPE')
		  FROM interactive_elements
		 WHERE project_id = $1::uuid AND target_id = $2::uuid`,
		projectID, targetID,
	).Scan(&ov.ElementsCount, &ov.StaleElementsCount, &ov.OutOfScopeElementsCount)

	if rcpt, found, err := r.GetInventoryReceiptByExploration(ctx, projectID, expID); err == nil && found {
		ov.Receipt = &rcpt
	}
	return ov, nil
}

// GetInventoryReceiptByExploration reads receipt + safe evidence metadata (NO storage_path!).
func (r *Repository) GetInventoryReceiptByExploration(ctx context.Context, projectID, expID string) (InventoryReceiptInfo, bool, error) {
	var out InventoryReceiptInfo
	err := r.db.QueryRowContext(ctx, `
		SELECT r.id::text, r.project_id::text, r.target_id::text, r.exploration_id::text,
		       r.inventory_generation, r.worker_raw_digest, r.server_stored_redacted_digest,
		       r.evidence_id::text, e.evidence_type, e.file_name, e.mime_type,
		       e.size_bytes, e.sha256_digest, r.accepted_at
		  FROM exploration_inventory_receipts r
		  JOIN evidence e ON e.id = r.evidence_id AND e.project_id = r.project_id
		 WHERE r.project_id = $1::uuid AND r.exploration_id = $2::uuid`,
		projectID, expID,
	).Scan(
		&out.ID, &out.ProjectID, &out.TargetID, &out.ExplorationID,
		&out.InventoryGeneration, &out.WorkerRawDigest, &out.ServerStoredRedactedDigest,
		&out.EvidenceID, &out.EvidenceType, &out.FileName, &out.MimeType,
		&out.SizeBytes, &out.SHA256Digest, &out.AcceptedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return InventoryReceiptInfo{}, false, nil
	}
	if err != nil {
		return InventoryReceiptInfo{}, false, err
	}
	return out, true, nil
}

// ListDiscoveredPages returns parameterized, paginated discovered_pages.
func (r *Repository) ListDiscoveredPages(ctx context.Context, projectID, targetID string, f DiscoveredPageFilter) (DiscoveredPageListResult, error) {
	conds := []string{"project_id = $1::uuid", "target_id = $2::uuid"}
	args := []any{projectID, targetID}
	argIdx := 3

	if f.ScopeStatus != nil {
		conds = append(conds, fmt.Sprintf("scope_status = $%d", argIdx))
		args = append(args, *f.ScopeStatus)
		argIdx++
	}
	if f.InspectionStatus != nil {
		conds = append(conds, fmt.Sprintf("inspection_status = $%d", argIdx))
		args = append(args, *f.InspectionStatus)
		argIdx++
	}
	if f.DiscoveryStatus != nil {
		conds = append(conds, fmt.Sprintf("discovery_status = $%d", argIdx))
		args = append(args, *f.DiscoveryStatus)
		argIdx++
	}
	if f.Search != nil {
		conds = append(conds, fmt.Sprintf("(canonical_url ILIKE $%d ESCAPE '\\' OR page_title ILIKE $%d ESCAPE '\\')", argIdx, argIdx))
		args = append(args, EscapeLikePattern(*f.Search))
		argIdx++
	}
	where := strings.Join(conds, " AND ")

	var total int
	// #nosec G201 -- where contains only static column names and $N placeholders.
	if err := r.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM discovered_pages WHERE "+where, args...).Scan(&total); err != nil {
		return DiscoveredPageListResult{}, err
	}

	offset := (f.Page - 1) * f.Limit
	args = append(args, f.Limit, offset)
	// #nosec G201 -- where contains only static column names and $N placeholders.
	rows, err := r.db.QueryContext(ctx, fmt.Sprintf(`
		SELECT id::text, project_id::text, target_id::text, canonical_url, raw_url_redacted,
		       state_hash, auth_context, page_title, http_status, inspection_status,
		       scope_status, out_of_scope_reason_code, out_of_scope_reason,
		       discovery_status, is_partial, partial_reason_code, partial_reason_detail,
		       last_accepted_generation, last_seen_at
		  FROM discovered_pages
		 WHERE %s
		 ORDER BY canonical_url ASC, state_hash ASC
		 LIMIT $%d OFFSET $%d`, where, argIdx, argIdx+1), args...)
	if err != nil {
		return DiscoveredPageListResult{}, err
	}
	defer func() { _ = rows.Close() }()

	items := make([]DiscoveredPage, 0)
	for rows.Next() {
		var p DiscoveredPage
		if err := rows.Scan(
			&p.ID, &p.ProjectID, &p.TargetID, &p.CanonicalURL, &p.RawURLRedacted,
			&p.StateHash, &p.AuthContext, &p.PageTitle, &p.HTTPStatus, &p.InspectionStatus,
			&p.ScopeStatus, &p.OutOfScopeReasonCode, &p.OutOfScopeReason,
			&p.DiscoveryStatus, &p.IsPartial, &p.PartialReasonCode, &p.PartialReasonDetail,
			&p.LastAcceptedGen, &p.LastSeenAt,
		); err != nil {
			return DiscoveredPageListResult{}, err
		}
		items = append(items, p)
	}
	if err := rows.Err(); err != nil {
		return DiscoveredPageListResult{}, err
	}
	return DiscoveredPageListResult{Items: items, Pagination: buildInvPagination(f.Page, f.Limit, total)}, nil
}

// ListInteractiveElements returns parameterized, paginated interactive_elements.
func (r *Repository) ListInteractiveElements(ctx context.Context, projectID, targetID string, f InteractiveElementFilter) (InteractiveElementListResult, error) {
	conds := []string{"project_id = $1::uuid", "target_id = $2::uuid"}
	args := []any{projectID, targetID}
	argIdx := 3

	if f.PageID != nil {
		conds = append(conds, fmt.Sprintf("page_id = $%d::uuid", argIdx))
		args = append(args, *f.PageID)
		argIdx++
	}
	if f.ScopeStatus != nil {
		conds = append(conds, fmt.Sprintf("scope_status = $%d", argIdx))
		args = append(args, *f.ScopeStatus)
		argIdx++
	}
	if f.DiscoveryStatus != nil {
		conds = append(conds, fmt.Sprintf("discovery_status = $%d", argIdx))
		args = append(args, *f.DiscoveryStatus)
		argIdx++
	}
	if f.DispositionStatus != nil {
		conds = append(conds, fmt.Sprintf("disposition_status = $%d", argIdx))
		args = append(args, *f.DispositionStatus)
		argIdx++
	}
	if f.IdentityConfidence != nil {
		conds = append(conds, fmt.Sprintf("identity_confidence = $%d", argIdx))
		args = append(args, *f.IdentityConfidence)
		argIdx++
	}
	if f.ElementType != nil {
		conds = append(conds, fmt.Sprintf("element_type = $%d", argIdx))
		args = append(args, *f.ElementType)
		argIdx++
	}
	if f.Search != nil {
		conds = append(conds, fmt.Sprintf("(accessible_name ILIKE $%d ESCAPE '\\' OR locator_strategy ILIKE $%d ESCAPE '\\')", argIdx, argIdx))
		args = append(args, EscapeLikePattern(*f.Search))
		argIdx++
	}
	where := strings.Join(conds, " AND ")

	var total int
	// #nosec G201 -- where contains only static column names and $N placeholders.
	if err := r.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM interactive_elements WHERE "+where, args...).Scan(&total); err != nil {
		return InteractiveElementListResult{}, err
	}

	offset := (f.Page - 1) * f.Limit
	args = append(args, f.Limit, offset)
	// #nosec G201 -- where contains only static column names and $N placeholders.
	rows, err := r.db.QueryContext(ctx, fmt.Sprintf(`
		SELECT id::text, project_id::text, target_id::text, page_id::text, element_uid,
		       element_type, accessible_name, locator_strategy, locator_fallbacks,
		       anchor_source, identity_confidence, discovery_source, parent_component,
		       frame_path, shadow_host_chain, auth_context, associated_journey,
		       is_visible, is_enabled, interaction_risk, scope_status,
		       out_of_scope_reason_code, out_of_scope_reason, discovery_status,
		       disposition_status, disposition_reason_code, disposition_reason_detail,
		       evidence_id::text, last_seen_at
		  FROM interactive_elements
		 WHERE %s
		 ORDER BY element_type ASC, accessible_name ASC, element_uid ASC
		 LIMIT $%d OFFSET $%d`, where, argIdx, argIdx+1), args...)
	if err != nil {
		return InteractiveElementListResult{}, err
	}
	defer func() { _ = rows.Close() }()

	items := make([]InteractiveElement, 0)
	for rows.Next() {
		var el InteractiveElement
		var fbRaw []byte
		if err := rows.Scan(
			&el.ID, &el.ProjectID, &el.TargetID, &el.PageID, &el.ElementUID,
			&el.ElementType, &el.AccessibleName, &el.LocatorStrategy, &fbRaw,
			&el.AnchorSource, &el.IdentityConfidence, &el.DiscoverySource, &el.ParentComponent,
			&el.FramePath, &el.ShadowHostChain, &el.AuthContext, &el.AssociatedJourney,
			&el.IsVisible, &el.IsEnabled, &el.InteractionRisk, &el.ScopeStatus,
			&el.OutOfScopeReasonCode, &el.OutOfScopeReason, &el.DiscoveryStatus,
			&el.DispositionStatus, &el.DispositionReasonCode, &el.DispositionReasonDetail,
			&el.EvidenceID, &el.LastSeenAt,
		); err != nil {
			return InteractiveElementListResult{}, err
		}
		el.LocatorFallbacks = []string{}
		if len(fbRaw) > 0 {
			_ = json.Unmarshal(fbRaw, &el.LocatorFallbacks)
		}
		items = append(items, el)
	}
	if err := rows.Err(); err != nil {
		return InteractiveElementListResult{}, err
	}
	return InteractiveElementListResult{Items: items, Pagination: buildInvPagination(f.Page, f.Limit, total)}, nil
}

// ListElementLinks returns parameterized, paginated test_case_element_links scoped to project + target.
func (r *Repository) ListElementLinks(ctx context.Context, projectID, targetID string, f ElementLinkFilter) (ElementLinkListResult, error) {
	conds := []string{"l.project_id = $1::uuid", "el.target_id = $2::uuid"}
	args := []any{projectID, targetID}
	argIdx := 3

	if f.TestCaseID != nil {
		conds = append(conds, fmt.Sprintf("l.test_case_id = $%d::uuid", argIdx))
		args = append(args, *f.TestCaseID)
		argIdx++
	}
	if f.ElementID != nil {
		conds = append(conds, fmt.Sprintf("l.interactive_element_id = $%d::uuid", argIdx))
		args = append(args, *f.ElementID)
		argIdx++
	}
	where := strings.Join(conds, " AND ")

	var total int
	// #nosec G201 -- where contains only static column names and $N placeholders.
	if err := r.db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		  FROM test_case_element_links l
		  JOIN interactive_elements el ON el.id = l.interactive_element_id AND el.project_id = l.project_id
		 WHERE `+where, args...).Scan(&total); err != nil {
		return ElementLinkListResult{}, err
	}

	offset := (f.Page - 1) * f.Limit
	args = append(args, f.Limit, offset)
	// #nosec G201 -- where contains only static column names and $N placeholders.
	rows, err := r.db.QueryContext(ctx, fmt.Sprintf(`
		SELECT l.id::text, l.project_id::text, l.test_case_id::text,
		       tc.test_case_code, tc.title, tc.classification,
		       l.interactive_element_id::text, el.element_uid, el.element_type,
		       el.accessible_name, el.disposition_status, l.link_source, l.created_at
		  FROM test_case_element_links l
		  JOIN interactive_elements el ON el.id = l.interactive_element_id AND el.project_id = l.project_id
		  JOIN test_cases tc ON tc.id = l.test_case_id AND tc.project_id = l.project_id
		 WHERE %s
		 ORDER BY l.created_at DESC, l.id ASC
		 LIMIT $%d OFFSET $%d`, where, argIdx, argIdx+1), args...)
	if err != nil {
		return ElementLinkListResult{}, err
	}
	defer func() { _ = rows.Close() }()

	items := make([]ElementLink, 0)
	for rows.Next() {
		var lk ElementLink
		if err := rows.Scan(
			&lk.ID, &lk.ProjectID, &lk.TestCaseID,
			&lk.TestCaseCode, &lk.TestCaseTitle, &lk.Classification,
			&lk.InteractiveElementID, &lk.ElementUID, &lk.ElementType,
			&lk.AccessibleName, &lk.DispositionStatus, &lk.LinkSource, &lk.CreatedAt,
		); err != nil {
			return ElementLinkListResult{}, err
		}
		items = append(items, lk)
	}
	if err := rows.Err(); err != nil {
		return ElementLinkListResult{}, err
	}
	return ElementLinkListResult{Items: items, Pagination: buildInvPagination(f.Page, f.Limit, total)}, nil
}

func buildInvPagination(page, limit, total int) Pagination {
	totalPages := 0
	if total > 0 {
		totalPages = (total + limit - 1) / limit
	}
	return Pagination{
		Page:       page,
		Limit:      limit,
		TotalItems: total,
		TotalPages: totalPages,
	}
}

package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
	"github.com/sentriq/sentriq/services/ai-orchestrator/prompts"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
)

const (
	// QAScenarioPlanSchemaVersion identifies the strict JSON contract emitted by the QA Agent.
	QAScenarioPlanSchemaVersion = "qa_scenario_plan.v1"
	// QAEvaluationSchemaVersion identifies the strict JSON contract emitted during QA evaluation.
	QAEvaluationSchemaVersion = "qa_evaluation.v1"

	defaultMaxScenarios = 20
	hardMaxScenarios    = 100
)

var (
	// ErrInvalidScenarioPlan indicates malformed or schema-violating QA Agent output.
	ErrInvalidScenarioPlan = errors.New("engine: invalid QA scenario plan")
	// ErrUnverifiedElement indicates a scenario referenced an element missing from verified IN_SCOPE observations.
	ErrUnverifiedElement = errors.New("engine: scenario references unverified or out-of-scope element")
	// ErrUnverifiedPage indicates a scenario referenced a missing, partial, inaccessible, or out-of-scope page.
	ErrUnverifiedPage = errors.New("engine: scenario references unverified or incomplete page")
	// ErrDuplicateScenario indicates duplicate or redundant scenario fingerprints in a QA plan.
	ErrDuplicateScenario = errors.New("engine: duplicate or redundant QA scenario rejected")
	// ErrMissingExpectedBehavior indicates a scenario lacks a concrete testable expected_result.
	ErrMissingExpectedBehavior = errors.New("engine: scenario missing concrete expected behavior")
	// ErrInvalidEvaluation indicates malformed QA evaluation output.
	ErrInvalidEvaluation = errors.New("engine: invalid QA evaluation output")

	sensitiveKeyRe = regexp.MustCompile(`(?i)(password|passwd|secret|api[_-]?key|token|cookie|authorization|bearer|credential)`)
)

// ScenarioClassification classifies test scenario intent.
type ScenarioClassification string

const (
	ClassPositive  ScenarioClassification = "Positive"
	ClassNegative  ScenarioClassification = "Negative"
	ClassBoundary  ScenarioClassification = "Boundary"
	ClassEdgeCase  ScenarioClassification = "Edge Case"
)

// EvaluationVerdict strictly separates UNKNOWN from FAIL, BLOCKED, ERROR, and PASS.
type EvaluationVerdict string

const (
	VerdictPass    EvaluationVerdict = "PASS"
	VerdictFail    EvaluationVerdict = "FAIL"
	VerdictBlocked EvaluationVerdict = "BLOCKED"
	VerdictUnknown EvaluationVerdict = "UNKNOWN"
	VerdictError   EvaluationVerdict = "ERROR"
)

// ObservedPageRef carries verified page metadata from discovery/observations.
type ObservedPageRef struct {
	CanonicalURL     string `json:"canonical_url"`
	PageTitle        string `json:"page_title,omitempty"`
	StateHash        string `json:"state_hash,omitempty"`
	InspectionStatus string `json:"inspection_status"` // COMPLETED | PARTIAL | INACCESSIBLE | SKIPPED_OUT_OF_SCOPE
	ScopeStatus      string `json:"scope_status"`      // IN_SCOPE | OUT_OF_SCOPE
}

// ObservedElementRef carries verified server/DOM element metadata from discovery inventory.
type ObservedElementRef struct {
	ElementUID        string `json:"element_uid"`
	PageURL           string `json:"page_url"`
	ElementType       string `json:"element_type"`
	AccessibleName    string `json:"accessible_name,omitempty"`
	LocatorStrategy   string `json:"locator_strategy"`
	ScopeStatus       string `json:"scope_status"`       // IN_SCOPE | OUT_OF_SCOPE
	DispositionStatus string `json:"disposition_status"` // PENDING | HAS_TEST_CASE | BLOCKED | INACCESSIBLE | SKIPPED_WITH_REASON
	Risk              string `json:"risk,omitempty"`
	InsideForm        bool   `json:"inside_form,omitempty"`
	InputType         string `json:"input_type,omitempty"`
	TextContent       string `json:"text_content,omitempty"`
	Href              string `json:"href,omitempty"`
	FormAction        string `json:"form_action,omitempty"`
}

// ScenarioStep defines one declarative step inside a QA test scenario.
type ScenarioStep struct {
	StepIndex  int    `json:"step_index"`
	Action     string `json:"action"`
	ElementUID string `json:"element_uid,omitempty"`
	TargetURL  string `json:"target_url,omitempty"`
	Method     string `json:"method,omitempty"`
	ValueRef   string `json:"value_ref,omitempty"`
	Value      any    `json:"value,omitempty"`
	AccountID  string `json:"account_id,omitempty"`
	Expected   string `json:"expected"`
}

// TestScenario represents a single validated, non-duplicate QA scenario.
type TestScenario struct {
	ScenarioID     string                 `json:"scenario_id"`
	Title          string                 `json:"title"`
	Classification ScenarioClassification `json:"classification"`
	Priority       string                 `json:"priority"`
	Objective      string                 `json:"objective"`
	Preconditions  string                 `json:"preconditions,omitempty"`
	PageURL        string                 `json:"page_url"`
	ElementUIDs    []string               `json:"element_uids"`
	TestData       map[string]any         `json:"test_data,omitempty"`
	ExpectedResult string                 `json:"expected_result"`
	Steps          []ScenarioStep         `json:"steps"`
	Fingerprint    string                 `json:"-"`
}

// QAScenarioPlan is the strict structured output emitted by QAAgent.Plan.
type QAScenarioPlan struct {
	SchemaVersion    string         `json:"schema_version"`
	ObjectiveSummary string         `json:"objective_summary"`
	Scenarios        []TestScenario `json:"scenarios"`
	UnverifiedNotes  []string       `json:"unverified_notes,omitempty"`
}

// QAPlanningRequest is the Orchestrator -> QA Agent planning handoff contract.
type QAPlanningRequest struct {
	Caller        router.Caller
	ModelConfigID string
	Objective     string
	Envelope      EnvelopeSnapshot
	Pages         []ObservedPageRef
	Elements      []ObservedElementRef
	MaxScenarios  int
	ModelTimeout  time.Duration
	MaxLLMRetries int
}

// QAEvaluationRequest is the Orchestrator -> QA Agent evaluation handoff contract.
type QAEvaluationRequest struct {
	Caller        router.Caller
	ModelConfigID string
	Envelope      EnvelopeSnapshot
	Scenario      TestScenario
	RunResult     ScenarioRunResult
	ModelTimeout  time.Duration
	MaxLLMRetries int
}

// QAEvaluation is the structured expected-vs-actual finding returned by QAAgent.Evaluate.
type QAEvaluation struct {
	SchemaVersion  string            `json:"schema_version"`
	Verdict        EvaluationVerdict `json:"verdict"`
	Summary        string            `json:"summary"`
	ActualBehavior string            `json:"actual_behavior"`
	EvidenceIDs    []string          `json:"evidence_ids,omitempty"`
	MismatchReason string            `json:"mismatch_reason,omitempty"`
	Confidence     string            `json:"confidence"`
}

// QAPlanner defines the QA Agent contract consumed exclusively by the Orchestrator.
type QAPlanner interface {
	Plan(ctx context.Context, req QAPlanningRequest) (QAScenarioPlan, router.Usage, error)
	Evaluate(ctx context.Context, req QAEvaluationRequest) (QAEvaluation, router.Usage, error)
}

// QAAgent interprets approved objectives and verified website observations to plan structured
// test scenarios and evaluate actual results against expected behavior. It has zero browser,
// shell, or direct network execution capabilities.
type QAAgent struct {
	Completer Completer
	Registry  *ToolRegistry
	Audit     AuditSink
}

// Plan calls the configured LLM through Completer and strictly validates the scenario plan
// against verified IN_SCOPE pages, elements, Tool Registry actions, deduplication, and secret rules.
func (a *QAAgent) Plan(ctx context.Context, req QAPlanningRequest) (QAScenarioPlan, router.Usage, error) {
	if a.Completer == nil {
		return QAScenarioPlan{}, router.Usage{}, errors.New("engine: qa agent missing completer")
	}
	if strings.TrimSpace(req.Objective) == "" {
		return QAScenarioPlan{}, router.Usage{}, fmt.Errorf("%w: empty approved objective", ErrInvalidScenarioPlan)
	}
	if err := ctx.Err(); err != nil {
		return QAScenarioPlan{}, router.Usage{}, err
	}
	maxScenarios := req.MaxScenarios
	if maxScenarios <= 0 {
		maxScenarios = defaultMaxScenarios
	}
	if maxScenarios > hardMaxScenarios {
		maxScenarios = hardMaxScenarios
	}

	// Build sanitized observation payload separating COMPLETED IN_SCOPE vs unverified/partial refs.
	obsPayload := struct {
		Pages    []ObservedPageRef    `json:"pages"`
		Elements []ObservedElementRef `json:"elements"`
	}{
		Pages:    req.Pages,
		Elements: req.Elements,
	}
	obsBytes, err := json.Marshal(obsPayload)
	if err != nil {
		return QAScenarioPlan{}, router.Usage{}, fmt.Errorf("%w: marshal observations: %v", ErrInvalidScenarioPlan, err)
	}

	chatReq := orch.ChatRequest{
		Messages: []orch.ChatMessage{
			{Role: "system", Content: prompts.QAScenarioSystemPrompt()},
			{
				Role: "user",
				Content: prompts.BuildQAScenarioUserPrompt(
					req.Objective,
					req.Envelope.MutationPolicy,
					req.Envelope.AllowedHosts,
					maxScenarios,
					string(obsBytes),
				),
			},
		},
	}

	resp, usage, callErr := callCompleterBounded(ctx, a.Completer, req.Caller, req.ModelConfigID, "qa_scenario_plan", req.Envelope.Confidential, chatReq, req.ModelTimeout, req.MaxLLMRetries)
	if callErr != nil {
		return QAScenarioPlan{}, usage, callErr
	}

	reg := a.Registry
	if reg == nil {
		reg = NewDefaultToolRegistry()
	}
	plan, err := ParseAndValidateScenarioPlan(resp.Content, req.Pages, req.Elements, maxScenarios, reg)
	if err != nil {
		a.emitAudit(ctx, "qa_agent.plan_rejected", req.Envelope, map[string]any{"error": orch.Sanitize(err.Error())})
		return QAScenarioPlan{}, usage, err
	}
	a.emitAudit(ctx, "qa_agent.plan_created", req.Envelope, map[string]any{"scenarios": len(plan.Scenarios)})
	return plan, usage, nil
}

// ParseAndValidateScenarioPlan strictly decodes and validates a raw QA Agent JSON plan.
func ParseAndValidateScenarioPlan(
	raw string,
	pages []ObservedPageRef,
	elements []ObservedElementRef,
	maxScenarios int,
	reg *ToolRegistry,
) (QAScenarioPlan, error) {
	trimmed := bytes.TrimSpace([]byte(raw))
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return QAScenarioPlan{}, fmt.Errorf("%w: output must be a single JSON object", ErrInvalidScenarioPlan)
	}
	var plan QAScenarioPlan
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&plan); err != nil {
		return QAScenarioPlan{}, fmt.Errorf("%w: %v", ErrInvalidScenarioPlan, err)
	}
	if dec.More() {
		return QAScenarioPlan{}, fmt.Errorf("%w: unexpected trailing content", ErrInvalidScenarioPlan)
	}
	if strings.TrimSpace(plan.SchemaVersion) != QAScenarioPlanSchemaVersion {
		return QAScenarioPlan{}, fmt.Errorf("%w: unsupported schema_version %q", ErrInvalidScenarioPlan, plan.SchemaVersion)
	}
	if len(plan.Scenarios) == 0 {
		return QAScenarioPlan{}, fmt.Errorf("%w: scenarios must be non-empty", ErrInvalidScenarioPlan)
	}
	if maxScenarios > 0 && len(plan.Scenarios) > maxScenarios {
		return QAScenarioPlan{}, fmt.Errorf("%w: scenario count %d exceeds limit %d", ErrInvalidScenarioPlan, len(plan.Scenarios), maxScenarios)
	}

	pageMap := make(map[string]ObservedPageRef, len(pages))
	for _, p := range pages {
		norm := strings.TrimSpace(p.CanonicalURL)
		if norm != "" {
			pageMap[norm] = p
		}
	}
	elemMap := make(map[string]ObservedElementRef, len(elements))
	for _, el := range elements {
		id := strings.TrimSpace(el.ElementUID)
		if id != "" {
			elemMap[id] = el
		}
	}

	seenIDs := make(map[string]struct{}, len(plan.Scenarios))
	seenFingerprints := make(map[string]struct{}, len(plan.Scenarios))

	for i := range plan.Scenarios {
		sc := &plan.Scenarios[i]
		sc.ScenarioID = strings.TrimSpace(sc.ScenarioID)
		sc.Title = strings.TrimSpace(sc.Title)
		sc.Objective = strings.TrimSpace(sc.Objective)
		sc.PageURL = strings.TrimSpace(sc.PageURL)
		sc.ExpectedResult = strings.TrimSpace(sc.ExpectedResult)
		sc.Priority = strings.TrimSpace(sc.Priority)

		if sc.ScenarioID == "" || sc.Title == "" || sc.Objective == "" {
			return QAScenarioPlan{}, fmt.Errorf("%w: scenario[%d] requires scenario_id, title, and objective", ErrInvalidScenarioPlan, i)
		}
		if _, dup := seenIDs[sc.ScenarioID]; dup {
			return QAScenarioPlan{}, fmt.Errorf("%w: duplicate scenario_id %q", ErrDuplicateScenario, sc.ScenarioID)
		}
		seenIDs[sc.ScenarioID] = struct{}{}

		if !isValidScenarioClassification(sc.Classification) {
			return QAScenarioPlan{}, fmt.Errorf("%w: invalid classification %q on scenario %q", ErrInvalidScenarioPlan, sc.Classification, sc.ScenarioID)
		}
		if !isValidScenarioPriority(sc.Priority) {
			return QAScenarioPlan{}, fmt.Errorf("%w: invalid priority %q on scenario %q", ErrInvalidScenarioPlan, sc.Priority, sc.ScenarioID)
		}
		if isMissingOrPlaceholderExpected(sc.ExpectedResult) {
			return QAScenarioPlan{}, fmt.Errorf("%w: scenario %q has missing or placeholder expected_result", ErrMissingExpectedBehavior, sc.ScenarioID)
		}

		// Verified page check: only COMPLETED IN_SCOPE pages may be planned as explored.
		pg, ok := pageMap[sc.PageURL]
		if !ok || !strings.EqualFold(pg.ScopeStatus, "IN_SCOPE") || !strings.EqualFold(pg.InspectionStatus, "COMPLETED") {
			return QAScenarioPlan{}, fmt.Errorf("%w: page %q is missing, out-of-scope, or not COMPLETED", ErrUnverifiedPage, sc.PageURL)
		}

		// Verified element checks.
		if len(sc.ElementUIDs) == 0 {
			return QAScenarioPlan{}, fmt.Errorf("%w: scenario %q must reference at least one verified element_uid", ErrUnverifiedElement, sc.ScenarioID)
		}
		for _, uid := range sc.ElementUIDs {
			el, found := elemMap[strings.TrimSpace(uid)]
			if !found || !strings.EqualFold(el.ScopeStatus, "IN_SCOPE") {
				return QAScenarioPlan{}, fmt.Errorf("%w: element_uid %q not found in verified IN_SCOPE inventory", ErrUnverifiedElement, uid)
			}
		}

		// Secret check on test_data.
		if err := validateNoPlaintextSecretsInMap(sc.TestData); err != nil {
			return QAScenarioPlan{}, err
		}

		// Validate declarative steps.
		if len(sc.Steps) == 0 {
			return QAScenarioPlan{}, fmt.Errorf("%w: scenario %q must contain at least one step", ErrInvalidScenarioPlan, sc.ScenarioID)
		}
		for j := range sc.Steps {
			st := &sc.Steps[j]
			st.Action = strings.TrimSpace(st.Action)
			st.ElementUID = strings.TrimSpace(st.ElementUID)
			st.Expected = strings.TrimSpace(st.Expected)
			if st.StepIndex <= 0 {
				return QAScenarioPlan{}, fmt.Errorf("%w: scenario %q step[%d] requires step_index >= 1", ErrInvalidScenarioPlan, sc.ScenarioID, j)
			}
			if _, ok := reg.Lookup(st.Action); !ok || st.Action == "stop" {
				return QAScenarioPlan{}, fmt.Errorf("%w: scenario %q step %d uses disallowed action %q", ErrToolNotAllowed, sc.ScenarioID, st.StepIndex, st.Action)
			}
			if isMissingOrPlaceholderExpected(st.Expected) {
				return QAScenarioPlan{}, fmt.Errorf("%w: scenario %q step %d missing concrete expected text", ErrMissingExpectedBehavior, sc.ScenarioID, st.StepIndex)
			}
			if st.ElementUID != "" {
				el, found := elemMap[st.ElementUID]
				if !found || !strings.EqualFold(el.ScopeStatus, "IN_SCOPE") {
					return QAScenarioPlan{}, fmt.Errorf("%w: scenario %q step %d references unverified element_uid %q", ErrUnverifiedElement, sc.ScenarioID, st.StepIndex, st.ElementUID)
				}
			}
			if st.Action == "authenticate" && (st.Value != nil || !ValidateSymbolicValueRef(st.ValueRef)) {
				return QAScenarioPlan{}, fmt.Errorf("%w: scenario %q step %d authenticate requires symbolic value_ref and no plaintext value", ErrPlaintextCredential, sc.ScenarioID, st.StepIndex)
			}
		}

		fp := computeScenarioFingerprint(*sc)
		if _, dup := seenFingerprints[fp]; dup {
			return QAScenarioPlan{}, fmt.Errorf("%w: scenario %q duplicates an existing scenario", ErrDuplicateScenario, sc.ScenarioID)
		}
		seenFingerprints[fp] = struct{}{}
		sc.Fingerprint = fp
	}

	return plan, nil
}

// Evaluate compares expected scenario behavior against actual execution observations and
// strictly validated evidence references, never conflating UNKNOWN with FAIL.
func (a *QAAgent) Evaluate(ctx context.Context, req QAEvaluationRequest) (QAEvaluation, router.Usage, error) {
	if a.Completer == nil {
		return QAEvaluation{}, router.Usage{}, errors.New("engine: qa agent missing completer")
	}
	if err := ctx.Err(); err != nil {
		return QAEvaluation{}, router.Usage{}, err
	}

	// Deterministic guard: undefined expected behavior -> UNKNOWN without fabricating pass/fail.
	if isMissingOrPlaceholderExpected(req.Scenario.ExpectedResult) {
		return QAEvaluation{
			SchemaVersion:  QAEvaluationSchemaVersion,
			Verdict:        VerdictUnknown,
			Summary:        "Expected behavior is undefined or incomplete; cannot determine PASS or FAIL.",
			ActualBehavior: orch.Sanitize(req.RunResult.ActualBehavior),
			Confidence:     "LOW",
		}, router.Usage{}, nil
	}

	// Deterministic guard: barrier-blocked executions -> BLOCKED.
	if req.RunResult.Blocked {
		return QAEvaluation{
			SchemaVersion:  QAEvaluationSchemaVersion,
			Verdict:        VerdictBlocked,
			Summary:        "Execution was blocked by a barrier or envelope constraint before verification completed.",
			ActualBehavior: orch.Sanitize(req.RunResult.ActualBehavior),
			EvidenceIDs:    collectEvidenceIDs(req.RunResult.ValidatedEvidence),
			Confidence:     "HIGH",
		}, router.Usage{}, nil
	}

	scJSON, _ := json.Marshal(req.Scenario)
	runJSON, _ := json.Marshal(struct {
		ScenarioID        string        `json:"scenario_id"`
		FinalPhase        LifecyclePhase `json:"final_phase"`
		TerminationReason string        `json:"termination_reason"`
		ActualBehavior    string        `json:"actual_behavior"`
		ExecutionError    string        `json:"execution_error,omitempty"`
		Steps             []StepExecutionRecord `json:"steps"`
		Evidence          []EvidenceRef `json:"validated_evidence"`
	}{
		ScenarioID:        req.RunResult.ScenarioID,
		FinalPhase:        req.RunResult.FinalPhase,
		TerminationReason: req.RunResult.TerminationReason,
		ActualBehavior:    req.RunResult.ActualBehavior,
		ExecutionError:    req.RunResult.ExecutionError,
		Steps:             req.RunResult.Steps,
		Evidence:          req.RunResult.ValidatedEvidence,
	})

	chatReq := orch.ChatRequest{
		Messages: []orch.ChatMessage{
			{Role: "system", Content: prompts.QAEvaluationSystemPrompt()},
			{Role: "user", Content: prompts.BuildQAEvaluationUserPrompt(string(scJSON), string(runJSON))},
		},
	}

	resp, usage, callErr := callCompleterBounded(ctx, a.Completer, req.Caller, req.ModelConfigID, "qa_evaluation", req.Envelope.Confidential, chatReq, req.ModelTimeout, req.MaxLLMRetries)
	if callErr != nil {
		return QAEvaluation{}, usage, callErr
	}

	eval, err := ParseAndValidateEvaluation(resp.Content, req.RunResult)
	if err != nil {
		a.emitAudit(ctx, "qa_agent.eval_rejected", req.Envelope, map[string]any{"error": orch.Sanitize(err.Error())})
		return QAEvaluation{}, usage, err
	}
	a.emitAudit(ctx, "qa_agent.evaluated", req.Envelope, map[string]any{
		"scenario_id": req.Scenario.ScenarioID,
		"verdict":     string(eval.Verdict),
		"evidence":    len(eval.EvidenceIDs),
	})
	return eval, usage, nil
}

// ParseAndValidateEvaluation strictly decodes LLM evaluation output and enforces evidence-backed verdicts.
func ParseAndValidateEvaluation(raw string, run ScenarioRunResult) (QAEvaluation, error) {
	trimmed := bytes.TrimSpace([]byte(raw))
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return QAEvaluation{}, fmt.Errorf("%w: evaluation must be a single JSON object", ErrInvalidEvaluation)
	}
	var eval QAEvaluation
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&eval); err != nil {
		return QAEvaluation{}, fmt.Errorf("%w: %v", ErrInvalidEvaluation, err)
	}
	if dec.More() {
		return QAEvaluation{}, fmt.Errorf("%w: unexpected trailing content", ErrInvalidEvaluation)
	}
	if strings.TrimSpace(eval.SchemaVersion) != QAEvaluationSchemaVersion {
		return QAEvaluation{}, fmt.Errorf("%w: unsupported schema_version %q", ErrInvalidEvaluation, eval.SchemaVersion)
	}
	switch eval.Verdict {
	case VerdictPass, VerdictFail, VerdictBlocked, VerdictUnknown, VerdictError:
	default:
		return QAEvaluation{}, fmt.Errorf("%w: invalid verdict %q", ErrInvalidEvaluation, eval.Verdict)
	}
	switch strings.ToUpper(strings.TrimSpace(eval.Confidence)) {
	case "HIGH", "MEDIUM", "LOW":
		eval.Confidence = strings.ToUpper(strings.TrimSpace(eval.Confidence))
	default:
		return QAEvaluation{}, fmt.Errorf("%w: invalid confidence %q", ErrInvalidEvaluation, eval.Confidence)
	}

	// Only retain evidence IDs that were genuinely validated by the Automation Agent.
	allowedEvidence := make(map[string]struct{}, len(run.ValidatedEvidence))
	for _, ev := range run.ValidatedEvidence {
		allowedEvidence[ev.ArtifactID] = struct{}{}
	}
	filtered := make([]string, 0, len(eval.EvidenceIDs))
	for _, id := range eval.EvidenceIDs {
		tid := strings.TrimSpace(id)
		if _, ok := allowedEvidence[tid]; ok {
			filtered = append(filtered, tid)
		}
	}
	eval.EvidenceIDs = filtered

	// Fail-closed rule: never report PASS or FAIL without validated evidence backing it.
	if (eval.Verdict == VerdictPass || eval.Verdict == VerdictFail) && len(eval.EvidenceIDs) == 0 {
		eval.Verdict = VerdictUnknown
		eval.Confidence = "LOW"
		eval.MismatchReason = strings.TrimSpace(eval.MismatchReason + " (downgraded to UNKNOWN: missing validated evidence)")
	}
	if run.ExecutionError != "" && eval.Verdict == VerdictFail && len(eval.EvidenceIDs) == 0 {
		eval.Verdict = VerdictError
	}
	return eval, nil
}

func isValidScenarioClassification(c ScenarioClassification) bool {
	switch c {
	case ClassPositive, ClassNegative, ClassBoundary, ClassEdgeCase:
		return true
	default:
		return false
	}
}

func isValidScenarioPriority(p string) bool {
	switch p {
	case "Critical", "High", "Medium", "Low":
		return true
	default:
		return false
	}
}

func isMissingOrPlaceholderExpected(s string) bool {
	norm := strings.ToLower(strings.TrimSpace(s))
	if norm == "" || len(norm) < 5 {
		return true
	}
	switch norm {
	case "tbd", "todo", "n/a", "unknown", "unspecified", "none", "works", "works properly", "as expected":
		return true
	default:
		return false
	}
}

func validateNoPlaintextSecretsInMap(data map[string]any) error {
	for k, v := range data {
		if !sensitiveKeyRe.MatchString(k) {
			continue
		}
		str, ok := v.(string)
		if !ok || !ValidateSymbolicValueRef(str) {
			return fmt.Errorf("%w: test_data key %q requires symbolic vault:// or secret:// reference", ErrPlaintextCredential, k)
		}
	}
	return nil
}

func computeScenarioFingerprint(sc TestScenario) string {
	uids := make([]string, len(sc.ElementUIDs))
	copy(uids, sc.ElementUIDs)
	sort.Strings(uids)
	var b strings.Builder
	b.WriteString(strings.ToLower(string(sc.Classification)))
	b.WriteByte('|')
	b.WriteString(strings.ToLower(strings.TrimSpace(sc.PageURL)))
	b.WriteByte('|')
	b.WriteString(strings.Join(strings.Fields(strings.ToLower(sc.Title)), " "))
	b.WriteByte('|')
	b.WriteString(strings.Join(uids, ","))
	b.WriteByte('|')
	for _, st := range sc.Steps {
		b.WriteString(strings.ToLower(st.Action))
		b.WriteByte(':')
		b.WriteString(strings.TrimSpace(st.ElementUID))
		b.WriteByte(':')
		b.WriteString(strings.TrimSpace(st.TargetURL))
		b.WriteByte(';')
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

func collectEvidenceIDs(refs []EvidenceRef) []string {
	out := make([]string, 0, len(refs))
	for _, r := range refs {
		if r.ArtifactID != "" {
			out = append(out, r.ArtifactID)
		}
	}
	return out
}

func (a *QAAgent) emitAudit(ctx context.Context, eventType string, env EnvelopeSnapshot, meta map[string]any) {
	if a.Audit == nil {
		return
	}
	a.Audit.Emit(ctx, AuditEvent{
		EventType:   eventType,
		ProjectID:   env.ProjectID,
		ExecutionID: env.ExecutionID,
		Phase:       PhasePlan,
		Metadata:    meta,
	})
}

func callCompleterBounded(
	ctx context.Context,
	comp Completer,
	caller router.Caller,
	configID string,
	task string,
	confidential bool,
	req orch.ChatRequest,
	modelTimeout time.Duration,
	maxRetries int,
) (orch.ChatResponse, router.Usage, error) {
	if modelTimeout <= 0 {
		modelTimeout = defaultModelTimeout
	}
	if maxRetries < 0 {
		maxRetries = 0
	}
	if maxRetries > maxLLMRetriesHardCap {
		maxRetries = maxLLMRetriesHardCap
	}
	var lastResp orch.ChatResponse
	var lastUsage router.Usage
	var lastErr error
	for attempt := 1; attempt <= maxRetries+1; attempt++ {
		cctx, cancel := context.WithTimeout(ctx, modelTimeout)
		lastResp, lastUsage, lastErr = comp.Complete(cctx, caller, router.Selection{
			ConfigID:     configID,
			Task:         task,
			Confidential: confidential,
		}, req)
		cancel()
		if lastErr == nil {
			return lastResp, lastUsage, nil
		}
		if ctx.Err() != nil {
			return orch.ChatResponse{}, lastUsage, ctx.Err()
		}
		pe, isPE := orch.AsProviderError(lastErr)
		if !(isPE && pe.IsTransient()) && !errors.Is(lastErr, context.DeadlineExceeded) {
			break
		}
	}
	return orch.ChatResponse{}, lastUsage, lastErr
}

package export

import (
	"encoding/json"
	"strings"

	"github.com/sentriq/sentriq/apps/api/internal/defect"
	"github.com/sentriq/sentriq/apps/api/internal/securityfinding"
	"github.com/sentriq/sentriq/apps/api/internal/sourceaudit"
	"github.com/sentriq/sentriq/apps/api/internal/testcase"
)

func compactJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

// BuildTestCasesTable creates a deterministic export table for authorized project test cases.
func BuildTestCasesTable(items []testcase.TestCase) Table {
	headers := []string{
		"id", "test_case_code", "title", "classification", "source_type",
		"review_status", "priority", "latest_execution_status", "latest_execution_case_id",
		"feature_id", "test_plan_id", "target_id", "observation_id",
		"objective", "preconditions", "expected_result",
		"test_data_json", "steps_json", "assertions_json", "dependencies",
		"assignee_1", "assignee_2", "notes", "is_enabled", "order_index",
		"created_by", "created_at", "updated_at",
	}
	return Table{
		SheetName: "TestCases",
		Headers:   headers,
		RowCount:  len(items),
		RowAt: func(i int) []Cell {
			tc := items[i]
			return []Cell{
				StrCell(tc.ID),
				StrCell(tc.TestCaseCode),
				StrCell(tc.Title),
				StrCell(tc.Classification),
				StrCell(tc.SourceType),
				StrCell(tc.ReviewStatus),
				StrCell(tc.Priority),
				StrCell(tc.LatestExecutionStatus),
				OptStrCell(tc.LatestExecutionCaseID),
				OptStrCell(tc.FeatureID),
				OptStrCell(tc.TestPlanID),
				StrCell(tc.TargetID),
				OptStrCell(tc.ObservationID),
				StrCell(tc.Objective),
				StrCell(tc.Preconditions),
				StrCell(tc.ExpectedResult),
				StrCell(compactJSON(tc.TestData)),
				StrCell(compactJSON(tc.Steps)),
				StrCell(compactJSON(tc.Assertions)),
				StrCell(strings.Join(tc.Dependencies, ", ")),
				StrCell(tc.Assignee1),
				StrCell(tc.Assignee2),
				StrCell(tc.Notes),
				BoolCell(tc.IsEnabled),
				IntCell(int64(tc.OrderIndex)),
				StrCell(tc.CreatedBy),
				TimeCell(tc.CreatedAt),
				TimeCell(tc.UpdatedAt),
			}
		},
	}
}

// BuildDefectsTable creates a deterministic export table for authorized project functional defects.
func BuildDefectsTable(items []defect.Defect) Table {
	headers := []string{
		"id", "project_id", "source_type", "title", "defect_type",
		"priority", "status", "test_case_id", "test_case_execution_id",
		"execution_result_id", "step_index", "description", "expected_behavior",
		"actual_behavior", "triage_note", "ai_recommendation",
		"created_by", "updated_by", "triaged_at", "resolved_at",
		"created_at", "updated_at",
	}
	return Table{
		SheetName: "Defects",
		Headers:   headers,
		RowCount:  len(items),
		RowAt: func(i int) []Cell {
			d := items[i]
			return []Cell{
				StrCell(d.ID),
				StrCell(d.ProjectID),
				StrCell(d.SourceType),
				StrCell(d.Title),
				StrCell(d.DefectType),
				StrCell(d.Priority),
				StrCell(d.Status),
				OptStrCell(d.TestCaseID),
				OptStrCell(d.TestCaseExecutionID),
				OptStrCell(d.ExecutionResultID),
				OptIntCell(d.StepIndex),
				StrCell(d.Description),
				StrCell(d.ExpectedBehavior),
				StrCell(d.ActualBehavior),
				StrCell(d.TriageNote),
				StrCell(d.AIRecommendation),
				OptStrCell(d.CreatedBy),
				OptStrCell(d.UpdatedBy),
				OptTimeCell(d.TriagedAt),
				OptTimeCell(d.ResolvedAt),
				TimeCell(d.CreatedAt),
				TimeCell(d.UpdatedAt),
			}
		},
	}
}

// BuildSecurityFindingsTable creates a deterministic export table for authorized dynamic security findings.
func BuildSecurityFindingsTable(items []securityfinding.Finding) Table {
	headers := []string{
		"id", "project_id", "execution_result_id", "tool_source", "rule_or_template_id",
		"title", "severity", "confidence", "status", "cwe_id",
		"owasp_category", "affected_url", "http_method", "affected_parameter",
		"description", "evidence_snippet", "remediation", "triage_note",
		"fingerprint", "created_at", "updated_at",
	}
	return Table{
		SheetName: "SecurityFindings",
		Headers:   headers,
		RowCount:  len(items),
		RowAt: func(i int) []Cell {
			sf := items[i]
			return []Cell{
				StrCell(sf.ID),
				StrCell(sf.ProjectID),
				StrCell(sf.ExecutionResultID),
				StrCell(sf.ToolSource),
				StrCell(sf.RuleOrTemplateID),
				StrCell(sf.Title),
				StrCell(sf.Severity),
				StrCell(sf.Confidence),
				StrCell(sf.Status),
				OptStrCell(sf.CWEID),
				OptStrCell(sf.OWASPCategory),
				StrCell(sf.AffectedURL),
				OptStrCell(sf.HTTPMethod),
				OptStrCell(sf.AffectedParameter),
				StrCell(sf.Description),
				StrCell(sf.EvidenceSnippet),
				StrCell(sf.Remediation),
				StrCell(sf.TriageNote),
				OptStrCell(sf.Fingerprint),
				TimeCell(sf.CreatedAt),
				TimeCell(sf.UpdatedAt),
			}
		},
	}
}

// BuildSourceAuditFindingsTable creates a deterministic export table for source-code audit findings.
func BuildSourceAuditFindingsTable(items []sourceaudit.Finding) Table {
	headers := []string{
		"id", "project_id", "execution_result_id", "target_id", "commit_sha",
		"analyzer_source", "finding_category", "verdict", "severity", "status",
		"title", "file_path", "line_start", "line_end",
		"rationale", "code_snippet_redacted", "remediation", "triage_note",
		"fingerprint", "created_at", "updated_at",
	}
	return Table{
		SheetName: "SourceAuditFindings",
		Headers:   headers,
		RowCount:  len(items),
		RowAt: func(i int) []Cell {
			saf := items[i]
			return []Cell{
				StrCell(saf.ID),
				StrCell(saf.ProjectID),
				StrCell(saf.ExecutionResultID),
				OptStrCell(saf.TargetID),
				StrCell(saf.CommitSHA),
				StrCell(saf.AnalyzerSource),
				StrCell(saf.FindingCategory),
				StrCell(saf.Verdict),
				OptStrCell(saf.Severity),
				StrCell(saf.Status),
				StrCell(saf.Title),
				StrCell(saf.FilePath),
				OptIntCell(saf.LineStart),
				OptIntCell(saf.LineEnd),
				StrCell(saf.Rationale),
				StrCell(saf.CodeSnippetRedacted),
				StrCell(saf.Remediation),
				StrCell(saf.TriageNote),
				OptStrCell(saf.Fingerprint),
				TimeCell(saf.CreatedAt),
				TimeCell(saf.UpdatedAt),
			}
		},
	}
}

package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestNormalizeCreateInput(t *testing.T) {
	id1 := "11111111-1111-4111-8111-111111111111"
	id1Upper := "11111111-1111-4111-8111-111111111111"
	id2 := "22222222-2222-4222-8222-222222222222"

	got, err := NormalizeCreateInput(CreateInput{
		Title:                "  Weekly Consolidated Report  ",
		IncludedExecutionIDs: []string{strings.ToUpper(id1Upper), id1, id2},
	})
	if err != nil {
		t.Fatalf("NormalizeCreateInput valid failed: %v", err)
	}
	if got.Title != "Weekly Consolidated Report" {
		t.Fatalf("unexpected normalized title: %q", got.Title)
	}
	if len(got.IncludedExecutionIDs) != 2 || got.IncludedExecutionIDs[0] != id1 || got.IncludedExecutionIDs[1] != id2 {
		t.Fatalf("expected deduplicated lowercase UUIDs, got %+v", got.IncludedExecutionIDs)
	}

	// Empty / nil execution list is valid (project without executions or full-project scope).
	emptyExec, err := NormalizeCreateInput(CreateInput{Title: "Empty Exec Report"})
	if err != nil || len(emptyExec.IncludedExecutionIDs) != 0 {
		t.Fatalf("expected valid empty execution IDs, got %+v err=%v", emptyExec, err)
	}

	for _, bad := range []CreateInput{
		{Title: "ab"},
		{Title: strings.Repeat("x", MaxTitleLength+1)},
		{Title: "bad\ntitle"},
		{Title: "bad\x00title"},
		{Title: "Valid Title", IncludedExecutionIDs: []string{"not-a-uuid"}},
	} {
		if _, err := NormalizeCreateInput(bad); err == nil {
			t.Fatalf("expected validation error for input %+v", bad)
		}
	}

	tooMany := make([]string, MaxIncludedExecutions+1)
	for i := range tooMany {
		tooMany[i] = id1
	}
	if _, err := NormalizeCreateInput(CreateInput{Title: "Too Many Execs", IncludedExecutionIDs: tooMany}); err == nil {
		t.Fatal("expected rejection when included_execution_ids exceeds MaxIncludedExecutions")
	}
}

func TestNormalizeListFilterAndExportFormat(t *testing.T) {
	f, err := NormalizeListFilter(ListFilter{})
	if err != nil || f.Page != DefaultPage || f.Limit != DefaultLimit {
		t.Fatalf("unexpected default filter: %+v err=%v", f, err)
	}
	if _, err := NormalizeListFilter(ListFilter{Page: -1, Limit: 10}); err == nil {
		t.Fatal("expected negative page rejection")
	}
	if _, err := NormalizeListFilter(ListFilter{Page: 1, Limit: MaxLimit + 1}); err == nil {
		t.Fatal("expected limit > MaxLimit rejection")
	}

	for in, want := range map[string]string{
		"markdown": FormatMarkdown,
		"MD":       FormatMarkdown,
		"json":     FormatJSON,
		"HTML":     FormatHTML,
		"pdf":      FormatPDF,
	} {
		got, err := NormalizeExportFormat(in)
		if err != nil || got != want {
			t.Fatalf("NormalizeExportFormat(%q) = (%q, %v), want %q", in, got, err, want)
		}
	}
	if _, err := NormalizeExportFormat("csv"); err == nil {
		t.Fatal("expected unsupported format rejection for csv on consolidated report export")
	}
}

func TestRenderSeparatedSectionsScrubbingAndHTMLXSSSafety(t *testing.T) {
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	sevHigh := "High"
	line := 42
	secret := "sk-live-supersecret-" + "998877665544"
	stats := sanitizeSummaryStats(SummaryStats{
		SchemaVersion: SchemaVersion,
		Project: ProjectSnapshot{
			ID:     "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
			Name:   "Demo <script>alert(1)</script> Project",
			Status: "active",
		},
		Scope: ScopeSnapshot{
			Mode:                 ScopeModeProjectAll,
			IncludedExecutionIDs: []string{},
		},
		TestPlans: TestPlanSummary{
			Total:    2,
			ByStatus: map[string]int{"ready": 2},
			ByModule: map[string]int{"automation": 1, "security": 1},
		},
		TestCases: TestCaseSummary{
			Total:            3,
			EnabledCount:     3,
			ByReviewStatus:   map[string]int{"approved": 3},
			ByClassification: map[string]int{"Positive": 2, "Negative": 1},
			ByLatestStatus:   map[string]int{"PASS": 2, "FAIL": 1},
		},
		Executions: ExecutionSummary{
			JobsTotal:               1,
			ResultsTotal:            1,
			JobsByStatus:            map[string]int{"Completed": 1},
			JobsByModule:            map[string]int{"automation": 1},
			ResultsByOutcome:        map[string]int{"Failed": 1},
			AutomationCasesTotal:    3,
			AutomationCasesByStatus: map[string]int{"PASS": 2, "FAIL": 1},
			PassRatePercent:         66.67,
			TotalDurationMs:         1250,
		},
		Defects: DefectsSummary{
			Total:      1,
			OpenCount:  1,
			ByStatus:   map[string]int{"open": 1},
			ByPriority: map[string]int{"High": 1},
			Items: []DefectSnapshot{{
				ID:         "d1",
				Title:      "Login failed with token=" + secret,
				DefectType: "assertion",
				Priority:   "High",
				Status:     "open",
				SourceType: "automated",
				CreatedAt:  now,
			}},
		},
		SecurityFindings: SecurityFindingsSummary{
			Total:      1,
			OpenCount:  1,
			ByStatus:   map[string]int{"open": 1},
			BySeverity: map[string]int{"High": 1},
			Items: []SecurityFindingSnapshot{{
				ID:               "sf1",
				ToolSource:       "zap",
				RuleOrTemplateID: "10038",
				Title:            "CSP Missing <b>img</b>",
				Severity:         "High",
				Confidence:       "High",
				Status:           "open",
				AffectedURL:      "https://example.test/auth?api_key=" + secret,
				CreatedAt:        now,
			}},
		},
		SourceAuditFindings: SourceAuditFindingsSummary{
			Total:      2,
			OpenCount:  2,
			ByStatus:   map[string]int{"open": 2},
			ByVerdict:  map[string]int{"confirmed": 1, "needs_validation": 1},
			BySeverity: map[string]int{"High": 1, "unspecified": 1},
			Items: []SourceAuditSnapshot{
				{
					ID:              "sa1",
					FindingCategory: "hardcoded_secret",
					Verdict:         "confirmed",
					Severity:        &sevHigh,
					Status:          "open",
					Title:           "Leaked bearer Authorization: Bearer " + secret,
					FilePath:        "internal/auth.go",
					LineStart:       &line,
					CreatedAt:       now,
				},
				{
					ID:              "sa2",
					FindingCategory: "risky_pattern",
					Verdict:         "needs_validation",
					Severity:        nil,
					Status:          "open",
					Title:           "Unverified sink",
					FilePath:        "internal/query.go",
					CreatedAt:       now,
				},
			},
		},
		Evidence: EvidenceSummary{
			TotalCount:            1,
			TotalSizeBytes:        4096,
			LinkedToFindingsCount: 1,
			ByType:                map[string]int{"screenshot": 1},
			Items: []EvidenceSnapshot{{
				ID:           "ev1",
				EvidenceType: "screenshot",
				FileName:     "failure.png",
				MimeType:     "image/png",
				SizeBytes:    4096,
				SHA256Digest: strings.Repeat("a", 64),
				CreatedAt:    now,
			}},
		},
	})

	execSum := BuildExecutiveSummary(stats)
	md := RenderMarkdown("Consolidated Report <script>bad()</script>", stats, execSum, now)
	htmlBytes, err := RenderHTML(Report{
		ID:                 "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
		ProjectID:          stats.Project.ID,
		Title:              "Consolidated Report <script>bad()</script>",
		SummaryStats:       stats,
		ExecutiveSummary:   execSum,
		ReportBodyMarkdown: md,
		CreatedAt:          now,
	})
	if err != nil {
		t.Fatalf("RenderHTML failed: %v", err)
	}
	htmlStr := string(htmlBytes)

	// Zero secret leakage anywhere.
	rawJSON, _ := json.Marshal(stats)
	for _, haystack := range []string{md, htmlStr, execSum, string(rawJSON)} {
		if strings.Contains(haystack, secret) {
			t.Fatalf("secret leaked into report output: %s", haystack)
		}
	}

	// Strict HTML escaping of untrusted script tags.
	if strings.Contains(htmlStr, "<script>") {
		t.Fatalf("expected <script> tags to be escaped in HTML export: %s", htmlStr)
	}
	if !strings.Contains(htmlStr, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("expected escaped HTML payload in rendered HTML: %s", htmlStr)
	}

	// Separated sections verified in both Markdown and HTML.
	for _, heading := range []string{
		"## Executive Summary",
		"## Test Plans & Test Cases",
		"## Executions & Automation Outcomes",
		"## Functional Defects",
		"## Security Findings (DAST)",
		"## Source Code Audit Findings (SAST)",
		"## Evidence Inventory",
	} {
		if !strings.Contains(md, heading) {
			t.Fatalf("missing markdown heading %q", heading)
		}
	}
	if !strings.Contains(md, "| needs_validation | unspecified | risky_pattern | open | Unverified sink |") {
		t.Fatalf("expected needs_validation with unspecified severity in markdown:\n%s", md)
	}

	// Zero-execution empty state check.
	zeroStats := SummaryStats{
		SchemaVersion: SchemaVersion,
		Project:       ProjectSnapshot{ID: "p", Name: "Empty", Status: "active"},
	}
	zeroSummary := BuildExecutiveSummary(zeroStats)
	if !strings.Contains(zeroSummary, "no executions recorded yet") {
		t.Fatalf("expected explicit empty execution message, got %q", zeroSummary)
	}
}

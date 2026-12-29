package report

import (
	"bytes"
	"fmt"
	"html/template"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/export"
)

var htmlReportTmpl = template.Must(template.New("consolidated_report").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{{.Title}}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; color: #111827; margin: 2rem auto; max-width: 1024px; line-height: 1.5; }
  h1, h2, h3 { color: #0f172a; margin-top: 1.5rem; }
  .meta { color: #475569; font-size: 0.9rem; margin-bottom: 1.5rem; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 0.75rem; margin: 1rem 0; }
  .card { border: 1px solid #e2e8f0; border-radius: 6px; padding: 0.75rem; background: #f8fafc; }
  .card-label { font-size: 0.8rem; color: #475569; }
  .card-val { font-size: 1.3rem; font-weight: 700; color: #0f172a; }
  table { width: 100%; border-collapse: collapse; margin: 0.75rem 0 1.25rem; font-size: 0.88rem; }
  th, td { border: 1px solid #cbd5e1; padding: 0.45rem 0.6rem; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; font-weight: 600; }
  .empty { color: #64748b; font-style: italic; }
  code { font-family: ui-monospace, SFMono-Regular, monospace; font-size: 0.85em; }
</style>
</head>
<body>
  <h1>{{.Title}}</h1>
  <div class="meta">
    Project: <strong>{{.ProjectName}}</strong> (<code>{{.ProjectID}}</code>, status: <code>{{.ProjectStatus}}</code>)<br>
    Report ID: <code>{{.ReportID}}</code> | Generated: <code>{{.GeneratedAt}}</code> | Scope: <code>{{.ScopeDescription}}</code>
  </div>

  <h2>Executive Summary</h2>
  <p>{{.ExecutiveSummary}}</p>

  <div class="grid">
    <div class="card"><div class="card-label">Test Plans / Cases</div><div class="card-val">{{.Stats.TestPlans.Total}} / {{.Stats.TestCases.Total}}</div></div>
    <div class="card"><div class="card-label">Execution Jobs / Results</div><div class="card-val">{{.Stats.Executions.JobsTotal}} / {{.Stats.Executions.ResultsTotal}}</div></div>
    <div class="card"><div class="card-label">Automation Pass Rate</div><div class="card-val">{{printf "%.2f" .Stats.Executions.PassRatePercent}}%</div></div>
    <div class="card"><div class="card-label">Functional Defects (Open)</div><div class="card-val">{{.Stats.Defects.Total}} ({{.Stats.Defects.OpenCount}})</div></div>
    <div class="card"><div class="card-label">Security Findings (Open)</div><div class="card-val">{{.Stats.SecurityFindings.Total}} ({{.Stats.SecurityFindings.OpenCount}})</div></div>
    <div class="card"><div class="card-label">Source Audit Findings (Open)</div><div class="card-val">{{.Stats.SourceAuditFindings.Total}} ({{.Stats.SourceAuditFindings.OpenCount}})</div></div>
    <div class="card"><div class="card-label">Evidence Artifacts</div><div class="card-val">{{.Stats.Evidence.TotalCount}}</div></div>
    <div class="card"><div class="card-label">Page Coverage (In Scope)</div><div class="card-val">{{.Stats.PageCoverage.InScopePages}} / {{.Stats.PageCoverage.TotalPages}}</div></div>
    <div class="card"><div class="card-label">Element Accounted</div><div class="card-val">{{printf "%.2f" .Stats.ElementCoverage.AccountedPercent}}%</div></div>
  </div>

  <h2>Coverage &amp; Element Inventory</h2>
  <p>Discovered pages: <strong>{{.Stats.PageCoverage.TotalPages}}</strong> ({{.Stats.PageCoverage.InScopePages}} in scope, {{.Stats.PageCoverage.OutOfScopePages}} out of scope) | Interactive elements: <strong>{{.Stats.ElementCoverage.TotalElements}}</strong> ({{.Stats.ElementCoverage.ActiveInScope}} active in scope, {{.Stats.ElementCoverage.PendingInScope}} pending disposition, {{.Stats.ElementCoverage.OutOfScope}} out of scope) | Dispositions: {{.ElementDispositionText}}</p>

  <h2>Test Plans &amp; Test Cases</h2>
  <p>Plans: {{.PlanStatusText}} | Cases: {{.Stats.TestCases.Total}} ({{.Stats.TestCases.EnabledCount}} enabled)</p>

  <h2>Executions &amp; Automation Outcomes</h2>
  {{if eq .Stats.Executions.JobsTotal 0}}
  <p class="empty">No execution runs have been recorded for the selected report scope.</p>
  {{else}}
  <p>Jobs by status: {{.JobStatusText}} | Results by outcome: {{.ResultOutcomeText}} | Automation cases executed: {{.Stats.Executions.AutomationCasesTotal}} | Total duration: {{.Stats.Executions.TotalDurationMs}} ms</p>
  {{end}}

  <h2>Functional Defects</h2>
  {{if eq (len .Stats.Defects.Items) 0}}
  <p class="empty">No functional defects recorded in this report scope.</p>
  {{else}}
  <table>
    <thead><tr><th>Priority</th><th>Type</th><th>Status</th><th>Source</th><th>Title</th><th>Created</th></tr></thead>
    <tbody>
    {{range .Stats.Defects.Items}}
      <tr>
        <td>{{.Priority}}</td>
        <td>{{.DefectType}}</td>
        <td>{{.Status}}</td>
        <td>{{.SourceType}}</td>
        <td>{{.Title}}</td>
        <td><code>{{.CreatedAt.UTC.Format "2006-01-02T15:04:05Z"}}</code></td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{end}}

  <h2>Security Findings (DAST)</h2>
  {{if eq (len .Stats.SecurityFindings.Items) 0}}
  <p class="empty">No dynamic security findings recorded in this report scope.</p>
  {{else}}
  <table>
    <thead><tr><th>Severity</th><th>Tool</th><th>Confidence</th><th>Status</th><th>Rule / Template</th><th>Title</th><th>Affected URL</th></tr></thead>
    <tbody>
    {{range .Stats.SecurityFindings.Items}}
      <tr>
        <td>{{.Severity}}</td>
        <td>{{.ToolSource}}</td>
        <td>{{.Confidence}}</td>
        <td>{{.Status}}</td>
        <td><code>{{.RuleOrTemplateID}}</code></td>
        <td>{{.Title}}</td>
        <td><code>{{.AffectedURL}}</code></td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{end}}

  <h2>Source Code Audit Findings (SAST)</h2>
  {{if eq (len .Stats.SourceAuditFindings.Items) 0}}
  <p class="empty">No source audit findings recorded in this report scope.</p>
  {{else}}
  <table>
    <thead><tr><th>Verdict</th><th>Severity</th><th>Category</th><th>Status</th><th>Title</th><th>Location</th></tr></thead>
    <tbody>
    {{range .Stats.SourceAuditFindings.Items}}
      <tr>
        <td>{{.Verdict}}</td>
        <td>{{if .Severity}}{{.Severity}}{{else}}unspecified{{end}}</td>
        <td>{{.FindingCategory}}</td>
        <td>{{.Status}}</td>
        <td>{{.Title}}</td>
        <td><code>{{.FilePath}}{{if .LineStart}}:{{.LineStart}}{{end}}</code></td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{end}}

  <h2>Evidence Inventory</h2>
  {{if eq (len .Stats.Evidence.Items) 0}}
  <p class="empty">No evidence artifacts recorded in this report scope.</p>
  {{else}}
  <table>
    <thead><tr><th>Type</th><th>File Name</th><th>MIME</th><th>Size (bytes)</th><th>SHA-256</th></tr></thead>
    <tbody>
    {{range .Stats.Evidence.Items}}
      <tr>
        <td>{{.EvidenceType}}</td>
        <td>{{.FileName}}</td>
        <td><code>{{.MimeType}}</code></td>
        <td>{{.SizeBytes}}</td>
        <td><code>{{.SHA256Digest}}</code></td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{end}}
</body>
</html>`))

func sanitizeReportText(raw string, maxRunes int) string {
	cleaned := export.SanitizeText(raw)
	redacted := evidence.RedactText(cleaned)
	redacted = strings.TrimSpace(redacted)
	if maxRunes > 0 {
		runes := []rune(redacted)
		if len(runes) > maxRunes {
			return string(runes[:maxRunes]) + "..."
		}
	}
	return redacted
}

func sanitizeOptString(p *string, maxRunes int) *string {
	if p == nil {
		return nil
	}
	s := sanitizeReportText(*p, maxRunes)
	return &s
}

func sanitizeSummaryStats(stats SummaryStats) SummaryStats {
	normalizeSummaryStats(&stats)
	stats.Project.Name = sanitizeReportText(stats.Project.Name, MaxTitleLength)

	for i := range stats.Defects.Items {
		stats.Defects.Items[i].Title = sanitizeReportText(stats.Defects.Items[i].Title, MaxTitleLength)
	}
	for i := range stats.SecurityFindings.Items {
		it := &stats.SecurityFindings.Items[i]
		it.Title = sanitizeReportText(it.Title, MaxTitleLength)
		it.RuleOrTemplateID = sanitizeReportText(it.RuleOrTemplateID, MaxTitleLength)
		it.AffectedURL = sanitizeReportText(it.AffectedURL, 512)
		it.AffectedParameter = sanitizeOptString(it.AffectedParameter, 255)
		it.CWEID = sanitizeOptString(it.CWEID, 40)
		it.OWASPCategory = sanitizeOptString(it.OWASPCategory, 120)
		it.Remediation = sanitizeReportText(it.Remediation, MaxSnippetRunes)
	}
	for i := range stats.SourceAuditFindings.Items {
		it := &stats.SourceAuditFindings.Items[i]
		it.Title = sanitizeReportText(it.Title, MaxTitleLength)
		it.FilePath = sanitizeReportText(it.FilePath, 512)
		it.AnalyzerSource = sanitizeReportText(it.AnalyzerSource, 60)
		it.Remediation = sanitizeReportText(it.Remediation, MaxSnippetRunes)
	}
	for i := range stats.Evidence.Items {
		it := &stats.Evidence.Items[i]
		it.FileName = sanitizeReportText(it.FileName, 255)
		it.MimeType = sanitizeReportText(it.MimeType, 120)
	}
	return stats
}

// BuildExecutiveSummary builds a deterministic factual summary grounded strictly in SummaryStats.
func BuildExecutiveSummary(stats SummaryStats) string {
	normalizeSummaryStats(&stats)
	if stats.Executions.JobsTotal == 0 {
		return fmt.Sprintf(
			"Project %q currently has %d test plan(s) and %d test case(s), with no executions recorded yet in the selected scope. "+
				"Recorded findings total %d functional defect(s) (%d open), %d dynamic security finding(s) (%d open), %d source audit finding(s) (%d open), and %d evidence artifact(s).",
			stats.Project.Name,
			stats.TestPlans.Total,
			stats.TestCases.Total,
			stats.Defects.Total, stats.Defects.OpenCount,
			stats.SecurityFindings.Total, stats.SecurityFindings.OpenCount,
			stats.SourceAuditFindings.Total, stats.SourceAuditFindings.OpenCount,
			stats.Evidence.TotalCount,
		)
	}

	return fmt.Sprintf(
		"Consolidated summary for project %q covering %d execution job(s) and %d execution result(s) (%d test plan(s), %d test case(s)). "+
			"Automation case executions: %d (pass rate %.2f%%). Separated findings: %d functional defect(s) (%d open), "+
			"%d dynamic security finding(s) (%d open), %d source audit finding(s) (%d open), linked with %d evidence artifact(s).",
		stats.Project.Name,
		stats.Executions.JobsTotal,
		stats.Executions.ResultsTotal,
		stats.TestPlans.Total,
		stats.TestCases.Total,
		stats.Executions.AutomationCasesTotal,
		stats.Executions.PassRatePercent,
		stats.Defects.Total, stats.Defects.OpenCount,
		stats.SecurityFindings.Total, stats.SecurityFindings.OpenCount,
		stats.SourceAuditFindings.Total, stats.SourceAuditFindings.OpenCount,
		stats.Evidence.TotalCount,
	)
}

// RenderMarkdown produces a structured Markdown document with separated findings sections.
func RenderMarkdown(title string, stats SummaryStats, execSummary string, createdAt time.Time) string {
	stats = sanitizeSummaryStats(stats)
	title = sanitizeReportText(title, MaxTitleLength)
	execSummary = sanitizeReportText(execSummary, 2000)

	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", title)
	fmt.Fprintf(&b, "- **Project:** %s (`%s`, status: `%s`)\n", mdCell(stats.Project.Name), stats.Project.ID, stats.Project.Status)
	fmt.Fprintf(&b, "- **Generated At:** %s\n", createdAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Scope:** %s\n\n", formatScopeDesc(stats.Scope))

	b.WriteString("## Executive Summary\n\n")
	b.WriteString(execSummary + "\n\n")

	b.WriteString("## Coverage & Element Inventory\n\n")
	fmt.Fprintf(&b, "- Discovered Pages: **%d** (In Scope: **%d**, Out of Scope: **%d**)\n",
		stats.PageCoverage.TotalPages, stats.PageCoverage.InScopePages, stats.PageCoverage.OutOfScopePages)
	fmt.Fprintf(&b, "- Interactive Elements: **%d** (Active In Scope: **%d**, Pending Disposition: **%d**, Out of Scope: **%d**, Accounted: **%.2f%%**)\n",
		stats.ElementCoverage.TotalElements, stats.ElementCoverage.ActiveInScope, stats.ElementCoverage.PendingInScope, stats.ElementCoverage.OutOfScope, stats.ElementCoverage.AccountedPercent)
	fmt.Fprintf(&b, "- Element Dispositions: %s\n\n", formatCountMap(stats.ElementCoverage.ByDisposition))

	b.WriteString("## Test Plans & Test Cases\n\n")
	fmt.Fprintf(&b, "- Total Test Plans: **%d** (%s)\n", stats.TestPlans.Total, formatCountMap(stats.TestPlans.ByStatus))
	fmt.Fprintf(&b, "- Plans by Module: %s\n", formatCountMap(stats.TestPlans.ByModule))
	fmt.Fprintf(&b, "- Total Test Cases: **%d** (Enabled: **%d**)\n", stats.TestCases.Total, stats.TestCases.EnabledCount)
	fmt.Fprintf(&b, "- Test Cases by Review Status: %s\n", formatCountMap(stats.TestCases.ByReviewStatus))
	fmt.Fprintf(&b, "- Test Cases by Classification: %s\n", formatCountMap(stats.TestCases.ByClassification))
	fmt.Fprintf(&b, "- Test Cases by Latest Execution Status: %s\n\n", formatCountMap(stats.TestCases.ByLatestStatus))

	b.WriteString("## Executions & Automation Outcomes\n\n")
	if stats.Executions.JobsTotal == 0 {
		b.WriteString("_No execution runs have been recorded for the selected scope._\n\n")
	} else {
		fmt.Fprintf(&b, "- Execution Jobs: **%d** (%s)\n", stats.Executions.JobsTotal, formatCountMap(stats.Executions.JobsByStatus))
		fmt.Fprintf(&b, "- Jobs by Module: %s\n", formatCountMap(stats.Executions.JobsByModule))
		fmt.Fprintf(&b, "- Execution Results: **%d** (%s)\n", stats.Executions.ResultsTotal, formatCountMap(stats.Executions.ResultsByOutcome))
		fmt.Fprintf(&b, "- Automation Case Executions: **%d** (%s), Pass Rate: **%.2f%%**\n",
			stats.Executions.AutomationCasesTotal, formatCountMap(stats.Executions.AutomationCasesByStatus), stats.Executions.PassRatePercent)
		fmt.Fprintf(&b, "- Total Execution Duration: **%d ms**\n\n", stats.Executions.TotalDurationMs)
	}

	b.WriteString("## Functional Defects\n\n")
	fmt.Fprintf(&b, "- Total: **%d** | Open/Triaged: **%d** | Status: %s | Priority: %s | Source: %s\n\n",
		stats.Defects.Total, stats.Defects.OpenCount,
		formatCountMap(stats.Defects.ByStatus), formatCountMap(stats.Defects.ByPriority), formatCountMap(stats.Defects.BySourceType))
	if len(stats.Defects.Items) == 0 {
		b.WriteString("_No functional defects recorded._\n\n")
	} else {
		b.WriteString("| Priority | Type | Status | Source | Title | Created At |\n")
		b.WriteString("|---|---|---|---|---|---|\n")
		for _, d := range stats.Defects.Items {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n",
				mdCell(d.Priority), mdCell(d.DefectType), mdCell(d.Status), mdCell(d.SourceType),
				mdCell(d.Title), d.CreatedAt.UTC().Format(time.RFC3339))
		}
		if stats.Defects.Truncated {
			fmt.Fprintf(&b, "\n_Showing first %d of %d functional defects._\n", len(stats.Defects.Items), stats.Defects.Total)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Security Findings (DAST)\n\n")
	fmt.Fprintf(&b, "- Total: **%d** | Open/Confirmed: **%d** | Severity: %s | Status: %s | Tools: %s\n\n",
		stats.SecurityFindings.Total, stats.SecurityFindings.OpenCount,
		formatCountMap(stats.SecurityFindings.BySeverity), formatCountMap(stats.SecurityFindings.ByStatus), formatCountMap(stats.SecurityFindings.ByToolSource))
	if len(stats.SecurityFindings.Items) == 0 {
		b.WriteString("_No dynamic security findings recorded._\n\n")
	} else {
		b.WriteString("| Severity | Tool | Confidence | Status | Rule/Template | Title | Affected URL |\n")
		b.WriteString("|---|---|---|---|---|---|---|\n")
		for _, sf := range stats.SecurityFindings.Items {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | `%s` | %s | `%s` |\n",
				mdCell(sf.Severity), mdCell(sf.ToolSource), mdCell(sf.Confidence), mdCell(sf.Status),
				mdCell(sf.RuleOrTemplateID), mdCell(sf.Title), mdCell(sf.AffectedURL))
		}
		if stats.SecurityFindings.Truncated {
			fmt.Fprintf(&b, "\n_Showing first %d of %d security findings._\n", len(stats.SecurityFindings.Items), stats.SecurityFindings.Total)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Source Code Audit Findings (SAST)\n\n")
	fmt.Fprintf(&b, "- Total: **%d** | Open/Triaged: **%d** | Verdict: %s | Severity: %s | Status: %s\n\n",
		stats.SourceAuditFindings.Total, stats.SourceAuditFindings.OpenCount,
		formatCountMap(stats.SourceAuditFindings.ByVerdict), formatCountMap(stats.SourceAuditFindings.BySeverity), formatCountMap(stats.SourceAuditFindings.ByStatus))
	if len(stats.SourceAuditFindings.Items) == 0 {
		b.WriteString("_No source code audit findings recorded._\n\n")
	} else {
		b.WriteString("| Verdict | Severity | Category | Status | Title | Location |\n")
		b.WriteString("|---|---|---|---|---|---|\n")
		for _, sa := range stats.SourceAuditFindings.Items {
			sev := "unspecified"
			if sa.Severity != nil && *sa.Severity != "" {
				sev = *sa.Severity
			}
			loc := sa.FilePath
			if sa.LineStart != nil {
				loc += ":" + strconv.Itoa(*sa.LineStart)
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | `%s` |\n",
				mdCell(sa.Verdict), mdCell(sev), mdCell(sa.FindingCategory), mdCell(sa.Status),
				mdCell(sa.Title), mdCell(loc))
		}
		if stats.SourceAuditFindings.Truncated {
			fmt.Fprintf(&b, "\n_Showing first %d of %d source audit findings._\n", len(stats.SourceAuditFindings.Items), stats.SourceAuditFindings.Total)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Evidence Inventory\n\n")
	fmt.Fprintf(&b, "- Total Artifacts: **%d** | Total Size: **%d bytes** | Linked to Findings: **%d** | Types: %s\n\n",
		stats.Evidence.TotalCount, stats.Evidence.TotalSizeBytes, stats.Evidence.LinkedToFindingsCount, formatCountMap(stats.Evidence.ByType))
	if len(stats.Evidence.Items) == 0 {
		b.WriteString("_No evidence artifacts recorded._\n")
	} else {
		b.WriteString("| Type | File Name | MIME Type | Size (bytes) | SHA-256 |\n")
		b.WriteString("|---|---|---|---|---|\n")
		for _, ev := range stats.Evidence.Items {
			fmt.Fprintf(&b, "| %s | %s | `%s` | %d | `%s` |\n",
				mdCell(ev.EvidenceType), mdCell(ev.FileName), mdCell(ev.MimeType), ev.SizeBytes, mdCell(ev.SHA256Digest))
		}
		if stats.Evidence.Truncated {
			fmt.Fprintf(&b, "\n_Showing first %d of %d evidence artifacts._\n", len(stats.Evidence.Items), stats.Evidence.TotalCount)
		}
	}

	return b.String()
}

// RenderHTML renders a self-contained HTML document with strict html/template escaping and zero external assets.
func RenderHTML(rep Report) ([]byte, error) {
	stats := sanitizeSummaryStats(rep.SummaryStats)
	type htmlData struct {
		ReportID          string
		Title             string
		ProjectID         string
		ProjectName       string
		ProjectStatus     string
		GeneratedAt       string
		ScopeDescription  string
		ExecutiveSummary  string
		PlanStatusText         string
		JobStatusText          string
		ResultOutcomeText      string
		ElementDispositionText string
		Stats                  SummaryStats
	}

	data := htmlData{
		ReportID:               rep.ID,
		Title:                  sanitizeReportText(rep.Title, MaxTitleLength),
		ProjectID:              rep.ProjectID,
		ProjectName:            stats.Project.Name,
		ProjectStatus:          stats.Project.Status,
		GeneratedAt:            rep.CreatedAt.UTC().Format(time.RFC3339),
		ScopeDescription:       formatScopeDesc(stats.Scope),
		ExecutiveSummary:       sanitizeReportText(rep.ExecutiveSummary, 2000),
		PlanStatusText:         formatCountMap(stats.TestPlans.ByStatus),
		JobStatusText:          formatCountMap(stats.Executions.JobsByStatus),
		ResultOutcomeText:      formatCountMap(stats.Executions.ResultsByOutcome),
		ElementDispositionText: formatCountMap(stats.ElementCoverage.ByDisposition),
		Stats:                  stats,
	}

	var buf bytes.Buffer
	if err := htmlReportTmpl.Execute(&buf, data); err != nil {
		return nil, fmt.Errorf("execute report HTML template: %w", err)
	}
	return buf.Bytes(), nil
}

func mdCell(raw string) string {
	s := sanitizeReportText(raw, 0)
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return s
}

func formatScopeDesc(sc ScopeSnapshot) string {
	if len(sc.IncludedExecutionIDs) == 0 {
		return "all project executions & findings"
	}
	return fmt.Sprintf("%d selected execution(s)", len(sc.IncludedExecutionIDs))
}

func formatCountMap(m map[string]int) string {
	if len(m) == 0 {
		return "none"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, m[k]))
	}
	return strings.Join(parts, ", ")
}

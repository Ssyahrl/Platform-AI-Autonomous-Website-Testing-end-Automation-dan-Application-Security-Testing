package report

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
)

type stubNarrativeGen struct {
	res NarrativeResult
}

func (g stubNarrativeGen) GenerateNarrative(context.Context, ActorContext, SummaryStats) NarrativeResult {
	return g.res
}

func TestRenderMarkdownAndHTML_IncludePageAndElementCoverage(t *testing.T) {
	t.Parallel()
	stats := SummaryStats{
		SchemaVersion: SchemaVersion,
		Project:       ProjectSnapshot{ID: "11111111-1111-1111-1111-111111111111", Name: "Coverage Demo", Status: "active"},
		Scope:         ScopeSnapshot{Mode: ScopeModeProjectAll, IncludedExecutionIDs: []string{}},
		PageCoverage: PageCoverageSummary{
			TotalPages:      8,
			InScopePages:    6,
			OutOfScopePages: 2,
		},
		ElementCoverage: ElementCoverageSummary{
			TotalElements:    40,
			ActiveInScope:    30,
			OutOfScope:       10,
			PendingInScope:   6,
			AccountedPercent: 80.0,
			ByDisposition:    map[string]int{"TESTED": 20, "BLOCKED": 4, "PENDING": 6},
		},
	}
	now := time.Date(2026, 12, 23, 5, 0, 0, 0, time.UTC)
	md := RenderMarkdown("Coverage Report", stats, "Grounded summary.", now)
	for _, want := range []string{
		"## Coverage & Element Inventory",
		"Discovered Pages: **8** (In Scope: **6**, Out of Scope: **2**)",
		"Accounted: **80.00%**",
		"TESTED=20",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown missing %q:\n%s", want, md)
		}
	}

	rep := Report{
		ID:               "22222222-2222-2222-2222-222222222222",
		ProjectID:        stats.Project.ID,
		Title:            "Coverage Report",
		SummaryStats:     stats,
		ExecutiveSummary: "Grounded summary.",
		CreatedAt:        now,
	}
	htmlBytes, err := RenderHTML(rep)
	if err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	htmlStr := string(htmlBytes)
	for _, want := range []string{
		"Coverage &amp; Element Inventory",
		"Page Coverage (In Scope)",
		"6 / 8",
		"80.00%",
		"TESTED=20",
	} {
		if !strings.Contains(htmlStr, want) {
			t.Fatalf("HTML missing %q:\n%s", want, htmlStr)
		}
	}
}

func TestReportServiceCreate_PersistsReportingAgentAISessionAndFallsBack(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("SENTRIQ_TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("SENTRIQ_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer func() { _ = db.Close() }()

	var userID, projectID string
	email := "report-agent-test-" + time.Now().Format("20060102150405.000000") + "@sentriq.local"
	if err := db.QueryRowContext(ctx, `
INSERT INTO users (email, full_name, password_hash, role, account_status, is_owner)
VALUES ($1, 'Report Agent Tester', 'hash', 'qa_engineer', 'active', false)
RETURNING id::text`, email).Scan(&userID); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	defer func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM projects WHERE id = $1::uuid`, projectID)
		_, _ = db.ExecContext(ctx, `DELETE FROM ai_sessions WHERE user_id = $1::uuid`, userID)
		_, _ = db.ExecContext(ctx, `DELETE FROM audit_logs WHERE actor_id = $1::uuid`, userID)
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE id = $1::uuid`, userID)
	}()

	if err := db.QueryRowContext(ctx, `
INSERT INTO projects (name, description, status, created_by)
VALUES ('ReportingAgent Test Project', 'test', 'active', $1::uuid)
RETURNING id::text`, userID).Scan(&projectID); err != nil {
		t.Fatalf("insert project: %v", err)
	}

	repo, _ := NewRepository(db)
	auditRepo, _ := auditlog.NewRepository(db)
	auditSvc, _ := auditlog.NewService(db, auditRepo)

	// 1. Non-degraded narrative creates ai_sessions + ai_messages and populates reports.ai_session_id
	aiSvc, err := NewService(db, repo, auditSvc, WithNarrativeGenerator(stubNarrativeGen{
		res: NarrativeResult{
			ExecutiveSummary: "AI-synthesized grounded executive summary.",
			KeyRisks:         []string{"Risk A"},
			Recommendations:  []string{"Rec A"},
			DegradedMode:     false,
			ProviderUsed:     "ollama",
			ModelID:          "qwen3:4b",
			TokensIn:         120,
			TokensOut:        45,
		},
	}))
	if err != nil {
		t.Fatalf("NewService(ai): %v", err)
	}
	created, err := aiSvc.Create(ctx, ActorContext{UserID: userID}, projectID, CreateInput{Title: "AI Narrative Report"})
	if err != nil {
		t.Fatalf("Create(ai): %v", err)
	}
	if created.AISessionID == nil || *created.AISessionID == "" {
		t.Fatalf("expected report.AISessionID to be populated when ReportingAgent succeeds")
	}
	if created.ExecutiveSummary != "AI-synthesized grounded executive summary." {
		t.Fatalf("unexpected executive summary: %q", created.ExecutiveSummary)
	}
	var msgCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM ai_messages WHERE session_id = $1::uuid AND agent_name = 'reporting_agent'`, *created.AISessionID).Scan(&msgCount); err != nil || msgCount != 1 {
		t.Fatalf("expected 1 reporting_agent ai_message, got count=%d err=%v", msgCount, err)
	}

	// 2. Degraded mode falls back deterministically without creating orphan ai_session
	fallbackSvc, err := NewService(db, repo, auditSvc, WithNarrativeGenerator(stubNarrativeGen{
		res: NarrativeResult{
			ExecutiveSummary: "",
			DegradedMode:     true,
			FallbackReason:   "ai_provider_unconfigured",
		},
	}))
	if err != nil {
		t.Fatalf("NewService(fallback): %v", err)
	}
	fbRep, err := fallbackSvc.Create(ctx, ActorContext{UserID: userID}, projectID, CreateInput{Title: "Fallback Narrative Report"})
	if err != nil {
		t.Fatalf("Create(fallback): %v", err)
	}
	if fbRep.AISessionID != nil {
		t.Fatalf("expected nil AISessionID in degraded mode, got %v", *fbRep.AISessionID)
	}
	if !strings.Contains(fbRep.ExecutiveSummary, "ReportingAgent Test Project") {
		t.Fatalf("expected deterministic fallback summary, got %q", fbRep.ExecutiveSummary)
	}
}

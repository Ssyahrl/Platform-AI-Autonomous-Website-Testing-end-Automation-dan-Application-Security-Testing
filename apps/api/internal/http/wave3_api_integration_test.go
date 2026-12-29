package httpapi_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/config"
	httpapi "github.com/sentriq/sentriq/apps/api/internal/http"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
)

func TestGovernanceHandler_LocksADR010Guardrails(t *testing.T) {
	t.Parallel()
	gov := handlers.NewGovernanceHandler(handlers.GovernanceSettingsDTO{
		ApprovalTTLHours:          24,
		MaxExecutionsPerApproval:  1,
		EvidenceRetentionDays:     30,
		RepoMaxSizeMB:             100,
		RepoMaxExtractedMB:        250,
		RepoMaxFileCount:          15000,
		MaxConcurrentHeavyWorkers: 1,
		MaxConcurrentWorkers:      2,
	}, nil, nil, nil)

	snap := gov.Snapshot()
	if snap.ApprovalTTLHours != 24 || snap.MaxExecutionsPerApproval != 1 || snap.EvidenceRetentionDays != 30 {
		t.Fatalf("unexpected default governance snapshot: %+v", snap)
	}

	// Unauthenticated request fails closed with 401.
	r := httpapi.NewRouterWithDeps(config.Config{
		Env:            "test",
		RequestTimeout: 10,
	}, nil, httpapi.Dependencies{GovernanceHandler: gov})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/settings/governance", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound && rec.Code != http.StatusUnauthorized {
		// Without AuthSvc wired in router, route is not mounted (404) — verify direct handler returns 401.
		t.Fatalf("expected 404/401 without auth middleware, got %d", rec.Code)
	}
	directRec := httptest.NewRecorder()
	gov.HandleGet(directRec, httptest.NewRequest(http.MethodGet, "/api/v1/settings/governance", nil))
	if directRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated GET /settings/governance, got %d", directRec.Code)
	}

	// Direct unauthenticated PUT must also return 401.
	body, _ := json.Marshal(handlers.GovernanceSettingsDTO{
		ApprovalTTLHours:         999,
		MaxExecutionsPerApproval: 5,
	})
	putRec := httptest.NewRecorder()
	gov.HandleUpdate(putRec, httptest.NewRequest(http.MethodPut, "/api/v1/settings/governance", bytes.NewReader(body)))
	if putRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated PUT /settings/governance, got %d", putRec.Code)
	}
}

func TestDashboardAndAIAssistantHandlers_FailClosedUnauthenticated(t *testing.T) {
	t.Parallel()
	dash := handlers.NewDashboardHandler(nil, nil, nil, nil)
	rec := httptest.NewRecorder()
	dash.HandleSummary(rec, httptest.NewRequest(http.MethodGet, "/api/v1/dashboard/summary", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated dashboard summary, got %d", rec.Code)
	}

	aiH := handlers.NewAIAssistantHandler(nil, nil, nil, nil, nil)
	for _, tc := range []struct {
		name string
		fn   http.HandlerFunc
	}{
		{"list_sessions", aiH.HandleListSessions},
		{"create_session", aiH.HandleCreateSession},
		{"get_session", aiH.HandleGetSession},
		{"send_message", aiH.HandleSendMessage},
		{"generate_test_cases", aiH.HandleGenerateExplorationTestCases},
		{"generate_plan", aiH.HandleGeneratePlan},
		{"analyze_execution", aiH.HandleAnalyzeExecution},
	} {
		rr := httptest.NewRecorder()
		tc.fn(rr, httptest.NewRequest(http.MethodPost, "/", nil))
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("%s: expected 401 unauthenticated, got %d", tc.name, rr.Code)
		}
	}
}

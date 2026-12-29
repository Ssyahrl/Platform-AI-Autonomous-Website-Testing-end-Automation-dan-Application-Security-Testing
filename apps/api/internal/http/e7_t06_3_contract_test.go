package httpapi_test

import (
	"fmt"
	"net/http"
	"testing"
)

func TestSourceAuditPlanContract_StrictValidation(t *testing.T) {
	h := setupAuthHarness(t, false)
	origin := "http://127.0.0.1:5173"
	_, cookie := seedAndLoginQAUser(t, h, "sa-contract@sentriq.local", "SA Contract", true, "")
	proj := createTestProject(t, h, cookie, "P0-4 Contract Project")
	repoTgt := createGitHubTargetForPlanTest(t, h, cookie, proj.ID, "Contract Repo", "https://github.com/org/contract-repo")

	endpoint := "/api/v1/projects/" + proj.ID + "/source-audit/plans"

	// 1. Valid payload strictly matching OpenAPI CreateSourceAuditPlanRequest -> 201 Created.
	okRec := doAuthRequest(t, h, http.MethodPost, endpoint, fmt.Sprintf(`{
		"target_id": %q,
		"title": "Valid Source Audit Plan",
		"parameters": {
			"analyzers": ["gitleaks", "semgrep"],
			"audit_profile": "standard",
			"commit_sha": "0123456789abcdef0123456789abcdef01234567"
		}
	}`, repoTgt.ID), cookie, origin)
	if okRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created for valid payload, got %d body=%s", okRec.Code, okRec.Body.String())
	}

	// 2. Reject all invalid payloads with HTTP 400.
	badCases := []struct {
		name string
		body string
	}{
		{
			"legacy_top_level_tools",
			fmt.Sprintf(`{"target_id":%q,"title":"Legacy Tools","tools":["gitleaks"],"parameters":{"analyzers":["gitleaks"]}}`, repoTgt.ID),
		},
		{
			"missing_analyzers",
			fmt.Sprintf(`{"target_id":%q,"title":"No Analyzers","parameters":{"audit_profile":"standard"}}`, repoTgt.ID),
		},
		{
			"empty_analyzers",
			fmt.Sprintf(`{"target_id":%q,"title":"Empty Analyzers","parameters":{"analyzers":[]}}`, repoTgt.ID),
		},
		{
			"invalid_analyzer_name",
			fmt.Sprintf(`{"target_id":%q,"title":"Bad Analyzer","parameters":{"analyzers":["nmap"]}}`, repoTgt.ID),
		},
		{
			"duplicate_analyzer",
			fmt.Sprintf(`{"target_id":%q,"title":"Dup Analyzer","parameters":{"analyzers":["gitleaks","gitleaks"]}}`, repoTgt.ID),
		},
		{
			"unknown_param_scan_mode",
			fmt.Sprintf(`{"target_id":%q,"title":"Unknown Param","parameters":{"analyzers":["gitleaks"],"scan_mode":"static_ai"}}`, repoTgt.ID),
		},
		{
			"invalid_audit_profile",
			fmt.Sprintf(`{"target_id":%q,"title":"Bad Profile","parameters":{"analyzers":["gitleaks"],"audit_profile":"extreme"}}`, repoTgt.ID),
		},
		{
			"invalid_commit_sha",
			fmt.Sprintf(`{"target_id":%q,"title":"Bad SHA","parameters":{"analyzers":["gitleaks"],"commit_sha":"not-hex"}}`, repoTgt.ID),
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			rec := doAuthRequest(t, h, http.MethodPost, endpoint, tc.body, cookie, origin)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 for %s, got %d body=%s", tc.name, rec.Code, rec.Body.String())
			}
		})
	}
}

package execution_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
)

type sharedMutationVectors struct {
	URLVectors []struct {
		Name            string   `json:"name"`
		URL             string   `json:"url"`
		ExcludePaths    []string `json:"exclude_paths"`
		ExpectedRisk    string   `json:"expected_risk"`
		ReadOnlyAllowed bool     `json:"read_only_allowed"`
	} `json:"url_vectors"`
	SafeNavigationKeys []string `json:"safe_navigation_keys"`
	UnsafeKeys         []string `json:"unsafe_keys"`
}

func loadSharedMutationVectors(t *testing.T) sharedMutationVectors {
	t.Helper()
	p := filepath.Join("..", "..", "..", "..", "packages", "contracts", "mutation", "mutation-policy-vectors.v1.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read shared vectors %s: %v", p, err)
	}
	var out sharedMutationVectors
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode shared vectors: %v", err)
	}
	return out
}

func TestMutationPolicy_SharedVectorsAndTools(t *testing.T) {
	vecs := loadSharedMutationVectors(t)
	for _, v := range vecs.URLVectors {
		got := execution.ClassifyURLRisk(v.URL, v.ExcludePaths)
		if string(got) != v.ExpectedRisk {
			t.Errorf("url vector %s (%s): want %s, got %s", v.Name, v.URL, v.ExpectedRisk, got)
		}
		roAllowed := got == execution.EndpointRiskSafeReadOnly
		if roAllowed != v.ReadOnlyAllowed {
			t.Errorf("url vector %s read_only_allowed: want %v, got %v", v.Name, v.ReadOnlyAllowed, roAllowed)
		}
	}
	for _, k := range vecs.SafeNavigationKeys {
		if !execution.IsSafeNavigationKey(k) {
			t.Errorf("expected safe nav key %q", k)
		}
	}
	for _, k := range vecs.UnsafeKeys {
		if execution.IsSafeNavigationKey(k) {
			t.Errorf("expected unsafe key %q rejected", k)
		}
	}

	env := &planhash.AutonomousEnvelope{
		MutationPolicy:       planhash.MutationPolicyReadOnly,
		AuthorizedAccountIDs: []string{"88888888-8888-4888-8888-888888888888"},
	}

	// fill + method=GET + fake IsMutating=false MUST still classify mutating!
	mut, _, err := execution.ClassifyTurnActionMutation(execution.TurnCommand{
		Action:     "fill",
		Method:     "GET",
		IsMutating: false,
		Target:     "input[name=email]",
		Value:      "qa@example.com",
	}, execution.ElementRiskContext{}, nil, env)
	if err != nil || !mut {
		t.Fatalf("fill+GET must be mutating, got mut=%v err=%v", mut, err)
	}

	// select with fake IsMutating=false MUST still classify mutating!
	mut, _, err = execution.ClassifyTurnActionMutation(execution.TurnCommand{
		Action:     "select",
		IsMutating: false,
		Target:     "select#role",
		Value:      "admin",
	}, execution.ElementRiskContext{}, nil, env)
	if err != nil || !mut {
		t.Fatalf("select must be mutating, got mut=%v err=%v", mut, err)
	}

	// press Enter vs Tab
	mut, _, _ = execution.ClassifyTurnActionMutation(execution.TurnCommand{Action: "press", Value: "Enter", IsMutating: false}, execution.ElementRiskContext{}, nil, env)
	if !mut {
		t.Fatal("press Enter must be mutating")
	}
	mut, _, err = execution.ClassifyTurnActionMutation(execution.TurnCommand{Action: "press", Value: "Tab"}, execution.ElementRiskContext{}, nil, env)
	if err != nil || mut {
		t.Fatalf("press Tab must be read-only, got mut=%v err=%v", mut, err)
	}

	// click: unverified fails closed; destructive label fails closed; verified read_only allowed.
	mut, _, _ = execution.ClassifyTurnActionMutation(execution.TurnCommand{Action: "click", Target: "button.any", IsMutating: false}, execution.ElementRiskContext{}, nil, env)
	if !mut {
		t.Fatal("unverified click must fail closed as mutating")
	}
	mut, risk, _ := execution.ClassifyTurnActionMutation(
		execution.TurnCommand{Action: "click", Target: "button.del", IsMutating: false},
		execution.ElementRiskContext{VerifiedRisk: "read_only", TextContent: "Delete Account"},
		nil, env,
	)
	if !mut || risk != execution.EndpointRiskDestructive {
		t.Fatalf("destructive click must override even read_only label: mut=%v risk=%s", mut, risk)
	}
	mut, risk, err = execution.ClassifyTurnActionMutation(
		execution.TurnCommand{Action: "click", Target: "button.tab", IsMutating: true},
		execution.ElementRiskContext{VerifiedRisk: "safe_ui_expand", TextContent: "Specifications"},
		nil, env,
	)
	if err != nil || mut || risk != execution.EndpointRiskSafeReadOnly {
		t.Fatalf("verified safe_ui_expand click must be read-only, got mut=%v risk=%s err=%v", mut, risk, err)
	}

	// authenticate: empty account_id, unauthorized account_id, plaintext value, missing value_ref rejected; valid passes.
	for _, tc := range []struct {
		name string
		cmd  execution.TurnCommand
		ok   bool
	}{
		{"empty_account", execution.TurnCommand{Action: "authenticate", ValueRef: "vault://acc/1"}, false},
		{"unauthorized_account", execution.TurnCommand{Action: "authenticate", AccountID: "99999999-9999-4999-8999-999999999999", ValueRef: "vault://acc/1"}, false},
		{"plaintext_value", execution.TurnCommand{Action: "authenticate", AccountID: "88888888-8888-4888-8888-888888888888", ValueRef: "vault://acc/1", Value: "supersecret"}, false},
		{"raw_secret_ref", execution.TurnCommand{Action: "authenticate", AccountID: "88888888-8888-4888-8888-888888888888", ValueRef: "my-password-123"}, false},
		{"valid_auth", execution.TurnCommand{Action: "authenticate", AccountID: "88888888-8888-4888-8888-888888888888", ValueRef: "vault://accounts/demo"}, true},
	} {
		_, _, err := execution.ClassifyTurnActionMutation(tc.cmd, execution.ElementRiskContext{}, nil, env)
		if tc.ok && err != nil {
			t.Errorf("%s: expected valid, got %v", tc.name, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("%s: expected rejection, got nil", tc.name)
		}
	}
}

func TestStagedTurnChannel_ReadOnlyMutationHardeningBlocksFakeFlagsAndSideEffects(t *testing.T) {
	workDir := t.TempDir()
	verified := buildVerifiedAutonomousContext(t, workDir)
	verified.Envelope.MutationPolicy = planhash.MutationPolicyReadOnly
	verified.Envelope.AllowedMethods = []string{"GET", "HEAD"}
	issueTime := verified.Approval.ExpiresAt.Add(-time.Hour)

	ch, err := execution.NewStagedTurnChannel(workDir, verified, nil, nil, nil, func() time.Time { return issueTime })
	if err != nil {
		t.Fatalf("NewStagedTurnChannel: %v", err)
	}
	writeValidObsFile(t, workDir, verified.Job.ID, verified.Job.AttemptNumber, 1, "ready")
	if _, _, err := ch.PollNextObservation(context.Background()); err != nil {
		t.Fatalf("PollNextObservation: %v", err)
	}

	// Attempt fill+GET+IsMutating=false under read_only -> MUST block with ENVELOPE_EXPANSION_REQUIRES_APPROVAL!
	err = ch.AuthorizeAndIssueCommand(context.Background(), issueTime, execution.TurnCommand{
		Seq: 1, ExpectedObsSeq: 1, Action: "fill", Method: "GET", IsMutating: false, Target: "input#q", Value: "hack",
	})
	if !errors.Is(err, planhash.ErrEnvelopeExpansionRequiresApproval) {
		t.Fatalf("expected envelope rejection on fill+GET under read_only, got %v", err)
	}

	// Verify cmd_1.json was NOT written!
	if _, sErr := os.Stat(filepath.Join(workDir, "control", "cmd_1.json")); !os.IsNotExist(sErr) {
		t.Fatalf("cmd_1.json must not be staged on mutation policy violation, statErr=%v", sErr)
	}

	// Attempt SIDE_EFFECTING_GET on next seq -> MUST block!
	err = ch.AuthorizeAndIssueCommand(context.Background(), issueTime, execution.TurnCommand{
		Seq: 2, ExpectedObsSeq: 1, Action: "goto", Method: "GET", IsMutating: false, TargetURL: "http://dummy-shop.lab:3000/orders/1/cancel",
	})
	if !errors.Is(err, planhash.ErrEnvelopeExpansionRequiresApproval) {
		t.Fatalf("expected envelope rejection on SIDE_EFFECTING_GET, got %v", err)
	}

	// Replay seq=1 MUST fail as ERR_IPC_REPLAY_FORBIDDEN!
	err = ch.AuthorizeAndIssueCommand(context.Background(), issueTime, execution.TurnCommand{
		Seq: 1, ExpectedObsSeq: 1, Action: "goto", Method: "GET", TargetURL: "http://dummy-shop.lab:3000/",
	})
	if !errors.Is(err, execution.ErrIPCReplayForbidden) {
		t.Fatalf("expected replay blocked on seq=1, got %v", err)
	}
}

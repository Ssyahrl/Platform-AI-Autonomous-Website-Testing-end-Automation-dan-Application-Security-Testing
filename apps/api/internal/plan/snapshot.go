package plan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/scope"
	"github.com/sentriq/sentriq/apps/api/internal/target"
)

// ExtractAutonomousEnvelope strictly parses parameters["autonomous_envelope"] when present,
// enforcing module compatibility and ADR-016 structural bounds.
func ExtractAutonomousEnvelope(module string, parameters map[string]any) (*planhash.AutonomousEnvelope, bool, error) {
	if len(parameters) == 0 {
		return nil, false, nil
	}
	rawVal, exists := parameters["autonomous_envelope"]
	if !exists || rawVal == nil {
		return nil, false, nil
	}

	rawBytes, err := json.Marshal(rawVal)
	if err != nil {
		return nil, true, fmt.Errorf("%w: invalid autonomous_envelope payload", ErrValidation)
	}
	var env planhash.AutonomousEnvelope
	dec := json.NewDecoder(bytes.NewReader(rawBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return nil, true, fmt.Errorf("%w: decode autonomous_envelope: %v", ErrValidation, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, true, fmt.Errorf("%w: autonomous_envelope must be a single JSON object", ErrValidation)
	}

	normEnv, err := planhash.NormalizeAndValidateEnvelope(env)
	if err != nil {
		return nil, true, fmt.Errorf("%w: %v", ErrValidation, err)
	}

	mod := strings.TrimSpace(module)
	switch mod {
	case ModuleExploration:
		if normEnv.Mode != planhash.EnvelopeModeDiscovery {
			return nil, true, &PolicyRejection{
				ReasonCode: "INVALID_ENVELOPE_MODE",
				Message:    fmt.Sprintf("Exploration plans only allow autonomous_envelope.mode=%q", planhash.EnvelopeModeDiscovery),
			}
		}
	case ModuleAutomation:
		if normEnv.Mode != planhash.EnvelopeModeTesting && normEnv.Mode != planhash.EnvelopeModeHybrid {
			return nil, true, &PolicyRejection{
				ReasonCode: "INVALID_ENVELOPE_MODE",
				Message:    fmt.Sprintf("Automation plans require autonomous_envelope.mode in [%q, %q]", planhash.EnvelopeModeTesting, planhash.EnvelopeModeHybrid),
			}
		}
	default:
		return nil, true, &PolicyRejection{
			ReasonCode: "ENVELOPE_NOT_ALLOWED_FOR_MODULE",
			Message:    fmt.Sprintf("Module %q does not support autonomous_envelope", mod),
		}
	}

	return &normEnv, true, nil
}

// BuildCanonicalSnapshot maps target, scope, plan, and linked test cases into
// an RFC 8785 PlanSnapshot (schema_version 1.2 for static plans, 1.3 for autonomous plans)
// and computes its deterministic SHA-256 plan_hash.
func BuildCanonicalSnapshot(
	projectID string,
	planID string,
	version int,
	module string,
	scanMode string,
	tools []string,
	parameters map[string]any,
	tgt target.Target,
	sc scope.Scope,
	cases []planhash.TestCaseSnapshot,
) (planhash.Result, planhash.PlanSnapshot, error) {
	targetSnap := toTargetSnapshot(tgt)
	scopeSnap := toScopeSnapshot(sc)

	if cases == nil {
		cases = []planhash.TestCaseSnapshot{}
	}
	toolsCopy := make([]string, len(tools))
	copy(toolsCopy, tools)
	if parameters == nil {
		parameters = map[string]any{}
	}

	envPtr, hasEnvelope, err := ExtractAutonomousEnvelope(module, parameters)
	if err != nil {
		return planhash.Result{}, planhash.PlanSnapshot{}, err
	}
	schemaVer := planhash.SchemaVersionStatic
	if hasEnvelope {
		schemaVer = planhash.SchemaVersionAutonomous
	}

	snap := planhash.PlanSnapshot{
		SchemaVersion: schemaVer,
		ProjectID:     projectID,
		Target:        targetSnap,
		Scope:         scopeSnap,
		Plan: planhash.PlanDetailSnapshot{
			ID:                 planID,
			Version:            version,
			Module:             module,
			ScanMode:           scanMode,
			Tools:              toolsCopy,
			Parameters:         parameters,
			AutonomousEnvelope: envPtr,
		},
	}

	res, err := planhash.BuildPlanHash(snap, cases)
	if err != nil {
		return planhash.Result{}, planhash.PlanSnapshot{}, fmt.Errorf("build canonical plan_hash: %w", err)
	}
	// Populate the computed TestCasesDigest on the returned PlanSnapshot for structured inspection.
	digest, err := planhash.ComputeTestCasesDigest(cases)
	if err != nil {
		return planhash.Result{}, planhash.PlanSnapshot{}, fmt.Errorf("compute test cases digest: %w", err)
	}
	snap.Plan.TestCasesDigest = digest
	snap.Plan.AutonomousEnvelope = envPtr
	return res, snap, nil
}

func toTargetSnapshot(t target.Target) planhash.TargetSnapshot {
	canonicalURL := ""
	if t.TargetType == target.TypeWebURL && t.WebURL != nil {
		canonicalURL = *t.WebURL
	} else if t.RepoURL != nil {
		canonicalURL = *t.RepoURL
	}

	endpoints := make([]planhash.LabEndpointSnapshot, 0, len(t.PrivateLabEndpoints))
	for _, ep := range t.PrivateLabEndpoints {
		endpoints = append(endpoints, planhash.LabEndpointSnapshot{
			Host: ep.Host,
			IP:   ep.IP,
			Port: ep.Port,
		})
	}

	return planhash.TargetSnapshot{
		ID:                  t.ID,
		TargetType:          t.TargetType,
		CanonicalURL:        canonicalURL,
		DefaultBranch:       t.DefaultBranch,
		IsPrivateLab:        t.IsPrivateLab,
		PrivateLabEndpoints: endpoints,
		AuthorizationStatus: t.AuthorizationStatus,
		HasAuthConfig:       t.HasAuthConfig,
	}
}

func toScopeSnapshot(s scope.Scope) planhash.ScopeSnapshot {
	return planhash.ScopeSnapshot{
		AllowedHosts:        cloneStrings(s.AllowedHosts),
		IncludePaths:        cloneStrings(s.IncludePaths),
		ExcludePaths:        cloneStrings(s.ExcludePaths),
		AllowedMethods:      cloneStrings(s.AllowedMethods),
		AllowActiveScan:     s.AllowActiveScan,
		MaxRequestsPerSec:   s.MaxRequestsPerSec,
		MaxCrawlDepth:       s.MaxCrawlDepth,
		RepoMaxSizeMB:       s.RepoMaxSizeMB,
		RepoMaxExtractedMB:  s.RepoMaxExtractedMB,
		RepoMaxFileCount:    s.RepoMaxFileCount,
		RepoMaxSingleFileKB: s.RepoMaxSingleFileKB,
		RepoExcludeGlobs:    cloneStrings(s.RepoExcludeGlobs),
		PrivacyLevel:        s.PrivacyLevel,
		AllowAutoRegister:   s.AllowAutoRegister,
		ConsentPolicy:       s.ConsentPolicy,
	}
}

func cloneStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

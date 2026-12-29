package execution

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/services/ai-orchestrator/engine"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
)

// loadVerifiedAutonomousContext reloads the live approval, job, and verified planhash 1.3
// snapshot from PostgreSQL immediately before launching AgentCoordinator.
func (m *Manager) loadVerifiedAutonomousContext(ctx context.Context, job Job, spec JobSpec) (VerifiedExecutionContext, string, error) {
	if m.svc == nil || m.svc.db == nil {
		return VerifiedExecutionContext{}, "", fmt.Errorf("%w: database unavailable for autonomous coordinator", ErrDualGateRejected)
	}
	var appRec ApprovalDispatchRecord
	var expNull, invNull sql.NullTime
	var planTitle string
	var planParamsRaw []byte
	err := m.svc.db.QueryRowContext(ctx, `
		SELECT a.id::text, a.project_id::text, a.test_plan_id::text, a.plan_version,
		       a.plan_hash, a.plan_snapshot, a.status, a.expires_at, a.invalidated_at,
		       p.title, p.parameters
		  FROM approvals a
		  JOIN test_plans p ON p.id = a.test_plan_id
		 WHERE a.id = $1::uuid`, job.ApprovalID).
		Scan(&appRec.ID, &appRec.ProjectID, &appRec.TestPlanID, &appRec.PlanVersion,
			&appRec.PlanHash, &appRec.PlanSnapshot, &appRec.Status, &expNull, &invNull,
			&planTitle, &planParamsRaw)
	if err != nil {
		return VerifiedExecutionContext{}, "", fmt.Errorf("%w: load approval for autonomous coordinator: %w", ErrDualGateRejected, err)
	}
	if appRec.Status != "Approved" || invNull.Valid {
		return VerifiedExecutionContext{}, "", fmt.Errorf("%w: approval status %q is not active", ErrDualGateRejected, appRec.Status)
	}
	if !expNull.Valid || !expNull.Time.After(time.Now().UTC()) {
		return VerifiedExecutionContext{}, "", fmt.Errorf("%w: %w", ErrDualGateRejected, ErrApprovalExpired)
	}
	expUTC := expNull.Time.UTC()
	appRec.ExpiresAt = &expUTC

	var snap planhash.PlanSnapshot
	if err := json.Unmarshal(appRec.PlanSnapshot, &snap); err != nil {
		return VerifiedExecutionContext{}, "", fmt.Errorf("%w: decode plan snapshot: %w", ErrDualGateRejected, err)
	}
	if snap.SchemaVersion != planhash.SchemaVersionAutonomous || snap.Plan.AutonomousEnvelope == nil {
		return VerifiedExecutionContext{}, "", fmt.Errorf("%w: autonomous coordinator requires plan_hash 1.3 envelope", ErrDualGateRejected)
	}
	if !strings.EqualFold(strings.TrimSpace(appRec.PlanHash), strings.TrimSpace(job.VerifiedPlanHash)) {
		return VerifiedExecutionContext{}, "", fmt.Errorf("%w: verified_plan_hash mismatch", ErrDualGateRejected)
	}
	normEnv, envErr := planhash.NormalizeAndValidateEnvelope(*snap.Plan.AutonomousEnvelope)
	if envErr != nil {
		return VerifiedExecutionContext{}, "", fmt.Errorf("%w: invalid autonomous_envelope: %w", ErrDualGateRejected, envErr)
	}

	objective := strings.TrimSpace(planTitle)
	if len(planParamsRaw) > 2 {
		var pmap map[string]any
		if json.Unmarshal(planParamsRaw, &pmap) == nil {
			if rawObj, ok := pmap["objective"].(string); ok && strings.TrimSpace(rawObj) != "" {
				objective = strings.TrimSpace(rawObj)
			}
		}
	}
	if objective == "" {
		objective = "Verify approved target pages and interactive elements within scope"
	}
	_ = spec
	return VerifiedExecutionContext{
		Job:      job,
		Approval: appRec,
		Snapshot: snap,
		Envelope: &normEnv,
	}, objective, nil
}

// extractVerifiedInventoryFromObs derives ObservedPageRef + ObservedElementRef strictly from
// validated worker browser observations (never invents unverified elements or pages).
func extractVerifiedInventoryFromObs(obs *TurnObservation) ([]engine.ObservedPageRef, []engine.ObservedElementRef) {
	pages := []engine.ObservedPageRef{
		{
			CanonicalURL:     obs.ObservedURL,
			PageTitle:        obs.PageTitle,
			StateHash:        obs.TurnStateHash,
			InspectionStatus: "COMPLETED",
			ScopeStatus:      "IN_SCOPE",
		},
	}
	var elems []engine.ObservedElementRef
	if obs.DOMSummary != nil {
		if rawList, ok := obs.DOMSummary["elements"].([]any); ok {
			for _, item := range rawList {
				m, ok := item.(map[string]any)
				if !ok {
					continue
				}
				uid, _ := m["element_uid"].(string)
				if strings.TrimSpace(uid) == "" {
					continue
				}
				elType, _ := m["element_type"].(string)
				name, _ := m["accessible_name"].(string)
				loc, _ := m["locator_strategy"].(string)
				href, _ := m["href"].(string)
				risk, _ := m["risk"].(string)
				elems = append(elems, engine.ObservedElementRef{
					ElementUID:        uid,
					PageURL:           obs.ObservedURL,
					ElementType:       elType,
					AccessibleName:    name,
					LocatorStrategy:   loc,
					ScopeStatus:       "IN_SCOPE",
					DispositionStatus: "PENDING",
					Risk:              risk,
					Href:              href,
				})
			}
		}
	}
	if len(elems) == 0 {
		elems = append(elems, engine.ObservedElementRef{
			ElementUID:        "el-page-root",
			PageURL:           obs.ObservedURL,
			ElementType:       "document",
			AccessibleName:    obs.PageTitle,
			LocatorStrategy:   "body",
			ScopeStatus:       "IN_SCOPE",
			DispositionStatus: "PENDING",
			Risk:              "read_only",
		})
	}
	return pages, elems
}

// computeScreenshotEvidenceRef hashes a worker-captured screenshot safely confined to outDir.
func computeScreenshotEvidenceRef(outDir string, obs *TurnObservation) (engine.EvidenceRef, bool) {
	if obs == nil || obs.DOMSummary == nil {
		return engine.EvidenceRef{}, false
	}
	rel, ok := obs.DOMSummary["screenshot_relative_path"].(string)
	if !ok || strings.TrimSpace(rel) == "" {
		return engine.EvidenceRef{}, false
	}
	cleanRel := filepath.ToSlash(filepath.Clean(strings.TrimSpace(rel)))
	if strings.HasPrefix(cleanRel, "/") || strings.Contains(cleanRel, "..") {
		return engine.EvidenceRef{}, false
	}
	full := filepath.Join(outDir, filepath.FromSlash(cleanRel))
	data, err := os.ReadFile(full) // #nosec G304 -- cleanRel validated above within execution outDir
	if err != nil || len(data) == 0 {
		return engine.EvidenceRef{}, false
	}
	sum := sha256.Sum256(data)
	ref := engine.EvidenceRef{
		ArtifactID:   fmt.Sprintf("ev-turn-%d", obs.Seq),
		EvidenceType: "screenshot",
		RelativePath: cleanRel,
		SHA256Digest: hex.EncodeToString(sum[:]),
		SizeBytes:    int64(len(data)),
		MimeType:     "image/png",
	}
	if engine.ValidateEvidenceRef(ref) != nil {
		return engine.EvidenceRef{}, false
	}
	return ref, true
}

// managerObsEvidenceAdapter wraps ChannelObservationSource to automatically attach real hashed
// screenshot evidence files emitted by the Playwright container on each observation.
type managerObsEvidenceAdapter struct {
	base   *ChannelObservationSource
	outDir string
}

func (a *managerObsEvidenceAdapter) NextObservation(ctx context.Context, expectedSeq uint64) (engine.ObservationInput, error) {
	obsIn, err := a.base.NextObservation(ctx, expectedSeq)
	if err != nil {
		return engine.ObservationInput{}, err
	}
	obsPath := filepath.Join(a.outDir, "ipc", fmt.Sprintf("obs_%d.json", obsIn.Seq))
	if raw, rErr := os.ReadFile(obsPath); rErr == nil { // #nosec G304 -- canonical seq path inside outDir
		var full TurnObservation
		if json.Unmarshal(raw, &full) == nil {
			if ref, ok := computeScreenshotEvidenceRef(a.outDir, &full); ok {
				a.base.AttachEvidence(obsIn.Seq, ref)
			}
		}
	}
	return obsIn, nil
}

func (a *managerObsEvidenceAdapter) EvidenceForSeq(seq uint64) []engine.EvidenceRef {
	return a.base.EvidenceForSeq(seq)
}

// runAutonomousCoordinator supervises ONE active AgentCoordinator bound strictly to
// (runningJob.ID, runningJob.AttemptNumber). It runs concurrently with the Playwright worker
// container and stops cleanly on completion, error, cancellation, or approval invalidation.
func (m *Manager) runAutonomousCoordinator(
	ctx context.Context,
	runningJob Job,
	spec JobSpec,
	workDir string,
	outDir string,
	execTimeout time.Duration,
	onFatal func(),
) {
	deps := m.cfg.AutonomousCoordinator
	if deps == nil {
		return
	}
	verified, objective, err := m.loadVerifiedAutonomousContext(ctx, runningJob, spec)
	if err != nil {
		m.logger.Warn("autonomous_coordinator_rejected",
			slog.String("execution_id", runningJob.ID),
			slog.String("error", RedactExecutionText(err.Error(), 256)),
		)
		if onFatal != nil {
			onFatal()
		}
		return
	}

	// Build StagedTurnChannel with store=nil so DB-first CMD_ISSUED is committed strictly once
	// by AutomationAgent -> TurnStoreAdapter -> PGAutonomousTurnStore.
	ch, err := NewStagedTurnChannel(workDir, verified, m.svc.db, m.svc.audit, nil, nil)
	if err != nil {
		m.logger.Warn("autonomous_turn_channel_init_failed",
			slog.String("execution_id", runningJob.ID),
			slog.String("error", RedactExecutionText(err.Error(), 256)),
		)
		if onFatal != nil {
			onFatal()
		}
		return
	}

	coord, _, obsSrc, err := deps.BuildCoordinatorForChannel(ch, execTimeout, 100*time.Millisecond)
	if err != nil {
		m.logger.Warn("autonomous_coordinator_build_failed",
			slog.String("execution_id", runningJob.ID),
			slog.String("error", RedactExecutionText(err.Error(), 256)),
		)
		if onFatal != nil {
			onFatal()
		}
		return
	}
	// Wrap observation source so worker-captured PNG screenshots hash and attach automatically.
	if autoAgent, ok := coord.Automation.(*engine.AutomationAgent); ok {
		autoAgent.ObsSource = &managerObsEvidenceAdapter{base: obsSrc, outDir: outDir}
	}

	waitFirst := 30 * time.Second
	if execTimeout > 0 && execTimeout < waitFirst {
		waitFirst = execTimeout
	}
	firstObs, err := ch.WaitForNextObservation(ctx, waitFirst, 80*time.Millisecond)
	if err != nil {
		if ctx.Err() == nil {
			m.logger.Warn("autonomous_initial_obs_failed",
				slog.String("execution_id", runningJob.ID),
				slog.String("error", RedactExecutionText(err.Error(), 256)),
			)
		}
		return
	}
	if firstObs.ObservationType == "barrier" {
		m.logger.Info("autonomous_initial_obs_barrier", slog.String("execution_id", runningJob.ID))
		return
	}

	rawObs1, _ := json.Marshal(firstObs)
	obs1Sum := sha256.Sum256(rawObs1)
	pages, elems := extractVerifiedInventoryFromObs(firstObs)
	if ref, ok := computeScreenshotEvidenceRef(outDir, firstObs); ok {
		obsSrc.AttachEvidence(firstObs.Seq, ref)
	}

	envSnap := BuildEnvelopeSnapshot(verified, "", 0, false)
	coordRes, coordErr := coord.Run(ctx, engine.CoordinatedRunRequest{
		Caller:        router.Caller{UserID: runningJob.TriggeredBy},
		Objective:     objective,
		Envelope:      envSnap,
		Pages:         pages,
		Elements:      elems,
		ModelTimeout:  30 * time.Second,
		ActionTimeout: 20 * time.Second,
		MaxLLMRetries: 2,
		InitialObs: engine.ObservationInput{
			Seq:             firstObs.Seq,
			ObsSHA256:       hex.EncodeToString(obs1Sum[:]),
			ObservedURL:     firstObs.ObservedURL,
			PageTitle:       firstObs.PageTitle,
			TurnStateHash:   firstObs.TurnStateHash,
			ObservationType: firstObs.ObservationType,
			Summary:         firstObs.Summary,
			PagesVisited:    firstObs.PagesVisited,
		},
	})

	// Signal Playwright worker loop to stop cleanly on normal termination.
	stopReason := coordRes.TerminationReason
	if stopReason == "" {
		if coordErr != nil {
			stopReason = "COORDINATOR_ERROR"
		} else {
			stopReason = "COMPLETED"
		}
	}
	stopSeq := ch.Ledger().LastIssuedCmdSeq + 1
	_ = ch.AuthorizeAndIssueCommand(ctx, time.Now().UTC(), TurnCommand{
		SchemaVersion:  TurnIPCSchemaVersion,
		Seq:            stopSeq,
		ExpectedObsSeq: ch.Ledger().LastAckedObsSeq,
		Action:         "stop",
		StopReason:     stopReason,
		IssuedAt:       time.Now().UTC().Format(time.RFC3339Nano),
	})

	// Ensure any interrupted CMD_ISSUED rows are closed fail-closed (zero replay).
	if deps.TurnStore != nil {
		_, _ = deps.TurnStore.RecoverPendingTurns(context.Background(), runningJob.ID, runningJob.AttemptNumber, time.Now().UTC(), TerminationIncompleteTurn)
	}

	if broker := m.svc.EventBroker(); broker != nil {
		line := RedactExecutionText(fmt.Sprintf("[coordinator] finished phase=%s reason=%s scenarios=%d replans=%d",
			coordRes.FinalPhase, stopReason, len(coordRes.Outcomes), coordRes.ReplansUsed), 512)
		broker.PublishLog(runningJob.ID, "orchestrator", "info", line, time.Now().UTC())
	}
	m.logger.Info("autonomous_coordinator_finished",
		slog.String("execution_id", runningJob.ID),
		slog.String("final_phase", string(coordRes.FinalPhase)),
		slog.String("termination_reason", stopReason),
		slog.Int("outcomes", len(coordRes.Outcomes)),
		slog.Int("replans_used", coordRes.ReplansUsed),
		slog.Bool("has_error", coordErr != nil),
	)
}

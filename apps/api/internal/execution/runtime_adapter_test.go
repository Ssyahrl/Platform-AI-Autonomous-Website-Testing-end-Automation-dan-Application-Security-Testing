package execution_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/runtime"
)

const testRuntimePinnedImg = "docker.io/library/alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab"

func TestBuildRuntimeContainerSpecAndAuditObserverIntegration(t *testing.T) {
	h := setupExecutionHarness(t)
	ctx := context.Background()

	bundle := seedApprovedAutomationPlan(t, ctx, h, "rt-adapter")
	_ = enqueuePrimaryJob(t, ctx, h, bundle)
	claimed, ok, err := h.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "pw-rt-01"})
	if err != nil || !ok {
		t.Fatalf("ClaimNextJob: ok=%v err=%v", ok, err)
	}

	secretsDir := t.TempDir()
	specPath := filepath.Join(t.TempDir(), "spec.json")
	outDir := t.TempDir()

	dbScope, err := runtime.ResolveDBScopeFromSQL(ctx, h.db, "")
	if err != nil {
		t.Fatalf("ResolveDBScopeFromSQL: %v", err)
	}
	instID, err := runtime.GenerateInstanceID("mgr-adapt")
	if err != nil {
		t.Fatalf("GenerateInstanceID: %v", err)
	}
	// Test automation (playwright) -> sentriq-worker-internal, read-only /work/secrets & /work/spec.json, rw /work/out.
	cSpec, err := execution.BuildRuntimeContainerSpec(execution.DispatchInput{
		Job: claimed,
		Spec: execution.JobSpec{
			ExecutionID:    claimed.ID,
			TimeoutSeconds: claimed.TimeoutSeconds,
		},
		MaterializedSecrets: &execution.MaterializedSecrets{
			Mount: execution.SecretMountSpec{
				HostDir:      secretsDir,
				ContainerDir: execution.ContainerSecretsDir,
				ReadOnly:     true,
			},
		},
	}, execution.RuntimeSpecOptions{
		ImageRef:          testRuntimePinnedImg,
		DBScope:           dbScope,
		InstanceID:        instID,
		SpecFilePath:      specPath,
		OutputDirHostPath: outDir,
		Command:           []string{"healthcheck"},
	})
	if err != nil {
		t.Fatalf("BuildRuntimeContainerSpec: %v", err)
	}
	if _, err := runtime.ValidateContainerSpec(cSpec, runtime.DefaultWorkerInternalNetwork, runtime.ServerMaxResourcePolicy()); err != nil {
		t.Fatalf("ValidateContainerSpec on built runtime spec failed: %v", err)
	}
	if cSpec.Security.NetworkMode != runtime.DefaultWorkerInternalNetwork {
		t.Fatalf("network = %q, want %q", cSpec.Security.NetworkMode, runtime.DefaultWorkerInternalNetwork)
	}

	// Test pdf_renderer -> automatically enforced network=none (ADR-013).
	pdfJob := claimed
	pdfJob.WorkerType = "pdf_renderer"
	pdfSpec, err := execution.BuildRuntimeContainerSpec(execution.DispatchInput{
		Job:  pdfJob,
		Spec: execution.JobSpec{ExecutionID: pdfJob.ID, TimeoutSeconds: 120},
	}, execution.RuntimeSpecOptions{ImageRef: testRuntimePinnedImg})
	if err != nil {
		t.Fatalf("BuildRuntimeContainerSpec pdf_renderer: %v", err)
	}
	if pdfSpec.Security.NetworkMode != runtime.NetworkNone {
		t.Fatalf("pdf_renderer network = %q, want none", pdfSpec.Security.NetworkMode)
	}

	// Test RuntimeAuditObserver persists sanitized runtime.* audit events into PostgreSQL without host paths.
	obs, err := execution.NewRuntimeAuditObserver(h.db, h.auditSvc)
	if err != nil {
		t.Fatalf("NewRuntimeAuditObserver: %v", err)
	}
	exitZero := 0
	obs.RecordRuntimeEvent(ctx, runtime.Event{
		EventType:     "runtime.container_exited",
		ExecutionID:   claimed.ID,
		WorkerID:      "pw-rt-01",
		AttemptNumber: 1,
		ContainerID:   "ctr-secret-internal-id",
		ImageDigest:   "sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab",
		ExitCode:      &exitZero,
		DurationMS:    42,
	})

	evType := "runtime.container_exited"
	logs, err := h.auditSvc.List(ctx, auditlog.Filter{
		ProjectID: &claimed.ProjectID,
		EventType: &evType,
		EntityID:  &claimed.ID,
		Limit:     10,
	})
	if err != nil || len(logs.Items) != 1 {
		t.Fatalf("expected 1 runtime.container_exited audit event, len=%d err=%v", len(logs.Items), err)
	}
	if _, err := h.auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("VerifyChain failed: %v", err)
	}
	if errors.Is(err, runtime.ErrSecurityPolicyViolation) {
		t.Fatal("unexpected security violation")
	}
}

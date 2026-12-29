package execution

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSourceAudit_HostGitHubConnectionTokenResolution_AndSecurityGuards(t *testing.T) {
	t.Run("active connection resolves host-side token and zeroes local buffer", func(t *testing.T) {
		const secretTok = "ghs_HOST_SIDE_ONLY_TOKEN_1234567890" // #nosec G101 -- synthetic mock token
		var capturedTok string
		var capturedOwner, capturedConn string

		m := &Manager{
			cfg: ManagerConfig{
				GitHubTargetConnectionLookup: func(_ context.Context, execID, projectID string) (string, string, string, error) {
					if execID != "exec-1" || projectID != "proj-1" {
						t.Fatalf("unexpected lookup args: exec=%s proj=%s", execID, projectID)
					}
					return "user-1", "conn-1", "active", nil
				},
				GitHubConnectionTokenResolver: func(_ context.Context, ownerID, connID string) (string, error) {
					capturedOwner = ownerID
					capturedConn = connID
					return secretTok, nil
				},
				RepoAcquirer: func(_ context.Context, req GitHubAcquireRequest, _ *JobSpecRepoLimits) (GitHubAcquireResult, error) {
					capturedTok = req.AuthToken
					return GitHubAcquireResult{Owner: "acme", Repo: "app", CommitOrRef: "HEAD"}, nil
				},
			},
		}

		repoDir := t.TempDir()
		defer func() { _ = unsealDirForRemoval(repoDir) }()
		res, connID, authSource, err := m.acquireSourceAuditRepo(context.Background(), DispatchInput{
			Job:  Job{ID: "exec-1", ProjectID: "proj-1", WorkerType: WorkerSourceAudit},
			Spec: JobSpec{Target: JobSpecTarget{URL: "https://github.com/acme/app"}},
		}, repoDir)
		if err != nil {
			t.Fatalf("acquireSourceAuditRepo failed: %v", err)
		}
		if capturedOwner != "user-1" || capturedConn != "conn-1" || capturedTok != secretTok {
			t.Fatalf("unexpected resolution: owner=%s conn=%s tokMatch=%v", capturedOwner, capturedConn, capturedTok == secretTok)
		}
		if connID != "conn-1" || authSource != "github_connection" || res.Owner != "acme" {
			t.Fatalf("unexpected result: res=%+v conn=%s src=%s", res, connID, authSource)
		}

		// Verify BuildRuntimeContainerSpec NEVER mounts /work/secrets into source_audit worker.
		specDir := filepath.Join(t.TempDir(), "spec.json")
		_ = os.WriteFile(specDir, []byte("{}"), 0o400)
		wkrID := "wkr-source-audit-1"
		cSpec, err := BuildRuntimeContainerSpec(DispatchInput{
			Job: Job{
				ID:         "11111111-1111-4111-8111-111111111111",
				WorkerID:   &wkrID,
				WorkerType: WorkerSourceAudit,
			},
			Spec: JobSpec{ExecutionID: "11111111-1111-4111-8111-111111111111"},
			MaterializedSecrets: &MaterializedSecrets{
				Mount: SecretMountSpec{HostDir: "/tmp/should-never-mount"},
			},
		}, RuntimeSpecOptions{
			ImageRef:          "sentriq/source-audit:0.1.0@sha256:" + strings.Repeat("a", 64),
			WorkerUser:        "10001:10001",
			SpecFilePath:      specDir,
			RepoDirHostPath:   repoDir,
			OutputDirHostPath: t.TempDir(),
			Command:           []string{"/opt/sentriq/source-audit-worker"},
		})
		if err != nil {
			t.Fatalf("BuildRuntimeContainerSpec failed: %v", err)
		}
		for _, mt := range cSpec.Mounts {
			if mt.Target == ContainerSecretsDir || strings.Contains(mt.Source, "should-never-mount") {
				t.Fatalf("source_audit worker must NEVER mount secrets dir, got mount: %+v", mt)
			}
		}
	})

	t.Run("revoked disconnected invalid missing or cross_owner fails closed without legacy fallback", func(t *testing.T) {
		secDir := t.TempDir()
		authFile := filepath.Join(secDir, DefaultAuthSecretFileName)
		if err := os.WriteFile(authFile, []byte(`{"target_auth":{"token":"ghp_should_never_fallback_123456"}}`), 0o400); err != nil {
			t.Fatalf("write auth file: %v", err)
		}
		for _, st := range []string{"revoked", "disconnected", "invalid", "missing", "cross_owner", ""} {
			t.Run("status_"+st, func(t *testing.T) {
				resolverCalled := false
				acquirerCalled := false
				m := &Manager{
					cfg: ManagerConfig{
						GitHubTargetConnectionLookup: func(_ context.Context, _, _ string) (string, string, string, error) {
							return "user-1", "conn-dead", st, nil
						},
						GitHubConnectionTokenResolver: func(_ context.Context, _, _ string) (string, error) {
							resolverCalled = true
							return "should-not-happen", nil
						},
						RepoAcquirer: func(_ context.Context, _ GitHubAcquireRequest, _ *JobSpecRepoLimits) (GitHubAcquireResult, error) {
							acquirerCalled = true
							return GitHubAcquireResult{}, nil
						},
					},
				}
				_, _, _, err := m.acquireSourceAuditRepo(context.Background(), DispatchInput{
					Job:  Job{ID: "exec-1", ProjectID: "proj-1", WorkerType: WorkerSourceAudit},
					Spec: JobSpec{Target: JobSpecTarget{URL: "https://github.com/acme/app"}},
					MaterializedSecrets: &MaterializedSecrets{
						Mount:          SecretMountSpec{HostDir: secDir},
						AuthSecretFile: &authFile,
					},
				}, t.TempDir())
				if !errors.Is(err, ErrGitHubAcquisitionDenied) || resolverCalled || acquirerCalled {
					t.Fatalf("expected fail-closed denial without fallback for status=%q, resolver=%v acquirer=%v err=%v", st, resolverCalled, acquirerCalled, err)
				}
			})
		}
	})

	t.Run("expired token error from resolver never falls back to legacy auth.json", func(t *testing.T) {
		secDir := t.TempDir()
		authFile := filepath.Join(secDir, DefaultAuthSecretFileName)
		if err := os.WriteFile(authFile, []byte(`{"target_auth":{"token":"ghp_legacy_must_not_be_used_123456"}}`), 0o400); err != nil {
			t.Fatalf("write auth file: %v", err)
		}
		const expiredTok = "github_pat_EXPIRED_TOKEN_SECRET_9999999999" // #nosec G101 -- synthetic mock token
		acquirerCalled := false
		m := &Manager{
			cfg: ManagerConfig{
				GitHubTargetConnectionLookup: func(_ context.Context, _, _ string) (string, string, string, error) {
					return "user-1", "conn-exp", "active", nil
				},
				GitHubConnectionTokenResolver: func(_ context.Context, _, _ string) (string, error) {
					return "", errors.New("GitHub rejected expired credential " + expiredTok)
				},
				RepoAcquirer: func(_ context.Context, _ GitHubAcquireRequest, _ *JobSpecRepoLimits) (GitHubAcquireResult, error) {
					acquirerCalled = true
					return GitHubAcquireResult{}, nil
				},
			},
		}
		_, _, _, err := m.acquireSourceAuditRepo(context.Background(), DispatchInput{
			Job:  Job{ID: "exec-1", ProjectID: "proj-1", WorkerType: WorkerSourceAudit},
			Spec: JobSpec{Target: JobSpecTarget{URL: "https://github.com/acme/app"}},
			MaterializedSecrets: &MaterializedSecrets{
				Mount:          SecretMountSpec{HostDir: secDir},
				AuthSecretFile: &authFile,
			},
		}, t.TempDir())
		if !errors.Is(err, ErrGitHubAcquisitionDenied) || acquirerCalled || strings.Contains(err.Error(), expiredTok) {
			t.Fatalf("expected redacted denial without legacy fallback, acquirer=%v err=%v", acquirerCalled, err)
		}
	})

	t.Run("resolver error redacts secret and fails closed", func(t *testing.T) {
		const leaked = "ghp_RESOLVER_ERROR_SECRET_1234567890" // #nosec G101 -- synthetic mock token
		m := &Manager{
			cfg: ManagerConfig{
				GitHubTargetConnectionLookup: func(_ context.Context, _, _ string) (string, string, string, error) {
					return "user-1", "conn-1", "active", nil
				},
				GitHubConnectionTokenResolver: func(_ context.Context, _, _ string) (string, error) {
					return "", errors.New("upstream failed with token " + leaked)
				},
			},
		}
		_, _, _, err := m.acquireSourceAuditRepo(context.Background(), DispatchInput{
			Job:  Job{ID: "exec-1", ProjectID: "proj-1", WorkerType: WorkerSourceAudit},
			Spec: JobSpec{Target: JobSpecTarget{URL: "https://github.com/acme/app"}},
		}, t.TempDir())
		if !errors.Is(err, ErrGitHubAcquisitionDenied) || strings.Contains(err.Error(), leaked) {
			t.Fatalf("expected redacted ErrGitHubAcquisitionDenied, got: %v", err)
		}
	})

	t.Run("context timeout and cancellation fail closed", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		m := &Manager{cfg: ManagerConfig{}}
		_, _, _, err := m.acquireSourceAuditRepo(ctx, DispatchInput{
			Job: Job{ID: "exec-1", ProjectID: "proj-1", WorkerType: WorkerSourceAudit},
		}, t.TempDir())
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}

		tCtx, tCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer tCancel()
		m2 := &Manager{
			cfg: ManagerConfig{
				GitHubTargetConnectionLookup: func(_ context.Context, _, _ string) (string, string, string, error) {
					return "user-1", "conn-1", "active", nil
				},
				GitHubConnectionTokenResolver: func(rCtx context.Context, _, _ string) (string, error) {
					<-rCtx.Done()
					return "", rCtx.Err()
				},
			},
		}
		_, _, _, err = m2.acquireSourceAuditRepo(tCtx, DispatchInput{
			Job: Job{ID: "exec-1", ProjectID: "proj-1", WorkerType: WorkerSourceAudit},
		}, t.TempDir())
		if !errors.Is(err, ErrGitHubAcquisitionDenied) {
			t.Fatalf("expected timeout failure, got %v", err)
		}
	})

	t.Run("legacy target without github_connection_id keeps backward compatibility", func(t *testing.T) {
		secDir := t.TempDir()
		authFile := filepath.Join(secDir, DefaultAuthSecretFileName)
		if err := os.WriteFile(authFile, []byte(`{"target_auth":{"token":"ghp_legacy_test_token_123456"}}`), 0o400); err != nil {
			t.Fatalf("write auth file: %v", err)
		}
		var captured string
		m := &Manager{
			cfg: ManagerConfig{
				GitHubTargetConnectionLookup: func(_ context.Context, _, _ string) (string, string, string, error) {
					return "user-1", "", "", nil
				},
				RepoAcquirer: func(_ context.Context, req GitHubAcquireRequest, _ *JobSpecRepoLimits) (GitHubAcquireResult, error) {
					captured = req.AuthToken
					return GitHubAcquireResult{Owner: "acme", Repo: "legacy"}, nil
				},
			},
		}
		repoDir := t.TempDir()
		defer func() { _ = unsealDirForRemoval(repoDir) }()
		_, connID, authSource, err := m.acquireSourceAuditRepo(context.Background(), DispatchInput{
			Job:  Job{ID: "exec-2", ProjectID: "proj-1", WorkerType: WorkerSourceAudit},
			Spec: JobSpec{Target: JobSpecTarget{URL: "https://github.com/acme/legacy"}},
			MaterializedSecrets: &MaterializedSecrets{
				Mount:          SecretMountSpec{HostDir: secDir},
				AuthSecretFile: &authFile,
			},
		}, repoDir)
		if err != nil || connID != "" || authSource != "legacy_target_auth" || captured != "ghp_legacy_test_token_123456" {
			t.Fatalf("legacy compatibility failed: conn=%s src=%s err=%v", connID, authSource, err)
		}
	})

	t.Run("zeroTokenBytes overwrites memory slice", func(t *testing.T) {
		buf := []byte("secret-bytes")
		zeroTokenBytes(buf)
		for i, b := range buf {
			if b != 0 {
				t.Fatalf("byte %d not zeroed", i)
			}
		}
	})
}

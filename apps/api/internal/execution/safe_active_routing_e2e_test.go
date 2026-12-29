package execution_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
)

func TestSafeActiveRoutingAndDockerHardeningE2E(t *testing.T) {
	lockPath := filepath.Join("..", "..", "..", "..", "deploy", "images.lock")
	locked, err := execution.LoadLockedImageDigests(lockPath)
	if err != nil {
		t.Fatalf("LoadLockedImageDigests: %v", err)
	}

	zapPassiveImg := "sentriq/security-zap:0.1.0@" + locked["security_zap"]
	zapActiveImg := "sentriq/security-zap-active:0.1.0@" + locked["security_zap_active"]
	nucleiImg := "sentriq/security-nuclei:0.1.0@" + locked["security_nuclei"]

	// 1. Routing & digest lock checks for ZAP passive, ZAP safe-active, Nuclei passive, Nuclei safe-active.
	cases := []struct {
		name    string
		spec    execution.JobSpec
		wantKey string
		imgRef  string
	}{
		{
			name: "zap_passive",
			spec: execution.JobSpec{
				WorkerType: execution.WorkerZAP,
				Module:     execution.ModuleSecurity,
				Scope:      execution.JobSpecScope{AllowActiveScan: false},
				Parameters: map[string]any{"scan_mode": plan.ScanModePassive},
			},
			wantKey: execution.WorkerZAP,
			imgRef:  zapPassiveImg,
		},
		{
			name: "zap_safe_active_lab",
			spec: execution.JobSpec{
				WorkerType: execution.WorkerZAP,
				Module:     execution.ModuleSecurity,
				Target:     execution.JobSpecTarget{IsPrivateLab: true},
				Scope:      execution.JobSpecScope{AllowActiveScan: true},
				Parameters: map[string]any{"scan_mode": plan.ScanModeActive, "active_profile": "safe_active"},
			},
			wantKey: execution.WorkerZAPActiveImageKey,
			imgRef:  zapActiveImg,
		},
		{
			name: "nuclei_passive",
			spec: execution.JobSpec{
				WorkerType: execution.WorkerNuclei,
				Module:     execution.ModuleSecurity,
				Scope:      execution.JobSpecScope{AllowActiveScan: false},
				Parameters: map[string]any{"scan_mode": plan.ScanModePassive},
			},
			wantKey: execution.WorkerNuclei,
			imgRef:  nucleiImg,
		},
		{
			name: "nuclei_safe_active_lab",
			spec: execution.JobSpec{
				WorkerType: execution.WorkerNuclei,
				Module:     execution.ModuleSecurity,
				Target:     execution.JobSpecTarget{IsPrivateLab: true},
				Scope:      execution.JobSpecScope{AllowActiveScan: true},
				Parameters: map[string]any{"scan_mode": plan.ScanModeActive, "active_profile": "safe_active"},
			},
			wantKey: execution.WorkerNuclei,
			imgRef:  nucleiImg,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key := execution.ResolveWorkerImageKey(tc.spec)
			if key != tc.wantKey {
				t.Fatalf("ResolveWorkerImageKey=%q want=%q", key, tc.wantKey)
			}
			if err := execution.VerifyImageMatchesLock(key, tc.imgRef, locked); err != nil {
				t.Fatalf("VerifyImageMatchesLock failed: %v", err)
			}
			cmd, err := execution.BuildWorkerCommand(tc.spec)
			if err != nil {
				t.Fatalf("BuildWorkerCommand failed: %v", err)
			}
			if err := execution.VerifyCommandImageCompatibility(key, cmd); err != nil {
				t.Fatalf("VerifyCommandImageCompatibility failed: %v", err)
			}
		})
	}

	// 2. Fail-closed active policy rejections for both ZAP and Nuclei.
	for _, wt := range []string{execution.WorkerZAP, execution.WorkerNuclei} {
		for _, bad := range []execution.JobSpec{
			{
				WorkerType: wt, Module: execution.ModuleSecurity,
				Target:     execution.JobSpecTarget{IsPrivateLab: false},
				Scope:      execution.JobSpecScope{AllowActiveScan: true},
				Parameters: map[string]any{"scan_mode": plan.ScanModeActive},
			},
			{
				WorkerType: wt, Module: execution.ModuleSecurity,
				Target:     execution.JobSpecTarget{IsPrivateLab: true},
				Scope:      execution.JobSpecScope{AllowActiveScan: false},
				Parameters: map[string]any{"scan_mode": plan.ScanModeActive},
			},
			{
				WorkerType: wt, Module: execution.ModuleSecurity,
				Target:     execution.JobSpecTarget{IsPrivateLab: true},
				Scope:      execution.JobSpecScope{AllowActiveScan: true},
				Parameters: map[string]any{"scan_mode": plan.ScanModeActive, "active_profile": "aggressive"},
			},
			{
				WorkerType: wt, Module: execution.ModuleSecurity,
				Target:     execution.JobSpecTarget{IsPrivateLab: true},
				Scope:      execution.JobSpecScope{AllowActiveScan: true},
				Parameters: map[string]any{"scan_mode": plan.ScanModeActive, "allow_destructive": true},
			},
		} {
			if _, err := execution.BuildWorkerCommand(bad); err == nil {
				t.Fatalf("expected BuildWorkerCommand fail-closed error for %s %+v", wt, bad)
			}
		}
	}

	// 3. Docker container fail-closed runtime execution checks (--network=none, --read-only, non-root).
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker CLI unavailable")
	}
	tmp := t.TempDir()
	badSpec := filepath.Join(tmp, "bad-spec.json")
	if err := os.WriteFile(badSpec, []byte(`{"schema_version":"1.0","execution_id":"11111111-1111-4111-8111-111111111111","worker_type":"zap","module":"security","target":{"url":"http://example.com/","is_private_lab":false},"scope":{"allowed_hosts":["example.com"],"include_paths":["/*"],"allowed_methods":["GET"],"allow_active_scan":true},"parameters":{"scan_mode":"active"}}`), 0o444); err != nil {
		t.Fatalf("write badSpec: %v", err)
	}
	out, err := exec.Command("docker", "run", "--rm", "--network=none", "--read-only", "--cap-drop=ALL",
		"--security-opt", "no-new-privileges", "--user", "10001:10001", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
		"-v", badSpec+":/work/spec.json:ro", zapActiveImg).CombinedOutput()
	if err == nil {
		t.Fatalf("expected zap_safe_active container to reject non-lab spec, got exit 0 output=%s", string(out))
	}
	if strings.Contains(string(out), "Traceback") {
		t.Fatalf("expected clean fail-closed error without Python traceback, got: %s", string(out))
	}

	badNucleiSpec := filepath.Join(tmp, "bad-nuclei.json")
	if err := os.WriteFile(badNucleiSpec, []byte(`{"schema_version":"1.0","execution_id":"11111111-1111-4111-8111-111111111111","worker_type":"nuclei","module":"security","target":{"url":"http://example.com/","is_private_lab":false},"scope":{"allowed_hosts":["example.com"],"include_paths":["/*"],"allowed_methods":["GET"],"allow_active_scan":true},"parameters":{"scan_mode":"active"}}`), 0o444); err != nil {
		t.Fatalf("write badNucleiSpec: %v", err)
	}
	nOut, nErr := exec.Command("docker", "run", "--rm", "--network=none", "--read-only", "--cap-drop=ALL",
		"--security-opt", "no-new-privileges", "--user", "10001:10001", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
		"-v", badNucleiSpec+":/work/spec.json:ro", nucleiImg).CombinedOutput()
	if nErr == nil {
		t.Fatalf("expected nuclei safe_active container to reject non-lab spec, got exit 0 output=%s", string(nOut))
	}
}

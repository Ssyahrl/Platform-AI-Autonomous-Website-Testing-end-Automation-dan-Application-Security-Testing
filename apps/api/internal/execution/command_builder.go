package execution

import (
	"fmt"
	"strings"

	"github.com/sentriq/sentriq/apps/api/internal/plan"
)

const (
	playwrightWorkerEntrypoint = "/app/dist/index.js"
	zapPassiveWorkerEntrypoint = "/opt/sentriq/zap_passive_worker.py"
	nucleiWorkerEntrypoint     = "/opt/sentriq/nuclei-worker"
	sourceAuditEntrypoint      = "/opt/sentriq/source-audit-worker"
)

// DefaultCommandBuilder resolves the hardened container command for spec,
// returning nil (fail-closed) when worker_type, module, or scan_mode is unsupported.
func DefaultCommandBuilder(spec JobSpec) []string {
	cmd, err := BuildWorkerCommand(spec)
	if err != nil {
		return nil
	}
	return cmd
}

// BuildWorkerCommand validates (worker_type, module, parameters.scan_mode) fail-closed
// and returns the exact container command without falling back to shell or dummy workers.
func BuildWorkerCommand(spec JobSpec) ([]string, error) {
	wt := strings.TrimSpace(spec.WorkerType)
	mod := strings.TrimSpace(spec.Module)

	var scanMode string
	if spec.Parameters != nil {
		if raw, ok := spec.Parameters["scan_mode"].(string); ok {
			scanMode = strings.TrimSpace(raw)
		}
	}

	switch wt {
	case WorkerPlaywright:
		switch mod {
		case ModuleExploration:
			if scanMode != plan.ScanModeExploration {
				return nil, fmt.Errorf("%w: unsupported scan_mode %q for exploration playwright worker", ErrValidation, scanMode)
			}
		case ModuleAutomation:
			switch scanMode {
			case plan.ScanModeFunctional:
			case plan.ScanModeAutoRegistration:
				allowReg, _ := spec.Parameters["allow_auto_register"].(bool)
				if !allowReg {
					return nil, fmt.Errorf("%w: auto_registration requires authoritative parameters.allow_auto_register=true", ErrScopeViolation)
				}
			default:
				return nil, fmt.Errorf("%w: unsupported scan_mode %q for automation playwright worker", ErrValidation, scanMode)
			}
		default:
			return nil, fmt.Errorf("%w: unsupported module %q for playwright worker", ErrValidation, mod)
		}
		return []string{"node", playwrightWorkerEntrypoint, "--spec", "/work/spec.json"}, nil
	case WorkerZAP:
		if mod != ModuleSecurity {
			return nil, fmt.Errorf("%w: unsupported module %q for zap worker", ErrValidation, mod)
		}
		if scanMode == plan.ScanModeActive {
			if !spec.Scope.AllowActiveScan || !spec.Target.IsPrivateLab {
				return nil, fmt.Errorf("%w: zap active scan requires allow_active_scan=true and is_private_lab=true", ErrScopeViolation)
			}
			prof, _ := spec.Parameters["active_profile"].(string)
			if strings.TrimSpace(prof) != "" && !strings.EqualFold(strings.TrimSpace(prof), "safe_active") {
				return nil, fmt.Errorf("%w: zap active scan permits active_profile=safe_active only", ErrScopeViolation)
			}
			if allowDestr, _ := spec.Parameters["allow_destructive"].(bool); allowDestr {
				return nil, fmt.Errorf("%w: allow_destructive=true is unconditionally forbidden", ErrScopeViolation)
			}
			return []string{"python3", "/opt/sentriq/zap_safe_active_worker.py", "--spec", "/work/spec.json"}, nil
		}
		if scanMode != plan.ScanModePassive {
			return nil, fmt.Errorf("%w: zap worker forbids scan_mode %q", ErrScopeViolation, scanMode)
		}
		if spec.Scope.AllowActiveScan {
			return nil, fmt.Errorf("%w: zap passive worker forbids allow_active_scan=true", ErrScopeViolation)
		}
		return []string{"python3", zapPassiveWorkerEntrypoint, "--spec", "/work/spec.json"}, nil
	case WorkerNuclei:
		if mod != ModuleSecurity {
			return nil, fmt.Errorf("%w: unsupported module %q for nuclei worker", ErrValidation, mod)
		}
		if scanMode == plan.ScanModeActive {
			if !spec.Scope.AllowActiveScan || !spec.Target.IsPrivateLab {
				return nil, fmt.Errorf("%w: nuclei active scan requires allow_active_scan=true and is_private_lab=true", ErrScopeViolation)
			}
			prof, _ := spec.Parameters["active_profile"].(string)
			if strings.TrimSpace(prof) != "" && !strings.EqualFold(strings.TrimSpace(prof), "safe_active") {
				return nil, fmt.Errorf("%w: nuclei active scan permits active_profile=safe_active only", ErrScopeViolation)
			}
			if allowDestr, _ := spec.Parameters["allow_destructive"].(bool); allowDestr {
				return nil, fmt.Errorf("%w: allow_destructive=true is unconditionally forbidden", ErrScopeViolation)
			}
			return []string{nucleiWorkerEntrypoint, "--spec", "/work/spec.json"}, nil
		}
		if scanMode != plan.ScanModePassive {
			return nil, fmt.Errorf("%w: nuclei worker forbids scan_mode %q", ErrScopeViolation, scanMode)
		}
		if spec.Scope.AllowActiveScan {
			return nil, fmt.Errorf("%w: nuclei passive worker forbids allow_active_scan=true", ErrScopeViolation)
		}
		return []string{nucleiWorkerEntrypoint, "--spec", "/work/spec.json"}, nil
	case WorkerSourceAudit:
		if mod != ModuleSourceAudit {
			return nil, fmt.Errorf("%w: unsupported module %q for source_audit worker", ErrValidation, mod)
		}
		if scanMode != plan.ScanModeStaticAI {
			return nil, fmt.Errorf("%w: unsupported scan_mode %q for source_audit worker", ErrValidation, scanMode)
		}
		return []string{sourceAuditEntrypoint, "--spec", "/work/spec.json", "--repo", "/work/repo", "--rules", "/opt/sentriq/rules"}, nil
	default:
		return nil, fmt.Errorf("%w: no worker command implementation registered for worker_type %q", ErrValidation, wt)
	}
}

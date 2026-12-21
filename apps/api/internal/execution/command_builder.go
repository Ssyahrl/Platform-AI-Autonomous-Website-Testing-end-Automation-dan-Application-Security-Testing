package execution

import (
	"fmt"
	"strings"

	"github.com/sentriq/sentriq/apps/api/internal/plan"
)

const playwrightWorkerEntrypoint = "/app/dist/index.js"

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
	default:
		return nil, fmt.Errorf("%w: no worker command implementation registered for worker_type %q", ErrValidation, wt)
	}
}

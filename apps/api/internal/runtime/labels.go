package runtime

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/sentriq/sentriq/apps/api/internal/project"
)

const (
	// LabelManaged marks containers created and owned by SENTRIQ.
	LabelManaged = "sentriq.managed"
	// LabelComponent identifies the container component role.
	LabelComponent = "sentriq.component"
	// LabelExecutionID binds the container to a specific execution_jobs.id UUID.
	LabelExecutionID = "sentriq.execution_id"
	// LabelWorkerID binds the container to the assigned logical worker identifier.
	LabelWorkerID = "sentriq.worker_id"
	// LabelAttemptNumber binds the container to attempt 1 or 2.
	LabelAttemptNumber = "sentriq.attempt_number"
	// LabelWorkerType identifies the worker module flavor (playwright, zap, nuclei, source_audit, pdf_renderer).
	LabelWorkerType = "sentriq.worker_type"

	// LabelManagedValue is the required value for LabelManaged.
	LabelManagedValue = "true"
	// LabelComponentWorker is the required value for LabelComponent on worker containers.
	LabelComponentWorker = "worker"
	// LabelComponentEgressProxy identifies per-execution ephemeral Controlled Egress Proxy containers.
	LabelComponentEgressProxy = "egress-proxy"
)

var (
	workerIDRegex = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,128}$`)
	labelKeyRegex = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
)

// BuildWorkerLabels validates and constructs deterministic, secret-free SENTRIQ ownership labels.
func BuildWorkerLabels(spec LabelSpec) (map[string]string, error) {
	execID, ok := project.NormalizeUUID(spec.ExecutionID)
	if !ok {
		return nil, fmt.Errorf("%w: label execution_id must be a valid UUID", ErrValidation)
	}
	workerID := strings.TrimSpace(spec.WorkerID)
	if !workerIDRegex.MatchString(workerID) {
		return nil, fmt.Errorf("%w: label worker_id must be 1..128 safe characters", ErrValidation)
	}
	if spec.AttemptNumber < 1 || spec.AttemptNumber > 2 {
		return nil, fmt.Errorf("%w: label attempt_number must be 1 or 2", ErrValidation)
	}
	workerType := strings.TrimSpace(spec.WorkerType)
	if !isAllowedWorkerType(workerType) {
		return nil, fmt.Errorf("%w: unsupported worker_type %q", ErrValidation, spec.WorkerType)
	}

	out := map[string]string{
		LabelManaged:       LabelManagedValue,
		LabelComponent:     LabelComponentWorker,
		LabelExecutionID:   execID,
		LabelWorkerID:      workerID,
		LabelAttemptNumber: strconv.Itoa(spec.AttemptNumber),
		LabelWorkerType:    workerType,
	}

	for k, v := range spec.Extra {
		key := strings.TrimSpace(k)
		if !labelKeyRegex.MatchString(key) || strings.HasPrefix(strings.ToLower(key), "sentriq.") {
			return nil, fmt.Errorf("%w: invalid or reserved extra label key %q", ErrValidation, k)
		}
		if looksSensitiveLabel(key) || looksSensitiveLabel(v) {
			return nil, fmt.Errorf("%w: secret or credential material is forbidden in container labels", ErrSecurityPolicyViolation)
		}
		out[key] = strings.TrimSpace(v)
	}

	return out, nil
}

// ValidateOwnedLabels verifies that a container's labels belong to a SENTRIQ-managed worker.
// Containers missing these invariants MUST NOT be stopped, killed, or removed by SENTRIQ.
func ValidateOwnedLabels(labels map[string]string) error {
	if len(labels) == 0 {
		return ErrContainerNotOwned
	}
	comp := labels[LabelComponent]
	if labels[LabelManaged] != LabelManagedValue || (comp != LabelComponentWorker && comp != LabelComponentEgressProxy) {
		return ErrContainerNotOwned
	}
	if _, ok := project.NormalizeUUID(labels[LabelExecutionID]); !ok {
		return ErrContainerNotOwned
	}
	if !workerIDRegex.MatchString(strings.TrimSpace(labels[LabelWorkerID])) {
		return ErrContainerNotOwned
	}
	attempt, err := strconv.Atoi(strings.TrimSpace(labels[LabelAttemptNumber]))
	if err != nil || attempt < 1 || attempt > 2 {
		return ErrContainerNotOwned
	}
	return nil
}

func isAllowedWorkerType(workerType string) bool {
	switch workerType {
	case "playwright", "zap", "nuclei", "source_audit", "pdf_renderer":
		return true
	default:
		return false
	}
}

func looksSensitiveLabel(s string) bool {
	lower := strings.ToLower(s)
	for _, marker := range []string{
		"secret",
		"password",
		"passwd",
		"token",
		"credential",
		"api_key",
		"apikey",
		"private_key",
		"authorization",
		"ghp_",
		"github_pat_",
		"aiza",
		"sk-",
		"bearer ",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

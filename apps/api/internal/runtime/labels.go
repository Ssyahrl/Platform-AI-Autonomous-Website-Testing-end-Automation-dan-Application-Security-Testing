package runtime

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/sentriq/sentriq/apps/api/internal/project"
)

const (
	// LabelManaged marks containers and ephemeral networks created and owned by SENTRIQ.
	LabelManaged = "sentriq.managed"
	// LabelComponent identifies the container component role.
	LabelComponent = "sentriq.component"
	// LabelExecutionID binds the container or network to a specific execution_jobs.id UUID.
	LabelExecutionID = "sentriq.execution_id"
	// LabelWorkerID binds the container to the assigned logical worker identifier.
	LabelWorkerID = "sentriq.worker_id"
	// LabelAttemptNumber binds the container or network to attempt 1 or 2.
	LabelAttemptNumber = "sentriq.attempt_number"
	// LabelWorkerType identifies the worker module flavor (playwright, zap, nuclei, source_audit, pdf_renderer).
	LabelWorkerType = "sentriq.worker_type"
	// LabelDBScope binds the container or network to an opaque SHA-256 fingerprint of its owning database.
	// It MUST NEVER contain a connection string, hostname secret, username, password, or token.
	LabelDBScope = "sentriq.db_scope"
	// LabelInstanceID records the unique stable manager instance ID that created the container or network.
	LabelInstanceID = "sentriq.instance_id"

	// LabelManagedValue is the required value for LabelManaged.
	LabelManagedValue = "true"
	// LabelComponentWorker is the required value for LabelComponent on worker containers.
	LabelComponentWorker = "worker"
	// LabelComponentEgressProxy identifies per-execution ephemeral Controlled Egress Proxy containers.
	LabelComponentEgressProxy = "egress-proxy"

	dbScopeFingerprintPrefix = "sentriq-db-scope-v1|"
)

var (
	workerIDRegex       = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,128}$`)
	instanceIDRegex     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,63}$`)
	instancePrefixRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,23}$`)
	dbScopeRegex        = regexp.MustCompile(`^[a-f0-9]{32}$`)
	labelKeyRegex       = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
)

// ValidateDBScope verifies that scope is a valid opaque lowercase 32-hex-char SHA-256 fingerprint.
func ValidateDBScope(scope string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(scope))
	if !dbScopeRegex.MatchString(norm) {
		return "", fmt.Errorf("%w: db_scope must be a 32-char lowercase hex SHA-256 fingerprint", ErrValidation)
	}
	return norm, nil
}

// ValidateInstanceID verifies that id is a safe, non-sensitive manager instance identifier.
func ValidateInstanceID(id string) (string, error) {
	trimmed := strings.TrimSpace(id)
	if !instanceIDRegex.MatchString(trimmed) {
		return "", fmt.Errorf("%w: instance_id must be 1..64 safe identifier characters", ErrValidation)
	}
	if looksSensitiveLabel(trimmed) {
		return "", fmt.Errorf("%w: secret or credential material is forbidden in instance_id", ErrSecurityPolicyViolation)
	}
	return trimmed, nil
}

// GenerateInstanceID creates a unique, safe, stable identifier for a single manager lifecycle.
func GenerateInstanceID(prefix string) (string, error) {
	p := strings.TrimSpace(prefix)
	if p == "" {
		p = "mgr"
	}
	if !instancePrefixRegex.MatchString(p) {
		return "", fmt.Errorf("%w: invalid instance_id prefix %q", ErrValidation, prefix)
	}
	var raw [4]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate instance_id entropy: %w", err)
	}
	return ValidateInstanceID(fmt.Sprintf("%s-%d-%s", p, os.Getpid(), hex.EncodeToString(raw[:])))
}

// ComputeDBScopeFingerprint derives a stable, opaque 32-hex-char SHA-256 fingerprint
// from a canonical non-secret database identity string.
func ComputeDBScopeFingerprint(identity string) (string, error) {
	trimmed := strings.TrimSpace(identity)
	if trimmed == "" {
		return "", fmt.Errorf("%w: database scope identity must not be empty", ErrValidation)
	}
	sum := sha256.Sum256([]byte(dbScopeFingerprintPrefix + trimmed))
	return hex.EncodeToString(sum[:16]), nil
}

// SanitizeDSNScopeIdentity extracts only non-sensitive host:port/database identity from a PostgreSQL DSN.
// Credentials (user, password), query parameters, and tokens are strictly stripped.
func SanitizeDSNScopeIdentity(rawDSN string) (string, error) {
	trimmed := strings.TrimSpace(rawDSN)
	if trimmed == "" {
		return "", fmt.Errorf("%w: DSN must not be empty", ErrValidation)
	}
	if strings.Contains(trimmed, "://") {
		u, err := url.Parse(trimmed)
		if err != nil {
			return "", fmt.Errorf("%w: invalid DSN URL", ErrValidation)
		}
		host := strings.ToLower(strings.TrimSpace(u.Hostname()))
		port := strings.TrimSpace(u.Port())
		if port == "" {
			port = "5432"
		}
		dbName := strings.TrimPrefix(strings.TrimSpace(u.Path), "/")
		if host == "" && dbName == "" {
			return "", fmt.Errorf("%w: DSN missing host and database", ErrValidation)
		}
		return fmt.Sprintf("dsn:%s:%s|db:%s", host, port, dbName), nil
	}
	var host, port, dbName string
	for _, field := range strings.Fields(trimmed) {
		k, v, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		val := strings.Trim(strings.TrimSpace(v), `'"`)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "host":
			host = strings.ToLower(val)
		case "port":
			port = val
		case "dbname":
			dbName = val
		}
	}
	if port == "" {
		port = "5432"
	}
	if host == "" && dbName == "" {
		return "", fmt.Errorf("%w: DSN missing host and dbname", ErrValidation)
	}
	return fmt.Sprintf("dsn:%s:%s|db:%s", host, port, dbName), nil
}

// ResolveDBScopeFromSQL queries PostgreSQL for its stable instance/database identity and returns
// an opaque SHA-256 fingerprint (never returning connection strings, hostnames, or credentials).
// It distinguishes both separate PostgreSQL servers (via system_identifier) and separate databases
// inside the same PostgreSQL cluster (via current_database()).
func ResolveDBScopeFromSQL(ctx context.Context, db *sql.DB, fallbackDSN string) (string, error) {
	if db != nil {
		var sysID, dbName string
		if err := db.QueryRowContext(ctx,
			`SELECT (SELECT system_identifier::text FROM pg_control_system()), current_database()`,
		).Scan(&sysID, &dbName); err == nil && strings.TrimSpace(sysID) != "" && strings.TrimSpace(dbName) != "" {
			return ComputeDBScopeFingerprint("pg:" + strings.TrimSpace(sysID) + "|db:" + strings.TrimSpace(dbName))
		}

		var srvAddr string
		var srvPort int
		if err := db.QueryRowContext(ctx,
			`SELECT current_database(), COALESCE(inet_server_addr()::text, ''), COALESCE(inet_server_port(), 0)`,
		).Scan(&dbName, &srvAddr, &srvPort); err == nil && strings.TrimSpace(dbName) != "" {
			ident := fmt.Sprintf("pg-conn:%s:%d|db:%s", strings.TrimSpace(srvAddr), srvPort, strings.TrimSpace(dbName))
			if strings.TrimSpace(srvAddr) == "" && strings.TrimSpace(fallbackDSN) != "" {
				if san, sErr := SanitizeDSNScopeIdentity(fallbackDSN); sErr == nil {
					ident = san + "|live_db:" + strings.TrimSpace(dbName)
				}
			}
			return ComputeDBScopeFingerprint(ident)
		}
	}

	if strings.TrimSpace(fallbackDSN) != "" {
		san, err := SanitizeDSNScopeIdentity(fallbackDSN)
		if err != nil {
			return "", err
		}
		return ComputeDBScopeFingerprint(san)
	}
	return "", fmt.Errorf("%w: unable to resolve database ownership scope", ErrValidation)
}

// BuildWorkerLabels validates and constructs deterministic, secret-free SENTRIQ ownership labels.
func BuildWorkerLabels(spec LabelSpec) (map[string]string, error) {
	execID, ok := project.NormalizeUUID(spec.ExecutionID)
	if !ok {
		return nil, fmt.Errorf("%w: label execution_id must be a valid UUID", ErrValidation)
	}
	workerID := strings.TrimSpace(spec.WorkerID)
	if !workerIDRegex.MatchString(workerID) || looksSensitiveLabel(workerID) {
		return nil, fmt.Errorf("%w: label worker_id must be 1..128 safe characters", ErrValidation)
	}
	if spec.AttemptNumber < 1 || spec.AttemptNumber > 2 {
		return nil, fmt.Errorf("%w: label attempt_number must be 1 or 2", ErrValidation)
	}
	workerType := strings.TrimSpace(spec.WorkerType)
	if !isAllowedWorkerType(workerType) {
		return nil, fmt.Errorf("%w: unsupported worker_type %q", ErrValidation, spec.WorkerType)
	}
	dbScope, err := ValidateDBScope(spec.DBScope)
	if err != nil {
		return nil, err
	}
	instanceID, err := ValidateInstanceID(spec.InstanceID)
	if err != nil {
		return nil, err
	}

	out := map[string]string{
		LabelManaged:       LabelManagedValue,
		LabelComponent:     LabelComponentWorker,
		LabelExecutionID:   execID,
		LabelWorkerID:      workerID,
		LabelAttemptNumber: strconv.Itoa(spec.AttemptNumber),
		LabelWorkerType:    workerType,
		LabelDBScope:       dbScope,
		LabelInstanceID:    instanceID,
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

// BuildProxyLabels constructs validated, secret-free ownership labels for an ephemeral egress proxy container.
func BuildProxyLabels(executionID string, attemptNumber int, dbScope, instanceID string) (map[string]string, error) {
	execID, ok := project.NormalizeUUID(executionID)
	if !ok {
		return nil, fmt.Errorf("%w: label execution_id must be a valid UUID", ErrValidation)
	}
	if attemptNumber < 1 || attemptNumber > 2 {
		return nil, fmt.Errorf("%w: label attempt_number must be 1 or 2", ErrValidation)
	}
	normScope, err := ValidateDBScope(dbScope)
	if err != nil {
		return nil, err
	}
	normInstance, err := ValidateInstanceID(instanceID)
	if err != nil {
		return nil, err
	}
	return map[string]string{
		LabelManaged:       LabelManagedValue,
		LabelComponent:     LabelComponentEgressProxy,
		LabelExecutionID:   execID,
		LabelWorkerID:      LabelComponentEgressProxy,
		LabelAttemptNumber: strconv.Itoa(attemptNumber),
		LabelWorkerType:    LabelComponentEgressProxy,
		LabelDBScope:       normScope,
		LabelInstanceID:    normInstance,
	}, nil
}

// BuildNetworkLabels constructs validated, secret-free ownership labels for an ephemeral sentriq-exec-* network.
func BuildNetworkLabels(executionID string, attemptNumber int, dbScope, instanceID string) (map[string]string, error) {
	execID, ok := project.NormalizeUUID(executionID)
	if !ok {
		return nil, fmt.Errorf("%w: label execution_id must be a valid UUID", ErrValidation)
	}
	if attemptNumber < 1 || attemptNumber > 2 {
		return nil, fmt.Errorf("%w: label attempt_number must be 1 or 2", ErrValidation)
	}
	normScope, err := ValidateDBScope(dbScope)
	if err != nil {
		return nil, err
	}
	normInstance, err := ValidateInstanceID(instanceID)
	if err != nil {
		return nil, err
	}
	return map[string]string{
		LabelManaged:       LabelManagedValue,
		LabelExecutionID:   execID,
		LabelAttemptNumber: strconv.Itoa(attemptNumber),
		LabelDBScope:       normScope,
		LabelInstanceID:    normInstance,
	}, nil
}

// ValidateOwnedLabels verifies that a container's labels belong to a SENTRIQ-managed worker/proxy
// with valid opaque database scope and manager instance ownership labels.
// Legacy or unmanaged containers missing these invariants MUST fail closed with ErrContainerNotOwned.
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
	workerID := strings.TrimSpace(labels[LabelWorkerID])
	if !workerIDRegex.MatchString(workerID) || looksSensitiveLabel(workerID) {
		return ErrContainerNotOwned
	}
	attempt, err := strconv.Atoi(strings.TrimSpace(labels[LabelAttemptNumber]))
	if err != nil || attempt < 1 || attempt > 2 {
		return ErrContainerNotOwned
	}
	if _, err := ValidateDBScope(labels[LabelDBScope]); err != nil {
		return ErrContainerNotOwned
	}
	if _, err := ValidateInstanceID(labels[LabelInstanceID]); err != nil {
		return ErrContainerNotOwned
	}
	return nil
}

// ValidateOwnedLabelsForScope verifies full container ownership labels AND enforces an exact
// constant-time match against expectedDBScope. Missing, malformed, or foreign scopes fail closed.
func ValidateOwnedLabelsForScope(labels map[string]string, expectedDBScope string) error {
	wantScope, err := ValidateDBScope(expectedDBScope)
	if err != nil {
		return ErrContainerNotOwned
	}
	if err := ValidateOwnedLabels(labels); err != nil {
		return err
	}
	gotScope := strings.ToLower(strings.TrimSpace(labels[LabelDBScope]))
	if subtle.ConstantTimeCompare([]byte(gotScope), []byte(wantScope)) != 1 {
		return ErrContainerNotOwned
	}
	return nil
}

// ValidateOwnedNetworkLabelsForScope verifies ephemeral exec network ownership labels AND enforces
// an exact constant-time match against expectedDBScope. Legacy/foreign networks fail closed.
func ValidateOwnedNetworkLabelsForScope(labels map[string]string, expectedDBScope string) error {
	wantScope, err := ValidateDBScope(expectedDBScope)
	if err != nil {
		return ErrContainerNotOwned
	}
	if len(labels) == 0 || labels[LabelManaged] != LabelManagedValue {
		return ErrContainerNotOwned
	}
	if _, ok := project.NormalizeUUID(labels[LabelExecutionID]); !ok {
		return ErrContainerNotOwned
	}
	attempt, err := strconv.Atoi(strings.TrimSpace(labels[LabelAttemptNumber]))
	if err != nil || attempt < 1 || attempt > 2 {
		return ErrContainerNotOwned
	}
	gotScope, err := ValidateDBScope(labels[LabelDBScope])
	if err != nil {
		return ErrContainerNotOwned
	}
	if _, err := ValidateInstanceID(labels[LabelInstanceID]); err != nil {
		return ErrContainerNotOwned
	}
	if subtle.ConstantTimeCompare([]byte(gotScope), []byte(wantScope)) != 1 {
		return ErrContainerNotOwned
	}
	return nil
}

func isAllowedWorkerType(workerType string) bool {
	switch workerType {
	case "playwright", "zap", "nuclei", "source_audit", "pdf_renderer", "exploitation":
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
		"postgres://",
		"postgresql://",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

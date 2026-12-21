package execution

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"unicode/utf8"

	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

const (
	// SecretKindTargetAuth selects project_targets encrypted auth_config.
	SecretKindTargetAuth = "target_auth"
	// SecretKindTargetAccount selects target_accounts encrypted credentials.
	SecretKindTargetAccount = "target_account"

	// ContainerSecretsDir is the read-only mount root inside isolated worker containers.
	ContainerSecretsDir = "/work/secrets"
	// DefaultAuthSecretFileName is the staged credential bundle file name.
	DefaultAuthSecretFileName = "auth.json"
	// DefaultProxyTokenFileName is the staged 0400 proxy lease credential file ("<exec_id>:<token>").
	DefaultProxyTokenFileName = "proxy.token"

	// linuxTmpfsMagic matches Linux TMPFS_MAGIC (0x01021994) returned by statfs(2).
	linuxTmpfsMagic = 0x01021994
)

var (
	symbolicRefPattern   = regexp.MustCompile(`^[a-zA-Z0-9._:-]+$`)
	allowedAccountFields = map[string]struct{}{
		"email":    {},
		"username": {},
		"password": {},
		"profile":  {},
		"all":      {},
	}
)

// SecretRef identifies a validated symbolic credential reference resolved at dispatch time.
type SecretRef struct {
	Raw      string
	Kind     string
	RecordID string
	Field    string
}

// Canonical returns a deterministic identifier safe for deduplication and logs (no secrets).
func (r SecretRef) Canonical() string {
	return fmt.Sprintf("%s:%s:%s", r.Kind, r.RecordID, r.Field)
}

// ParseSecretRef strictly parses and validates symbolic credential references without secret material.
// Supported forms:
//   - "target.auth"
//   - "account:<uuid>" or "account:<uuid>.<field>"
//   - "account.<field>" (requires non-nil defaultAccountID)
func ParseSecretRef(raw, targetID string, defaultAccountID *string) (SecretRef, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 160 || strings.Contains(trimmed, "..") || !symbolicRefPattern.MatchString(trimmed) {
		return SecretRef{}, fmt.Errorf("%w: invalid symbolic reference syntax", ErrInvalidSecretRef)
	}

	if trimmed == "target.auth" {
		normTarget, ok := project.NormalizeUUID(targetID)
		if !ok {
			return SecretRef{}, fmt.Errorf("%w: invalid target_id for target.auth", ErrInvalidSecretRef)
		}
		return SecretRef{
			Raw:      trimmed,
			Kind:     SecretKindTargetAuth,
			RecordID: normTarget,
			Field:    "auth",
		}, nil
	}

	if strings.HasPrefix(trimmed, "account:") {
		rest := strings.TrimPrefix(trimmed, "account:")
		parts := strings.SplitN(rest, ".", 2)
		acctUUID, ok := project.NormalizeUUID(parts[0])
		if !ok {
			return SecretRef{}, fmt.Errorf("%w: account:<uuid> requires valid UUID", ErrInvalidSecretRef)
		}
		field := "all"
		if len(parts) == 2 {
			field = strings.ToLower(strings.TrimSpace(parts[1]))
			if _, allowed := allowedAccountFields[field]; !allowed {
				return SecretRef{}, fmt.Errorf("%w: unsupported account field %q", ErrInvalidSecretRef, field)
			}
		}
		return SecretRef{
			Raw:      trimmed,
			Kind:     SecretKindTargetAccount,
			RecordID: acctUUID,
			Field:    field,
		}, nil
	}

	if strings.HasPrefix(trimmed, "account.") {
		if defaultAccountID == nil {
			return SecretRef{}, fmt.Errorf("%w: account.<field> requires parameters.target_account_id", ErrInvalidSecretRef)
		}
		acctUUID, ok := project.NormalizeUUID(*defaultAccountID)
		if !ok {
			return SecretRef{}, fmt.Errorf("%w: invalid target_account_id", ErrInvalidSecretRef)
		}
		field := strings.ToLower(strings.TrimPrefix(trimmed, "account."))
		if _, allowed := allowedAccountFields[field]; !allowed {
			return SecretRef{}, fmt.Errorf("%w: unsupported account field %q", ErrInvalidSecretRef, field)
		}
		return SecretRef{
			Raw:      trimmed,
			Kind:     SecretKindTargetAccount,
			RecordID: acctUUID,
			Field:    field,
		}, nil
	}

	return SecretRef{}, fmt.Errorf("%w: unknown secret reference namespace", ErrInvalidSecretRef)
}

// SecretMountSpec abstracts ephemeral tmpfs/bind mount parameters for Phase 5 worker containers.
type SecretMountSpec struct {
	HostDir      string
	ContainerDir string
	ReadOnly     bool
	TmpfsReady   bool
}

// MaterializedSecrets tracks ephemeral 0400 staged secret files and guarantees zeroing cleanup.
type MaterializedSecrets struct {
	Mount           SecretMountSpec
	Files           map[string]string // filename -> /work/secrets/<filename>
	AuthSecretFile  *string
	ProxyTokenFile  *string
	ProxyTokenValue string `json:"-"` // #nosec G117 -- in-memory ephemeral token only for proxy admin lease registration
	cleanupOnce     sync.Once
	cleanupFn       func() error
}

// Cleanup securely overwrites materialized secret files with zeros and removes the staging directory.
// It is safe to call multiple times across success, error, timeout, cancellation, and container exit.
//
// Security note: Zero-overwrite on modern CoW/journaled filesystems or SSDs is defense-in-depth only
// and does not guarantee physical block erasure. Production deployments MUST stage secrets on a real
// RAM-backed tmpfs mount enforced via statfs(TMPFS_MAGIC) so plaintext never touches persistent disk.
func (m *MaterializedSecrets) Cleanup() error {
	if m == nil {
		return nil
	}
	m.ProxyTokenValue = ""
	if m.cleanupFn == nil {
		return nil
	}
	var cleanupErr error
	m.cleanupOnce.Do(func() {
		cleanupErr = m.cleanupFn()
	})
	return cleanupErr
}

// SecretMaterializer resolves symbolic SecretRefs via the AES-256-GCM Vault and stages them
// into an ephemeral 0400 tmpfs workspace bound for isolated worker execution.
type SecretMaterializer interface {
	Materialize(ctx context.Context, verified VerifiedExecutionContext) (*MaterializedSecrets, error)
}

// EncryptedSecretStore loads AAD-bound ciphertexts scoped strictly by project and target.
type EncryptedSecretStore interface {
	LoadEncryptedTargetAuth(ctx context.Context, targetID, projectID string) (EncryptedTargetAuth, error)
	LoadEncryptedTargetAccount(ctx context.Context, accountID, projectID, targetID string) (EncryptedTargetAccount, error)
}

// AutoRegAccountProvisioner provisions and Vault-encrypts pending auto_registered target accounts.
type AutoRegAccountProvisioner interface {
	ProvisionAutoRegAccount(ctx context.Context, vault *crypto.Vault, audit AuditRecorder, verified VerifiedExecutionContext) (*AutoRegProvisionedAccount, error)
}

// MaterializerOption configures non-default behavior on FileSecretMaterializer.
type MaterializerOption func(*FileSecretMaterializer)

// WithMaterializerAudit attaches an AuditRecorder to record Vault provisioning audit logs inside DB transactions.
func WithMaterializerAudit(audit AuditRecorder) MaterializerOption {
	return func(m *FileSecretMaterializer) {
		if audit != nil {
			m.audit = audit
		}
	}
}

// WithAllowNonTmpfsForTest disables the mandatory Linux TMPFS_MAGIC check strictly for
// isolated non-tmpfs unit tests. Production constructors enforce tmpfs by default (fail-closed).
func WithAllowNonTmpfsForTest(allow bool) MaterializerOption {
	return func(m *FileSecretMaterializer) {
		m.allowNonTmpfsForTest = allow
	}
}

// FileSecretMaterializer decrypts secrets using SENTRIQ's Vault (SENTRIQ_MASTER_KEY) and stages
// them into 0400 files under a tmpfs-backed per-execution staging directory.
type FileSecretMaterializer struct {
	baseDir              string
	vault                *crypto.Vault
	store                EncryptedSecretStore
	audit                AuditRecorder
	allowNonTmpfsForTest bool
}

// NewFileSecretMaterializer constructs a Vault-backed FileSecretMaterializer enforcing tmpfs
// by default (fail-closed in production).
func NewFileSecretMaterializer(
	baseDir string,
	vault *crypto.Vault,
	store EncryptedSecretStore,
	opts ...MaterializerOption,
) (*FileSecretMaterializer, error) {
	cleanBase := filepath.Clean(strings.TrimSpace(baseDir))
	if cleanBase == "" || cleanBase == "." {
		return nil, fmt.Errorf("%w: secrets baseDir must not be empty", ErrValidation)
	}
	if vault == nil {
		return nil, fmt.Errorf("%w: vault must not be nil", ErrValidation)
	}
	if store == nil {
		return nil, fmt.Errorf("%w: encrypted secret store must not be nil", ErrValidation)
	}
	m := &FileSecretMaterializer{
		baseDir:              cleanBase,
		vault:                vault,
		store:                store,
		allowNonTmpfsForTest: false,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	if !m.allowNonTmpfsForTest {
		if err := os.MkdirAll(m.baseDir, 0o700); err != nil {
			return nil, fmt.Errorf("%w: create secret base directory: %v", ErrSecretMaterialization, err)
		}
		if err := verifyTmpfsFilesystem(m.baseDir); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func (m *FileSecretMaterializer) attachAuditIfUnset(audit AuditRecorder) {
	if m != nil && m.audit == nil && audit != nil {
		m.audit = audit
	}
}

// NewFileSecretMaterializerFromMasterKey decodes SENTRIQ_MASTER_KEY via crypto.NewVaultFromBase64
// and builds a tmpfs-enforced FileSecretMaterializer.
func NewFileSecretMaterializerFromMasterKey(
	baseDir, masterKeyBase64 string,
	store EncryptedSecretStore,
	opts ...MaterializerOption,
) (*FileSecretMaterializer, error) {
	vault, err := crypto.NewVaultFromBase64(masterKeyBase64)
	if err != nil {
		return nil, err
	}
	return NewFileSecretMaterializer(baseDir, vault, store, opts...)
}

type stagedAccountPayload struct {
	AccountID   string          `json:"account_id"`
	Email       string          `json:"email"`
	Username    *string         `json:"username,omitempty"`
	Password    json.RawMessage `json:"password"`
	ProfileData json.RawMessage `json:"profile_data,omitempty"`
}

type stagedAutoRegAccountPayload struct {
	AccountID    string          `json:"account_id"`
	AccountLabel string          `json:"account_label"`
	Email        string          `json:"email"`
	Username     string          `json:"username"`
	Password     json.RawMessage `json:"password"`
	ProfileData  json.RawMessage `json:"profile_data,omitempty"`
}

type stagedSecretBundle struct {
	TargetAuth          json.RawMessage                 `json:"target_auth,omitempty"`
	TargetAccounts      map[string]stagedAccountPayload `json:"target_accounts,omitempty"`
	ValueRefs           map[string]json.RawMessage      `json:"value_refs,omitempty"`
	RegistrationAccount *stagedAutoRegAccountPayload    `json:"registration_account,omitempty"`
}

// Materialize verifies tmpfs residency (when enforced), decrypts only the symbolic references
// declared in verified.SecretRefs under AAD `<table>:<record_id>:<project_id>`, stages 0400 files
// (including 0400 proxy.token for networked workers), and wipes all mutable secret byte buffers immediately.
func (m *FileSecretMaterializer) Materialize(ctx context.Context, verified VerifiedExecutionContext) (*MaterializedSecrets, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, fmt.Errorf("%w: context aborted prior to secret materialization", ErrSecretMaterialization)
	}
	needBundle := len(verified.SecretRefs) > 0 || verified.TargetAccount != nil || verified.IsAutoRegistration()
	needProxyToken := strings.TrimSpace(verified.Job.WorkerType) != "pdf_renderer"
	if !needBundle && !needProxyToken {
		return &MaterializedSecrets{
			Files: map[string]string{},
		}, nil
	}

	execID, ok := project.NormalizeUUID(verified.Job.ID)
	if !ok {
		return nil, fmt.Errorf("%w: invalid execution_id for secret staging", ErrValidation)
	}
	if err := os.MkdirAll(m.baseDir, 0o700); err != nil {
		return nil, fmt.Errorf("%w: create secret base directory", ErrSecretMaterialization)
	}
	if !m.allowNonTmpfsForTest {
		if err := verifyTmpfsFilesystem(m.baseDir); err != nil {
			return nil, err
		}
	}

	jobRoot := filepath.Join(m.baseDir, execID)
	secretsDir := filepath.Join(jobRoot, "secrets")
	if err := os.MkdirAll(secretsDir, 0o700); err != nil {
		return nil, fmt.Errorf("%w: create execution secrets directory", ErrSecretMaterialization)
	}
	if !m.allowNonTmpfsForTest {
		if err := verifyTmpfsFilesystem(secretsDir); err != nil {
			_ = os.RemoveAll(jobRoot)
			return nil, err
		}
	}

	cleanupFn := func() error {
		return secureWipeSecretsDir(secretsDir, jobRoot)
	}

	stagedFiles := make(map[string]string, 2)
	var authSecretPtr *string
	if needBundle {
		bundleBytes, err := m.decryptBundleBytes(ctx, verified)
		if err != nil {
			_ = cleanupFn()
			return nil, err
		}
		defer crypto.ZeroBytes(bundleBytes)

		hostFilePath := filepath.Join(secretsDir, DefaultAuthSecretFileName)
		if err := writeReadOnlySecretFile(hostFilePath, bundleBytes); err != nil {
			_ = cleanupFn()
			return nil, fmt.Errorf("%w: stage read-only credential bundle", ErrSecretMaterialization)
		}

		containerPath := ContainerSecretsDir + "/" + DefaultAuthSecretFileName
		if !containerSecretRegex.MatchString(containerPath) {
			_ = cleanupFn()
			return nil, fmt.Errorf("%w: invalid staged container secret path", ErrInvalidSecretRef)
		}
		stagedFiles[DefaultAuthSecretFileName] = containerPath
		authSecretPtr = &containerPath
	}

	var proxyTokenPtr *string
	var proxyTokenVal string
	if needProxyToken {
		rawBytes := make([]byte, 32)
		if _, err := rand.Read(rawBytes); err != nil {
			_ = cleanupFn()
			return nil, fmt.Errorf("%w: generate proxy lease token", ErrSecretMaterialization)
		}
		proxyTokenVal = hex.EncodeToString(rawBytes)
		crypto.ZeroBytes(rawBytes)

		credBytes := []byte(execID + ":" + proxyTokenVal)
		proxyHostPath := filepath.Join(secretsDir, DefaultProxyTokenFileName)
		if err := writeReadOnlySecretFile(proxyHostPath, credBytes); err != nil {
			crypto.ZeroBytes(credBytes)
			_ = cleanupFn()
			return nil, fmt.Errorf("%w: stage read-only proxy token", ErrSecretMaterialization)
		}
		crypto.ZeroBytes(credBytes)

		proxyContainerPath := ContainerSecretsDir + "/" + DefaultProxyTokenFileName
		if !containerSecretRegex.MatchString(proxyContainerPath) {
			_ = cleanupFn()
			return nil, fmt.Errorf("%w: invalid staged proxy token container path", ErrInvalidSecretRef)
		}
		stagedFiles[DefaultProxyTokenFileName] = proxyContainerPath
		proxyTokenPtr = &proxyContainerPath
	}

	return &MaterializedSecrets{
		Mount: SecretMountSpec{
			HostDir:      secretsDir,
			ContainerDir: ContainerSecretsDir,
			ReadOnly:     true,
			TmpfsReady:   !m.allowNonTmpfsForTest,
		},
		Files:           stagedFiles,
		AuthSecretFile:  authSecretPtr,
		ProxyTokenFile:  proxyTokenPtr,
		ProxyTokenValue: proxyTokenVal,
		cleanupFn:       cleanupFn,
	}, nil
}

// ReapOrphanedSecretDirs scans baseDir for leftover per-execution secret directories left behind
// by sudden process crashes and removes ONLY directories whose execution ID is confirmed inactive.
// Active executions (or IDs where isActive returns an error) are strictly preserved.
func (m *FileSecretMaterializer) ReapOrphanedSecretDirs(
	ctx context.Context,
	isActive func(ctx context.Context, execID string) (bool, error),
) ([]string, error) {
	if isActive == nil {
		return nil, fmt.Errorf("%w: isActive callback must not be nil", ErrValidation)
	}
	entries, err := os.ReadDir(m.baseDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read secrets baseDir: %w", err)
	}

	var reaped []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		execID, ok := project.NormalizeUUID(entry.Name())
		if !ok {
			continue
		}
		active, checkErr := isActive(ctx, execID)
		if checkErr != nil || active {
			// Fail safe: never delete secrets for active or uncertain execution state.
			continue
		}
		jobRoot := filepath.Join(m.baseDir, entry.Name())
		secretsDir := filepath.Join(jobRoot, "secrets")
		if wipeErr := secureWipeSecretsDir(secretsDir, jobRoot); wipeErr == nil {
			reaped = append(reaped, execID)
		}
	}
	return reaped, nil
}

func (m *FileSecretMaterializer) decryptBundleBytes(ctx context.Context, verified VerifiedExecutionContext) ([]byte, error) {
	projectID := verified.Job.ProjectID
	targetID := verified.Snapshot.Target.ID

	needTargetAuth := false
	acctFields := make(map[string][]SecretRef)

	for _, ref := range verified.SecretRefs {
		switch ref.Kind {
		case SecretKindTargetAuth:
			needTargetAuth = true
		case SecretKindTargetAccount:
			acctFields[ref.RecordID] = append(acctFields[ref.RecordID], ref)
		default:
			return nil, fmt.Errorf("%w: unsupported secret kind", ErrInvalidSecretRef)
		}
	}
	if verified.TargetAccount != nil {
		if _, exists := acctFields[*verified.TargetAccount]; !exists {
			acctFields[*verified.TargetAccount] = nil
		}
	}

	bundle := stagedSecretBundle{}
	var scrubTargets [][]byte
	defer func() {
		for _, buf := range scrubTargets {
			crypto.ZeroBytes(buf)
		}
	}()

	if needTargetAuth {
		encAuth, err := m.store.LoadEncryptedTargetAuth(ctx, targetID, projectID)
		if err != nil {
			return nil, fmt.Errorf("%w: load target auth failed", ErrSecretMaterialization)
		}
		if !encAuth.HasAuthConfig {
			return nil, fmt.Errorf("%w: missing encrypted target auth_config", ErrSecretMaterialization)
		}
		plainAuth, err := m.vault.Decrypt(encAuth.Ciphertext, encAuth.Nonce, crypto.AADContext{
			Table:     crypto.TableProjectTargets,
			RecordID:  targetID,
			ProjectID: projectID,
		})
		if err != nil {
			return nil, fmt.Errorf("%w: target auth AAD/GCM verification failed", ErrSecretMaterialization)
		}
		scrubTargets = append(scrubTargets, plainAuth)

		if json.Valid(plainAuth) {
			bundle.TargetAuth = json.RawMessage(plainAuth)
		} else {
			quoted := encodeJSONStringBytes(plainAuth)
			scrubTargets = append(scrubTargets, quoted)
			wrapped := make([]byte, 0, len(quoted)+10)
			wrapped = append(wrapped, `{"raw":`...)
			wrapped = append(wrapped, quoted...)
			wrapped = append(wrapped, '}')
			scrubTargets = append(scrubTargets, wrapped)
			bundle.TargetAuth = json.RawMessage(wrapped)
		}
	}

	if verified.IsAutoRegistration() {
		prov, ok := m.store.(AutoRegAccountProvisioner)
		if !ok {
			return nil, fmt.Errorf("%w: secret store does not support auto_registration account provisioning", ErrSecretMaterialization)
		}
		regAcct, err := prov.ProvisionAutoRegAccount(ctx, m.vault, m.audit, verified)
		if err != nil {
			return nil, err
		}
		defer regAcct.Wipe()

		regPwJSON := encodeJSONStringBytes(regAcct.Password)
		scrubTargets = append(scrubTargets, regPwJSON)

		unameCopy := regAcct.Username
		if bundle.TargetAccounts == nil {
			bundle.TargetAccounts = make(map[string]stagedAccountPayload, 1)
		}
		bundle.TargetAccounts[regAcct.AccountID] = stagedAccountPayload{
			AccountID:   regAcct.AccountID,
			Email:       regAcct.Email,
			Username:    &unameCopy,
			Password:    json.RawMessage(regPwJSON),
			ProfileData: regAcct.ProfileData,
		}
		bundle.RegistrationAccount = &stagedAutoRegAccountPayload{
			AccountID:    regAcct.AccountID,
			AccountLabel: regAcct.AccountLabel,
			Email:        regAcct.Email,
			Username:     regAcct.Username,
			Password:     json.RawMessage(regPwJSON),
			ProfileData:  regAcct.ProfileData,
		}
	}

	if len(acctFields) > 0 {
		if bundle.TargetAccounts == nil {
			bundle.TargetAccounts = make(map[string]stagedAccountPayload, len(acctFields))
		}
		if bundle.ValueRefs == nil {
			bundle.ValueRefs = make(map[string]json.RawMessage)
		}
		for acctID, refs := range acctFields {
			encAcct, err := m.store.LoadEncryptedTargetAccount(ctx, acctID, projectID, targetID)
			if err != nil {
				return nil, fmt.Errorf("%w: load target account failed", ErrSecretMaterialization)
			}
			if encAcct.RegistrationStatus == "revoked" || encAcct.RegistrationStatus == "blocked" || (encAcct.RegistrationStatus == "pending" && !verified.IsAutoRegistration()) {
				return nil, fmt.Errorf("%w: target account cannot be materialized in status %q", ErrSecretMaterialization, encAcct.RegistrationStatus)
			}
			aad := crypto.AADContext{
				Table:     crypto.TableTargetAccounts,
				RecordID:  encAcct.AccountID,
				ProjectID: projectID,
			}
			pwPlain, err := m.vault.Decrypt(encAcct.PasswordCiphertext, encAcct.PasswordNonce, aad)
			if err != nil {
				return nil, fmt.Errorf("%w: target account password AAD/GCM verification failed", ErrSecretMaterialization)
			}
			scrubTargets = append(scrubTargets, pwPlain)

			// Encode password bytes directly into a zeroable JSON byte buffer to avoid immutable string copies.
			pwJSON := encodeJSONStringBytes(pwPlain)
			scrubTargets = append(scrubTargets, pwJSON)

			var profRaw json.RawMessage
			if encAcct.HasProfileData {
				profPlain, err := m.vault.Decrypt(encAcct.ProfileCiphertext, encAcct.ProfileNonce, aad)
				if err != nil {
					return nil, fmt.Errorf("%w: target account profile AAD/GCM verification failed", ErrSecretMaterialization)
				}
				scrubTargets = append(scrubTargets, profPlain)
				profRaw = json.RawMessage(profPlain)
			}

			bundle.TargetAccounts[acctID] = stagedAccountPayload{
				AccountID:   encAcct.AccountID,
				Email:       encAcct.Email,
				Username:    encAcct.Username,
				Password:    json.RawMessage(pwJSON),
				ProfileData: profRaw,
			}

			for _, ref := range refs {
				switch ref.Field {
				case "email":
					if b, err := json.Marshal(encAcct.Email); err == nil {
						bundle.ValueRefs[ref.Raw] = json.RawMessage(b)
					}
				case "username":
					val := encAcct.Email
					if encAcct.Username != nil {
						val = *encAcct.Username
					}
					if b, err := json.Marshal(val); err == nil {
						bundle.ValueRefs[ref.Raw] = json.RawMessage(b)
					}
				case "password":
					bundle.ValueRefs[ref.Raw] = json.RawMessage(pwJSON)
				case "profile":
					bundle.ValueRefs[ref.Raw] = profRaw
				}
			}
		}
	}

	encoded, err := json.Marshal(bundle)
	if err != nil {
		return nil, fmt.Errorf("%w: encode materialized secret bundle", ErrSecretMaterialization)
	}
	return encoded, nil
}

// encodeJSONStringBytes formats arbitrary UTF-8 byte slices as a valid RFC 8259 JSON string literal
// inside a mutable byte buffer (without creating an immutable Go string of plaintext secret bytes).
func encodeJSONStringBytes(src []byte) []byte {
	var buf bytes.Buffer
	buf.Grow(len(src) + 8)
	buf.WriteByte('"')
	const hexDigits = "0123456789abcdef"

	for i := 0; i < len(src); {
		r, width := utf8.DecodeRune(src[i:])
		if r == utf8.RuneError && width == 1 {
			buf.WriteString(`\ufffd`)
			i++
			continue
		}
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 || r == 0x2028 || r == 0x2029 {
				buf.WriteString(`\u00`)
				buf.WriteByte(hexDigits[(r>>4)&0xf])
				buf.WriteByte(hexDigits[r&0xf])
			} else {
				buf.Write(src[i : i+width])
			}
		}
		i += width
	}
	buf.WriteByte('"')
	out := append([]byte(nil), buf.Bytes()...)
	crypto.ZeroBytes(buf.Bytes())
	return out
}

func verifyTmpfsFilesystem(dir string) error {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return fmt.Errorf("%w: statfs check failed: %v", ErrSecretMaterialization, err)
	}
	if int64(st.Type) != linuxTmpfsMagic {
		return fmt.Errorf("%w: filesystem type 0x%x is not tmpfs (0x%x)", ErrSecretFilesystemNotTmpfs, st.Type, linuxTmpfsMagic)
	}
	return nil
}

func writeReadOnlySecretFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o400) // #nosec G304 -- path derived strictly from validated UUID + constant filename
	if err != nil {
		return err
	}
	writeErr := writeAllAndSync(f, data)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	// Explicitly enforce 0400 regardless of process umask.
	return os.Chmod(path, 0o400)
}

func writeAllAndSync(f *os.File, data []byte) error {
	n, err := f.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return errors.New("short secret write")
	}
	return f.Sync()
}

// secureWipeSecretsDir performs best-effort zero-overwrite and removal.
// On CoW/journaled/SSD filesystems, zero-overwrite cannot guarantee physical erasure; tmpfs is mandatory.
func secureWipeSecretsDir(secretsDir, jobRoot string) error {
	entries, err := os.ReadDir(secretsDir)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		filePath := filepath.Join(secretsDir, entry.Name())
		info, statErr := entry.Info()
		if statErr == nil && info.Size() > 0 {
			_ = os.Chmod(filePath, 0o600)                                                // #nosec G302 -- transient permission change strictly preceding zero overwrite & unlink
			if f, openErr := os.OpenFile(filePath, os.O_WRONLY, 0o600); openErr == nil { // #nosec G304
				zeros := make([]byte, info.Size())
				_, _ = f.Write(zeros)
				_ = f.Sync()
				_ = f.Close()
			}
		}
		_ = os.Remove(filePath)
	}
	if err := os.RemoveAll(jobRoot); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

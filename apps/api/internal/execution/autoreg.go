package execution

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/mail"
	"net/url"
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

const (
	// RegStatusPending marks an auto-registered account awaiting form submit + login proof.
	RegStatusPending = "pending"
	// RegStatusVerified marks a registered account (before login proof).
	RegStatusVerified = "verified"
	// RegStatusLoginVerified marks an auto-registered account proven usable via Playwright login.
	RegStatusLoginVerified = "login_verified"
	// RegStatusBlocked marks an account blocked by CAPTCHA, consent policy, duplicate, or invalid flow.
	RegStatusBlocked = "blocked"
	// RegStatusRevoked marks an account revoked from execution use.
	RegStatusRevoked = "revoked"

	// AutoRegItemCompleted indicates successful synthetic registration AND login verification.
	AutoRegItemCompleted = "COMPLETED"
	// AutoRegItemBlocked indicates CAPTCHA, consent policy refusal, or human barrier stopped registration.
	AutoRegItemBlocked = "BLOCKED"
	// AutoRegItemFailed indicates form rejection, duplicate error, or failed login proof.
	AutoRegItemFailed = "FAILED"
)

var (
	autoRegUsernameRegex = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,150}$`)
	// ErrAutoRegPrecondition indicates required auto_registration preconditions (exploration/scope/duplicate) failed.
	ErrAutoRegPrecondition = errors.New("execution: auto_registration precondition rejected")
)

// AutoRegistrationDiscovery captures the exploration-discovered registration route & selectors
// injected into JobSpec.Parameters["registration_discovery"] from verified PostgreSQL observations.
type AutoRegistrationDiscovery struct {
	ExplorationID         string  `json:"exploration_id,omitempty"`
	ObservedURL           string  `json:"observed_url"`
	LoginURL              *string `json:"login_url,omitempty"`
	PageTitle             string  `json:"page_title,omitempty"`
	DOMSelectorCandidates []any   `json:"dom_selector_candidates"`
	FormFields            []any   `json:"form_fields"`
}

// AutoRegistrationResultItem mirrors $defs/AutoRegistrationResultItem in worker-result.v1.schema.json.
type AutoRegistrationResultItem struct {
	Status                 string                 `json:"status"`
	TargetAccountID        string                 `json:"target_account_id"`
	RegistrationStatus     string                 `json:"registration_status"`
	RegisteredURL          string                 `json:"registered_url"`
	LoginURL               *string                `json:"login_url,omitempty"`
	LoginVerified          bool                   `json:"login_verified"`
	BlockedReason          *string                `json:"blocked_reason"`
	ConsentChecked         bool                   `json:"consent_checked"`
	Summary                string                 `json:"summary"`
	ScreenshotRelativePath *string                `json:"screenshot_relative_path,omitempty"`
	Steps                  []AutomationStepResult `json:"steps"`
}

// AutoRegProvisionedAccount holds transient decrypted credentials staged solely into 0400 /work/secrets/auth.json.
type AutoRegProvisionedAccount struct {
	AccountID    string
	AccountLabel string
	Email        string
	Username     string
	Password     []byte
	ProfileData  json.RawMessage
}

// Wipe zeroes decrypted password bytes in memory immediately after secret staging.
func (a *AutoRegProvisionedAccount) Wipe() {
	if a == nil {
		return
	}
	crypto.ZeroBytes(a.Password)
}

// LoadAutoRegistrationDiscoveryTx resolves and validates a register_flow observation from exploration_observations
// inside tx, enforcing project/target ownership and target_scopes host/path boundaries.
func LoadAutoRegistrationDiscoveryTx(
	ctx context.Context,
	tx *sql.Tx,
	projectID string,
	targetID string,
	targetCanonicalURL string,
	sc planhash.ScopeSnapshot,
	params map[string]any,
) (AutoRegistrationDiscovery, error) {
	if tx == nil {
		return AutoRegistrationDiscovery{}, ErrNilTx
	}
	projID, ok := project.NormalizeUUID(projectID)
	if !ok {
		return AutoRegistrationDiscovery{}, fmt.Errorf("%w: invalid project_id", ErrValidation)
	}
	tgtID, ok := project.NormalizeUUID(targetID)
	if !ok {
		return AutoRegistrationDiscovery{}, fmt.Errorf("%w: invalid target_id", ErrValidation)
	}

	var expFilter *string
	if rawExp, exists := params["exploration_id"]; exists && rawExp != nil {
		s, isStr := rawExp.(string)
		if !isStr {
			return AutoRegistrationDiscovery{}, fmt.Errorf("%w: parameters.exploration_id must be a UUID string", ErrValidation)
		}
		trimmed := strings.TrimSpace(s)
		if trimmed != "" {
			normExp, valid := project.NormalizeUUID(trimmed)
			if !valid {
				return AutoRegistrationDiscovery{}, fmt.Errorf("%w: invalid parameters.exploration_id UUID", ErrValidation)
			}
			expFilter = &normExp
		}
	}

	const querySQL = `
SELECT
    e.id::text,
    eo.observed_url,
    eo.page_title,
    eo.dom_selector_candidates,
    eo.form_fields
FROM exploration_observations eo
JOIN explorations e ON e.id = eo.exploration_id AND e.project_id = eo.project_id
WHERE e.project_id = $1::uuid
  AND e.target_id = $2::uuid
  AND eo.observation_type = 'register_flow'
  AND ($3::uuid IS NULL OR e.id = $3::uuid)
ORDER BY
    CASE WHEN e.status = 'COMPLETED' THEN 0 WHEN e.status = 'BLOCKED' THEN 1 ELSE 2 END ASC,
    e.created_at DESC,
    eo.observed_at DESC,
    eo.id DESC
LIMIT 1`

	var (
		out         AutoRegistrationDiscovery
		selectorsJS []byte
		fieldsJS    []byte
	)
	err := tx.QueryRowContext(ctx, querySQL, projID, tgtID, expFilter).Scan(
		&out.ExplorationID,
		&out.ObservedURL,
		&out.PageTitle,
		&selectorsJS,
		&fieldsJS,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return AutoRegistrationDiscovery{}, fmt.Errorf(
				"%w: %w: registration form must be discovered in exploration_observations (register_flow) before auto_registration",
				ErrScopeViolation, ErrAutoRegPrecondition,
			)
		}
		return AutoRegistrationDiscovery{}, fmt.Errorf("query register_flow observation: %w", err)
	}

	if err := json.Unmarshal(selectorsJS, &out.DOMSelectorCandidates); err != nil || out.DOMSelectorCandidates == nil {
		out.DOMSelectorCandidates = []any{}
	}
	if err := json.Unmarshal(fieldsJS, &out.FormFields); err != nil || out.FormFields == nil {
		out.FormFields = []any{}
	}

	if err := ValidateURLWithinScope(out.ObservedURL, targetCanonicalURL, sc); err != nil {
		return AutoRegistrationDiscovery{}, fmt.Errorf("%w: discovered register_flow URL rejected: %v", ErrScopeViolation, err)
	}

	// Best-effort lookup of discovered auth_flow login URL in the same exploration (must also satisfy scope).
	var loginCandidate string
	if lErr := tx.QueryRowContext(ctx, `
SELECT eo.observed_url
FROM exploration_observations eo
WHERE eo.exploration_id = $1::uuid
  AND eo.project_id = $2::uuid
  AND eo.observation_type = 'auth_flow'
ORDER BY eo.observed_at ASC, eo.id ASC
LIMIT 1`, out.ExplorationID, projID).Scan(&loginCandidate); lErr == nil {
		if ValidateURLWithinScope(loginCandidate, targetCanonicalURL, sc) == nil {
			cleanLogin := strings.TrimSpace(loginCandidate)
			out.LoginURL = &cleanLogin
		}
	}

	return out, nil
}

// ValidateURLWithinScope checks origin, allowed_hosts, include_paths, and exclude_paths against sc.
func ValidateURLWithinScope(rawURL, targetCanonicalURL string, sc planhash.ScopeSnapshot) error {
	baseParsed, err := url.Parse(strings.TrimSpace(targetCanonicalURL))
	if err != nil || baseParsed.Scheme == "" || baseParsed.Host == "" {
		return fmt.Errorf("invalid target canonical URL")
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid URL syntax or scheme")
	}
	if u.User != nil {
		return fmt.Errorf("URL must not contain userinfo credentials")
	}
	if !strings.EqualFold(u.Scheme, baseParsed.Scheme) || !strings.EqualFold(u.Host, baseParsed.Host) {
		return fmt.Errorf("origin %s://%s differs from authorized target origin", u.Scheme, u.Host)
	}
	if !hostAllowedByScope(u, sc.AllowedHosts) {
		return fmt.Errorf("host %q not in scope.allowed_hosts", u.Host)
	}
	cleanPath := u.EscapedPath()
	if cleanPath == "" {
		cleanPath = "/"
	}
	for _, exc := range sc.ExcludePaths {
		if matchScopePathPattern(cleanPath, exc) {
			return fmt.Errorf("path %q blocked by scope.exclude_paths (%s)", cleanPath, exc)
		}
	}
	if len(sc.IncludePaths) > 0 {
		matched := false
		for _, inc := range sc.IncludePaths {
			if matchScopePathPattern(cleanPath, inc) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("path %q outside scope.include_paths", cleanPath)
		}
	}
	return nil
}

func matchScopePathPattern(targetPath, pattern string) bool {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return false
	}
	if p == "/*" || p == "*" {
		return true
	}
	if strings.HasSuffix(p, "/*") {
		prefix := strings.TrimSuffix(p, "/*")
		return targetPath == prefix || strings.HasPrefix(targetPath, prefix+"/")
	}
	if strings.HasSuffix(p, "*") {
		return strings.HasPrefix(targetPath, strings.TrimSuffix(p, "*"))
	}
	if strings.ContainsAny(p, "?[") {
		if ok, err := path.Match(p, targetPath); err == nil && ok {
			return true
		}
	}
	return targetPath == p || strings.HasPrefix(targetPath, strings.TrimRight(p, "/")+"/")
}

// CheckAutoRegistrationDuplicatePlanConflictTx checks whether caller-provided synthetic account_label or
// synthetic_email in parameters would collide with existing target_accounts rows before dispatch/enqueue.
func CheckAutoRegistrationDuplicatePlanConflictTx(
	ctx context.Context,
	tx *sql.Tx,
	targetID string,
	params map[string]any,
) error {
	if tx == nil {
		return ErrNilTx
	}
	label, hasLabel, err := extractOptionalCleanLabel(params)
	if err != nil {
		return err
	}
	email, hasEmail, err := extractOptionalSyntheticEmail(params)
	if err != nil {
		return err
	}
	if hasLabel {
		var existingID string
		err := tx.QueryRowContext(ctx,
			`SELECT id::text FROM target_accounts WHERE target_id = $1::uuid AND account_label = $2 LIMIT 1`,
			targetID, label,
		).Scan(&existingID)
		if err == nil {
			return fmt.Errorf("%w: %w: account_label %q already exists on target %s", ErrScopeViolation, ErrAutoRegPrecondition, label, targetID)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("check duplicate auto-reg account_label: %w", err)
		}
	}
	if hasEmail {
		var existingID string
		err := tx.QueryRowContext(ctx,
			`SELECT id::text FROM target_accounts WHERE target_id = $1::uuid AND LOWER(email) = LOWER($2) AND registration_status <> 'revoked' LIMIT 1`,
			targetID, email,
		).Scan(&existingID)
		if err == nil {
			return fmt.Errorf("%w: %w: non-revoked synthetic_email %q already exists on target %s", ErrScopeViolation, ErrAutoRegPrecondition, email, targetID)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("check duplicate auto-reg email: %w", err)
		}
	}
	return nil
}

// ProvisionAutoRegistrationAccount creates (or idempotently reloads if pending for the same execution)
// a Vault-encrypted pending target_accounts row and returns decrypted bytes exclusively for ephemeral 0400 tmpfs staging.
func ProvisionAutoRegistrationAccount(
	ctx context.Context,
	db *sql.DB,
	vault *crypto.Vault,
	audit AuditRecorder,
	verified VerifiedExecutionContext,
) (*AutoRegProvisionedAccount, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	if vault == nil {
		return nil, fmt.Errorf("%w: credential vault required for auto_registration", ErrSecretMaterialization)
	}
	if !verified.IsAutoRegistration() {
		return nil, fmt.Errorf("%w: job is not auto_registration", ErrValidation)
	}

	execID, ok := project.NormalizeUUID(verified.Job.ID)
	if !ok {
		return nil, fmt.Errorf("%w: invalid execution_id", ErrValidation)
	}
	projID, ok := project.NormalizeUUID(verified.Job.ProjectID)
	if !ok {
		return nil, fmt.Errorf("%w: invalid project_id", ErrValidation)
	}
	tgtID, ok := project.NormalizeUUID(verified.Snapshot.Target.ID)
	if !ok {
		return nil, fmt.Errorf("%w: invalid target_id", ErrValidation)
	}
	createdBy, ok := project.NormalizeUUID(verified.Job.TriggeredBy)
	if !ok {
		return nil, fmt.Errorf("%w: invalid triggered_by", ErrValidation)
	}

	txCtx, cancel := context.WithTimeout(ctx, DefaultTxTimeout)
	defer cancel()

	tx, err := db.BeginTx(txCtx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin provision auto-reg account tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	// Lock any existing account provisioned by this exact execution_job (idempotent materialization).
	var (
		existingID        string
		existingLabel     string
		existingUsername  sql.NullString
		existingEmail     string
		existingPwEnc     []byte
		existingPwNonce   []byte
		existingProfEnc   []byte
		existingProfNonce []byte
		existingStatus    string
	)
	err = tx.QueryRowContext(txCtx, `
SELECT
    id::text, account_label, username, email,
    password_encrypted, password_nonce, profile_data_encrypted, profile_data_nonce,
    registration_status
FROM target_accounts
WHERE created_by_execution_id = $1::uuid
  AND project_id = $2::uuid
LIMIT 1
FOR UPDATE`, execID, projID).Scan(
		&existingID, &existingLabel, &existingUsername, &existingEmail,
		&existingPwEnc, &existingPwNonce, &existingProfEnc, &existingProfNonce,
		&existingStatus,
	)
	if err == nil {
		if existingStatus != RegStatusPending {
			return nil, fmt.Errorf("%w: auto_registration target account %s already in status %q", ErrSecretMaterialization, existingID, existingStatus)
		}
		aad := crypto.AADContext{
			Table:     crypto.TableTargetAccounts,
			RecordID:  existingID,
			ProjectID: projID,
		}
		pwPlain, dErr := vault.Decrypt(existingPwEnc, existingPwNonce, aad)
		if dErr != nil {
			return nil, fmt.Errorf("%w: decrypt existing pending auto-reg password: %v", ErrSecretMaterialization, dErr)
		}
		var profRaw json.RawMessage
		if len(existingProfEnc) > 0 && len(existingProfNonce) > 0 {
			profPlain, pErr := vault.Decrypt(existingProfEnc, existingProfNonce, aad)
			if pErr != nil {
				crypto.ZeroBytes(pwPlain)
				return nil, fmt.Errorf("%w: decrypt existing pending auto-reg profile: %v", ErrSecretMaterialization, pErr)
			}
			profRaw = json.RawMessage(profPlain)
		}
		if err := tx.Commit(); err != nil {
			crypto.ZeroBytes(pwPlain)
			return nil, err
		}
		uname := existingEmail
		if existingUsername.Valid && strings.TrimSpace(existingUsername.String) != "" {
			uname = existingUsername.String
		}
		return &AutoRegProvisionedAccount{
			AccountID:    existingID,
			AccountLabel: existingLabel,
			Email:        existingEmail,
			Username:     uname,
			Password:     pwPlain,
			ProfileData:  profRaw,
		}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("lookup existing auto-reg account: %w", err)
	}

	params := verified.Snapshot.Plan.Parameters
	if err := CheckAutoRegistrationDuplicatePlanConflictTx(txCtx, tx, tgtID, params); err != nil {
		return nil, err
	}

	suffixBytes, err := generateRandomHexToken(3)
	if err != nil {
		return nil, fmt.Errorf("generate synthetic suffix: %w", err)
	}
	shortExec := strings.ReplaceAll(execID[:8], "-", "")

	label, hasLabel, err := extractOptionalCleanLabel(params)
	if err != nil {
		return nil, err
	}
	if !hasLabel {
		label = fmt.Sprintf("auto-reg-%s-%s", shortExec, suffixBytes)
	}

	email, hasEmail, err := extractOptionalSyntheticEmail(params)
	if err != nil {
		return nil, err
	}
	if !hasEmail {
		domain := deriveSyntheticEmailDomain(verified.Snapshot.Target.CanonicalURL)
		email = fmt.Sprintf("sqa.%s.%s@%s", shortExec, suffixBytes, domain)
	}

	username, hasUser, err := extractOptionalSyntheticUsername(params)
	if err != nil {
		return nil, err
	}
	if !hasUser {
		username = fmt.Sprintf("sqa_%s_%s", shortExec, suffixBytes)
	}

	displayName := "SENTRIQ Synthetic QA"
	if rawDisp, exists := params["display_name"]; exists && rawDisp != nil {
		if s, ok := rawDisp.(string); ok && strings.TrimSpace(s) != "" && utf8.ValidString(s) && len(s) <= 80 {
			displayName = strings.TrimSpace(s)
		}
	}

	var emailProviderID *string
	if rawProv, exists := params["email_provider_id"]; exists && rawProv != nil {
		if s, ok := rawProv.(string); ok && strings.TrimSpace(s) != "" {
			normProv, valid := project.NormalizeUUID(s)
			if !valid {
				return nil, fmt.Errorf("%w: invalid parameters.email_provider_id", ErrValidation)
			}
			var provExists bool
			if err := tx.QueryRowContext(txCtx,
				`SELECT EXISTS (SELECT 1 FROM test_email_providers WHERE id = $1::uuid AND project_id = $2::uuid)`,
				normProv, projID,
			).Scan(&provExists); err != nil || !provExists {
				return nil, fmt.Errorf("%w: email_provider_id does not belong to target project", ErrScopeViolation)
			}
			emailProviderID = &normProv
		}
	}

	var accountID string
	if err := tx.QueryRowContext(txCtx, `SELECT gen_random_uuid()::text`).Scan(&accountID); err != nil {
		return nil, fmt.Errorf("allocate target_account uuid: %w", err)
	}

	pwBuf, err := generateSyntheticPassword(22)
	if err != nil {
		return nil, fmt.Errorf("generate synthetic password: %w", err)
	}

	aad := crypto.AADContext{
		Table:     crypto.TableTargetAccounts,
		RecordID:  accountID,
		ProjectID: projID,
	}
	pwEnc, pwNonce, err := vault.Encrypt(pwBuf, aad)
	if err != nil {
		crypto.ZeroBytes(pwBuf)
		return nil, fmt.Errorf("encrypt synthetic password: %w", err)
	}

	profileMap := map[string]any{
		"display_name": displayName,
		"synthetic":    true,
		"origin":       "auto_registered",
		"execution_id": execID,
	}
	profilePlain, err := json.Marshal(profileMap)
	if err != nil {
		crypto.ZeroBytes(pwBuf)
		return nil, err
	}
	profEnc, profNonce, err := vault.Encrypt(profilePlain, aad)
	if err != nil {
		crypto.ZeroBytes(pwBuf)
		crypto.ZeroBytes(profilePlain)
		return nil, fmt.Errorf("encrypt synthetic profile: %w", err)
	}

	_, err = tx.ExecContext(txCtx, `
INSERT INTO target_accounts (
    id, project_id, target_id, email_provider_id, created_by_execution_id,
    account_label, username, email,
    password_encrypted, password_nonce, profile_data_encrypted, profile_data_nonce,
    account_origin, registration_status, created_by
)
VALUES (
    $1::uuid, $2::uuid, $3::uuid, $4::uuid, $5::uuid,
    $6, $7, $8,
    $9, $10, $11, $12,
    'auto_registered', 'pending', $13::uuid
)`,
		accountID, projID, tgtID, emailProviderID, execID,
		label, username, email,
		pwEnc, pwNonce, profEnc, profNonce,
		createdBy,
	)
	if err != nil {
		crypto.ZeroBytes(pwBuf)
		crypto.ZeroBytes(profilePlain)
		return nil, fmt.Errorf("insert pending auto_registered target_account: %w", err)
	}

	if audit != nil {
		if _, err := audit.RecordTx(txCtx, tx, auditlog.EntryInput{
			ActorID:    &createdBy,
			EventType:  "target_account.auto_reg_provisioned",
			EntityType: "target_accounts",
			EntityID:   accountID,
			ProjectID:  &projID,
			Metadata: map[string]any{
				"execution_id":        execID,
				"target_id":           tgtID,
				"account_label":       label,
				"email":               email,
				"account_origin":      "auto_registered",
				"registration_status": RegStatusPending,
			},
		}); err != nil {
			crypto.ZeroBytes(pwBuf)
			crypto.ZeroBytes(profilePlain)
			return nil, fmt.Errorf("record target_account.auto_reg_provisioned audit: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		crypto.ZeroBytes(pwBuf)
		crypto.ZeroBytes(profilePlain)
		return nil, fmt.Errorf("commit pending auto-reg provision tx: %w", err)
	}

	return &AutoRegProvisionedAccount{
		AccountID:    accountID,
		AccountLabel: label,
		Email:        email,
		Username:     username,
		Password:     pwBuf,
		ProfileData:  json.RawMessage(profilePlain),
	}, nil
}

// CompleteAutoRegistrationTx updates the bound auto_registered target_accounts row and writes an immutable
// audit trail inside the same IngestWorkerResult transaction.
func CompleteAutoRegistrationTx(
	ctx context.Context,
	tx *sql.Tx,
	audit AuditRecorder,
	lockedJob Job,
	finalJob Job,
	payload WorkerResultPayload,
	regItems []AutoRegistrationResultItem,
	evidenceIDByRelPath map[string]string,
) (string, error) {
	if tx == nil {
		return "", ErrNilTx
	}

	isFailureJob := finalJob.Status == StatusFailed || finalJob.Status == StatusTimedOut || finalJob.Status == StatusCancelled || payload.Outcome == "Error"
	if len(regItems) == 0 {
		fallbackReason := "auto_registration terminated before verification"
		if payload.ErrorDetail != nil && strings.TrimSpace(*payload.ErrorDetail) != "" {
			fallbackReason = RedactExecutionText(*payload.ErrorDetail, 500)
		}
		if err := MarkAutoRegPendingBlockedTx(ctx, tx, audit, lockedJob.ProjectID, lockedJob.ID, fallbackReason); err != nil {
			return "", err
		}
		return "", nil
	}

	item := regItems[0]

	var (
		dbID      string
		dbOrigin  string
		dbStatus  string
		dbTarget  string
		dbEmail   string
		dbLabel   string
		dbCreated sql.NullString
	)
	err := tx.QueryRowContext(ctx, `
SELECT id::text, account_origin, registration_status, target_id::text, email, account_label, created_by_execution_id::text
FROM target_accounts
WHERE id = $1::uuid
  AND project_id = $2::uuid
FOR UPDATE`, item.TargetAccountID, lockedJob.ProjectID).Scan(
		&dbID, &dbOrigin, &dbStatus, &dbTarget, &dbEmail, &dbLabel, &dbCreated,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", fmt.Errorf("%w: target_account_id %s not found in project", ErrScopeViolation, item.TargetAccountID)
		}
		return "", fmt.Errorf("lock target_account for auto_registration ingestion: %w", err)
	}
	if dbOrigin != "auto_registered" || !dbCreated.Valid || dbCreated.String != lockedJob.ID {
		return "", fmt.Errorf("%w: worker attempted to mutate unrelated target_account %s", ErrScopeViolation, item.TargetAccountID)
	}

	var (
		nextStatus    string
		blockedReason *string
		auditEvent    string
	)
	if isFailureJob {
		nextStatus = RegStatusBlocked
		msg := RedactExecutionText(item.Summary, 500)
		if item.BlockedReason != nil && strings.TrimSpace(*item.BlockedReason) != "" {
			msg = RedactExecutionText(*item.BlockedReason, 500)
		} else if payload.ErrorDetail != nil && strings.TrimSpace(*payload.ErrorDetail) != "" {
			msg = RedactExecutionText(*payload.ErrorDetail, 500)
		}
		if msg == "" {
			msg = fmt.Sprintf("Registration terminated with job status %s", finalJob.Status)
		}
		blockedReason = &msg
		auditEvent = "target_account.auto_reg_failed"
	} else {
		switch item.Status {
		case AutoRegItemCompleted:
			if !item.LoginVerified || item.RegistrationStatus != RegStatusLoginVerified {
				return "", fmt.Errorf("%w: COMPLETED auto_registration requires login_verified=true and registration_status=login_verified", ErrInvalidResultPayload)
			}
			nextStatus = RegStatusLoginVerified
			blockedReason = nil
			auditEvent = "target_account.auto_registered"
		case AutoRegItemBlocked:
			nextStatus = RegStatusBlocked
			if item.BlockedReason == nil || strings.TrimSpace(*item.BlockedReason) == "" {
				return "", fmt.Errorf("%w: BLOCKED auto_registration requires blocked_reason", ErrInvalidResultPayload)
			}
			clean := RedactExecutionText(*item.BlockedReason, 500)
			if clean == "" {
				clean = "Registration blocked by target website guard"
			}
			blockedReason = &clean
			auditEvent = "target_account.auto_reg_blocked"
		case AutoRegItemFailed:
			nextStatus = RegStatusBlocked
			msg := RedactExecutionText(item.Summary, 500)
			if item.BlockedReason != nil && strings.TrimSpace(*item.BlockedReason) != "" {
				msg = RedactExecutionText(*item.BlockedReason, 500)
			}
			if msg == "" {
				msg = "Registration form or authentication verification failed"
			}
			blockedReason = &msg
			auditEvent = "target_account.auto_reg_failed"
		default:
			return "", fmt.Errorf("%w: invalid auto_registration item status %q", ErrInvalidResultPayload, item.Status)
		}
	}

	if _, err := tx.ExecContext(ctx, `
UPDATE target_accounts
SET registration_status = $1,
    blocked_reason = $2,
    updated_at = NOW()
WHERE id = $3::uuid
  AND project_id = $4::uuid`,
		nextStatus, blockedReason, dbID, lockedJob.ProjectID,
	); err != nil {
		return "", fmt.Errorf("update auto_registered target_account status: %w", err)
	}

	evidenceIDs := make([]string, 0, len(evidenceIDByRelPath))
	for _, evID := range evidenceIDByRelPath {
		evidenceIDs = append(evidenceIDs, evID)
	}

	if audit != nil {
		projID := lockedJob.ProjectID
		meta := map[string]any{
			"execution_id":        lockedJob.ID,
			"target_id":           dbTarget,
			"account_label":       dbLabel,
			"email":               dbEmail,
			"account_origin":      "auto_registered",
			"registration_status": nextStatus,
			"item_status":         item.Status,
			"login_verified":      item.LoginVerified && !isFailureJob,
			"consent_checked":     item.ConsentChecked,
			"evidence_ids":        evidenceIDs,
		}
		if blockedReason != nil {
			meta["blocked_reason"] = *blockedReason
		}
		if _, err := audit.RecordTx(ctx, tx, auditlog.EntryInput{
			EventType:  auditEvent,
			EntityType: "target_accounts",
			EntityID:   dbID,
			ProjectID:  &projID,
			Metadata:   meta,
		}); err != nil {
			return "", fmt.Errorf("record %s audit: %w", auditEvent, err)
		}
	}

	return dbID, nil
}

// MarkAutoRegPendingBlockedTx transitions any pending auto_registered target_accounts row bound to
// executionID to 'blocked' with a sanitized non-secret reason inside tx.
func MarkAutoRegPendingBlockedTx(
	ctx context.Context,
	tx *sql.Tx,
	audit AuditRecorder,
	projectID string,
	executionID string,
	reason string,
) error {
	if tx == nil {
		return ErrNilTx
	}
	cleanReason := RedactExecutionText(strings.TrimSpace(reason), 500)
	if cleanReason == "" {
		cleanReason = "auto_registration aborted before verification"
	}

	rows, err := tx.QueryContext(ctx, `
UPDATE target_accounts
SET registration_status = 'blocked',
    blocked_reason = $3,
    updated_at = NOW()
WHERE created_by_execution_id = $1::uuid
  AND project_id = $2::uuid
  AND account_origin = 'auto_registered'
  AND registration_status = 'pending'
RETURNING id::text, target_id::text, account_label, email`,
		executionID, projectID, cleanReason,
	)
	if err != nil {
		return fmt.Errorf("mark pending auto_registered target_account blocked: %w", err)
	}
	type blockedRow struct {
		id, targetID, label, email string
	}
	var updated []blockedRow
	for rows.Next() {
		var r blockedRow
		if scanErr := rows.Scan(&r.id, &r.targetID, &r.label, &r.email); scanErr != nil {
			_ = rows.Close()
			return scanErr
		}
		updated = append(updated, r)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	if audit != nil {
		for _, u := range updated {
			pID := projectID
			if _, aErr := audit.RecordTx(ctx, tx, auditlog.EntryInput{
				EventType:  "target_account.auto_reg_blocked",
				EntityType: "target_accounts",
				EntityID:   u.id,
				ProjectID:  &pID,
				Metadata: map[string]any{
					"execution_id":        executionID,
					"target_id":           u.targetID,
					"account_label":       u.label,
					"email":               u.email,
					"registration_status": RegStatusBlocked,
					"blocked_reason":      cleanReason,
				},
			}); aErr != nil {
				return aErr
			}
		}
	}
	return nil
}

// MarkAutoRegPendingBlocked opens a short transaction to block any pending auto_registered account for executionID.
func MarkAutoRegPendingBlocked(
	ctx context.Context,
	db *sql.DB,
	audit AuditRecorder,
	projectID string,
	executionID string,
	reason string,
) {
	if db == nil {
		return
	}
	txCtx, cancel := context.WithTimeout(ctx, DefaultTxTimeout)
	defer cancel()

	tx, err := db.BeginTx(txCtx, nil)
	if err != nil {
		return
	}
	defer func() {
		_ = tx.Rollback()
	}()
	if err := MarkAutoRegPendingBlockedTx(txCtx, tx, audit, projectID, executionID, reason); err != nil {
		return
	}
	_ = tx.Commit()
}

func extractOptionalCleanLabel(params map[string]any) (string, bool, error) {
	raw, exists := params["account_label"]
	if !exists || raw == nil {
		return "", false, nil
	}
	s, ok := raw.(string)
	if !ok {
		return "", false, fmt.Errorf("%w: parameters.account_label must be a string", ErrValidation)
	}
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return "", false, nil
	}
	if !utf8.ValidString(trimmed) || utf8.RuneCountInString(trimmed) < 2 || utf8.RuneCountInString(trimmed) > 120 {
		return "", false, fmt.Errorf("%w: parameters.account_label must be 2..120 chars", ErrValidation)
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return "", false, fmt.Errorf("%w: parameters.account_label contains control characters", ErrValidation)
		}
	}
	return trimmed, true, nil
}

func extractOptionalSyntheticEmail(params map[string]any) (string, bool, error) {
	raw, exists := params["synthetic_email"]
	if !exists || raw == nil {
		return "", false, nil
	}
	s, ok := raw.(string)
	if !ok {
		return "", false, fmt.Errorf("%w: parameters.synthetic_email must be a string", ErrValidation)
	}
	trimmed := strings.TrimSpace(strings.ToLower(s))
	if trimmed == "" {
		return "", false, nil
	}
	parsed, err := mail.ParseAddress(trimmed)
	if err != nil || parsed.Address != trimmed || !strings.Contains(trimmed, "@") || len(trimmed) > 255 {
		return "", false, fmt.Errorf("%w: invalid parameters.synthetic_email", ErrValidation)
	}
	return trimmed, true, nil
}

func extractOptionalSyntheticUsername(params map[string]any) (string, bool, error) {
	raw, exists := params["synthetic_username"]
	if !exists || raw == nil {
		return "", false, nil
	}
	s, ok := raw.(string)
	if !ok {
		return "", false, fmt.Errorf("%w: parameters.synthetic_username must be a string", ErrValidation)
	}
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return "", false, nil
	}
	if !autoRegUsernameRegex.MatchString(trimmed) {
		return "", false, fmt.Errorf("%w: invalid parameters.synthetic_username", ErrValidation)
	}
	return trimmed, true, nil
}

func deriveSyntheticEmailDomain(canonicalURL string) string {
	u, err := url.Parse(strings.TrimSpace(canonicalURL))
	if err != nil {
		return "synthetic.sentriq.test"
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" || host == "localhost" || strings.Count(host, ".") == 0 || netIPv4Like(host) {
		return "synthetic.sentriq.test"
	}
	return host
}

func netIPv4Like(host string) bool {
	for _, r := range host {
		if (r < '0' || r > '9') && r != '.' && r != ':' {
			return false
		}
	}
	return true
}

func generateSyntheticPassword(length int) ([]byte, error) {
	if length < 16 {
		length = 20
	}
	const (
		lower = "abcdefghijkmnopqrstuvwxyz"
		upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
		digit = "23456789"
		sym   = "!@#%_-+="
		all   = lower + upper + digit + sym
	)
	out := make([]byte, length)
	requiredSets := []string{lower, upper, digit, sym}
	for i, set := range requiredSets {
		b, err := pickRandChar(set)
		if err != nil {
			crypto.ZeroBytes(out)
			return nil, err
		}
		out[i] = b
	}
	for i := len(requiredSets); i < length; i++ {
		b, err := pickRandChar(all)
		if err != nil {
			crypto.ZeroBytes(out)
			return nil, err
		}
		out[i] = b
	}
	// Fisher-Yates shuffle with crypto/rand so required character classes are not pinned to index 0..3.
	for i := length - 1; i > 0; i-- {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			crypto.ZeroBytes(out)
			return nil, err
		}
		j := int(n.Int64())
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

func pickRandChar(charset string) (byte, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(charset))))
	if err != nil {
		return 0, err
	}
	return charset[int(n.Int64())], nil
}

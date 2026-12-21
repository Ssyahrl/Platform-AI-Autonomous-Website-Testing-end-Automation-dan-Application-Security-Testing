package aimodel

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

const aiModelConfigColumns = `
    id::text,
    owner_user_id::text,
    name,
    provider_type,
    adapter_kind,
    base_url,
    model_id,
    api_key_encrypted,
    api_key_nonce,
    api_key_masked,
    max_context_tokens,
    temperature::double precision,
    routing_tasks,
    connection_status,
    last_latency_ms,
    last_error,
    last_tested_at,
    is_default,
    is_enabled,
    created_at,
    updated_at`

// Repository manages PostgreSQL persistence for per-user ai_model_configs.
type Repository struct {
	db *sql.DB
}

// NewRepository constructs a PostgreSQL-backed AI model configuration Repository.
func NewRepository(db *sql.DB) (*Repository, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	return &Repository{db: db}, nil
}

// NewUUIDTx allocates a cryptographically random UUID v4 inside tx so AAD can be bound before INSERT.
func (r *Repository) NewUUIDTx(ctx context.Context, tx *sql.Tx) (string, error) {
	if tx == nil {
		return "", ErrNilTx
	}
	var id string
	if err := tx.QueryRowContext(ctx, `SELECT gen_random_uuid()::text`).Scan(&id); err != nil {
		return "", fmt.Errorf("generate ai_model_config uuid: %w", err)
	}
	return id, nil
}

// GetOwner resolves owner_user_id for middleware.RequireResourceOwner checks.
func (r *Repository) GetOwner(ctx context.Context, configID string) (string, error) {
	var ownerID string
	err := r.db.QueryRowContext(ctx,
		`SELECT owner_user_id::text FROM ai_model_configs WHERE id = $1::uuid`,
		configID,
	).Scan(&ownerID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("lookup ai_model_config owner: %w", err)
	}
	return ownerID, nil
}

// ListByOwner returns all AI model configurations owned strictly by ownerUserID.
func (r *Repository) ListByOwner(ctx context.Context, ownerUserID string) ([]Config, error) {
	const q = `
SELECT` + aiModelConfigColumns + `
FROM ai_model_configs
WHERE owner_user_id = $1::uuid
ORDER BY is_default DESC, created_at ASC, id ASC`

	rows, err := r.db.QueryContext(ctx, q, ownerUserID)
	if err != nil {
		return nil, fmt.Errorf("list ai_model_configs: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]Config, 0)
	for rows.Next() {
		stored, scanErr := scanStoredConfig(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, stored.Config)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate ai_model_configs: %w", err)
	}
	return out, nil
}

// ListEnabledStoredByOwner loads enabled configurations (including encrypted key bytes) strictly for ownerUserID.
func (r *Repository) ListEnabledStoredByOwner(ctx context.Context, ownerUserID string) ([]StoredConfig, error) {
	const q = `
SELECT` + aiModelConfigColumns + `
FROM ai_model_configs
WHERE owner_user_id = $1::uuid AND is_enabled = TRUE
ORDER BY is_default DESC, created_at ASC, id ASC`

	rows, err := r.db.QueryContext(ctx, q, ownerUserID)
	if err != nil {
		return nil, fmt.Errorf("list enabled ai_model_configs: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]StoredConfig, 0)
	for rows.Next() {
		stored, scanErr := scanStoredConfig(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, stored)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate enabled ai_model_configs: %w", err)
	}
	return out, nil
}

// GetStoredByOwner loads one configuration owned strictly by ownerUserID.
func (r *Repository) GetStoredByOwner(ctx context.Context, ownerUserID, configID string) (StoredConfig, error) {
	const q = `
SELECT` + aiModelConfigColumns + `
FROM ai_model_configs
WHERE id = $1::uuid AND owner_user_id = $2::uuid`

	stored, err := scanStoredConfig(r.db.QueryRowContext(ctx, q, configID, ownerUserID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return StoredConfig{}, ErrNotFound
		}
		return StoredConfig{}, err
	}
	return stored, nil
}

// GetStoredForUpdateTx locks a configuration row FOR UPDATE inside tx.
func (r *Repository) GetStoredForUpdateTx(ctx context.Context, tx *sql.Tx, configID string) (StoredConfig, error) {
	if tx == nil {
		return StoredConfig{}, ErrNilTx
	}
	const q = `
SELECT` + aiModelConfigColumns + `
FROM ai_model_configs
WHERE id = $1::uuid
FOR UPDATE`

	stored, err := scanStoredConfig(tx.QueryRowContext(ctx, q, configID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return StoredConfig{}, ErrNotFound
		}
		return StoredConfig{}, err
	}
	return stored, nil
}

// ClearOtherDefaultsTx unsets is_default ONLY on configurations belonging to ownerUserID.
func (r *Repository) ClearOtherDefaultsTx(ctx context.Context, tx *sql.Tx, ownerUserID, excludeConfigID string) error {
	if tx == nil {
		return ErrNilTx
	}
	const q = `
UPDATE ai_model_configs
SET is_default = FALSE, updated_at = NOW()
WHERE owner_user_id = $1::uuid
  AND is_default = TRUE
  AND id <> $2::uuid`
	if _, err := tx.ExecContext(ctx, q, ownerUserID, excludeConfigID); err != nil {
		return fmt.Errorf("clear user previous default ai_model_config: %w", err)
	}
	return nil
}

type insertParams struct {
	id               string
	ownerUserID      string
	name             string
	providerType     string
	adapterKind      string
	baseURL          string
	modelID          string
	apiKeyEncrypted  []byte
	apiKeyNonce      []byte
	apiKeyMasked     *string
	maxContextTokens int
	temperature      *float64
	routingTasks     []string
	isDefault        bool
	isEnabled        bool
}

func (r *Repository) insertTx(ctx context.Context, tx *sql.Tx, p insertParams) (Config, error) {
	if tx == nil {
		return Config{}, ErrNilTx
	}
	tasksJSON, err := json.Marshal(p.routingTasks)
	if err != nil {
		return Config{}, fmt.Errorf("marshal routing_tasks: %w", err)
	}

	const q = `
INSERT INTO ai_model_configs (
    id,
    owner_user_id,
    name,
    provider_type,
    adapter_kind,
    base_url,
    model_id,
    api_key_encrypted,
    api_key_nonce,
    api_key_masked,
    max_context_tokens,
    temperature,
    routing_tasks,
    is_default,
    is_enabled
) VALUES (
    $1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, $14, $15
)
RETURNING` + aiModelConfigColumns

	stored, err := scanStoredConfig(tx.QueryRowContext(
		ctx,
		q,
		p.id,
		p.ownerUserID,
		p.name,
		p.providerType,
		p.adapterKind,
		p.baseURL,
		p.modelID,
		nullableBytes(p.apiKeyEncrypted),
		nullableBytes(p.apiKeyNonce),
		p.apiKeyMasked,
		p.maxContextTokens,
		p.temperature,
		string(tasksJSON),
		p.isDefault,
		p.isEnabled,
	))
	if err != nil {
		return Config{}, classifyPGError(err)
	}
	return stored.Config, nil
}

type updateParams struct {
	id               string
	ownerUserID      string
	name             string
	baseURL          string
	modelID          string
	apiKeyEncrypted  []byte
	apiKeyNonce      []byte
	apiKeyMasked     *string
	maxContextTokens int
	temperature      *float64
	routingTasks     []string
	connectionStatus string
	lastLatencyMs    *int
	lastError        *string
	lastTestedAt     *time.Time
	isDefault        bool
	isEnabled        bool
}

func (r *Repository) updateTx(ctx context.Context, tx *sql.Tx, p updateParams) (Config, error) {
	if tx == nil {
		return Config{}, ErrNilTx
	}
	tasksJSON, err := json.Marshal(p.routingTasks)
	if err != nil {
		return Config{}, fmt.Errorf("marshal routing_tasks: %w", err)
	}

	const q = `
UPDATE ai_model_configs
SET name = $3,
    base_url = $4,
    model_id = $5,
    api_key_encrypted = $6,
    api_key_nonce = $7,
    api_key_masked = $8,
    max_context_tokens = $9,
    temperature = $10,
    routing_tasks = $11::jsonb,
    connection_status = $12,
    last_latency_ms = $13,
    last_error = $14,
    last_tested_at = $15,
    is_default = $16,
    is_enabled = $17,
    updated_at = NOW()
WHERE id = $1::uuid AND owner_user_id = $2::uuid
RETURNING` + aiModelConfigColumns

	stored, err := scanStoredConfig(tx.QueryRowContext(
		ctx,
		q,
		p.id,
		p.ownerUserID,
		p.name,
		p.baseURL,
		p.modelID,
		nullableBytes(p.apiKeyEncrypted),
		nullableBytes(p.apiKeyNonce),
		p.apiKeyMasked,
		p.maxContextTokens,
		p.temperature,
		string(tasksJSON),
		p.connectionStatus,
		p.lastLatencyMs,
		p.lastError,
		p.lastTestedAt,
		p.isDefault,
		p.isEnabled,
	))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Config{}, ErrNotFound
		}
		return Config{}, classifyPGError(err)
	}
	return stored.Config, nil
}

// UpdateTestStatusTx records the sanitized outcome of a connection check strictly for ownerUserID.
func (r *Repository) UpdateTestStatusTx(
	ctx context.Context,
	tx *sql.Tx,
	configID string,
	ownerUserID string,
	status string,
	latencyMs int,
	lastError *string,
	testedAt time.Time,
) (Config, error) {
	if tx == nil {
		return Config{}, ErrNilTx
	}
	const q = `
UPDATE ai_model_configs
SET connection_status = $3,
    last_latency_ms = $4,
    last_error = $5,
    last_tested_at = $6,
    updated_at = NOW()
WHERE id = $1::uuid AND owner_user_id = $2::uuid
RETURNING` + aiModelConfigColumns

	stored, err := scanStoredConfig(tx.QueryRowContext(ctx, q, configID, ownerUserID, status, latencyMs, lastError, testedAt))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Config{}, ErrNotFound
		}
		return Config{}, fmt.Errorf("update ai_model_config test status: %w", err)
	}
	return stored.Config, nil
}

// DeleteTx deletes a user-owned AI model configuration inside tx.
func (r *Repository) DeleteTx(ctx context.Context, tx *sql.Tx, configID, ownerUserID string) error {
	if tx == nil {
		return ErrNilTx
	}
	res, err := tx.ExecContext(ctx,
		`DELETE FROM ai_model_configs WHERE id = $1::uuid AND owner_user_id = $2::uuid`,
		configID, ownerUserID,
	)
	if err != nil {
		return fmt.Errorf("delete ai_model_config: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete ai_model_config rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanStoredConfig(row rowScanner) (StoredConfig, error) {
	var (
		s          StoredConfig
		masked     sql.NullString
		temp       sql.NullFloat64
		tasksRaw   []byte
		latency    sql.NullInt64
		lastErr    sql.NullString
		testedAt   sql.NullTime
		cipherCopy []byte
		nonceCopy  []byte
	)
	err := row.Scan(
		&s.Config.ID,
		&s.Config.OwnerUserID,
		&s.Config.Name,
		&s.Config.ProviderType,
		&s.Config.AdapterKind,
		&s.Config.BaseURL,
		&s.Config.ModelID,
		&cipherCopy,
		&nonceCopy,
		&masked,
		&s.Config.MaxContextTokens,
		&temp,
		&tasksRaw,
		&s.Config.ConnectionStatus,
		&latency,
		&lastErr,
		&testedAt,
		&s.Config.IsDefault,
		&s.Config.IsEnabled,
		&s.Config.CreatedAt,
		&s.Config.UpdatedAt,
	)
	if err != nil {
		return StoredConfig{}, err
	}

	if len(cipherCopy) > 0 {
		s.APIKeyEncrypted = append([]byte(nil), cipherCopy...)
		s.APIKeyNonce = append([]byte(nil), nonceCopy...)
		s.Config.HasAPIKey = true
	}
	if masked.Valid {
		v := masked.String
		s.Config.APIKeyMasked = &v
	}
	if temp.Valid {
		v := temp.Float64
		s.Config.Temperature = &v
	}
	if len(tasksRaw) > 0 {
		var tasks []string
		if err := json.Unmarshal(tasksRaw, &tasks); err != nil {
			return StoredConfig{}, fmt.Errorf("unmarshal ai_model_config routing_tasks: %w", err)
		}
		if tasks == nil {
			tasks = []string{}
		}
		s.Config.RoutingTasks = tasks
	} else {
		s.Config.RoutingTasks = []string{}
	}
	if latency.Valid {
		v := int(latency.Int64)
		s.Config.LastLatencyMs = &v
	}
	if lastErr.Valid {
		v := lastErr.String
		s.Config.LastError = &v
	}
	if testedAt.Valid {
		v := testedAt.Time.UTC()
		s.Config.LastTestedAt = &v
	}
	s.Config.CreatedAt = s.Config.CreatedAt.UTC()
	s.Config.UpdatedAt = s.Config.UpdatedAt.UTC()
	return s, nil
}

func nullableBytes(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

func classifyPGError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505":
			if pgErr.ConstraintName == "uq_ai_model_configs_owner_name" {
				return ErrDuplicateName
			}
		case "42501":
			return ErrLocalAIForbidden
		}
	}
	return fmt.Errorf("ai_model_config persistence error: %w", err)
}

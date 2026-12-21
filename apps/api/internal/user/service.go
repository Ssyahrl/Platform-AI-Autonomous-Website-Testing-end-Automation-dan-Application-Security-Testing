package user

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/auth/password"
)

// seedAdvisoryLockKey serializes initial seed-user checks ("SENTRIQ\x02")
// so concurrent bootstrap attempts cannot create multiple seed accounts.
const seedAdvisoryLockKey int64 = 0x53454e5452495102

// ProvisioningService executes atomic QA Engineer bootstrap and provisioning
// workflows, writing both the user row and immutable audit log entry in one
// PostgreSQL transaction.
type ProvisioningService struct {
	db    *sql.DB
	repo  *Repository
	audit *auditlog.Service
}

// NewProvisioningService constructs a ProvisioningService.
func NewProvisioningService(db *sql.DB, repo *Repository, audit *auditlog.Service) (*ProvisioningService, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	if audit == nil {
		return nil, ErrNilAuditService
	}
	if repo == nil {
		var err error
		repo, err = NewRepository(db)
		if err != nil {
			return nil, err
		}
	}
	return &ProvisioningService{
		db:    db,
		repo:  repo,
		audit: audit,
	}, nil
}

// SeedFirstUser creates the very first active qa_engineer account when the
// users table is empty, recording "user.seeded" in audit_logs within the same
// database transaction (ADR-012). If any user already exists, it returns
// ErrSeedAlreadyCompleted without modifying the database.
func (s *ProvisioningService) SeedFirstUser(ctx context.Context, input ProvisionInput) (User, error) {
	email, fullName, passwordHash, _, err := prepareProvisionParams(input)
	if err != nil {
		return User{}, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, fmt.Errorf("begin seed-user transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, seedAdvisoryLockKey); err != nil {
		return User{}, fmt.Errorf("acquire seed-user advisory lock: %w", err)
	}

	existingCount, err := s.repo.CountAllTx(ctx, tx)
	if err != nil {
		return User{}, err
	}
	if existingCount > 0 {
		return User{}, ErrSeedAlreadyCompleted
	}

	created, err := s.repo.CreateActiveUserTx(ctx, tx, createActiveUserParams{
		email:        email,
		fullName:     fullName,
		passwordHash: passwordHash,
		invitedBy:    nil,
		isOwner:      true,
	})
	if err != nil {
		return User{}, err
	}

	actorID := created.ID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		EventType:  "user.seeded",
		EntityType: "users",
		EntityID:   created.ID,
		Metadata: map[string]any{
			"email":         created.Email,
			"role":          created.Role,
			"provision_via": "cli_seed",
		},
	}); err != nil {
		return User{}, fmt.Errorf("record user.seeded audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return User{}, fmt.Errorf("commit seed-user transaction: %w", err)
	}
	return created, nil
}

// ProvisionUser creates an additional active qa_engineer account via CLI and
// records "user.provisioned" in audit_logs within the same database transaction.
func (s *ProvisioningService) ProvisionUser(ctx context.Context, input ProvisionInput) (User, error) {
	email, fullName, passwordHash, invitedBy, err := prepareProvisionParams(input)
	if err != nil {
		return User{}, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, fmt.Errorf("begin provision-user transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if invitedBy != nil {
		exists, err := s.repo.ExistsByIDTx(ctx, tx, *invitedBy)
		if err != nil {
			return User{}, err
		}
		if !exists {
			return User{}, fmt.Errorf("%w: invited_by user %s does not exist", ErrNotFound, *invitedBy)
		}
	}

	created, err := s.repo.CreateActiveUserTx(ctx, tx, createActiveUserParams{
		email:        email,
		fullName:     fullName,
		passwordHash: passwordHash,
		invitedBy:    invitedBy,
	})
	if err != nil {
		return User{}, err
	}

	actorID := created.ID
	if invitedBy != nil {
		actorID = *invitedBy
	}

	meta := map[string]any{
		"email":         created.Email,
		"role":          created.Role,
		"provision_via": "cli_provision",
	}
	if invitedBy != nil {
		meta["invited_by"] = *invitedBy
	}

	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		EventType:  "user.provisioned",
		EntityType: "users",
		EntityID:   created.ID,
		Metadata:   meta,
	}); err != nil {
		return User{}, fmt.Errorf("record user.provisioned audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return User{}, fmt.Errorf("commit provision-user transaction: %w", err)
	}
	return created, nil
}

func prepareProvisionParams(input ProvisionInput) (string, string, string, *string, error) {
	email, err := NormalizeEmail(input.Email)
	if err != nil {
		return "", "", "", nil, err
	}
	fullName, err := NormalizeFullName(input.FullName)
	if err != nil {
		return "", "", "", nil, err
	}

	var invitedBy *string
	if input.InvitedBy != nil && *input.InvitedBy != "" {
		normInv, err := NormalizeUUID("invited_by", *input.InvitedBy)
		if err != nil {
			return "", "", "", nil, err
		}
		invitedBy = &normInv
	}

	passwordHash, err := password.Hash(input.Password)
	if err != nil {
		return "", "", "", nil, err
	}

	return email, fullName, passwordHash, invitedBy, nil
}

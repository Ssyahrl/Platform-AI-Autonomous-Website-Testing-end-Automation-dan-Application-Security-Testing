package sourceaudit

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
)

type stubAudit struct{}

func (stubAudit) RecordTx(_ context.Context, _ *sql.Tx, _ auditlog.EntryInput) (auditlog.Entry, error) {
	return auditlog.Entry{}, nil
}

func TestConstructorsAndValidation(t *testing.T) {
	if _, err := NewRepository(nil); !errors.Is(err, ErrNilDB) {
		t.Fatalf("expected ErrNilDB, got %v", err)
	}
	db := &sql.DB{}
	repo, _ := NewRepository(db)
	if _, err := NewService(nil, repo, stubAudit{}); !errors.Is(err, ErrNilDB) {
		t.Fatalf("expected ErrNilDB, got %v", err)
	}
	if _, err := NewService(db, nil, stubAudit{}); err == nil {
		t.Fatal("expected error for nil repository")
	}
	if _, err := NewService(db, repo, nil); !errors.Is(err, ErrNilAuditService) {
		t.Fatalf("expected ErrNilAuditService, got %v", err)
	}

	sevHigh := SeverityHigh
	validIn := CreateInput{
		ProjectID:         "11111111-1111-4111-8111-111111111111",
		ExecutionResultID: "22222222-2222-4222-8222-222222222222",
		CommitSHA:         "abcdef0123456789abcdef0123456789abcdef01",
		AnalyzerSource:    "semgrep",
		FindingCategory:   CategoryRiskyPattern,
		Verdict:           VerdictConfirmed,
		Severity:          &sevHigh,
		Title:             "Unsanitized SQL query",
		FilePath:          "apps/api/handler.go",
	}
	if _, err := NormalizeCreateInput(validIn); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	needsVal := validIn
	needsVal.Verdict = VerdictNeedsValidation
	if _, err := NormalizeCreateInput(needsVal); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation when needs_validation has non-null severity, got %v", err)
	}

	badPath := validIn
	badPath.FilePath = "../../etc/passwd"
	if _, err := NormalizeCreateInput(badPath); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for traversal file_path, got %v", err)
	}
}

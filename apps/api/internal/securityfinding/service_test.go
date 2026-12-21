package securityfinding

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

	validIn := CreateInput{
		ProjectID:         "11111111-1111-4111-8111-111111111111",
		ExecutionResultID: "22222222-2222-4222-8222-222222222222",
		ToolSource:        ToolZAP,
		RuleOrTemplateID:  "10021",
		Title:             "Missing X-Content-Type-Options",
		Severity:          SeverityLow,
		Confidence:        ConfidenceHigh,
		AffectedURL:       "https://app.example.test/",
	}
	if _, err := NormalizeCreateInput(validIn); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	badFP := "not-hex"
	validIn.Fingerprint = &badFP
	if _, err := NormalizeCreateInput(validIn); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for invalid fingerprint, got %v", err)
	}

	badTool := "burp"
	if _, err := NormalizeListFilter(ListFilter{ToolSource: &badTool}); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for invalid tool_source, got %v", err)
	}
}

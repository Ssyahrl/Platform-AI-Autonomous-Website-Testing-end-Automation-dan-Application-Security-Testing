package defect

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
)

type stubAudit struct{}

func (stubAudit) RecordTx(_ context.Context, _ *sql.Tx, _ auditlog.EntryInput) (auditlog.Entry, error) {
	return auditlog.Entry{}, nil
}

func TestConstructorsRejectNilDependencies(t *testing.T) {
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
}

func TestNormalizeManualDefectAndListFilter(t *testing.T) {
	validIn := CreateManualInput{
		Title:            "  Login form throws 500 on empty password  ",
		DefectType:       DefectTypeForm,
		Priority:         "",
		ExpectedBehavior: "Shows inline validation error",
		ActualBehavior:   "HTTP 500",
	}
	out, err := NormalizeCreateManualInput(validIn)
	if err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
	if out.Priority != PriorityHigh {
		t.Fatalf("expected default High priority, got %q", out.Priority)
	}

	if _, err := NormalizeCreateManualInput(CreateManualInput{
		Title:      "x",
		DefectType: DefectTypeUI,
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for short title, got %v", err)
	}
	if _, err := NormalizeCreateManualInput(CreateManualInput{
		Title:       "Valid Title",
		DefectType:  "bogus",
		Description: "ok",
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for invalid defect_type, got %v", err)
	}
	badStep := 0
	if _, err := NormalizeCreateManualInput(CreateManualInput{
		Title:      "Valid Title",
		DefectType: DefectTypeAssertion,
		StepIndex:  &badStep,
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for step_index < 1, got %v", err)
	}

	longSearch := strings.Repeat("a", MaxSearchLength+1)
	if _, err := NormalizeListFilter(ListFilter{Search: &longSearch}); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for oversized search, got %v", err)
	}
}

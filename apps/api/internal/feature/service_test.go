package feature

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
)

type stubAuditRecorder struct{}

func (stubAuditRecorder) RecordTx(_ context.Context, _ *sql.Tx, _ auditlog.EntryInput) (auditlog.Entry, error) {
	return auditlog.Entry{}, nil
}

func TestConstructorsRejectNilDependencies(t *testing.T) {
	if _, err := NewRepository(nil); !errors.Is(err, ErrNilDB) {
		t.Fatalf("NewRepository(nil) err = %v, want ErrNilDB", err)
	}
	repo := &Repository{}
	if _, err := NewService(nil, repo, stubAuditRecorder{}); !errors.Is(err, ErrNilDB) {
		t.Fatalf("NewService(nil db) err = %v, want ErrNilDB", err)
	}
	if _, err := NewService(&sql.DB{}, nil, stubAuditRecorder{}); err == nil {
		t.Fatal("NewService(nil repo) expected error")
	}
	if _, err := NewService(&sql.DB{}, repo, nil); !errors.Is(err, ErrNilAuditService) {
		t.Fatalf("NewService(nil audit) err = %v, want ErrNilAuditService", err)
	}
}

func TestNormalizeCreateAndUpdateInputs(t *testing.T) {
	expID := "11111111-1111-4111-8111-111111111111"
	valid, err := NormalizeCreateInput(CreateInput{
		Name:          "  Checkout & Payment  ",
		Description:   "Line 1\nLine 2\tTab",
		ExplorationID: &expID,
	})
	if err != nil {
		t.Fatalf("NormalizeCreateInput valid failed: %v", err)
	}
	if valid.Name != "Checkout & Payment" {
		t.Fatalf("trimmed name = %q, want 'Checkout & Payment'", valid.Name)
	}

	invalidNames := []string{
		"",
		"   ",
		"A",
		strings.Repeat("x", MaxNameLength+1),
		"Bad\x00Name",
		"Bad\nName",
		string([]byte{0xff, 0xfe}),
	}
	for _, raw := range invalidNames {
		if _, err := NormalizeName(raw); !errors.Is(err, ErrValidation) {
			t.Errorf("NormalizeName(%q) err = %v, want ErrValidation", raw, err)
		}
	}

	invalidDescs := []string{
		strings.Repeat("d", MaxDescriptionLength+1),
		"Null\x00Byte",
		"Ctrl\x07Bell",
		string([]byte{0xff, 0xfe}),
	}
	for _, raw := range invalidDescs {
		if _, err := NormalizeDescription(raw); !errors.Is(err, ErrValidation) {
			t.Errorf("NormalizeDescription(%q) err = %v, want ErrValidation", raw, err)
		}
	}

	if _, err := NormalizeUpdateInput(UpdateInput{}); !errors.Is(err, ErrValidation) {
		t.Fatalf("empty UpdateInput err = %v, want ErrValidation", err)
	}

	badUUID := "not-a-uuid"
	emptyUUID := "   "
	for _, ptr := range []*string{&badUUID, &emptyUUID} {
		if _, err := NormalizeOptionalUUID(ptr); !errors.Is(err, ErrValidation) {
			t.Errorf("NormalizeOptionalUUID(%q) err = %v, want ErrValidation", *ptr, err)
		}
	}
}

func TestNormalizeListFilterAndEscapeLikePattern(t *testing.T) {
	f, err := NormalizeListFilter(ListFilter{})
	if err != nil {
		t.Fatalf("NormalizeListFilter defaults failed: %v", err)
	}
	if f.Page != DefaultPage || f.Limit != DefaultLimit {
		t.Fatalf("defaults = (%d, %d), want (%d, %d)", f.Page, f.Limit, DefaultPage, DefaultLimit)
	}

	blank := "   "
	f, err = NormalizeListFilter(ListFilter{Search: &blank})
	if err != nil {
		t.Fatalf("NormalizeListFilter blank search failed: %v", err)
	}
	if f.Search != nil {
		t.Fatalf("expected blank search normalized to nil, got %q", *f.Search)
	}

	longSearch := strings.Repeat("a", MaxSearchLength+1)
	if _, err := NormalizeListFilter(ListFilter{Search: &longSearch}); !errors.Is(err, ErrValidation) {
		t.Fatalf("overlong search err = %v, want ErrValidation", err)
	}
	if _, err := NormalizeListFilter(ListFilter{Page: -1, Limit: 10}); !errors.Is(err, ErrValidation) {
		t.Fatalf("negative page err = %v, want ErrValidation", err)
	}
	if _, err := NormalizeListFilter(ListFilter{Page: 1, Limit: MaxLimit + 1}); !errors.Is(err, ErrValidation) {
		t.Fatalf("over-limit err = %v, want ErrValidation", err)
	}

	if got := EscapeLikePattern(`100%_a\b`); got != `%100\%\_a\\b%` {
		t.Fatalf("EscapeLikePattern = %q, want %%100\\%%\\_a\\\\b%%", got)
	}
}

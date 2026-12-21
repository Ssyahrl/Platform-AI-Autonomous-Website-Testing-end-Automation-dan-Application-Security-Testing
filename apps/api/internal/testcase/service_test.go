package testcase

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/scope"
	"github.com/sentriq/sentriq/apps/api/internal/target"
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
	pRepo := &plan.Repository{}
	tRepo := &target.Repository{}
	sRepo := &scope.Repository{}

	if _, err := NewService(nil, repo, pRepo, tRepo, sRepo, stubAuditRecorder{}); !errors.Is(err, ErrNilDB) {
		t.Fatalf("NewService(nil db) err = %v, want ErrNilDB", err)
	}
	if _, err := NewService(&sql.DB{}, nil, pRepo, tRepo, sRepo, stubAuditRecorder{}); err == nil {
		t.Fatal("NewService(nil repo) expected error")
	}
	if _, err := NewService(&sql.DB{}, repo, nil, tRepo, sRepo, stubAuditRecorder{}); !errors.Is(err, ErrNilPlanRepository) {
		t.Fatalf("NewService(nil planRepo) err = %v, want ErrNilPlanRepository", err)
	}
	if _, err := NewService(&sql.DB{}, repo, pRepo, nil, sRepo, stubAuditRecorder{}); !errors.Is(err, ErrNilTargetRepository) {
		t.Fatalf("NewService(nil targetRepo) err = %v, want ErrNilTargetRepository", err)
	}
	if _, err := NewService(&sql.DB{}, repo, pRepo, tRepo, nil, stubAuditRecorder{}); !errors.Is(err, ErrNilScopeRepository) {
		t.Fatalf("NewService(nil scopeRepo) err = %v, want ErrNilScopeRepository", err)
	}
	if _, err := NewService(&sql.DB{}, repo, pRepo, tRepo, sRepo, nil); !errors.Is(err, ErrNilAuditService) {
		t.Fatalf("NewService(nil audit) err = %v, want ErrNilAuditService", err)
	}
}

func TestNormalizeCreateReviewAndFilterValidation(t *testing.T) {
	targetID := "33333333-3333-4333-8333-333333333333"
	obsID := "44444444-4444-4444-8444-444444444444"

	// Observed test case WITHOUT observation_id MUST be rejected (PolicyRejection).
	if _, err := NormalizeCreateInput(CreateInput{
		TargetID:       targetID,
		Classification: ClassificationPositive,
		Title:          "Valid Login Flow",
		SourceType:     SourceObserved,
		ExpectedResult: "User enters dashboard",
	}); !errors.Is(err, ErrPolicyRejected) {
		t.Fatalf("observed without observation_id err = %v, want ErrPolicyRejected", err)
	}

	// Observed test case WITH observation_id succeeds and defaults priority=Medium, is_enabled=true.
	obsTC, err := NormalizeCreateInput(CreateInput{
		TargetID:       targetID,
		ObservationID:  &obsID,
		Classification: ClassificationPositive,
		Title:          "  Valid Login Flow  ",
		SourceType:     SourceObserved,
		ExpectedResult: "User enters dashboard",
	})
	if err != nil {
		t.Fatalf("valid observed CreateInput failed: %v", err)
	}
	if obsTC.Priority != PriorityMedium || obsTC.IsEnabled == nil || !*obsTC.IsEnabled || obsTC.Title != "Valid Login Flow" {
		t.Fatalf("unexpected defaults: %+v", obsTC)
	}

	// Reject whitespace in test_case_code, empty expected_result, invalid classification/source_type.
	badCode := "TC BAD 1"
	if _, err := NormalizeCreateInput(CreateInput{
		TargetID:       targetID,
		TestCaseCode:   &badCode,
		Classification: ClassificationPositive,
		Title:          "Valid Title",
		SourceType:     SourceManual,
		ExpectedResult: "OK",
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("space in test_case_code err = %v, want ErrValidation", err)
	}
	if _, err := NormalizeCreateInput(CreateInput{
		TargetID:       targetID,
		Classification: "InvalidClass",
		Title:          "Valid Title",
		SourceType:     SourceManual,
		ExpectedResult: "OK",
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("invalid classification err = %v, want ErrValidation", err)
	}

	// Review validation rejects ai_suggested or empty decision.
	if _, err := NormalizeReviewInput(ReviewInput{Decision: ReviewAISuggested}); !errors.Is(err, ErrValidation) {
		t.Fatalf("review ai_suggested err = %v, want ErrValidation", err)
	}
	rev, err := NormalizeReviewInput(ReviewInput{Decision: ReviewApproved, ReviewNote: "  Verified selectors  "})
	if err != nil || rev.Decision != ReviewApproved || rev.ReviewNote != "Verified selectors" {
		t.Fatalf("valid NormalizeReviewInput failed: %+v err=%v", rev, err)
	}

	// Filter normalization rejects invalid execution status.
	badExecStatus := "UNKNOWN_STATUS"
	if _, err := NormalizeListFilter(ListFilter{LatestExecutionStatus: &badExecStatus}); !errors.Is(err, ErrValidation) {
		t.Fatalf("bad execution status filter err = %v, want ErrValidation", err)
	}
}

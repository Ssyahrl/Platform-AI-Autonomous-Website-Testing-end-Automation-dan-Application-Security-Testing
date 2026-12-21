package approval

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/scope"
	"github.com/sentriq/sentriq/apps/api/internal/target"
)

type stubAuditRecorder struct{}

func (stubAuditRecorder) RecordTx(_ context.Context, _ *sql.Tx, _ auditlog.EntryInput) (auditlog.Entry, error) {
	return auditlog.Entry{}, nil
}

func TestNewServiceNilValidation(t *testing.T) {
	t.Parallel()

	db := &sql.DB{}
	appRepo := &Repository{}
	planRepo := &plan.Repository{}
	tgtRepo := &target.Repository{}
	scRepo := &scope.Repository{}

	if _, err := NewService(nil, appRepo, planRepo, tgtRepo, scRepo, stubAuditRecorder{}); !errors.Is(err, ErrNilDB) {
		t.Fatalf("nil db error = %v, want ErrNilDB", err)
	}
	if _, err := NewService(db, nil, planRepo, tgtRepo, scRepo, stubAuditRecorder{}); err == nil {
		t.Fatal("expected error for nil approval repository")
	}
	if _, err := NewService(db, appRepo, nil, tgtRepo, scRepo, stubAuditRecorder{}); !errors.Is(err, ErrNilPlanRepository) {
		t.Fatalf("nil planRepo error = %v, want ErrNilPlanRepository", err)
	}
	if _, err := NewService(db, appRepo, planRepo, nil, scRepo, stubAuditRecorder{}); !errors.Is(err, ErrNilTargetRepository) {
		t.Fatalf("nil targetRepo error = %v, want ErrNilTargetRepository", err)
	}
	if _, err := NewService(db, appRepo, planRepo, tgtRepo, nil, stubAuditRecorder{}); !errors.Is(err, ErrNilScopeRepository) {
		t.Fatalf("nil scopeRepo error = %v, want ErrNilScopeRepository", err)
	}
	if _, err := NewService(db, appRepo, planRepo, tgtRepo, scRepo, nil); !errors.Is(err, ErrNilAuditService) {
		t.Fatalf("nil audit error = %v, want ErrNilAuditService", err)
	}
	if _, err := NewService(db, appRepo, planRepo, tgtRepo, scRepo, stubAuditRecorder{}); err != nil {
		t.Fatalf("valid NewService failed: %v", err)
	}
}

func TestNormalizeListFilter(t *testing.T) {
	t.Parallel()

	norm, err := NormalizeListFilter(ListFilter{})
	if err != nil {
		t.Fatalf("empty filter failed: %v", err)
	}
	if norm.Page != DefaultPage || norm.Limit != DefaultLimit {
		t.Fatalf("defaults = (%d, %d), want (%d, %d)", norm.Page, norm.Limit, DefaultPage, DefaultLimit)
	}

	projUpper := "11111111-1111-4111-8111-111111111111"
	planUpper := "22222222-2222-4222-8222-222222222222"
	st := " " + StatusApproved + " "
	norm, err = NormalizeListFilter(ListFilter{
		ProjectID:  &projUpper,
		TestPlanID: &planUpper,
		Status:     &st,
		Page:       2,
		Limit:      25,
	})
	if err != nil {
		t.Fatalf("valid filter failed: %v", err)
	}
	if *norm.ProjectID != strings.ToLower(projUpper) || *norm.TestPlanID != strings.ToLower(planUpper) {
		t.Fatalf("UUID normalization mismatch: proj=%s plan=%s", *norm.ProjectID, *norm.TestPlanID)
	}
	if *norm.Status != StatusApproved {
		t.Fatalf("status = %q, want %q", *norm.Status, StatusApproved)
	}

	badUUID := "not-a-uuid"
	badStatus := "Consumed"
	for _, tc := range []ListFilter{
		{Page: -1},
		{Limit: MaxLimit + 1},
		{ProjectID: &badUUID},
		{TestPlanID: &badUUID},
		{Status: &badStatus},
	} {
		if _, err := NormalizeListFilter(tc); !errors.Is(err, ErrValidation) {
			t.Errorf("invalid filter %+v error = %v, want ErrValidation", tc, err)
		}
	}
}

func TestValidateReadinessForSubmission(t *testing.T) {
	t.Parallel()

	authorizedTarget := target.Target{AuthorizationStatus: target.AuthStatusDeclaredAuthorized}
	unauthorizedTarget := target.Target{AuthorizationStatus: "pending_declaration"}

	readyCases := []planhash.TestCaseSnapshot{
		{TestCaseCode: "TC-01", ReviewStatus: "approved", IsEnabled: true},
	}

	// Non-authorized target rejected.
	err := validateReadinessForSubmission(plan.Plan{Module: plan.ModuleSecurity, ScanMode: plan.ScanModePassive}, unauthorizedTarget, scope.Scope{}, nil)
	if !errors.Is(err, ErrPlanNotReady) {
		t.Fatalf("unauthorized target error = %v, want ErrPlanNotReady", err)
	}

	// Functional automation requires >= 1 approved, enabled test case.
	err = validateReadinessForSubmission(plan.Plan{Module: plan.ModuleAutomation, ScanMode: plan.ScanModeFunctional}, authorizedTarget, scope.Scope{}, nil)
	if !errors.Is(err, ErrPlanNotReady) {
		t.Fatalf("empty automation plan error = %v, want ErrPlanNotReady", err)
	}
	err = validateReadinessForSubmission(
		plan.Plan{Module: plan.ModuleAutomation, ScanMode: plan.ScanModeFunctional},
		authorizedTarget,
		scope.Scope{},
		[]planhash.TestCaseSnapshot{{TestCaseCode: "TC-02", ReviewStatus: "ai_suggested", IsEnabled: true}},
	)
	if !errors.Is(err, ErrPlanNotReady) {
		t.Fatalf("unapproved test case error = %v, want ErrPlanNotReady", err)
	}
	err = validateReadinessForSubmission(
		plan.Plan{Module: plan.ModuleAutomation, ScanMode: plan.ScanModeFunctional},
		authorizedTarget,
		scope.Scope{},
		[]planhash.TestCaseSnapshot{{TestCaseCode: "TC-03", ReviewStatus: "approved", IsEnabled: false}},
	)
	if !errors.Is(err, ErrPlanNotReady) {
		t.Fatalf("disabled test case error = %v, want ErrPlanNotReady", err)
	}
	if err := validateReadinessForSubmission(plan.Plan{Module: plan.ModuleAutomation, ScanMode: plan.ScanModeFunctional}, authorizedTarget, scope.Scope{}, readyCases); err != nil {
		t.Fatalf("ready automation plan unexpectedly failed: %v", err)
	}

	// Active security scan requires allow_active_scan.
	err = validateReadinessForSubmission(plan.Plan{Module: plan.ModuleSecurity, ScanMode: plan.ScanModeActive}, authorizedTarget, scope.Scope{AllowActiveScan: false}, nil)
	if !errors.Is(err, ErrPlanNotReady) {
		t.Fatalf("active scan without scope flag error = %v, want ErrPlanNotReady", err)
	}
	if err := validateReadinessForSubmission(plan.Plan{Module: plan.ModuleSecurity, ScanMode: plan.ScanModeActive}, authorizedTarget, scope.Scope{AllowActiveScan: true}, nil); err != nil {
		t.Fatalf("active scan with allow_active_scan=true failed: %v", err)
	}

	// Auto registration requires allow_auto_register.
	err = validateReadinessForSubmission(plan.Plan{Module: plan.ModuleAutomation, ScanMode: plan.ScanModeAutoRegistration}, authorizedTarget, scope.Scope{AllowAutoRegister: false}, nil)
	if !errors.Is(err, ErrPlanNotReady) {
		t.Fatalf("auto_registration without scope flag error = %v, want ErrPlanNotReady", err)
	}
	if err := validateReadinessForSubmission(plan.Plan{Module: plan.ModuleAutomation, ScanMode: plan.ScanModeAutoRegistration}, authorizedTarget, scope.Scope{AllowAutoRegister: true}, nil); err != nil {
		t.Fatalf("auto_registration with allow_auto_register=true failed: %v", err)
	}
}

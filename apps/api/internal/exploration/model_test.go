package exploration

import (
	"errors"
	"testing"
)

func TestNormalizeListFilter(t *testing.T) {
	t.Parallel()

	def, err := NormalizeListFilter(ListFilter{})
	if err != nil {
		t.Fatalf("NormalizeListFilter empty failed: %v", err)
	}
	if def.Page != DefaultPage || def.Limit != DefaultLimit {
		t.Fatalf("unexpected defaults: %+v", def)
	}

	st := " completed "
	tid := "11111111-1111-4111-8111-111111111111"
	f, err := NormalizeListFilter(ListFilter{TargetID: &tid, Status: &st, Page: 2, Limit: 50})
	if err != nil {
		t.Fatalf("NormalizeListFilter valid failed: %v", err)
	}
	if *f.Status != StatusCompleted || *f.TargetID != tid || f.Page != 2 || f.Limit != 50 {
		t.Fatalf("unexpected normalized filter: %+v", f)
	}

	badStatus := "UNKNOWN"
	if _, err := NormalizeListFilter(ListFilter{Status: &badStatus}); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for bad status, got %v", err)
	}
	badUUID := "not-a-uuid"
	if _, err := NormalizeListFilter(ListFilter{ExecutionJobID: &badUUID}); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for bad UUID, got %v", err)
	}
	if _, err := NormalizeListFilter(ListFilter{Limit: MaxLimit + 1}); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for limit overflow, got %v", err)
	}
}

func TestNormalizeObservationFilterAndLikeEscape(t *testing.T) {
	t.Parallel()

	ot := ObsTypeRegisterFlow
	q := ` 100%_test\path `
	f, err := NormalizeObservationFilter(ObservationFilter{ObservationType: &ot, Search: &q})
	if err != nil {
		t.Fatalf("NormalizeObservationFilter valid failed: %v", err)
	}
	if *f.ObservationType != ObsTypeRegisterFlow || *f.Search != `100%_test\path` {
		t.Fatalf("unexpected normalized observation filter: %+v", f)
	}
	if got := EscapeLikePattern(*f.Search); got != `%100\%\_test\\path%` {
		t.Fatalf("EscapeLikePattern = %q", got)
	}

	badOT := "invalid_obs"
	if _, err := NormalizeObservationFilter(ObservationFilter{ObservationType: &badOT}); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for bad observation_type, got %v", err)
	}
}

package project

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalizeUUID(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		input  string
		want   string
		wantOK bool
	}{
		{name: "valid lowercase", input: "11111111-2222-3333-4444-555555555555", want: "11111111-2222-3333-4444-555555555555", wantOK: true},
		{name: "valid uppercase trimmed", input: "  AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE ", want: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", wantOK: true},
		{name: "wrong length", input: "11111111-2222-3333-4444-55555555555", wantOK: false},
		{name: "missing dash", input: "111111112222-3333-4444-5555555555555", wantOK: false},
		{name: "non-hex", input: "11111111-2222-3333-4444-55555555555z", wantOK: false},
		{name: "empty", input: "", wantOK: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := NormalizeUUID(tc.input)
			if ok != tc.wantOK {
				t.Fatalf("NormalizeUUID(%q) ok = %v, want %v", tc.input, ok, tc.wantOK)
			}
			if got != tc.want {
				t.Fatalf("NormalizeUUID(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestNormalizeCreateInput(t *testing.T) {
	t.Parallel()

	valid, err := NormalizeCreateInput(CreateInput{
		Name:        "  Juice Shop QA  ",
		Description: "Line 1\nLine 2\tTabbed",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if valid.Name != "Juice Shop QA" {
		t.Fatalf("expected trimmed name, got %q", valid.Name)
	}

	invalidCases := []struct {
		name string
		in   CreateInput
	}{
		{name: "too short", in: CreateInput{Name: "ab"}},
		{name: "whitespace padded short", in: CreateInput{Name: "  ab  "}},
		{name: "too long", in: CreateInput{Name: strings.Repeat("a", MaxNameLength+1)}},
		{name: "control char in name", in: CreateInput{Name: "Project\nName"}},
		{name: "nul char in name", in: CreateInput{Name: "Project\x00Name"}},
		{name: "description too long", in: CreateInput{Name: "Valid Project", Description: strings.Repeat("d", MaxDescriptionLength+1)}},
		{name: "nul char in description", in: CreateInput{Name: "Valid Project", Description: "ok\x00bad"}},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NormalizeCreateInput(tc.in); !errors.Is(err, ErrValidation) {
				t.Fatalf("expected ErrValidation, got %v", err)
			}
		})
	}
}

func TestNormalizeUpdateInput(t *testing.T) {
	t.Parallel()

	if _, err := NormalizeUpdateInput(UpdateInput{}); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for empty UpdateInput, got %v", err)
	}

	name := "  Updated Name  "
	out, err := NormalizeUpdateInput(UpdateInput{Name: &name})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out.Name == nil || *out.Name != "Updated Name" || out.Description != nil {
		t.Fatalf("unexpected UpdateInput result: %+v", out)
	}

	badName := "x"
	if _, err := NormalizeUpdateInput(UpdateInput{Name: &badName}); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for short update name, got %v", err)
	}
}

func TestNormalizeListFilter(t *testing.T) {
	t.Parallel()

	def, err := NormalizeListFilter(ListFilter{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if def.Page != DefaultPage || def.Limit != DefaultLimit || def.Status != nil {
		t.Fatalf("unexpected defaults: %+v", def)
	}

	active := "active"
	okFilter, err := NormalizeListFilter(ListFilter{Status: &active, Page: 2, Limit: 100})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if okFilter.Status == nil || *okFilter.Status != StatusActive || okFilter.Page != 2 || okFilter.Limit != 100 {
		t.Fatalf("unexpected filter: %+v", okFilter)
	}

	badStatus := "deleted"
	for _, bad := range []ListFilter{
		{Page: -1, Limit: 20},
		{Page: 1, Limit: -5},
		{Page: 1, Limit: 101},
		{Status: &badStatus, Page: 1, Limit: 20},
	} {
		if _, err := NormalizeListFilter(bad); !errors.Is(err, ErrValidation) {
			t.Fatalf("expected ErrValidation for filter %+v, got %v", bad, err)
		}
	}
}

func TestNewServiceNilDependencies(t *testing.T) {
	t.Parallel()

	if _, err := NewRepository(nil); !errors.Is(err, ErrNilDB) {
		t.Fatalf("NewRepository(nil) = %v, want ErrNilDB", err)
	}
	if _, err := NewService(nil, &Repository{}, nil); !errors.Is(err, ErrNilDB) {
		t.Fatalf("NewService(nil DB) = %v, want ErrNilDB", err)
	}
}

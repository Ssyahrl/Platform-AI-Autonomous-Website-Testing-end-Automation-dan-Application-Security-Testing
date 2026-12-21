package scope

import (
	"errors"
	"slices"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/ssrf"
	"github.com/sentriq/sentriq/apps/api/internal/target"
)

func intPtr(v int) *int {
	return &v
}

func TestValidateAndNormalizeUpdateWebTarget(t *testing.T) {
	t.Parallel()

	policy, err := ssrf.NewIPPolicy(ssrf.DefaultLabSubnetCIDR, ssrf.DefaultWorkerInternalSubnetCIDR)
	if err != nil {
		t.Fatalf("NewIPPolicy: %v", err)
	}

	webURL := "https://staging.example.test:8443/app"
	tgt := target.Target{
		ID:           "11111111-1111-4111-8111-111111111111",
		ProjectID:    "22222222-2222-4222-8222-222222222222",
		TargetType:   target.TypeWebURL,
		WebURL:       &webURL,
		IsPrivateLab: false,
	}
	cur := Scope{
		RepoMaxSizeMB:       100,
		RepoMaxExtractedMB:  250,
		RepoMaxFileCount:    15000,
		RepoMaxSingleFileKB: 2048,
		RepoExcludeGlobs:    []string{"node_modules/**"},
	}

	// Valid web update with duplicates normalized/deduped and empty include_paths allowed.
	norm, err := ValidateAndNormalizeUpdate(tgt, cur, UpdateInput{
		AllowedHosts:      []string{"STAGING.EXAMPLE.TEST:8443", "staging.example.test:8443"},
		IncludePaths:      []string{},
		ExcludePaths:      []string{"/logout", "/logout"},
		AllowedMethods:    []string{"GET", "POST", "GET"},
		AllowActiveScan:   true,
		MaxRequestsPerSec: 100,
		MaxCrawlDepth:     10,
		PrivacyLevel:      PrivacyConfidential,
	}, policy)
	if err != nil {
		t.Fatalf("expected valid web scope update, got %v", err)
	}
	if !slices.Equal(norm.AllowedHosts, []string{"staging.example.test:8443"}) {
		t.Fatalf("expected deduplicated canonical host:port, got %v", norm.AllowedHosts)
	}
	if !slices.Equal(norm.ExcludePaths, []string{"/logout"}) {
		t.Fatalf("expected deduplicated exclude_paths, got %v", norm.ExcludePaths)
	}
	if !slices.Equal(norm.AllowedMethods, []string{"GET", "POST"}) {
		t.Fatalf("expected deduplicated allowed_methods, got %v", norm.AllowedMethods)
	}

	// Negative 400 validation errors.
	bad400 := []UpdateInput{
		{AllowedHosts: []string{}, AllowedMethods: []string{"GET"}, MaxRequestsPerSec: 10, MaxCrawlDepth: 3, PrivacyLevel: PrivacyStandard},
		{AllowedHosts: []string{"staging.example.test:8443"}, AllowedMethods: []string{}, MaxRequestsPerSec: 10, MaxCrawlDepth: 3, PrivacyLevel: PrivacyStandard},
		{AllowedHosts: []string{"staging.example.test:8443"}, AllowedMethods: []string{"TRACE"}, MaxRequestsPerSec: 10, MaxCrawlDepth: 3, PrivacyLevel: PrivacyStandard},
		{AllowedHosts: []string{"staging.example.test:8443"}, AllowedMethods: []string{"GET"}, MaxRequestsPerSec: 0, MaxCrawlDepth: 3, PrivacyLevel: PrivacyStandard},
		{AllowedHosts: []string{"staging.example.test:8443"}, AllowedMethods: []string{"GET"}, MaxRequestsPerSec: 101, MaxCrawlDepth: 3, PrivacyLevel: PrivacyStandard},
		{AllowedHosts: []string{"staging.example.test:8443"}, AllowedMethods: []string{"GET"}, MaxRequestsPerSec: 10, MaxCrawlDepth: 0, PrivacyLevel: PrivacyStandard},
		{AllowedHosts: []string{"staging.example.test:8443"}, AllowedMethods: []string{"GET"}, MaxRequestsPerSec: 10, MaxCrawlDepth: 11, PrivacyLevel: PrivacyStandard},
		{AllowedHosts: []string{"staging.example.test:8443"}, AllowedMethods: []string{"GET"}, MaxRequestsPerSec: 10, MaxCrawlDepth: 3, PrivacyLevel: "top_secret"},
		{AllowedHosts: []string{"staging.example.test:8443"}, IncludePaths: []string{"no-leading-slash"}, AllowedMethods: []string{"GET"}, MaxRequestsPerSec: 10, MaxCrawlDepth: 3, PrivacyLevel: PrivacyStandard},
	}
	for _, tc := range bad400 {
		if _, err := ValidateAndNormalizeUpdate(tgt, cur, tc, policy); !errors.Is(err, ErrValidation) {
			t.Fatalf("expected ErrValidation for %+v, got %v", tc, err)
		}
	}

	// Negative 422 policy rejections.
	bad422 := []UpdateInput{
		{AllowedHosts: []string{"*.example.test"}, AllowedMethods: []string{"GET"}, MaxRequestsPerSec: 10, MaxCrawlDepth: 3, PrivacyLevel: PrivacyStandard},
		{AllowedHosts: []string{"evil.example.test"}, AllowedMethods: []string{"GET"}, MaxRequestsPerSec: 10, MaxCrawlDepth: 3, PrivacyLevel: PrivacyStandard},
		{AllowedHosts: []string{"127.0.0.1"}, AllowedMethods: []string{"GET"}, MaxRequestsPerSec: 10, MaxCrawlDepth: 3, PrivacyLevel: PrivacyStandard},
		{AllowedHosts: []string{"169.254.169.254"}, AllowedMethods: []string{"GET"}, MaxRequestsPerSec: 10, MaxCrawlDepth: 3, PrivacyLevel: PrivacyStandard},
		{AllowedHosts: []string{"staging.example.test:9999"}, AllowedMethods: []string{"GET"}, MaxRequestsPerSec: 10, MaxCrawlDepth: 3, PrivacyLevel: PrivacyStandard},
		{AllowedHosts: []string{"staging.example.test:8443"}, IncludePaths: []string{"/api/../secret"}, AllowedMethods: []string{"GET"}, MaxRequestsPerSec: 10, MaxCrawlDepth: 3, PrivacyLevel: PrivacyStandard},
		{AllowedHosts: []string{"staging.example.test:8443"}, ExcludePaths: []string{"/%2e%2e/etc"}, AllowedMethods: []string{"GET"}, MaxRequestsPerSec: 10, MaxCrawlDepth: 3, PrivacyLevel: PrivacyStandard},
		{AllowedHosts: []string{"staging.example.test:8443"}, AllowedMethods: []string{"GET"}, MaxRequestsPerSec: 10, MaxCrawlDepth: 3, PrivacyLevel: PrivacyStandard, RepoMaxSizeMB: intPtr(50)},
	}
	for _, tc := range bad422 {
		if _, err := ValidateAndNormalizeUpdate(tgt, cur, tc, policy); !errors.Is(err, ErrPolicyRejected) {
			t.Fatalf("expected ErrPolicyRejected for %+v, got %v", tc, err)
		}
	}
}

func TestValidateAndNormalizeUpdateGitHubTarget(t *testing.T) {
	t.Parallel()

	policy, err := ssrf.NewIPPolicy(ssrf.DefaultLabSubnetCIDR, ssrf.DefaultWorkerInternalSubnetCIDR)
	if err != nil {
		t.Fatalf("NewIPPolicy: %v", err)
	}

	repoURL := "https://github.com/sentriq/demo"
	tgt := target.Target{
		ID:         "11111111-1111-4111-8111-111111111111",
		ProjectID:  "22222222-2222-4222-8222-222222222222",
		TargetType: target.TypeGitHubRepo,
		RepoURL:    &repoURL,
	}
	cur := Scope{
		RepoMaxSizeMB:       100,
		RepoMaxExtractedMB:  250,
		RepoMaxFileCount:    15000,
		RepoMaxSingleFileKB: 2048,
		RepoExcludeGlobs:    []string{"node_modules/**", ".git/**"},
	}

	// Lower & upper numeric boundaries accepted.
	norm, err := ValidateAndNormalizeUpdate(tgt, cur, UpdateInput{
		AllowedHosts:        []string{"github.com", "api.github.com", "codeload.github.com"},
		IncludePaths:        []string{"/*"},
		ExcludePaths:        []string{},
		AllowedMethods:      []string{"GET", "HEAD"},
		AllowActiveScan:     false,
		MaxRequestsPerSec:   1,
		MaxCrawlDepth:       1,
		RepoMaxSizeMB:       intPtr(MinRepoSizeMB),
		RepoMaxExtractedMB:  intPtr(MaxRepoExtractedMB),
		RepoMaxFileCount:    intPtr(MinRepoFileCount),
		RepoMaxSingleFileKB: intPtr(MaxRepoSingleFileKB),
		RepoExcludeGlobs:    &[]string{"dist/**", "dist/**", ".git/**"},
		PrivacyLevel:        PrivacyStandard,
	}, policy)
	if err != nil {
		t.Fatalf("expected valid github scope update, got %v", err)
	}
	if !slices.Equal(norm.RepoExcludeGlobs, []string{"dist/**", ".git/**"}) {
		t.Fatalf("expected deduplicated globs, got %v", norm.RepoExcludeGlobs)
	}

	// Out-of-bounds repo numbers rejected 400.
	if _, err := ValidateAndNormalizeUpdate(tgt, cur, UpdateInput{
		AllowedHosts:      []string{"github.com"},
		AllowedMethods:    []string{"GET"},
		MaxRequestsPerSec: 10,
		MaxCrawlDepth:     3,
		RepoMaxSizeMB:     intPtr(101),
		PrivacyLevel:      PrivacyStandard,
	}, policy); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for repo_max_size_mb=101, got %v", err)
	}

	// Active scan or POST method or rogue host on GitHub rejected 422.
	for _, tc := range []UpdateInput{
		{AllowedHosts: []string{"github.com"}, AllowedMethods: []string{"GET"}, AllowActiveScan: true, MaxRequestsPerSec: 10, MaxCrawlDepth: 3, PrivacyLevel: PrivacyStandard},
		{AllowedHosts: []string{"github.com"}, AllowedMethods: []string{"GET", "POST"}, MaxRequestsPerSec: 10, MaxCrawlDepth: 3, PrivacyLevel: PrivacyStandard},
		{AllowedHosts: []string{"gitlab.com"}, AllowedMethods: []string{"GET"}, MaxRequestsPerSec: 10, MaxCrawlDepth: 3, PrivacyLevel: PrivacyStandard},
	} {
		if _, err := ValidateAndNormalizeUpdate(tgt, cur, tc, policy); !errors.Is(err, ErrPolicyRejected) {
			t.Fatalf("expected ErrPolicyRejected for github %+v, got %v", tc, err)
		}
	}
}

func TestNewServiceNilGuards(t *testing.T) {
	t.Parallel()

	if _, err := NewRepository(nil); !errors.Is(err, ErrNilDB) {
		t.Fatalf("NewRepository(nil) = %v, want ErrNilDB", err)
	}
	if _, err := NewService(nil, &Repository{}, nil, nil, ssrf.IPPolicy{}); !errors.Is(err, ErrNilDB) {
		t.Fatalf("NewService(nil DB) = %v, want ErrNilDB", err)
	}
}

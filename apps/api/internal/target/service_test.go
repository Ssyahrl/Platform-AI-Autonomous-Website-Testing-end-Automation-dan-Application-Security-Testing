package target

import (
	"errors"
	"strings"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/ssrf"
)

func strPtr(s string) *string {
	return &s
}

func TestNormalizeCreateInput(t *testing.T) {
	t.Parallel()

	web, err := NormalizeCreateInput(CreateInput{
		TargetType:          TypeWebURL,
		Name:                "  Staging Shop ",
		WebURL:              strPtr(" https://staging.example.com/app "),
		AuthorizationStatus: AuthStatusDeclaredAuthorized,
		AuthorizationNote:   "Ticket #123",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if web.Name != "Staging Shop" || web.WebURL == nil || *web.WebURL != "https://staging.example.com/app" {
		t.Fatalf("unexpected normalized web input: %+v", web)
	}

	repo, err := NormalizeCreateInput(CreateInput{
		TargetType:          TypeGitHubRepo,
		Name:                "Backend Repo",
		RepoURL:             strPtr("https://github.com/sentriq/demo"),
		DefaultBranch:       strPtr(" main "),
		AuthorizationStatus: AuthStatusPendingVerification,
	})
	if err != nil {
		t.Fatalf("unexpected repo error: %v", err)
	}
	if repo.DefaultBranch == nil || *repo.DefaultBranch != "main" {
		t.Fatalf("expected trimmed default_branch, got %v", repo.DefaultBranch)
	}

	invalid := []CreateInput{
		{TargetType: "ftp", Name: "Bad", WebURL: strPtr("https://example.com"), AuthorizationStatus: AuthStatusDeclaredAuthorized},
		{TargetType: TypeWebURL, Name: "A", WebURL: strPtr("https://example.com"), AuthorizationStatus: AuthStatusDeclaredAuthorized},
		{TargetType: TypeWebURL, Name: "No URL", AuthorizationStatus: AuthStatusDeclaredAuthorized},
		{TargetType: TypeWebURL, Name: "Mixed", WebURL: strPtr("https://example.com"), RepoURL: strPtr("https://github.com/a/b"), AuthorizationStatus: AuthStatusDeclaredAuthorized},
		{TargetType: TypeWebURL, Name: "Branch on Web", WebURL: strPtr("https://example.com"), DefaultBranch: strPtr("main"), AuthorizationStatus: AuthStatusDeclaredAuthorized},
		{TargetType: TypeGitHubRepo, Name: "No Repo", AuthorizationStatus: AuthStatusDeclaredAuthorized},
		{TargetType: TypeGitHubRepo, Name: "Bad Branch", RepoURL: strPtr("https://github.com/a/b"), DefaultBranch: strPtr("../evil"), AuthorizationStatus: AuthStatusDeclaredAuthorized},
		{TargetType: TypeWebURL, Name: "Bad Auth Status", WebURL: strPtr("https://example.com"), AuthorizationStatus: "approved"},
		{TargetType: TypeWebURL, Name: "Endpoints Without Flag", WebURL: strPtr("https://example.com"), AuthorizationStatus: AuthStatusDeclaredAuthorized, IsPrivateLab: false, PrivateLabEndpoints: []ssrf.LabEndpoint{{Host: "example.com", IP: "172.29.0.10", Port: 80}}},
	}
	for _, tc := range invalid {
		if _, err := NormalizeCreateInput(tc); !errors.Is(err, ErrValidation) {
			t.Fatalf("expected ErrValidation for %+v, got %v", tc, err)
		}
	}
}

func TestValidateAndEncodeAuthConfigAndRedaction(t *testing.T) {
	t.Parallel()

	secretToken := "super-secret-bearer-token"
	cfg := AuthConfigInput{
		Type:  AuthConfigBearer,
		Token: secretToken,
	}
	if strings.Contains(cfg.String(), secretToken) || strings.Contains(cfg.GoString(), secretToken) {
		t.Fatal("AuthConfigInput formatting leaked token")
	}

	encoded, err := ValidateAndEncodeAuthConfig(TypeWebURL, &cfg)
	if err != nil {
		t.Fatalf("unexpected encode error: %v", err)
	}
	if !strings.Contains(string(encoded), secretToken) {
		t.Fatal("expected JSON payload to contain token before Vault encryption")
	}

	// Incompatible auth config types rejected.
	if _, err := ValidateAndEncodeAuthConfig(TypeWebURL, &AuthConfigInput{Type: AuthConfigGitHubPATRO, Token: "pat"}); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for github_pat_ro on web_url, got %v", err)
	}
	if _, err := ValidateAndEncodeAuthConfig(TypeGitHubRepo, &AuthConfigInput{Type: AuthConfigFormLogin, Token: "pw", Username: strPtr("u")}); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for form_login on github_repo, got %v", err)
	}
	if _, err := ValidateAndEncodeAuthConfig(TypeWebURL, &AuthConfigInput{Type: AuthConfigBasic, Token: "pw"}); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for basic auth without username, got %v", err)
	}
	if _, err := ValidateAndEncodeAuthConfig(TypeWebURL, &AuthConfigInput{Type: AuthConfigBearer, Token: ""}); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for empty token, got %v", err)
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

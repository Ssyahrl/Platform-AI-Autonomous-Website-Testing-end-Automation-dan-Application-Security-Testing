package githubconn

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/ssrf"
	sharedssrf "github.com/sentriq/sentriq/packages/ssrf"
)

// ClientConfig configures the read-only, SSRF-guarded GitHub REST API client.
type ClientConfig struct {
	APIBaseURL      string
	AllowedHosts    []string
	ProxyURL        string
	Timeout         time.Duration
	MaxRetries      int
	RetryBaseDelay  time.Duration
	AllowHTTPForLab bool
	AllowPrivateLab bool
	LabEndpoints    []sharedssrf.LabEndpoint
	Resolver        ssrf.Resolver
	HTTPClient      *http.Client // Optional override strictly for unit tests/mock servers.
	Now             func() time.Time
	Sleep           func(ctx context.Context, d time.Duration) error
}

// Client performs strictly read-only operations against the GitHub REST API.
type Client struct {
	cfg        ClientConfig
	apiBaseURL *url.URL
	httpClient *http.Client
}

// NewClient constructs a hardened read-only GitHub REST API client reusing
// execution.NewGitHubHTTPClient and packages/ssrf protections.
func NewClient(cfg ClientConfig) (*Client, error) {
	baseRaw := strings.TrimSpace(cfg.APIBaseURL)
	if baseRaw == "" {
		baseRaw = DefaultAPIBaseURL
	}
	baseRaw = strings.TrimRight(baseRaw, "/")
	u, err := url.Parse(baseRaw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil {
		return nil, &APIError{
			Code:        ErrCodeSSRFBlocked,
			Message:     "Invalid GitHub API base URL",
			UnwrappedTo: ErrValidation,
		}
	}
	sc := strings.ToLower(u.Scheme)
	if sc != "https" && (!cfg.AllowHTTPForLab || sc != "http") {
		return nil, &APIError{
			Code:        ErrCodeSSRFBlocked,
			Message:     "GitHub API base URL must use HTTPS",
			UnwrappedTo: ErrValidation,
		}
	}
	if len(cfg.AllowedHosts) == 0 {
		if cfg.AllowHTTPForLab || cfg.AllowPrivateLab {
			cfg.AllowedHosts = []string{u.Host, u.Hostname(), "api.github.com", "github.com", "codeload.github.com"}
		} else {
			cfg.AllowedHosts = []string{"api.github.com", "github.com", "codeload.github.com"}
		}
	}
	hostOK := false
	for _, ah := range cfg.AllowedHosts {
		al := strings.ToLower(strings.TrimSpace(ah))
		if al == strings.ToLower(u.Host) || al == strings.ToLower(u.Hostname()) {
			hostOK = true
			break
		}
	}
	if !hostOK {
		return nil, &APIError{
			Code:        ErrCodeSSRFBlocked,
			Message:     fmt.Sprintf("GitHub API host %q is outside allowlist", u.Host),
			UnwrappedTo: ErrValidation,
		}
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultRequestTimeout
	}
	if cfg.MaxRetries < 0 {
		cfg.MaxRetries = 0
	}
	if cfg.MaxRetries > 4 {
		cfg.MaxRetries = 4
	}
	if cfg.RetryBaseDelay <= 0 {
		cfg.RetryBaseDelay = 200 * time.Millisecond
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	if cfg.Sleep == nil {
		cfg.Sleep = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}

	hc := cfg.HTTPClient
	if hc == nil {
		ipPol, pErr := ssrf.NewIPPolicy(sharedssrf.DefaultLabSubnetCIDR, sharedssrf.DefaultWorkerInternalSubnetCIDR)
		if pErr != nil {
			return nil, pErr
		}
		if _, vErr := sharedssrf.ValidateWebsiteURL(baseRaw, ipPol, cfg.AllowPrivateLab, cfg.LabEndpoints); vErr != nil {
			return nil, &APIError{
				Code:        ErrCodeSSRFBlocked,
				Message:     "GitHub API base URL blocked by SSRF policy",
				UnwrappedTo: ErrValidation,
			}
		}
		built, bErr := execution.NewGitHubHTTPClient(execution.GitHubAcquireConfig{
			AllowedHosts:    cfg.AllowedHosts,
			ProxyURL:        cfg.ProxyURL,
			AllowHTTPForLab: cfg.AllowHTTPForLab,
			AllowPrivateLab: cfg.AllowPrivateLab,
			LabEndpoints:    cfg.LabEndpoints,
			Timeout:         cfg.Timeout,
			Resolver:        cfg.Resolver,
		}, ipPol, cfg.AllowedHosts)
		if bErr != nil {
			return nil, bErr
		}
		hc = built
	}

	return &Client{
		cfg:        cfg,
		apiBaseURL: u,
		httpClient: hc,
	}, nil
}

// ResolveReadOnlyAccessToken returns a bearer token for GitHub API calls.
// For fine_grained_pat, returns the stored PAT.
// For github_app_installation, signs a short-lived RS256 App JWT and exchanges it
// strictly for a read-only installation token (contents:read, metadata:read).
func (c *Client) ResolveReadOnlyAccessToken(ctx context.Context, cred ConnectionCredential) (string, RateLimitInfo, error) {
	switch cred.AuthType {
	case AuthTypeFineGrainedPAT:
		tok := strings.TrimSpace(cred.Token)
		if tok == "" {
			return "", RateLimitInfo{}, &APIError{Code: ErrCodeInvalidCredential, Message: "GitHub token is empty"}
		}
		return tok, RateLimitInfo{}, nil
	case AuthTypeGitHubAppInstallation:
		jwtTok, err := signGitHubAppJWT(cred.AppID, cred.PrivateKeyPEM, c.cfg.Now())
		if err != nil {
			return "", RateLimitInfo{}, &APIError{
				Code:        ErrCodeInvalidCredential,
				Message:     "Invalid GitHub App private key PEM",
				UnwrappedTo: ErrValidation,
			}
		}
		body := []byte(`{"permissions":{"contents":"read","metadata":"read"}}`)
		path := fmt.Sprintf("/app/installations/%d/access_tokens", cred.InstallationID)
		respBytes, headers, rl, err := c.doAuthorizedRequest(ctx, http.MethodPost, path, body, jwtTok, true)
		_ = headers
		if err != nil {
			return "", rl, err
		}
		var out struct {
			Token       string            `json:"token"` // #nosec G117 -- transient installation token never logged
			Permissions map[string]string `json:"permissions"`
		}
		if jErr := json.Unmarshal(respBytes, &out); jErr != nil || strings.TrimSpace(out.Token) == "" {
			return "", rl, &APIError{Code: ErrCodeUpstreamError, Message: "GitHub App installation token exchange returned malformed payload"}
		}
		// Ensure returned installation token does not carry write or admin permissions unexpectedly.
		if p, ok := out.Permissions["contents"]; ok && (strings.EqualFold(p, "write") || strings.EqualFold(p, "admin")) {
			return "", rl, &APIError{
				Code:        ErrCodeReadOnlyViolation,
				Message:     "GitHub App installation returned write permission; rejected fail-closed",
				UnwrappedTo: ErrReadOnlyViolation,
			}
		}
		return strings.TrimSpace(out.Token), rl, nil
	default:
		return "", RateLimitInfo{}, &APIError{Code: ErrCodeInvalidCredential, Message: "Unsupported GitHub auth_type"}
	}
}

// VerifyCredential validates the credential read-only against GitHub API and inspects scopes.
func (c *Client) VerifyCredential(ctx context.Context, cred ConnectionCredential) (IdentityInfo, error) {
	accessTok, rl, err := c.ResolveReadOnlyAccessToken(ctx, cred)
	if err != nil {
		return IdentityInfo{RateLimit: rl}, err
	}
	if cred.AuthType == AuthTypeGitHubAppInstallation {
		// Installation tokens cannot call GET /user; verify read access via /installation/repositories.
		body, _, instRL, err := c.doAuthorizedRequest(ctx, http.MethodGet, "/installation/repositories?per_page=1", nil, accessTok, false)
		if err != nil {
			return IdentityInfo{RateLimit: instRL}, err
		}
		var res struct {
			Repositories []struct {
				Owner struct {
					Login string `json:"login"`
					ID    int64  `json:"id"`
					Type  string `json:"type"`
				} `json:"owner"`
			} `json:"repositories"`
		}
		_ = json.Unmarshal(body, &res)
		login := fmt.Sprintf("app-%d-inst-%d", cred.AppID, cred.InstallationID)
		acctType := "Installation"
		var acctID *int64
		if len(res.Repositories) > 0 && res.Repositories[0].Owner.Login != "" {
			login = res.Repositories[0].Owner.Login
			idCopy := res.Repositories[0].Owner.ID
			acctID = &idCopy
			if res.Repositories[0].Owner.Type != "" {
				acctType = res.Repositories[0].Owner.Type
			}
		}
		return IdentityInfo{
			Login:         login,
			AccountID:     acctID,
			AccountType:   acctType,
			GrantedScopes: []string{"contents:read", "metadata:read"},
			RateLimit:     instRL,
		}, nil
	}

	body, headers, userRL, err := c.doAuthorizedRequest(ctx, http.MethodGet, "/user", nil, accessTok, false)
	if err != nil {
		return IdentityInfo{RateLimit: userRL}, err
	}
	var user struct {
		Login string `json:"login"`
		ID    int64  `json:"id"`
		Type  string `json:"type"`
	}
	if jErr := json.Unmarshal(body, &user); jErr != nil || strings.TrimSpace(user.Login) == "" {
		return IdentityInfo{RateLimit: userRL}, &APIError{Code: ErrCodeUpstreamError, Message: "GitHub /user returned malformed response"}
	}
	scopes, warning := inspectOAuthScopes(headers.Get("X-OAuth-Scopes"))
	idCopy := user.ID
	return IdentityInfo{
		Login:             user.Login,
		AccountID:         &idCopy,
		AccountType:       user.Type,
		GrantedScopes:     scopes,
		PermissionWarning: warning,
		RateLimit:         userRL,
	}, nil
}

// ListRepositories lists repositories accessible by the authorized GitHub connection (read-only).
func (c *Client) ListRepositories(
	ctx context.Context,
	cred ConnectionCredential,
	page, perPage int,
	visibility, search string,
) (RepositoryListResult, error) {
	if page < 1 {
		page = 1
	}
	if perPage < 1 {
		perPage = 30
	}
	if perPage > 100 {
		perPage = 100
	}
	vis := strings.ToLower(strings.TrimSpace(visibility))
	if vis != "public" && vis != "private" {
		vis = "all"
	}

	accessTok, rl, err := c.ResolveReadOnlyAccessToken(ctx, cred)
	if err != nil {
		return RepositoryListResult{RateLimit: rl}, err
	}

	var rawItems []ghRepoPayload
	var nextRL RateLimitInfo
	var hasMore bool

	if cred.AuthType == AuthTypeGitHubAppInstallation {
		q := fmt.Sprintf("/installation/repositories?page=%d&per_page=%d", page, perPage)
		body, headers, rRL, rErr := c.doAuthorizedRequest(ctx, http.MethodGet, q, nil, accessTok, false)
		if rErr != nil {
			return RepositoryListResult{RateLimit: rRL}, rErr
		}
		var wrap struct {
			TotalCount   int             `json:"total_count"`
			Repositories []ghRepoPayload `json:"repositories"`
		}
		if jErr := json.Unmarshal(body, &wrap); jErr != nil {
			return RepositoryListResult{RateLimit: rRL}, &APIError{Code: ErrCodeUpstreamError, Message: "Malformed installation repositories response"}
		}
		rawItems = wrap.Repositories
		nextRL = rRL
		hasMore = strings.Contains(headers.Get("Link"), `rel="next"`) || page*perPage < wrap.TotalCount
	} else {
		q := fmt.Sprintf("/user/repos?page=%d&per_page=%d&sort=updated&direction=desc&visibility=%s", page, perPage, url.QueryEscape(vis))
		body, headers, rRL, rErr := c.doAuthorizedRequest(ctx, http.MethodGet, q, nil, accessTok, false)
		if rErr != nil {
			return RepositoryListResult{RateLimit: rRL}, rErr
		}
		if jErr := json.Unmarshal(body, &rawItems); jErr != nil {
			return RepositoryListResult{RateLimit: rRL}, &APIError{Code: ErrCodeUpstreamError, Message: "Malformed repositories response"}
		}
		nextRL = rRL
		hasMore = strings.Contains(headers.Get("Link"), `rel="next"`) || len(rawItems) == perPage
	}

	needle := strings.ToLower(strings.TrimSpace(search))
	items := make([]RepositorySummary, 0, len(rawItems))
	for _, r := range rawItems {
		if vis == "public" && r.Private {
			continue
		}
		if vis == "private" && !r.Private {
			continue
		}
		sum := r.toSummary()
		if needle != "" &&
			!strings.Contains(strings.ToLower(sum.FullName), needle) &&
			!strings.Contains(strings.ToLower(sum.Description), needle) &&
			!strings.Contains(strings.ToLower(sum.Language), needle) {
			continue
		}
		items = append(items, sum)
	}

	return RepositoryListResult{
		Items:     items,
		Page:      page,
		PerPage:   perPage,
		HasMore:   hasMore,
		RateLimit: nextRL,
	}, nil
}

// GetRepository retrieves read-only metadata for a single authorized repository.
func (c *Client) GetRepository(ctx context.Context, cred ConnectionCredential, owner, repo string) (RepositorySummary, RateLimitInfo, error) {
	o, r, err := ValidateRepoOwnerAndName(owner, repo)
	if err != nil {
		return RepositorySummary{}, RateLimitInfo{}, err
	}
	accessTok, rl, err := c.ResolveReadOnlyAccessToken(ctx, cred)
	if err != nil {
		return RepositorySummary{}, rl, err
	}
	path := fmt.Sprintf("/repos/%s/%s", url.PathEscape(o), url.PathEscape(r))
	body, _, repoRL, err := c.doAuthorizedRequest(ctx, http.MethodGet, path, nil, accessTok, false)
	if err != nil {
		return RepositorySummary{}, repoRL, err
	}
	var payload ghRepoPayload
	if jErr := json.Unmarshal(body, &payload); jErr != nil || payload.FullName == "" {
		return RepositorySummary{}, repoRL, &APIError{Code: ErrCodeUpstreamError, Message: "Malformed repository metadata response"}
	}
	return payload.toSummary(), repoRL, nil
}

// GetRepositoryTree reads a bounded read-only file tree from GitHub.
func (c *Client) GetRepositoryTree(ctx context.Context, cred ConnectionCredential, owner, repo, ref string, recursive bool, maxEntries int) (TreeResult, error) {
	o, r, err := ValidateRepoOwnerAndName(owner, repo)
	if err != nil {
		return TreeResult{}, err
	}
	validRef, err := ValidateRef(ref)
	if err != nil {
		return TreeResult{}, err
	}
	if validRef == "" {
		validRef = "HEAD"
	}
	if maxEntries <= 0 {
		maxEntries = DefaultMaxTreeEntries
	}
	if maxEntries > 1000 {
		maxEntries = 1000
	}
	accessTok, rl, err := c.ResolveReadOnlyAccessToken(ctx, cred)
	if err != nil {
		return TreeResult{RateLimit: rl}, err
	}
	path := fmt.Sprintf("/repos/%s/%s/git/trees/%s", url.PathEscape(o), url.PathEscape(r), url.PathEscape(validRef))
	if recursive {
		path += "?recursive=1"
	}
	body, _, treeRL, err := c.doAuthorizedRequest(ctx, http.MethodGet, path, nil, accessTok, false)
	if err != nil {
		return TreeResult{RateLimit: treeRL}, err
	}
	var raw struct {
		Truncated bool `json:"truncated"`
		Tree      []struct {
			Path string `json:"path"`
			Mode string `json:"mode"`
			Type string `json:"type"`
			SHA  string `json:"sha"`
			Size int64  `json:"size"`
		} `json:"tree"`
	}
	if jErr := json.Unmarshal(body, &raw); jErr != nil {
		return TreeResult{RateLimit: treeRL}, &APIError{Code: ErrCodeUpstreamError, Message: "Malformed repository tree response"}
	}
	truncated := raw.Truncated
	entries := make([]TreeEntry, 0, min(len(raw.Tree), maxEntries))
	for _, e := range raw.Tree {
		if len(entries) >= maxEntries {
			truncated = true
			break
		}
		entries = append(entries, TreeEntry{
			Path: e.Path,
			Mode: e.Mode,
			Type: e.Type,
			SHA:  e.SHA,
			Size: e.Size,
		})
	}
	return TreeResult{
		Owner:     o,
		Repo:      r,
		Ref:       validRef,
		Truncated: truncated,
		Entries:   entries,
		RateLimit: treeRL,
	}, nil
}

// GetFileContent retrieves a bounded, UTF-8 text-only, secret-redacted file preview (read-only).
func (c *Client) GetFileContent(ctx context.Context, cred ConnectionCredential, owner, repo, filePath, ref string) (ContentResult, error) {
	o, r, err := ValidateRepoOwnerAndName(owner, repo)
	if err != nil {
		return ContentResult{}, err
	}
	cleanPath, err := ValidateRepoRelativePath(filePath)
	if err != nil {
		return ContentResult{}, err
	}
	validRef, err := ValidateRef(ref)
	if err != nil {
		return ContentResult{}, err
	}
	accessTok, rl, err := c.ResolveReadOnlyAccessToken(ctx, cred)
	if err != nil {
		return ContentResult{RateLimit: rl}, err
	}
	escapedSegments := strings.Split(cleanPath, "/")
	for i := range escapedSegments {
		escapedSegments[i] = url.PathEscape(escapedSegments[i])
	}
	apiPath := fmt.Sprintf("/repos/%s/%s/contents/%s", url.PathEscape(o), url.PathEscape(r), strings.Join(escapedSegments, "/"))
	if validRef != "" {
		apiPath += "?ref=" + url.QueryEscape(validRef)
	}
	body, _, contentRL, err := c.doAuthorizedRequest(ctx, http.MethodGet, apiPath, nil, accessTok, false)
	if err != nil {
		return ContentResult{RateLimit: contentRL}, err
	}
	var raw struct {
		Type     string `json:"type"`
		Path     string `json:"path"`
		SHA      string `json:"sha"`
		Size     int64  `json:"size"`
		Encoding string `json:"encoding"`
		Content  string `json:"content"`
	}
	if jErr := json.Unmarshal(body, &raw); jErr != nil {
		return ContentResult{RateLimit: contentRL}, &APIError{Code: ErrCodeUpstreamError, Message: "Malformed repository content response"}
	}
	if raw.Type != "" && raw.Type != "file" {
		return ContentResult{RateLimit: contentRL}, &APIError{Code: ErrCodeInvalidPath, Message: "Requested path is not a regular file", UnwrappedTo: ErrValidation}
	}
	if raw.Size > DefaultMaxContentBytes {
		return ContentResult{RateLimit: contentRL}, &APIError{Code: ErrCodeContentTooLarge, Message: fmt.Sprintf("File exceeds read-only preview cap (%d bytes)", DefaultMaxContentBytes)}
	}
	if !strings.EqualFold(raw.Encoding, "base64") {
		return ContentResult{RateLimit: contentRL}, &APIError{Code: ErrCodeBinaryContent, Message: "Unsupported or non-base64 content encoding"}
	}
	cleanB64 := strings.ReplaceAll(strings.ReplaceAll(raw.Content, "\n", ""), "\r", "")
	decoded, dErr := base64.StdEncoding.DecodeString(cleanB64)
	if dErr != nil {
		return ContentResult{RateLimit: contentRL}, &APIError{Code: ErrCodeUpstreamError, Message: "Failed to decode base64 file content"}
	}
	if len(decoded) > DefaultMaxContentBytes {
		return ContentResult{RateLimit: contentRL}, &APIError{Code: ErrCodeContentTooLarge, Message: "Decoded file content exceeds preview cap"}
	}
	if bytes.IndexByte(decoded, 0) >= 0 || !utf8.Valid(decoded) {
		return ContentResult{RateLimit: contentRL}, &APIError{Code: ErrCodeBinaryContent, Message: "Binary or non-UTF-8 files are not returned in text preview"}
	}
	original := string(decoded)
	scrubbed := evidence.RedactText(original)
	return ContentResult{
		Owner:     o,
		Repo:      r,
		Path:      cleanPath,
		Ref:       validRef,
		SHA:       raw.SHA,
		Size:      raw.Size,
		Content:   scrubbed,
		Redacted:  scrubbed != original,
		RateLimit: contentRL,
	}, nil
}

// ExecuteRawMethodForTest enforces the strict read-only guard on arbitrary HTTP methods (exported for security tests).
func (c *Client) ExecuteRawMethodForTest(ctx context.Context, method, path, token string) error {
	_, _, _, err := c.doAuthorizedRequest(ctx, method, path, nil, token, false)
	return err
}

func (c *Client) doAuthorizedRequest(
	ctx context.Context,
	method string,
	apiPath string,
	body []byte,
	bearerToken string,
	allowAppTokenExchange bool,
) ([]byte, http.Header, RateLimitInfo, error) {
	upperMethod := strings.ToUpper(strings.TrimSpace(method))
	isAllowedRead := upperMethod == http.MethodGet || upperMethod == http.MethodHead
	isAllowedTokenExchange := allowAppTokenExchange &&
		upperMethod == http.MethodPost &&
		strings.HasPrefix(apiPath, "/app/installations/") &&
		strings.HasSuffix(apiPath, "/access_tokens")
	if !isAllowedRead && !isAllowedTokenExchange {
		return nil, nil, RateLimitInfo{}, &APIError{
			Code:        ErrCodeReadOnlyViolation,
			Message:     fmt.Sprintf("HTTP method %s is forbidden by SENTRIQ read-only GitHub policy", upperMethod),
			UnwrappedTo: ErrReadOnlyViolation,
		}
	}
	if !strings.HasPrefix(apiPath, "/") {
		return nil, nil, RateLimitInfo{}, &APIError{Code: ErrCodeInvalidPath, Message: "API path must start with '/'", UnwrappedTo: ErrValidation}
	}

	fullURL := c.apiBaseURL.String() + apiPath
	maxAttempts := 1
	if isAllowedRead {
		maxAttempts = 1 + c.cfg.MaxRetries
	}

	var lastErr error
	var lastRL RateLimitInfo
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			backoff := c.cfg.RetryBaseDelay * time.Duration(1<<(attempt-1))
			if backoff > 2*time.Second {
				backoff = 2 * time.Second
			}
			if sErr := c.cfg.Sleep(ctx, backoff); sErr != nil {
				return nil, nil, lastRL, &APIError{Code: ErrCodeTimeout, Message: "GitHub API request cancelled/timed out during retry", UnwrappedTo: sErr}
			}
		}

		reqCtx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
		var bodyReader io.Reader
		if len(body) > 0 {
			bodyReader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(reqCtx, upperMethod, fullURL, bodyReader)
		if err != nil {
			cancel()
			return nil, nil, lastRL, err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		req.Header.Set("User-Agent", "SENTRIQ-SourceAudit/1.0")
		if len(body) > 0 {
			req.Header.Set("Content-Type", "application/json")
		}
		if tok := strings.TrimSpace(bearerToken); tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}

		resp, doErr := c.httpClient.Do(req)
		if doErr != nil {
			cancel()
			apiErr := classifyTransportError(doErr, bearerToken)
			lastErr = apiErr
			if isAllowedRead && attempt+1 < maxAttempts && apiErr.Code == ErrCodeUpstreamError {
				continue
			}
			return nil, nil, lastRL, apiErr
		}

		rl := parseRateLimitHeaders(resp.Header)
		lastRL = rl
		const maxAPIRespBytes = 4 * 1024 * 1024
		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxAPIRespBytes+1))
		_ = resp.Body.Close()
		cancel()
		if readErr != nil {
			lastErr = classifyTransportError(readErr, bearerToken)
			if isAllowedRead && attempt+1 < maxAttempts {
				continue
			}
			return nil, resp.Header, rl, lastErr
		}
		if len(respBody) > maxAPIRespBytes {
			return nil, resp.Header, rl, &APIError{Code: ErrCodeUpstreamError, Message: "GitHub API response exceeded 4 MiB safety limit"}
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return respBody, resp.Header, rl, nil
		}

		apiErr := classifyHTTPStatusError(resp.StatusCode, resp.Header, rl)
		lastErr = apiErr
		// Safe retry strictly on transient 502/503/504 for idempotent GET/HEAD.
		if isAllowedRead && attempt+1 < maxAttempts && (resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusGatewayTimeout) {
			continue
		}
		return nil, resp.Header, rl, apiErr
	}
	return nil, nil, lastRL, lastErr
}

func classifyTransportError(err error, secret string) *APIError {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return &APIError{
			Code:        ErrCodeTimeout,
			Message:     "GitHub API request timed out",
			UnwrappedTo: context.DeadlineExceeded,
		}
	}
	var ae *APIError
	if errors.As(err, &ae) {
		return ae
	}
	msg := evidence.RedactText(err.Error())
	if secret != "" {
		msg = strings.ReplaceAll(msg, secret, "[REDACTED]")
	}
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "ssrf") || strings.Contains(lower, "disallowed host") || strings.Contains(lower, "blocked") {
		return &APIError{
			Code:        ErrCodeSSRFBlocked,
			Message:     "Outbound GitHub API request blocked by egress/SSRF policy",
			UnwrappedTo: err,
		}
	}
	return &APIError{
		Code:        ErrCodeUpstreamError,
		Message:     "GitHub API request failed: " + msg,
		UnwrappedTo: err,
	}
}

func classifyHTTPStatusError(status int, h http.Header, rl RateLimitInfo) *APIError {
	retryAfter := parseRetryAfter(h.Get("Retry-After"))
	switch status {
	case http.StatusUnauthorized:
		return &APIError{
			Code:       ErrCodeInvalidCredential,
			StatusCode: status,
			Message:    "GitHub rejected the credential (invalid, expired, or revoked)",
			Remaining:  rl.Remaining,
			ResetAt:    rl.ResetAt,
		}
	case http.StatusForbidden:
		if (rl.Remaining != nil && *rl.Remaining == 0) || retryAfter > 0 {
			return &APIError{
				Code:       ErrCodeRateLimited,
				StatusCode: status,
				Message:    "GitHub API rate limit exceeded; retry after reset window",
				RetryAfter: retryAfter,
				Remaining:  rl.Remaining,
				ResetAt:    rl.ResetAt,
			}
		}
		return &APIError{
			Code:       ErrCodePermissionDenied,
			StatusCode: status,
			Message:    "GitHub credential lacks read permission for this resource",
			Remaining:  rl.Remaining,
			ResetAt:    rl.ResetAt,
		}
	case http.StatusTooManyRequests:
		return &APIError{
			Code:       ErrCodeRateLimited,
			StatusCode: status,
			Message:    "GitHub API secondary rate limit exceeded; retry later",
			RetryAfter: retryAfter,
			Remaining:  rl.Remaining,
			ResetAt:    rl.ResetAt,
		}
	case http.StatusNotFound:
		return &APIError{
			Code:       ErrCodeNotFound,
			StatusCode: status,
			Message:    "GitHub resource not found or not authorized for this credential",
			Remaining:  rl.Remaining,
			ResetAt:    rl.ResetAt,
		}
	default:
		return &APIError{
			Code:       ErrCodeUpstreamError,
			StatusCode: status,
			Message:    fmt.Sprintf("GitHub API returned HTTP %d", status),
			Remaining:  rl.Remaining,
			ResetAt:    rl.ResetAt,
		}
	}
}

func parseRateLimitHeaders(h http.Header) RateLimitInfo {
	var rl RateLimitInfo
	if v := strings.TrimSpace(h.Get("X-RateLimit-Limit")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			rl.Limit = &n
		}
	}
	if v := strings.TrimSpace(h.Get("X-RateLimit-Remaining")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			rl.Remaining = &n
		}
	}
	if v := strings.TrimSpace(h.Get("X-RateLimit-Reset")); v != "" {
		if unix, err := strconv.ParseInt(v, 10, 64); err == nil && unix > 0 {
			t := time.Unix(unix, 0).UTC()
			rl.ResetAt = &t
		}
	}
	return rl
}

func parseRetryAfter(raw string) time.Duration {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	if secs, err := strconv.Atoi(trimmed); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(trimmed); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

func inspectOAuthScopes(headerVal string) ([]string, string) {
	trimmed := strings.TrimSpace(headerVal)
	if trimmed == "" {
		// Fine-grained PATs omit X-OAuth-Scopes; permissions are enforced by GitHub + SENTRIQ read-only guard.
		return []string{"fine_grained_read_only_enforced"}, ""
	}
	parts := strings.Split(trimmed, ",")
	scopes := make([]string, 0, len(parts))
	warnings := make([]string, 0)
	for _, p := range parts {
		s := strings.TrimSpace(p)
		if s == "" {
			continue
		}
		scopes = append(scopes, s)
		sl := strings.ToLower(s)
		switch {
		case sl == "delete_repo" || sl == "workflow" || strings.HasPrefix(sl, "admin:") || strings.HasPrefix(sl, "write:"):
			warnings = append(warnings, s)
		}
	}
	if len(warnings) > 0 {
		return scopes, fmt.Sprintf("Token includes broader scopes (%s); SENTRIQ enforces read-only HTTP methods, but a fine-grained read-only token is recommended.", strings.Join(warnings, ", "))
	}
	return scopes, ""
}

func signGitHubAppJWT(appID int64, privateKeyPEM string, now time.Time) (string, error) {
	block, _ := pem.Decode([]byte(privateKeyPEM))
	if block == nil {
		return "", errors.New("invalid PEM block")
	}
	var rsaKey *rsa.PrivateKey
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		rsaKey = k
	} else if anyKey, err2 := x509.ParsePKCS8PrivateKey(block.Bytes); err2 == nil {
		ok := false
		rsaKey, ok = anyKey.(*rsa.PrivateKey)
		if !ok {
			return "", errors.New("private key is not RSA")
		}
	} else {
		return "", errors.New("unsupported private key format")
	}

	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claimsBytes, err := json.Marshal(map[string]any{
		"iat": now.Add(-60 * time.Second).Unix(),
		"exp": now.Add(9 * time.Minute).Unix(),
		"iss": strconv.FormatInt(appID, 10),
	})
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(claimsBytes)
	signingInput := header + "." + payload
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

type ghRepoPayload struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"`
	FullName      string     `json:"full_name"`
	Private       bool       `json:"private"`
	Archived      bool       `json:"archived"`
	Disabled      bool       `json:"disabled"`
	Fork          bool       `json:"fork"`
	DefaultBranch string     `json:"default_branch"`
	Description   string     `json:"description"`
	Language      string     `json:"language"`
	Size          int64      `json:"size"`
	HTMLURL       string     `json:"html_url"`
	CloneURL      string     `json:"clone_url"`
	Visibility    string     `json:"visibility"`
	PushedAt      *time.Time `json:"pushed_at"`
	UpdatedAt     *time.Time `json:"updated_at"`
	Owner         struct {
		Login string `json:"login"`
	} `json:"owner"`
	Permissions RepoPermissions `json:"permissions"`
}

func (p ghRepoPayload) toSummary() RepositorySummary {
	vis := strings.TrimSpace(p.Visibility)
	if vis == "" {
		if p.Private {
			vis = "private"
		} else {
			vis = "public"
		}
	}
	return RepositorySummary{
		ID:            p.ID,
		Name:          p.Name,
		FullName:      p.FullName,
		Owner:         p.Owner.Login,
		Private:       p.Private,
		Archived:      p.Archived,
		Disabled:      p.Disabled,
		Fork:          p.Fork,
		DefaultBranch: p.DefaultBranch,
		Description:   p.Description,
		Language:      p.Language,
		SizeKB:        p.Size,
		HTMLURL:       p.HTMLURL,
		CloneURL:      p.CloneURL,
		Visibility:    vis,
		PushedAt:      p.PushedAt,
		UpdatedAt:     p.UpdatedAt,
		Permissions:   p.Permissions,
	}
}

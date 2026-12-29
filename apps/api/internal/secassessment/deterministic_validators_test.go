package secassessment

import (
	"testing"
	"time"
)

func TestDeterministicValidatorsCatalogAndAllEightClasses(t *testing.T) {
	cat := DeterministicValidatorCatalog()
	if len(cat) != 8 {
		t.Fatalf("expected exactly 8 implemented validators, got %d", len(cat))
	}

	// Precondition gate: missing approval or scope -> BLOCKED_SCOPE.
	blocked := RunDeterministicValidator(ValidatorInput{ValidatorID: "security_headers", ScopeVerified: false, ApprovalVerified: true})
	if blocked.Outcome != ValOutcomeBlockedScope {
		t.Fatalf("expected BLOCKED_SCOPE, got %+v", blocked)
	}

	// 1. security_headers
	hSig := RunDeterministicValidator(ValidatorInput{
		ValidatorID: "security_headers", TargetURL: "https://example.test/",
		ScopeVerified: true, ApprovalVerified: true,
		Headers: map[string]string{"X-Content-Type-Options": "nosniff"},
	})
	if hSig.Outcome != ValOutcomeSignal || hSig.EvidenceSHA256 == "" || !hSig.RequiresHumanReview {
		t.Fatalf("unexpected security_headers signal: %+v", hSig)
	}
	hOK := RunDeterministicValidator(ValidatorInput{
		ValidatorID: "security_headers", TargetURL: "https://example.test/",
		ScopeVerified: true, ApprovalVerified: true,
		Headers: map[string]string{
			"Content-Security-Policy": "default-src 'self'", "X-Content-Type-Options": "nosniff",
			"X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
			"Permissions-Policy": "geolocation=()", "Strict-Transport-Security": "max-age=31536000",
		},
	})
	if hOK.Outcome != ValOutcomeNotRepro {
		t.Fatalf("expected NOT_REPRODUCIBLE for complete headers, got %+v", hOK)
	}

	// 2. cookie_attributes (incl. false positive avoidance on theme cookie)
	cSig := RunDeterministicValidator(ValidatorInput{
		ValidatorID: "cookie_attributes", TargetURL: "https://example.test/",
		ScopeVerified: true, ApprovalVerified: true,
		SetCookies: []string{"sid=abc; Path=/"},
	})
	if cSig.Outcome != ValOutcomeSignal {
		t.Fatalf("expected cookie signal, got %+v", cSig)
	}
	cFP := RunDeterministicValidator(ValidatorInput{
		ValidatorID: "cookie_attributes", TargetURL: "https://example.test/",
		ScopeVerified: true, ApprovalVerified: true,
		SetCookies: []string{"ui_theme=dark; Path=/"},
	})
	if cFP.Outcome != ValOutcomeNotRepro {
		t.Fatalf("theme cookie must not false-positive, got %+v", cFP)
	}

	// 3. cors_misconfiguration
	corsSig := RunDeterministicValidator(ValidatorInput{
		ValidatorID: "cors_misconfiguration", ScopeVerified: true, ApprovalVerified: true,
		ProbeOrigin: "https://evil.example",
		Headers:     map[string]string{"Access-Control-Allow-Origin": "https://evil.example", "Access-Control-Allow-Credentials": "true"},
	})
	if corsSig.Outcome != ValOutcomeSignal {
		t.Fatalf("expected CORS signal, got %+v", corsSig)
	}
	corsOK := RunDeterministicValidator(ValidatorInput{
		ValidatorID: "cors_misconfiguration", ScopeVerified: true, ApprovalVerified: true,
		ProbeOrigin: "https://evil.example",
		Headers:     map[string]string{"Access-Control-Allow-Origin": "*"},
	})
	if corsOK.Outcome != ValOutcomeNotRepro {
		t.Fatalf("wildcard without credentials must be NOT_REPRODUCIBLE, got %+v", corsOK)
	}

	// 4. redirect_behavior
	redSig := RunDeterministicValidator(ValidatorInput{
		ValidatorID: "redirect_behavior", ScopeVerified: true, ApprovalVerified: true,
		ApprovedHosts: []string{"app.example.test"}, RedirectLocation: "https://phish.example/login",
	})
	if redSig.Outcome != ValOutcomeSignal {
		t.Fatalf("expected redirect signal, got %+v", redSig)
	}
	redRel := RunDeterministicValidator(ValidatorInput{
		ValidatorID: "redirect_behavior", ScopeVerified: true, ApprovalVerified: true,
		ApprovedHosts: []string{"app.example.test"}, RedirectLocation: "/dashboard",
	})
	if redRel.Outcome != ValOutcomeNotRepro {
		t.Fatalf("relative redirect must be NOT_REPRODUCIBLE, got %+v", redRel)
	}

	// 5. reflected_marker (lab only!)
	refBlocked := RunDeterministicValidator(ValidatorInput{
		ValidatorID: "reflected_marker", ScopeVerified: true, ApprovalVerified: true, IsPrivateLab: false,
	})
	if refBlocked.Outcome != ValOutcomeBlockedScope {
		t.Fatalf("non-lab reflected_marker must be BLOCKED_SCOPE, got %+v", refBlocked)
	}
	refSig := RunDeterministicValidator(ValidatorInput{
		ValidatorID: "reflected_marker", ScopeVerified: true, ApprovalVerified: true, IsPrivateLab: true,
		ProbeMarker: "SENTRIQSAFEPROBE9421", ContentType: "text/html; charset=utf-8",
		ResponseBody: "<div>SENTRIQSAFEPROBE9421</div>",
	})
	if refSig.Outcome != ValOutcomeSignal {
		t.Fatalf("expected reflected_marker signal, got %+v", refSig)
	}

	// 6. http_methods (lab only!)
	mSig := RunDeterministicValidator(ValidatorInput{
		ValidatorID: "http_methods", ScopeVerified: true, ApprovalVerified: true, IsPrivateLab: true,
		Headers: map[string]string{"Allow": "GET, POST, TRACE"},
	})
	if mSig.Outcome != ValOutcomeSignal {
		t.Fatalf("expected http_methods signal, got %+v", mSig)
	}

	// 7. tls_config
	now := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	tlsInsuff := RunDeterministicValidator(ValidatorInput{ValidatorID: "tls_config", ScopeVerified: true, ApprovalVerified: true})
	if tlsInsuff.Outcome != ValOutcomeInsufficient {
		t.Fatalf("expected INSUFFICIENT_EVIDENCE without TLS info, got %+v", tlsInsuff)
	}
	tlsSig := RunDeterministicValidator(ValidatorInput{
		ValidatorID: "tls_config", ScopeVerified: true, ApprovalVerified: true, Now: now,
		TLS: &TLSEvidence{ProtocolVersion: "TLS1.1", CertNotAfter: now.Add(-time.Hour), HostnameMatched: false},
	})
	if tlsSig.Outcome != ValOutcomeSignal {
		t.Fatalf("expected TLS signal, got %+v", tlsSig)
	}

	// 8. authz_multi_account (lab only + public resource false positive guard)
	azBlocked := RunDeterministicValidator(ValidatorInput{
		ValidatorID: "authz_multi_account", ScopeVerified: true, ApprovalVerified: true, IsPrivateLab: false,
	})
	if azBlocked.Outcome != ValOutcomeBlockedScope {
		t.Fatalf("non-lab authz_multi_account must be BLOCKED_SCOPE, got %+v", azBlocked)
	}
	azSig := RunDeterministicValidator(ValidatorInput{
		ValidatorID: "authz_multi_account", ScopeVerified: true, ApprovalVerified: true, IsPrivateLab: true,
		AuthZ: &AuthZEvidence{
			ResourcePath: "/api/orders/101", AccountA: "alice", AccountB: "bob",
			AccountAStatus: 200, AccountBStatus: 200, AccountABodySHA: "deadbeef", AccountBBodySHA: "deadbeef",
		},
	})
	if azSig.Outcome != ValOutcomeSignal {
		t.Fatalf("expected authz signal, got %+v", azSig)
	}
	azPub := RunDeterministicValidator(ValidatorInput{
		ValidatorID: "authz_multi_account", ScopeVerified: true, ApprovalVerified: true, IsPrivateLab: true,
		AuthZ: &AuthZEvidence{
			ResourcePath: "/api/catalog", IsPublicResource: true, AccountA: "alice", AccountB: "bob",
			AccountAStatus: 200, AccountBStatus: 200, AccountABodySHA: "same", AccountBBodySHA: "same",
		},
	})
	if azPub.Outcome != ValOutcomeNotRepro {
		t.Fatalf("public resource must not false-positive IDOR, got %+v", azPub)
	}
}

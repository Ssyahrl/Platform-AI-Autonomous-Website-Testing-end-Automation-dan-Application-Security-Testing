package app

import (
	"fmt"
	"html"
	"strings"
)

func renderLayout(title, bodyHTML string, sess *Session) string {
	var authBadge string
	if sess != nil {
		authBadge = fmt.Sprintf(`<span class="badge" data-testid="nav-session-user">Signed in: %s</span>`, html.EscapeString(sess.Username))
	} else {
		authBadge = `<span class="badge" data-testid="nav-session-guest">Guest</span>`
	}

	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%s - SENTRIQ Dummy Shop</title>
<style>
  :root { --bg:#0f172a; --card:#1e293b; --fg:#f8fafc; --muted:#94a3b8; --accent:#38bdf8; --ok:#22c55e; --err:#ef4444; --warn:#f59e0b; --border:#334155; }
  * { box-sizing: border-box; }
  body { margin:0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--fg); line-height: 1.5; }
  header { background: #020617; border-bottom: 1px solid var(--border); padding: 12px 24px; display: flex; flex-wrap: wrap; gap: 12px; align-items: center; justify-content: space-between; }
  nav { display: flex; flex-wrap: wrap; gap: 12px; align-items: center; }
  nav a { color: var(--accent); text-decoration: none; font-weight: 500; padding: 4px 8px; border-radius: 6px; }
  nav a:hover { background: #1e293b; }
  main { max-width: 880px; margin: 28px auto; padding: 0 20px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 20px; margin-bottom: 20px; }
  .field { margin-bottom: 14px; }
  label { display: block; font-size: 0.9rem; color: var(--muted); margin-bottom: 4px; }
  input, select, textarea { width: 100%%; padding: 9px 11px; border-radius: 6px; border: 1px solid var(--border); background: #0f172a; color: var(--fg); font-size: 0.95rem; }
  button { background: var(--accent); color: #020617; border: none; border-radius: 6px; padding: 9px 16px; font-weight: 600; cursor: pointer; }
  button.secondary { background: #334155; color: var(--fg); }
  .alert-error { background: rgba(239,68,68,0.14); border: 1px solid var(--err); color: #fecaca; padding: 10px 14px; border-radius: 6px; margin-bottom: 14px; }
  .alert-ok { background: rgba(34,197,94,0.14); border: 1px solid var(--ok); color: #bbf7d0; padding: 10px 14px; border-radius: 6px; margin-bottom: 14px; }
  .alert-warn { background: rgba(245,158,11,0.14); border: 1px solid var(--warn); color: #fde68a; padding: 10px 14px; border-radius: 6px; margin-bottom: 14px; }
  .badge { font-size: 0.85rem; padding: 4px 10px; border-radius: 999px; background: #1e293b; border: 1px solid var(--border); color: var(--muted); }
  table { width: 100%%; border-collapse: collapse; margin-top: 8px; }
  th, td { text-align: left; padding: 8px; border-bottom: 1px solid var(--border); }
</style>
</head>
<body>
<header>
  <strong data-testid="brand-title">SENTRIQ Dummy Shop Fixture</strong>
  <nav data-testid="main-nav">
    <a href="/" data-testid="nav-home">Home</a>
    <a href="/register" data-testid="nav-register">Register</a>
    <a href="/login" data-testid="nav-login">Login</a>
    <a href="/dashboard" data-testid="nav-dashboard">Dashboard</a>
    <a href="/feedback" data-testid="nav-feedback">Feedback</a>
    <a href="/profile" data-testid="nav-profile">Profile</a>
    <a href="/checkout" data-testid="nav-checkout">Checkout</a>
    <a href="/captcha-gate" data-testid="nav-captcha">CAPTCHA Gate</a>
    <a href="/security-lab" data-testid="nav-security-lab">Security Lab</a>
  </nav>
  %s
</header>
<main>%s</main>
<script>
  // Deterministic non-network helper for interactive UI inspection without external CDN dependencies.
  window.__SENTRIQ_DUMMY_APP__ = { ready: true, version: "1.0" };
</script>
</body>
</html>`, html.EscapeString(title), authBadge, bodyHTML)
}

func renderHomePage(sess *Session, userCount, feedbackCount, orderCount int) string {
	body := fmt.Sprintf(`<section class="card" data-testid="home-page">
  <h1 data-testid="home-heading">SENTRIQ Deterministic QA &amp; Security Test App</h1>
  <p data-testid="home-subtitle">Self-contained multi-flow lab fixture isolated inside sentriq-lab-targets.</p>
  <ul data-testid="home-metrics">
    <li>Registered synthetic users: <strong data-testid="metric-users">%d</strong></li>
    <li>Submitted feedback items: <strong data-testid="metric-feedbacks">%d</strong></li>
    <li>Completed checkout orders: <strong data-testid="metric-orders">%d</strong></li>
  </ul>
</section>`, userCount, feedbackCount, orderCount)
	return renderLayout("Home", body, sess)
}

func renderRegisterPage(sess *Session, username, email, errMsg string) string {
	errBanner := ""
	if errMsg != "" {
		errBanner = fmt.Sprintf(`<div class="alert-error" data-testid="register-error" role="alert">%s</div>`, html.EscapeString(errMsg))
	}
	body := fmt.Sprintf(`<section class="card" data-testid="register-page">
  <h1>Register Synthetic Account</h1>
  %s
  <form method="POST" action="/register" data-testid="register-form" novalidate>
    <div class="field">
      <label for="reg-username">Username</label>
      <input id="reg-username" name="username" type="text" value="%s" required data-testid="register-username">
    </div>
    <div class="field">
      <label for="reg-email">Email</label>
      <input id="reg-email" name="email" type="email" value="%s" required data-testid="register-email">
    </div>
    <div class="field">
      <label for="reg-password">Password</label>
      <input id="reg-password" name="password" type="password" value="" required data-testid="register-password">
    </div>
    <div class="field">
      <label for="reg-confirm">Confirm Password</label>
      <input id="reg-confirm" name="confirm_password" type="password" value="" required data-testid="register-confirm-password">
    </div>
    <button type="submit" data-testid="register-submit">Create Account</button>
  </form>
</section>`, errBanner, html.EscapeString(username), html.EscapeString(email))
	return renderLayout("Register", body, sess)
}

func renderLoginPage(sess *Session, identifier, noticeMsg, errMsg string) string {
	banners := ""
	if noticeMsg != "" {
		banners += fmt.Sprintf(`<div class="alert-ok" data-testid="login-notice">%s</div>`, html.EscapeString(noticeMsg))
	}
	if errMsg != "" {
		banners += fmt.Sprintf(`<div class="alert-error" data-testid="login-error" role="alert">%s</div>`, html.EscapeString(errMsg))
	}
	body := fmt.Sprintf(`<section class="card" data-testid="login-page">
  <h1>Sign In</h1>
  %s
  <form method="POST" action="/login" data-testid="login-form" novalidate>
    <div class="field">
      <label for="login-identifier">Username or Email</label>
      <input id="login-identifier" name="identifier" type="text" value="%s" required data-testid="login-identifier">
    </div>
    <div class="field">
      <label for="login-password">Password</label>
      <input id="login-password" name="password" type="password" value="" required data-testid="login-password">
    </div>
    <button type="submit" data-testid="login-submit">Sign In</button>
  </form>
</section>`, banners, html.EscapeString(identifier))
	return renderLayout("Login", body, sess)
}

func renderDashboardPage(u User, sess *Session) string {
	body := fmt.Sprintf(`<section class="card" data-testid="dashboard">
  <h1 data-testid="dashboard-heading">User Dashboard</h1>
  <p>Welcome, <strong data-testid="dashboard-username">%s</strong> (<span data-testid="dashboard-email">%s</span>)</p>
  <p>Role: <span data-testid="dashboard-role">%s</span> | Display Name: <span data-testid="dashboard-display-name">%s</span></p>
  <p>Session expires at: <span data-testid="dashboard-session-expiry">%s</span></p>
  <form method="POST" action="/logout" data-testid="logout-form">
    <button type="submit" class="secondary" data-testid="logout-submit">Log Out</button>
  </form>
</section>`,
		html.EscapeString(u.Username),
		html.EscapeString(u.Email),
		html.EscapeString(u.Role),
		html.EscapeString(u.DisplayName),
		sess.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z"),
	)
	return renderLayout("Dashboard", body, sess)
}

func renderFeedbackPage(sess *Session, name, email, rating, message, okMsg, errMsg string, items []FeedbackEntry) string {
	banners := ""
	if okMsg != "" {
		banners += fmt.Sprintf(`<div class="alert-ok" data-testid="feedback-success">%s</div>`, html.EscapeString(okMsg))
	}
	if errMsg != "" {
		banners += fmt.Sprintf(`<div class="alert-error" data-testid="feedback-error" role="alert">%s</div>`, html.EscapeString(errMsg))
	}

	var rows strings.Builder
	for _, it := range items {
		rows.WriteString(fmt.Sprintf(`<tr><td>%s</td><td>%s</td><td>%d/5</td><td>%s</td></tr>`,
			html.EscapeString(it.ID),
			html.EscapeString(it.Name),
			it.Rating,
			html.EscapeString(it.Message),
		))
	}

	body := fmt.Sprintf(`<section class="card" data-testid="feedback-page">
  <h1>Customer Feedback</h1>
  %s
  <form method="POST" action="/feedback" data-testid="feedback-form" novalidate>
    <div class="field">
      <label for="fb-name">Name (2-60 chars)</label>
      <input id="fb-name" name="name" type="text" value="%s" data-testid="feedback-name">
    </div>
    <div class="field">
      <label for="fb-email">Email</label>
      <input id="fb-email" name="email" type="email" value="%s" data-testid="feedback-email">
    </div>
    <div class="field">
      <label for="fb-rating">Rating (1-5)</label>
      <input id="fb-rating" name="rating" type="number" value="%s" data-testid="feedback-rating">
    </div>
    <div class="field">
      <label for="fb-message">Message (10-500 chars)</label>
      <textarea id="fb-message" name="message" rows="3" data-testid="feedback-message">%s</textarea>
    </div>
    <button type="submit" data-testid="feedback-submit">Submit Feedback</button>
  </form>
</section>
<section class="card" data-testid="feedback-list">
  <h2>Submitted Feedback (%d)</h2>
  <table><thead><tr><th>ID</th><th>Name</th><th>Rating</th><th>Message</th></tr></thead><tbody>%s</tbody></table>
</section>`,
		banners,
		html.EscapeString(name),
		html.EscapeString(email),
		html.EscapeString(rating),
		html.EscapeString(message),
		len(items),
		rows.String(),
	)
	return renderLayout("Feedback", body, sess)
}

func renderProfilePage(sess *Session, displayName, ageStr, website, bio, okMsg, errMsg string) string {
	banners := ""
	if okMsg != "" {
		banners += fmt.Sprintf(`<div class="alert-ok" data-testid="profile-success">%s</div>`, html.EscapeString(okMsg))
	}
	if errMsg != "" {
		banners += fmt.Sprintf(`<div class="alert-error" data-testid="profile-error" role="alert">%s</div>`, html.EscapeString(errMsg))
	}
	body := fmt.Sprintf(`<section class="card" data-testid="profile-page">
  <h1>User Profile</h1>
  %s
  <form method="POST" action="/profile" data-testid="profile-form" novalidate>
    <div class="field">
      <label for="prof-display">Display Name (2-50 chars)</label>
      <input id="prof-display" name="display_name" type="text" value="%s" data-testid="profile-display-name">
    </div>
    <div class="field">
      <label for="prof-age">Age (18-120)</label>
      <input id="prof-age" name="age" type="number" value="%s" data-testid="profile-age">
    </div>
    <div class="field">
      <label for="prof-website">Website (optional http/https URL)</label>
      <input id="prof-website" name="website" type="text" value="%s" data-testid="profile-website">
    </div>
    <div class="field">
      <label for="prof-bio">Bio (max 250 chars)</label>
      <textarea id="prof-bio" name="bio" rows="3" data-testid="profile-bio">%s</textarea>
    </div>
    <button type="submit" data-testid="profile-submit">Save Profile</button>
  </form>
</section>`,
		banners,
		html.EscapeString(displayName),
		html.EscapeString(ageStr),
		html.EscapeString(website),
		html.EscapeString(bio),
	)
	return renderLayout("Profile", body, sess)
}

func renderCheckoutPage(sess *Session, products []Product, selectedID, qtyStr, errMsg string) string {
	errBanner := ""
	if errMsg != "" {
		errBanner = fmt.Sprintf(`<div class="alert-error" data-testid="checkout-error" role="alert">%s</div>`, html.EscapeString(errMsg))
	}
	if qtyStr == "" {
		qtyStr = "1"
	}
	var options strings.Builder
	for _, p := range products {
		sel := ""
		if p.ID == selectedID {
			sel = " selected"
		}
		options.WriteString(fmt.Sprintf(`<option value="%s"%s>%s ($%.2f, max %d)</option>`,
			html.EscapeString(p.ID), sel, html.EscapeString(p.Name), float64(p.PriceCents)/100.0, p.MaxQty))
	}
	body := fmt.Sprintf(`<section class="card" data-testid="checkout-page">
  <h1>Checkout - Step 1: Select Product</h1>
  %s
  <form method="POST" action="/checkout" data-testid="checkout-form" novalidate>
    <div class="field">
      <label for="co-product">Product</label>
      <select id="co-product" name="product_id" data-testid="checkout-product">%s</select>
    </div>
    <div class="field">
      <label for="co-qty">Quantity</label>
      <input id="co-qty" name="quantity" type="number" value="%s" data-testid="checkout-quantity">
    </div>
    <button type="submit" data-testid="checkout-next">Continue to Address</button>
  </form>
</section>`, errBanner, options.String(), html.EscapeString(qtyStr))
	return renderLayout("Checkout", body, sess)
}

func renderCheckoutAddressPage(sess *Session, cart CartDraft, recipient, street, city, postal, errMsg string) string {
	errBanner := ""
	if errMsg != "" {
		errBanner = fmt.Sprintf(`<div class="alert-error" data-testid="checkout-address-error" role="alert">%s</div>`, html.EscapeString(errMsg))
	}
	body := fmt.Sprintf(`<section class="card" data-testid="cart-summary">
  <h2>Cart Summary</h2>
  <p><strong data-testid="cart-product-name">%s</strong> x <span data-testid="cart-quantity">%d</span> = <strong data-testid="cart-total">$%.2f</strong></p>
</section>
<section class="card" data-testid="checkout-address-page">
  <h1>Checkout - Step 2: Shipping Address</h1>
  %s
  <form method="POST" action="/checkout/address" data-testid="checkout-address-form" novalidate>
    <div class="field">
      <label for="addr-name">Recipient Name</label>
      <input id="addr-name" name="recipient_name" type="text" value="%s" data-testid="checkout-recipient">
    </div>
    <div class="field">
      <label for="addr-street">Street Address</label>
      <input id="addr-street" name="street" type="text" value="%s" data-testid="checkout-street">
    </div>
    <div class="field">
      <label for="addr-city">City</label>
      <input id="addr-city" name="city" type="text" value="%s" data-testid="checkout-city">
    </div>
    <div class="field">
      <label for="addr-postal">Postal Code (5 digits)</label>
      <input id="addr-postal" name="postal_code" type="text" value="%s" data-testid="checkout-postal">
    </div>
    <button type="submit" data-testid="checkout-submit">Place Order</button>
  </form>
</section>`,
		html.EscapeString(cart.ProductName),
		cart.Quantity,
		float64(cart.TotalCents)/100.0,
		errBanner,
		html.EscapeString(recipient),
		html.EscapeString(street),
		html.EscapeString(city),
		html.EscapeString(postal),
	)
	return renderLayout("Checkout Address", body, sess)
}

func renderCheckoutConfirmationPage(sess *Session, ord Order) string {
	body := fmt.Sprintf(`<section class="card" data-testid="checkout-confirmation">
  <div class="alert-ok">Order confirmed successfully.</div>
  <h1>Order Confirmation</h1>
  <p>Order ID: <strong data-testid="order-id">%s</strong></p>
  <p>Item: <span data-testid="order-product">%s</span> x <span data-testid="order-quantity">%d</span></p>
  <p>Total: <strong data-testid="order-total">$%.2f</strong></p>
  <p>Ship to: <span data-testid="order-shipping">%s, %s, %s %s</span></p>
</section>`,
		html.EscapeString(ord.ID),
		html.EscapeString(ord.ProductName),
		ord.Quantity,
		float64(ord.TotalCents)/100.0,
		html.EscapeString(ord.RecipientName),
		html.EscapeString(ord.Street),
		html.EscapeString(ord.City),
		html.EscapeString(ord.PostalCode),
	)
	return renderLayout("Order Confirmation", body, sess)
}

func renderCaptchaGatePage(sess *Session, blocked bool) string {
	statusBlock := ""
	if blocked {
		statusBlock = `<div class="alert-error" data-testid="captcha-blocked" role="alert">Verification failed: CAPTCHA challenge requires real human interaction and cannot be bypassed automatically.</div>`
	}
	body := fmt.Sprintf(`<section class="card" data-testid="mock-captcha">
  <h1>Human Verification Required</h1>
  %s
  <div class="alert-warn" data-testid="captcha-challenge" data-captcha-provider="sentriq-local-mock">
    <p><strong>Verify you are human</strong></p>
    <p>Status: <code data-testid="captcha-status">CHALLENGE_REQUIRED</code></p>
    <p>Local deterministic anti-bot simulation active (no external network script).</p>
    <div class="g-recaptcha" data-sitekey="mock-sentriq-local-sitekey"></div>
  </div>
  <form method="POST" action="/captcha-gate" data-testid="captcha-form">
    <input type="hidden" name="challenge_token" value="unsolved-local-mock">
    <button type="submit" data-testid="captcha-submit">Attempt Verification</button>
  </form>
</section>`, statusBlock)
	return renderLayout("CAPTCHA Gate", body, sess)
}

func renderSecurityLabPage(sess *Session, reflectedQuery string) string {
	body := fmt.Sprintf(`<section class="card" data-testid="security-lab-page">
  <h1>Controlled Security Lab Fixtures</h1>
  <p class="alert-warn">Intentional non-destructive lab misconfigurations for authorized passive/active ZAP and Nuclei testing.</p>
  <ul data-testid="security-lab-list">
    <li>Missing hardening headers on <code>/security-lab*</code> (no CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy)</li>
    <li>Verbose server technology disclosure header (<code>X-Powered-By</code>)</li>
    <li>Permissive CORS reflection on <code>/security-lab/api/info</code></li>
    <li>Predictable reflected parameter probe: <code>/security-lab/reflect?q=probe</code></li>
  </ul>
  <div class="card" data-testid="security-lab-reflected-box">
    <strong>Reflected Test Probe Output:</strong>
    <div data-testid="security-lab-reflected-output">%s</div>
  </div>
</section>`, reflectedQuery)
	return renderLayout("Security Lab", body, sess)
}

# SENTRIQ Dummy Web App Fixture (`E6-T01`)

Self-contained, deterministic multi-flow web application running purely on Go standard library with in-memory state, designed strictly for isolated execution on Docker network `sentriq-lab-targets` (`172.29.0.0/24`).

## Build & Hardened Run

```bash
cd tests/fixtures/dummy-web-app
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/dummy-web-app ./cmd/dummy-web-app
docker build -t sentriq/dummy-web-app:0.1.0 .

docker run -d --name sentriq-dummy-web-app \
  --network sentriq-lab-targets --ip 172.29.0.60 \
  --read-only --cap-drop=ALL --security-opt no-new-privileges:true \
  --user 10001:10001 --pids-limit=128 --memory=128m \
  sentriq/dummy-web-app:0.1.0
```

## Pre-Seeded Synthetic Accounts

| Username | Email | Password | Role |
|---|---|---|---|
| `qa_demo` | `qa_demo@dummy.lab` | `SentriqDemo#2026` | `customer` |
| `qa_second` | `qa_second@dummy.lab` | `SecondPass#2026` | `customer` |

- `POST /__test/reset` restores in-memory synthetic users, sessions, feedback, carts, and orders to initial deterministic state.

## Routes & Stable `data-testid` Selectors

- **Home & Health:** `GET /` (`home-page`, `main-nav`, `nav-*`), `GET /healthz`, `GET /robots.txt`, `POST /__test/reset`
- **Registration:** `GET/POST /register` (`register-form`, `register-username`, `register-email`, `register-password`, `register-confirm-password`, `register-submit`, `register-error`)
- **Authentication:** `GET/POST /login` (`login-form`, `login-identifier`, `login-password`, `login-submit`, `login-error`), `GET /dashboard` (`dashboard`), `POST /logout` (`logout-submit`)
- **Form Validation:**
  - `GET/POST /feedback` (`feedback-form`, `feedback-name`, `feedback-email`, `feedback-rating`, `feedback-message`, `feedback-submit`, `feedback-error`, `feedback-success`)
  - `GET/POST /profile` (`profile-form`, `profile-display-name`, `profile-age`, `profile-website`, `profile-bio`, `profile-submit`, `profile-error`, `profile-success`)
- **Checkout Flow:**
  - `GET/POST /checkout` (`checkout-form`, `checkout-product`, `checkout-quantity`, `checkout-next`, `checkout-error`)
  - `GET/POST /checkout/address` (`cart-summary`, `checkout-address-form`, `checkout-submit`, `checkout-address-error`)
  - `GET /checkout/confirmation` (`checkout-confirmation`, `order-id`, `order-total`)
- **CAPTCHA Mock (Anti-Bypass Guard):**
  - `GET/POST /captcha-gate` (`mock-captcha`, `captcha-challenge`, `captcha-status`, `captcha-blocked`). `POST /captcha-gate` deterministically returns HTTP `403`.

## Documented Intentional Security Fixtures (`/security-lab*`)

Only routes under `/security-lab*` (and `/robots.txt`) exhibit intentional non-destructive security misconfigurations for future ZAP/Nuclei assessment:

1. **Missing Security Headers (`/security-lab*`):** Intentionally omits `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, and `Cache-Control`. Standard application routes include full hardening headers.
2. **Technology Stack Banner Disclosure (`/security-lab*`):** Emits `X-Powered-By: SentriqDummyFixture/0.1 (demo-insecure-headers)`.
3. **Permissive CORS Origin Reflection (`/security-lab/api/info`):** Echoes request `Origin` into `Access-Control-Allow-Origin` on public non-sensitive fixture metadata.
4. **Predictable Reflected Input Probe (`/security-lab/reflect?q=...`):** Echoes query parameter `q` deterministically into `data-testid="security-lab-reflected-output"` for controlled reflected-input detection without OS command execution, filesystem access, or persistence.
5. **Sensitive Path Hint (`/robots.txt` → `/security-lab/debug-info`):** Returns non-secret static diagnostic JSON (`secret_exposure: false`) to validate crawler discovery.

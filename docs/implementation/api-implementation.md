# SENTRIQ — API Implementation Plan (v1.4)

**Server Baseline:** Go `1.27.4` + `go-chi/chi/v5` + `encoding/json/v2`  
**Bind Address Dev:** `127.0.0.1:8090` (menghindari bentrok `:8080` pada host)  
**Single Role:** `qa_engineer` (isolasi kepemilikan proyek berbasis `projects.created_by == currentUser.ID`)

---

## 1. Struktur Paket API & OpenAPI Contract

```text
apps/api/internal/
├── http/
│   ├── router.go             # Chi router, CORS, Recoverer, RequestID, Security Headers
│   ├── middleware/
│   │   ├── auth.go           # JWT cookie/bearer verification, role == qa_engineer
│   │   ├── csrf.go           # Double-submit / Origin+SameSite check untuk mutasi cookie
│   │   ├── ownership.go      # Project & sub-resource ownership check (created_by)
│   │   └── ratelimit.go      # Token bucket untuk /auth/login & /ai/*
│   └── handlers/             # Handler tipis per domain (decode -> validate -> service -> encode)
└── ...
packages/contracts/openapi/
└── sentriq-v1.yaml           # OpenAPI 3.1 Single Source of Truth
```

- **Strict JSON Decoding (Go 1.27):** Menggunakan `encoding/json/v2` (`RejectUnknownMembers` / penolakan duplicate key & invalid UTF-8) untuk mencegah *HTTP parameter pollution* dan inkonsistensi payload saat menghitung `plan_hash`.

---

## 2. Pemetaan Endpoint per Domain (Sinkron dengan v1.4)

| Domain | Prefix | Endpoint Utama | Catatan Implementasi |
|---|---|---|---|
| **Auth & Provisioning** | `/api/v1/auth` | `POST /login`, `POST /refresh`, `POST /logout`, `GET /me`, `POST /invitations`, `POST /accept-invitation` | **Tidak ada `/register` publik.** Akun pertama via `sentriq-cli seed-user`. |
| **Dashboard** | `/api/v1/dashboard` | `GET /summary` | Agregasi khusus proyek milik `currentUser.ID`. |
| **Projects** | `/api/v1/projects` | `GET /`, `POST /`, `GET /{id}`, `PATCH /{id}`, `POST /{id}/archive` | Unique `(created_by, name)`. |
| **Targets & Scopes** | `/api/v1/projects/{id}/targets`, `/api/v1/targets/{id}` | `GET/POST targets`, `PATCH/DELETE target`, `POST validate`, `GET/PUT scope` | Edit target/scope memicu TX invalidation approval. |
| **Module Test Plans & Elements** | `/api/v1/projects/{id}/(automation\|security\|source-audit)/plans`, `/api/v1/test-plans/{id}`, `/api/v1/targets/{id}/interactive-elements` | `GET plans`, `POST <module>/plans`, `GET/PATCH plan`, `PUT /test-plans/{id}/test-cases`, *(Planned `E6-T02b`)* `GET discovered-pages`, `GET interactive-elements`, `PATCH disposition` (`HAS_TEST_CASE` tanpa `TESTED`/`DISCOVERED`, `scope_status`) | Menghitung `plan_hash` RFC 8785 + SHA-256 (`schema_version = "1.2"` untuk static execution; `"1.3"` termasuk `autonomous_envelope` untuk autonomous execution `ADR-016`) setiap simpan/edit. |
| **AI Assistant & Orchestrator (`API-01`)** | `/api/v1/ai`, `/api/v1/projects/{id}/ai`, `/api/v1/explorations/{id}`, `/api/v1/executions/{id}/ai` | `GET/POST sessions`, `GET session`, `POST messages`, `POST /explorations/{id}/generate-test-cases`, `POST /projects/{id}/ai/generate-plan`, `POST analyze` | *(Pending `router.go` wiring di `E7-T03`)* Memakai service `QA Agent` tunggal tanpa duplikasi; `/generate-plan` untuk `automation` wajib merujuk `exploration_id` valid; hanya menghasilkan `Draft`/`ai_suggested`; `409 ENVELOPE_EXPANSION_REQUIRES_APPROVAL` bila melebihi batas. |
| **Approvals** | `/api/v1/approvals` | `GET /`, `POST /test-plans/{id}/approvals`, `GET /{id}`, `POST /{id}/approve`, `POST /{id}/reject` | Approve mengunci `expires_at = NOW() + 24h`, `max_executions = 1`, verifikasi `expected_plan_hash`. |
| **Executions & SSE** | `/api/v1/executions` | `GET /`, `POST /approvals/{id}/execute`, `POST /{id}/retry`, `GET /{id}`, `POST /{id}/cancel`, `GET /{id}/events`, `GET /{id}/live`, `GET /{id}/steps`, `GET /{id}/turns`, `GET /{id}/trace` | `/retry` hanya boleh jika `target_contacted == false && attempt_number == 1`; ingestion & worker spec mendukung dispatch `"1.0"` & `"1.1"` (`WC-01`). |
| **Findings** | `/api/v1/projects/{id}/(defects\|security-findings\|source-audit-findings)` | `GET list`, `PATCH /{findingId}` | 3 endpoint & schema terpisah ketat. |
| **Evidence** | `/api/v1/executions/{id}/evidence`, `/api/v1/evidence/{id}/download` | `GET list`, `GET download` | Verifikasi SHA-256 + `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff`. |
| **Reports** | `/api/v1/projects/{id}/reports`, `/api/v1/reports/{id}` | `GET/POST reports`, `GET report`, `GET /export?format=markdown\|json\|html\|pdf` | `pdf` memanggil worker `report-pdf-renderer` (`--network=none`). |
| **Settings & Audit** | `/api/v1/settings`, `/api/v1/audit-logs` | `GET/POST/PATCH ai-models`, `POST test`, `GET/PUT governance`, `GET audit-logs` | API key dimask pada GET; `audit-logs` read-only. |

---

## 3. Error Contract & Pemetaan HTTP Status

Seluruh error dikembalikan dengan struktur konsisten:
```json
{
  "error": {
    "code": "STRING_SCREAMING_SNAKE",
    "message": "Human-readable explanation",
    "details": {},
    "request_id": "req_uuid"
  }
}
```

| Error Code | HTTP | Kondisi Pemicu |
|---|---|---|
| `VALIDATION_FAILED` | `400` | JSON malformed, field wajib kosong, tipe tidak sesuai |
| `UNAUTHENTICATED` | `401` | Cookie JWT hilang/expired, password salah, invitation token invalid/expired |
| `FORBIDDEN_TARGET_UNAUTH` | `403` | Target belum `declared_authorized` atau user bukan pemilik (`created_by`) |
| `RESOURCE_NOT_FOUND` | `404` | UUID tidak ada (juga dipakai jika resource milik user lain untuk mencegah ID enumeration bila perlu) |
| `APPROVAL_PLAN_HASH_MISMATCH` | `409` | `expected_plan_hash` saat approve/execute tidak cocok dengan `test_plans.plan_hash` terkini |
| `APPROVAL_INVALIDATED` / `EXPIRED` | `409` | Mencoba eksekusi pada approval berstatus `Invalidated`, `Rejected`, atau `Expired` |
| `ENVELOPE_EXPANSION_REQUIRES_APPROVAL` | `409` | *(v1.4 `ADR-016`)* Tool call / replanning AI mencoba memperluas host, path, HTTP method, akun terotorisasi, action budget, atau mutation policy di luar `autonomous_envelope` yang disetujui |
| `EXPLORATION_NOT_READY` | `409` | *(v1.4 `API-01`)* Memanggil `/explorations/{id}/generate-test-cases` sebelum `explorations.status == 'COMPLETED'` |
| `TARGET_ALREADY_CONTACTED` | `409` | `POST /executions/{id}/retry` dipanggil padahal `target_contacted == true` (wajib approval baru) |
| `SSRF_OR_SCOPE_VIOLATION` | `422` | Skema non-HTTP, `169.254.169.254`, `is_private_lab=true` tanpa endpoint valid, `active` saat `allow_active_scan=false`, repo >100 MB |
| `EXPLORATION_REQUIRED_FOR_AUTOMATION` | `422` | *(v1.4 `API-01`)* `POST /projects/{id}/ai/generate-plan` dengan `module == 'automation'` dipanggil tanpa `exploration_id` terobservasi yang valid |
| `EMPTY_DISCOVERY_INVENTORY` | `422` | *(v1.4 `API-01`)* Tidak ada elemen `ACTIVE & IN_SCOPE` pada eksplorasi terkait |
| `AI_PROVIDER_UNAVAILABLE` | `503` | Cloud AI down & Local AI tidak memenuhi kapasitas (`degraded_unavailable`), atau Privacy Gate memblokir cloud saat Ollama mati |

---

## 4. Alur Implementasi Authentication & Invitation

1. **CLI Bootstrap (`sentriq-cli seed-user`):**
   - Mengecek `SELECT COUNT(*) FROM users`. Hanya berjalan jika DB belum memiliki user (atau flag eksplisit `provision-user`).
   - Mem-hash password dengan `Argon2id` (`m=65536, t=3, p=2`), menyetel `role='qa_engineer'`, `account_status='active'`, lalu menulis event `user.seeded` ke `audit_logs`.
2. **Login (`POST /api/v1/auth/login`):**
   - Verifikasi `Argon2id`, terbitkan Access JWT (15m) + Refresh Token (7d, SHA-256 disimpan di `users.refresh_token_hash`), kirim via cookie `HttpOnly; SameSite=Lax` (`Secure` aktif di produksi HTTPS), catat `auth.login` di `audit_logs`.
3. **Invitation Flow (`POST /auth/invitations` → `POST /auth/accept-invitation`):**
   - QA Engineer terautentikasi mengirim email calon QA Engineer baru.
   - Backend menghasilkan random token 32-byte (dikembalikan sekali ke pengundang untuk dibagikan manual/aman), menyimpan **SHA-256 hash** token di `users.invitation_token_hash`, `account_status='invited'`, `invited_by=currentUser.ID`, `invitation_expires_at = NOW() + 24h`, dan mencatat `user.invited` di `audit_logs`.
   - Penerima memanggil `POST /auth/accept-invitation` dengan token + password baru → backend memverifikasi hash & TTL, mengaktifkan akun (`account_status='active'`, `invitation_token_hash=NULL`), dan mencatat `user.activated` di `audit_logs`.

---

## 5. Implementasi Real-Time SSE (`GET /api/v1/executions/{executionId}/events`)

- Menggunakan in-memory `EventBroker` per `execution_id` yang disuplai oleh Execution Manager + fallback query snapshot DB saat pertama konek / `Last-Event-ID`.
- Mengirim header `Content-Type: text/event-stream`, `Cache-Control: no-cache`, `X-Accel-Buffering: no` (penting saat di belakang reverse proxy Nginx).
- Mengirim `: heartbeat\n\n` tiap 15 detik agar koneksi tidak diputus proxy idle timeout, dan menutup stream bersih saat event terminal (`Completed`, `Failed`, `TimedOut`, `Cancelled`) terkirim.

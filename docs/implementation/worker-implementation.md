# SENTRIQ — Worker & Controlled Egress Implementation Plan (v1.4)

Dokumen ini menjabarkan implementasi teknis lapisan eksekusi: Go Execution Manager, Controlled Egress Proxy, strategi versioning kontrak `job-spec` & `worker-result` (**`WC-01`**: `"1.0"` immutable + `"1.1"` minor extension), Hardened Staged Turn IPC (`ADR-017`), serta lima container worker terisolasi.

---

## 1. Hubungan Go Control Plane ↔ Ephemeral Workers

1. **Komunikasi Berbasis Kontrak File & Docker API:**
   - Go Control Plane **tidak** menggunakan SSH, Docker exec ke daemon bersama, atau message broker eksternal.
   - Untuk setiap job `(execution_id, attempt_number)`, Execution Manager membuat direktori terisolasi:
     - `/var/lib/sentriq/jobs/<execution_id>/spec.json` → di-mount **Read-Only (`:ro`)** ke `/work/spec.json` (versi `"1.0"` atau `"1.1"` sesuai `WC-01`).
     - `/var/lib/sentriq/jobs/<execution_id>/secrets/` → berisi file credential ephemeral `0400` (`:ro`), segera di-*wipe* saat container berhenti.
     - `/var/lib/sentriq/jobs/<execution_id>/a<attempt>/control/` → *(Planned `ADR-017`)* di-mount **Read-Only (`:ro`)** ke `/work/control/` (direktori `0555`, file `cmd_<seq>.json` `0444`), sehingga container `--user 10001:10001` tidak dapat memodifikasi perintah Orchestrator.
     - `/var/lib/sentriq/evidence/<project_id>/<execution_id>/staging/` → di-mount **Read-Write (`:rw`)** ke `/work/out`, termasuk subdirektori `/work/out/ipc/` (`0750` UID `10001:10001`, file `obs_<seq>.json` `0640`, `<= 256 KiB`), `live/frame.jpg`, `live/step.json`, `result.json`, dan artefak bukti.
   - **Protokol Keamanan IPC (`ADR-017`):** Kedua arah wajib menulis `.tmp-<name>-<pid>-<rand>` (`O_WRONLY|O_CREAT|O_EXCL`) → `fsync()` → `close()` → atomic `rename()`; reader mengabaikan `.tmp*`, memverifikasi `(schema_version, execution_id, attempt_number, seq)` monotonic, menggunakan `os.Root` per segmen + `O_NOFOLLOW | O_NONBLOCK` + `S_ISREG` + `Nlink == 1`, membatasi kuota IPC terpisah (`<= 512` file & total `<= 64 MiB`), menegakkan turn deadline, memvalidasi ulang command di sisi worker, serta merekonsiliasi state `autonomous_turns` (`CMD_ISSUED` tidak pernah di-replay ulang pasca-crash/restart).
   - **Isolasi AI:** Container worker tidak pernah menerima API key AI dan hanya membaca observasi DOM/Accessibility Tree secara lokal untuk dikirim lewat staging dir ke Control Plane Orchestrator.
2. **Alasan Node.js Worker Terpisah untuk Playwright:**
   - Menggunakan official `mcr.microsoft.com/playwright` (Node.js 24 + Chromium) memastikan dukungan penuh fitur trace/video/network interception (`page.route`) tanpa keterbatasan `playwright-go`.
   - Worker membaca `/work/spec.json`, memvalidasi kontrak secara ketat sesuai versi, mengeksekusi skenario atau turn secara deterministik, menerapkan DOM masking pada input sensitif, menulis `/work/out/result.json` + screenshot/video/HAR/log, lalu keluar (`exit 0`).

---

## 2. Strategi Versioning Kontrak Worker (`WC-01`: `"1.0"` Immutable vs `"1.1"`)

### 2.1 Audit Ground Truth Kontrak `"1.0"` Saat Ini
Kontrak aktual di `packages/contracts/schemas/job-spec.v1.schema.json`, `worker-result.v1.schema.json`, `sentriq-v1.yaml` (`WorkerResultSubmissionRequest`, `ExecutionOutcome`), serta consumer `apps/api/internal/execution/{builder.go,ingestion.go}` dan `workers/automation-playwright/src/spec.ts`:
- Mematok `"schema_version": { "const": "1.0" }` secara ketat (`builder.go:21`, `ingestion.go:270`, `spec.ts:31`, `sentriq-v1.yaml:4702`).
- Menetapkan `"additionalProperties": false` pada root maupun sub-objek (`runtime`, `target`, `scope`, `scenarios[]`, `steps[]`, `AutomationStepResult`, `AutomationTestCaseResult`, `ExplorationObservation`) dan `json.Decoder.DisallowUnknownFields()` pada parser Go.
- **Kesimpulan Desain:** Menambahkan field baru secara langsung sebagai properti opsional ke dalam skema `"1.0"` **tidak valid dan akan ditolak** oleh JSON Schema validator maupun consumer Go/TypeScript yang sudah ada.

### 2.2 Skema Minor Version `"1.1"` & Aturan Explicit Version Dispatch
Selama fase dokumentasi ini file schema `.json` aktual **tidak diubah**. Pada fase implementasi (`E5-T03b`/`E6-T02b`), diterapkan strategi **Immutable `"1.0"` + Minor Extension `"1.1"`**:

1. **Immutability `"1.0"` (Legacy & Static Jobs):**
   - `job-spec.v1.schema.json` (`"1.0"`) dan `worker-result.v1.schema.json` (`"1.0"`) dipertahankan utuh tanpa perubahan field/enum untuk job statis existing (`exploration` pasif legacy, `functional` 3-klasifikasi, `auto_registration`, `zap`, `nuclei`, `source_audit`, `pdf_renderer`).
2. **Ekstensi Kontrak `"1.1"` (`job-spec.v1_1.schema.json` & `worker-result.v1_1.schema.json`):**
   - **`job-spec` (`schema_version: "1.1"`):**
     - `runtime`: menambah `control_dir` (`"^/work/control$"`), `ipc_dir` (`"^/work/out/ipc$"`).
     - Root opsional: `autonomous_envelope` (menyertakan `mode`, `allowed_hosts`, `include_paths`, `exclude_paths`, `allowed_methods`, `mutation_policy`, `max_pages`, `max_reasoning_steps`, `max_replans`, `repeat_state_limit`, `authorized_account_ids`), serta `discovery_mode` (`"passive_bfs" | "comprehensive_dom_ax"`).
     - `scenarios[].classification`: diperluas menjadi `["Positive", "Negative", "Boundary", "Edge Case"]`.
   - **`worker-result` (`schema_version: "1.1"`):**
     - `outcome`: diperluas menjadi `["Passed", "Failed", "Skipped", "Error", "Blocked"]` *(disertai `blocked_reason` top-level opsional dan migrasi forward-only `00014` pada `execution_results.outcome` + `sentriq-v1.yaml` sehingga job-level wall seperti CAPTCHA/auth block dapat dibedakan jelas dari `Failed`/`Error`, sementara `"1.0"` tetap menggunakan `["Passed","Failed","Skipped","Error"]` dengan `BLOCKED` pada level item).*
     - `items[]`: mendukung payload inventori terstruktur `discovered_pages[]` (`canonical_url`, `state_hash`, `scope_status`, `out_of_scope_reason`, `auth_context`) dan `interactive_elements[]` (`element_uid`, `element_type`, `accessible_name`, `locator_strategy`, `parent_component`, `associated_journey`, `is_visible`, `is_enabled`, `scope_status`, `out_of_scope_reason`, `disposition_status` awal `PENDING` atau `BLOCKED`/`INACCESSIBLE` dengan alasan — tanpa `TESTED`/`DISCOVERED`).
3. **Version Negotiation, Validation, Rejection, & Migration Policy:**
   - **Builder Selection (`builder.go`):** Memancarkan `"1.0"` untuk job statis `v1.2` tanpa fitur baru, dan `"1.1"` saat job memakai `autonomous_envelope` (`v1.3`), comprehensive DOM/AX inventory, `'Edge Case'`, atau job-level `Blocked` support.
   - **Worker Negotiation & Rejection (`spec.ts` / Runtime):** Worker mendeklarasikan `supported_contract_versions` (mis. `["1.0", "1.1"]`). `validateJobSpec` melakukan `switch (raw.schema_version)` secara eksplisit dan menolak fail-closed (`SpecValidationError`) jika versi tidak dikenal, jika field `"1.1"` muncul pada spec `"1.0"`, atau jika ada properti tak dikenal (`additionalProperties: false`).
   - **Control Plane Dispatch (`ingestion.go`):** Melakukan `switch payload.SchemaVersion`: cabang `"1.0"` tetap memakai parser legacy yang menolak `outcome == "Blocked"` dan `'Edge Case'`; cabang `"1.1"` memvalidasi terhadap skema `v1_1` dan meng-ingest `discovered_pages`, `interactive_elements`, serta job-level `"Blocked"`. Versi lain ditolak `422 ErrInvalidResultPayload`.
   - **Migration Policy:** Worker ZAP/Nuclei/SourceAudit/PDF dan test suite `"1.0"` tetap beroperasi paralel tanpa rewrite paksa; migrasi worker Playwright mendukung `"1.0"` dan `"1.1"` sekaligus selama masa transisi.

### 2.3 Ringkasan Struktur Dasar `"1.0"` (Baseline Eksisting) & `"1.1"` (Planned)
*(Skema aktual `"1.0"` tersimpan di [job-spec.v1.schema.json](file:///home/rylight/Documents/Kerja%20Praktik/packages/contracts/schemas/job-spec.v1.schema.json) dan [worker-result.v1.schema.json](file:///home/rylight/Documents/Kerja%20Praktik/packages/contracts/schemas/worker-result.v1.schema.json).)*

---

## 3. Worker Lifecycle, Timeout, Cancellation, & Retry

1. **State Flow:** `Queued` → `Validating` → `Running` → `Collecting` → `Analyzing` → `Completed` (atau `Failed` / `TimedOut` / `Cancelled`).
2. **Pre-Spawn Validation (`Validating`):**
   - Verifikasi ulang atomik `approvals.status == 'Approved'`, `expires_at > NOW()`, dan `plan_hash` di DB.
   - Daftarkan rule proxy sementara (`execution_id`, `proxy_token`, `allowed_hosts`, `private_lab_endpoints`, `exclude_paths`, `max_rps`) ke Controlled Egress Proxy.
3. **Timeout & Cancellation:**
   - Go goroutine menjalankan `ContainerWait` dalam `context.WithTimeout(ctx, timeout_seconds)`.
   - Jika timeout terlampaui atau QA Engineer memanggil `POST /executions/{id}/cancel`, Execution Manager langsung memanggil `ContainerKill(SIGKILL)` → mencabut rule di Egress Proxy → wipe secret temp dir → update status DB menjadi `TimedOut` / `Cancelled` → publish event terminal SSE.
4. **Zero-Contact Retry (`ADR-010`):**
   - Jika container gagal sebelum request pertama melewati Egress Proxy (`target_contacted == false`), QA Engineer dapat memanggil `POST /executions/{id}/retry` untuk membuat job baru (`attempt_number = 2`, `parent_execution_id = J1.id`).
   - Jika Egress Proxy sudah mencatat `target_contacted = true`, retry otomatis diblokir (`409 TARGET_ALREADY_CONTACTED`).

---

## 4. Isolasi Docker & Controlled Egress Proxy

### 4.1 Parameter Docker Wajib per Worker
| Worker | Image Base | Network | RAM / CPU Limit | Pengaturan Khusus |
|---|---|---|---|---|
| **Playwright** | `mcr.microsoft.com/playwright` (pinned digest) | `sentriq-worker-internal` | `2 GiB` / `2 CPU` | `--shm-size=1g`, `--read-only`, `tmpfs /tmp:256m`, non-root, `--cap-drop=ALL`, `--pids-limit=256`; mendukung Accessibility Tree + DOM discovery tanpa batas 60 kontrol, authenticated discovery independen dari OTP (`E6-T02c`), serta staged turn IPC (`ADR-017`) |
| **OWASP ZAP** | `ghcr.io/zaproxy/zaproxy:stable` (pinned digest) | `sentriq-worker-internal` | `3.5 GiB` / `2 CPU` | `-Xmx2560m`, serial semaphore = 1, Automation Framework YAML `:ro` |
| **Nuclei** | `ghcr.io/projectdiscovery/nuclei` (pinned digest) | `sentriq-worker-internal` | `1 GiB` / `2 CPU` | Templates `:ro`, `-duc`, `-rl <scope.max_rps>` |
| **Source Audit** | Custom runner (Git RO + Gitleaks + Semgrep) | `sentriq-worker-internal` | `1.5 GiB` / `2 CPU` | Tanpa compiler/build tool target, `SEMGREP_SEND_METRICS=off` |
| **PDF Renderer** | Headless Chromium minimal | **`--network=none`** | `1 GiB` / `1 CPU` | Tanpa akses jaringan sama sekali; input HTML bundle `:ro` (ADR-013) |

### 4.2 Implementasi Controlled Egress Proxy (Go)
- Berjalan di container terpisah yang terhubung ke:
  1. `sentriq-worker-internal` (`internal: true`) — menerima HTTP/CONNECT dari worker.
  2. `sentriq-egress-external` (untuk target internet / `github.com`).
  3. `sentriq-lab-targets` (khusus untuk target dengan `is_private_lab = true`).
- **Urutan Penegakan per Request:**
  1. Autentikasi `Proxy-Authorization` (`execution_id` + ephemeral token).
  2. Cek `Host` terhadap `allowed_hosts` dan `path` terhadap `exclude_paths` (serta `include_paths` bila mode HTTP non-CONNECT).
  3. Resolusi DNS sendiri oleh proxy.
  4. Di dalam `net.Dialer.Control(network, address, c)`:
     - Parse IP & port tujuan akhir.
     - Tolak mutlak `169.254.0.0/16`, `127.0.0.0/8`, `::1`, dan port layanan SENTRIQ (`8090`, `5432`, `11434`).
     - Jika target `is_private_lab == false`: tolak seluruh RFC1918 (`10/8`, `172.16/12`, `192.168/16`), `100.64/10`, `fc00::/7`.
     - Jika target `is_private_lab == true`: izinkan **hanya** jika pasangan `(host, ip, port)` persis ada di `private_lab_endpoints` (subnet `sentriq-lab-targets`).
  5. Update atomik `execution_jobs.target_contacted = true` di PostgreSQL sebelum byte pertama diteruskan.

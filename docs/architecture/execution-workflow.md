# SENTRIQ — Execution & Approval Workflow (v1.4)

**Status:** Reconciled Pre-Implementation Baseline — System Design v1.4 *(Diselaraskan dengan **ADR-015**, **ADR-016**, **ADR-017**, **WC-01**, **API-01**, serta kode aktual `apps/api/internal/planhash/`)*  
Dokumen ini mendefinisikan alur eksekusi end-to-end, kontrak governance `plan_hash` dual-version (`"1.2"` static vs `"1.3"` autonomous_envelope), pemisahan alur AI planning, protokol reasoning loop Orchestrator–Worker, aturan retry zero-contact, dan penanganan kegagalan worker.

---

## 1. Aturan Canonical Execution Plan Hash, TTL, Reuse, & Invalidation

### 1.1 Perhitungan `plan_hash` (`schema_version`: `"1.2"` Static vs `"1.3"` Autonomous)

Seluruh `plan_hash` dihitung oleh `apps/api/internal/planhash/` menggunakan **SHA-256** (64-hex lowercase) atas **RFC 8785 JSON Canonicalization Scheme (`github.com/gowebpki/jcs`)** tanpa HTML escaping (`SetEscapeHTML(false)`):

- **Pemilihan Versi Deterministik & Kompatibilitas Mundur (`ADR-016`):**
  1. **Mode Statis (`schema_version = "1.2"` — Implementasi Aktual `planhash.SchemaVersion`):** Dipakai untuk `exploration` (statis), `functional`, `auto_registration`, `passive`, `active`, dan `static_ai`. Struct `PlanDetailSnapshot` **wajib tidak menyertakan key `autonomous_envelope`** (`autonomous_envelope == nil` / `omitempty`) agar byte serialisasi RFC 8785 dan nilai `plan_hash` historis tetap **100% kompatibel mundur**.
  2. **Mode Otonom (`schema_version = "1.3"`):** Dipakai khusus bila mode adalah `autonomous_discovery`, `autonomous_testing`, atau `autonomous_hybrid`. `autonomous_envelope` wajib non-null, berisi tepat 11 field batas otorisasi terkanonisasi (slice non-nil `[]` bila kosong; himpunan tak berurutan `allowed_hosts`, `allowed_methods`, dan `authorized_account_ids` diurutkan deterministik). `BuildPlanHash` menolak `"1.2"` dengan `autonomous_envelope != nil` dan menolak `"1.3"` dengan `autonomous_envelope == nil`.

```json
{
  "schema_version": "1.2 | 1.3",
  "project_id": "uuid",
  "target": {
    "id": "uuid",
    "type": "web_url | github_repo",
    "canonical_url": "https://staging.example.test",
    "default_branch": "main-or-null",
    "is_private_lab": false,
    "private_lab_endpoints": [],
    "authorization_status": "declared_authorized",
    "has_auth_config": true
  },
  "scope": {
    "allowed_hosts": ["staging.example.test"],
    "include_paths": ["/api/*"],
    "exclude_paths": ["/logout"],
    "allowed_methods": ["GET", "POST"],
    "allow_active_scan": false,
    "max_requests_per_sec": 10,
    "max_crawl_depth": 3,
    "repo_max_size_mb": 100,
    "repo_max_extracted_mb": 250,
    "repo_max_file_count": 15000,
    "repo_max_single_file_kb": 2048,
    "repo_exclude_globs": ["node_modules/**", "vendor/**"],
    "privacy_level": "standard",
    "allow_auto_register": false,
    "consent_policy": "reject_all"
  },
  "plan": {
    "id": "uuid",
    "version": 1,
    "module": "exploration | automation | security | source_audit",
    "scan_mode": "exploration | functional | auto_registration | passive | active | static_ai | autonomous_discovery | autonomous_testing | autonomous_hybrid",
    "tools": ["playwright"],
    "parameters": { "timeout_seconds": 600 },
    "test_cases_digest": "sha256-of-ordered-test-cases",
    "autonomous_envelope": {
      "mode": "autonomous_discovery | autonomous_testing | autonomous_hybrid",
      "allowed_hosts": ["staging.example.test"],
      "include_paths": ["/api/*"],
      "exclude_paths": ["/logout"],
      "allowed_methods": ["GET", "POST"],
      "mutation_policy": "read_only | form_test_bounded",
      "max_pages": 50,
      "max_reasoning_steps": 60,
      "max_replans": 5,
      "repeat_state_limit": 3,
      "authorized_account_ids": []
    }
  }
}
```
*(Catatan kanonikal: kunci `autonomous_envelope` pada diagram di atas **hanya hadir pada `schema_version = "1.3"`** dan **dihilangkan sepenuhnya** pada `schema_version = "1.2"`; kontrak lama `packages/contracts/schemas/canonical-execution-plan.v1.schema.json` yang masih menyebut `"1.0"` dan `"scenarios_digest"` dijadwalkan sinkronisasi ke `1.2`/`1.3` saat implementasi `E4-T02b`.)*

> **Invarian Replanning & Delta Scenarios (`ADR-016`):** Pada mode `autonomous_*`, replanning hanya diizinkan di dalam batas `autonomous_envelope` yang di-hash di atas (`allowed_hosts`, `include_paths`, `exclude_paths`, `allowed_methods`, `mutation_policy`, `max_pages`, `max_reasoning_steps`, `max_replans`, `repeat_state_limit`, `authorized_account_ids`). Kebutuhan perluasan apa pun memicu `409 ENVELOPE_EXPANSION_REQUIRES_APPROVAL` dan wajib mendapat plan + `plan_hash` + QA Approval baru. Skenario delta yang muncul saat replanning hanya direkam sebagai `autonomous_turns`, `evidence`, dan draft `test_cases (review_status = 'ai_suggested')`, **tidak pernah** menulis `test_case_executions` tanpa QA review (`trg_tc_exec_require_approved` dari migrasi `00010` tetap dipertahankan penuh).

### 1.2 Kebijakan TTL, Reuse, dan Invalidation

| Aturan | Spesifikasi Desain (Final v1.1) | Status |
|---|---|---|
| **TTL Approval (`expires_at`)** | **24 jam** sejak `decided_at` (`Approved`). Background sweeper menandai `Expired` bila lewat batas waktu. | **FINAL** |
| **Reuse Approval (`max_executions`)** | **Single-Use (`max_executions = 1`)**: satu approval hanya berlaku untuk satu eksekusi. | **FINAL** |
| **Aturan Infra-Error Retry** | Retry hanya diizinkan jika worker gagal **sebelum** request pengujian dikirim ke target (`target_contacted = false`, maks 1x retry). Jika request sudah dikirim ke target (`target_contacted = true`), **retry memerlukan approval baru**. Setiap retry membuat row `execution_jobs` baru (`id` baru, `parent_execution_id`, `attempt_number = 2`) dan audit log tersendiri. | **FINAL** |
| **Automatic Invalidation** | Setiap `PATCH/PUT/DELETE` pada `project_targets`, `target_scopes`, `test_plans`, atau `test_cases` dalam satu transaksi DB langsung menandai seluruh approval `Pending Approval` dan `Approved` terkait menjadi **`Invalidated`**, mengisi `invalidated_at`, dan menulis `approval.invalidated` ke `audit_logs`. | **MANDATORY (PRD 4.3)** |
| **Dual Verification Gate** | Verifikasi `approval.status == 'Approved' && expires_at > NOW() && (executions_used < 1 OR zero-contact retry eligible) && approval.plan_hash == recomputeHash(plan)` dijalankan **dua kali**: (1) saat `POST /approvals/{id}/execute` (atau `/retry`), dan (2) secara atomik oleh Execution Manager sesaat sebelum `docker create`. | **MANDATORY (PRD 7.1)** |

---

## 2. Sequence Diagrams

### A. Pembuatan Test Case & Test Plan AI sampai Approval (`API-01`)

```mermaid
sequenceDiagram
    actor QA as QA Engineer
    participant Web as React Frontend
    participant API as Go Control Plane
    participant Orch as AI Orchestrator (QA/Security Agent)
    participant Router as Model Router + Privacy Gate
    participant LLM as Cloud / Local AI
    participant DB as PostgreSQL

    alt Jalur 1: Grounded Test Case Generation dari Exploration Nyata
        QA->>Web: Pilih exploration selesai & klik "Generate Test Cases"
        Web->>API: POST /explorations/{explorationId}/generate-test-cases
        API->>DB: Baca discovered_pages, interactive_elements (ACTIVE & IN_SCOPE), target_scopes
        API->>Orch: GenerateGroundedCases(pages, elements, scope, objective)
    else Jalur 2: Project-Level Plan Workflow (Wajib Exploration untuk Automation)
        QA->>Web: Pilih target & minta AI generate draft plan
        Web->>API: POST /projects/{id}/ai/generate-plan
        API->>DB: Baca target, scope, privacy_level (+ validasi exploration_id jika module=automation)
        API->>Orch: GeneratePlan(shared QA/Security workflow service)
    end
    Orch->>Router: Route(task, privacy_level)
    Router->>LLM: Prompt terstruktur (untrusted DOM delimiter, tanpa secret/credential)
    LLM-->>Router: Structured JSON scenarios + element disposition mappings
    Router-->>Orch: Schema- & Locator-grounded output
    Orch-->>API: Draft test_cases (ai_suggested) + test_case_element_links + draft test_plans
    API->>API: Hitung canonical plan_hash (SHA-256 RFC 8785 v1.2/v1.3)
    API->>DB: Simpan test_cases (ai_suggested), test_case_element_links, test_plans (draft), ai_sessions
    API-->>Web: 201 Draft Plan / Test Cases + plan_hash + Element Accounting Summary
    QA->>Web: Tinjau & approve test_cases (review_status=approved) + disposition elemen
    QA->>Web: Klik "Submit for Approval"
    Web->>API: POST /test-plans/{planId}/approvals
    API->>DB: Insert approvals (status="Pending Approval", plan_hash, plan_snapshot)
    API->>DB: Insert audit_logs ("approval.requested")
    QA->>Web: Periksa diff & klik "Approve"
    Web->>API: POST /approvals/{approvalId}/approve (expected_plan_hash)
    API->>DB: Update approvals -> "Approved", set expires_at, insert audit_logs
    API-->>Web: 200 Approved
```

---

### B. Eksekusi Playwright melalui Docker Worker

```mermaid
sequenceDiagram
    actor QA as QA Engineer
    participant Web as React Frontend
    participant API as Go API
    participant DB as PostgreSQL
    participant Exec as Execution Manager
    participant Proxy as Controlled Egress Proxy
    participant PW as Playwright Docker Worker
    participant Store as Evidence Storage

    QA->>Web: Klik "Run Execution"
    Web->>API: POST /approvals/{id}/execute
    API->>DB: TX: Cek Approved, belum Expired, kuota < max, hash cocok
    API->>DB: Increment executions_used, Insert execution_jobs (status=Queued)
    API-->>Web: 202 Accepted (execution_id)
    Web->>API: GET /executions/{id}/events (SSE)

    Exec->>DB: Poll FOR UPDATE SKIP LOCKED (status=Queued -> Validating)
    Exec->>DB: Re-compute plan_hash & verifikasi ulang approval
    Exec->>Proxy: Register job egress allowlist (allowed_hosts, exclude_paths)
    Exec->>Store: Buat /jobs/{id}/spec.json (:ro) & /evidence/{id}/out (:rw)
    Exec->>PW: Docker Create & Start (net=internal, mem=2G, shm=1G, timeout=600s)
    Exec-->>Web: SSE status: Running

    PW->>PW: Jalankan skenario Playwright, page.route() blok out-of-scope
    PW->>Proxy: HTTP/HTTPS request target
    Proxy->>Proxy: Cek allowlist + resolve DNS + blok IP privat/metadata
    Proxy-->>PW: Forward respons target
    PW->>Store: Tulis result.json, screenshots (.png), video (.webm), logs

    PW-->>Exec: Container Exit Code 0
    Exec->>Store: Validasi no-symlink, ukuran, hitung SHA-256 tiap artefak
    Exec->>DB: Simpan execution_results, evidence, defects (status=Analyzing)
    Exec->>API: Trigger Automation Agent analisis kegagalan (bila ada Failed)
    Exec->>DB: Update execution_jobs -> Completed, tulis audit_logs
    Exec-->>Web: SSE event: completed
```

---

### C. Eksekusi OWASP ZAP dan Nuclei dengan Scope Terbatas

```mermaid
sequenceDiagram
    participant Exec as Execution Manager
    participant DB as PostgreSQL
    participant Proxy as Controlled Egress Proxy
    participant ZAP as OWASP ZAP Container
    participant Nuc as Nuclei Container
    participant AI as Security Agent
    participant Store as Evidence Storage

    Exec->>DB: Verifikasi approval & scope (cek allow_active_scan!)
    alt scan_mode == "active" AND allow_active_scan == false
        Exec->>DB: Mark job Failed + audit_logs ("security.scope_violation")
    else Valid & Authorized
        Exec->>Proxy: Push strict target allowlist + rate_limit (max_rps)
        Exec->>Store: Tulis ZAP Automation YAML (Context include/exclude regex, passive/active policy)
        Exec->>ZAP: Run ephemeral container (mem=3.5G, net=internal, HTTP_PROXY=Proxy)
        ZAP->>Proxy: Crawl & scan sesuai Context scope
        ZAP->>Store: Tulis zap_report.json
        ZAP-->>Exec: Exit 0

        Exec->>Nuc: Run ephemeral container (-u target, -rl max_rps, -jsonl, non-intrusive tags if passive)
        Nuc->>Proxy: Template HTTP probes
        Nuc->>Store: Tulis nuclei_results.jsonl
        Nuc-->>Exec: Exit 0

        Exec->>Exec: Deduplikasi fingerprint, petakan severity (Critical..Informational), redact secret
        Exec->>AI: Analisis evidence & false-positive confidence classification
        Exec->>DB: Simpan security_findings & evidence (terpisah dari defects!)
        Exec->>DB: Update job -> Completed
    end
```

---

### D. Source-Code Audit melalui GitHub Read-Only

```mermaid
sequenceDiagram
    participant Exec as Execution Manager
    participant Proxy as Controlled Egress Proxy
    participant GitHub as GitHub API / Git HTTPS
    participant AuditW as Source Audit Worker Container
    participant Router as Model Router + Privacy Gate
    participant LocalAI as Ollama (qwen2.5-coder:3b)
    participant CloudAI as Cloud AI Adapter
    participant DB as PostgreSQL

    Exec->>DB: Verifikasi approval (repo_url + pinned commit_sha + scope)
    Exec->>AuditW: Spawn container (read-only rootfs, no build/exec tools)
    AuditW->>Proxy: Fetch tarball / shallow clone --depth=1 (read-only PAT if private)
    Proxy->>GitHub: HTTPS GET (hanya domain github.com/api.github.com)
    GitHub-->>AuditW: Source archive
    AuditW->>AuditW: Validasi ukuran <= repo_max_size_mb, tolak symlink traversal, hapus .git hooks
    AuditW->>AuditW: Jalankan Gitleaks (secrets) + Semgrep (risky patterns) secara offline
    AuditW-->>Exec: Output JSON temuan deterministik + peta file

    Exec->>Router: Source Audit Agent (mengacu 6 fase Cloudflare Security Audit Skill)
    Note over Router,LocalAI: File dengan temuan secret / privacy=confidential DIPAKSA ke Local AI
    Router->>LocalAI: Pre-screen & klasifikasi file sensitif (kode ter-redact)
    LocalAI-->>Router: Candidate triage
    alt privacy_level == "standard"
        Router->>CloudAI: Cross-file boundary & candidate verification (hanya snippet ter-redact)
        CloudAI-->>Router: Verified candidates + rationale + remediation
    end
    Exec->>DB: Simpan source_audit_findings (file_path, line_start, verdict, severity)
    Note over Exec,DB: Temuan tanpa bukti konkret ditandai verdict="needs_validation" (severity=NULL)
```

---

### E. Perubahan Execution Plan setelah Approval (Invalidation Flow)

```mermaid
sequenceDiagram
    actor QA as QA Engineer
    participant Web as React Frontend
    participant API as Go Control Plane
    participant DB as PostgreSQL
    participant Exec as Execution Manager

    Note over QA,DB: Kondisi awal: Approval A1 berstatus "Approved" dengan plan_hash = H1
    QA->>Web: Edit exclude_paths di Target Scope (atau edit skenario Playwright)
    Web->>API: PUT /targets/{targetId}/scope
    API->>DB: BEGIN TRANSACTION
    API->>DB: Update target_scopes
    API->>DB: Recompute plan_hash untuk seluruh test_plans terdampak -> H2 (H2 != H1)
    API->>DB: Update test_plans SET plan_hash = H2, version = version + 1
    API->>DB: Update approvals SET status = 'Invalidated', invalidated_at = NOW() WHERE status IN ('Pending Approval','Approved') AND test_plan_id IN (...)
    API->>DB: Insert audit_logs ("approval.invalidated", old_hash=H1, new_hash=H2)
    API->>DB: COMMIT
    API-->>Web: 200 OK (invalidated_approval_ids: [A1])

    opt Skenario Race Condition: User/Client mencoba eksekusi memakai A1
        Web->>API: POST /approvals/A1/execute
        API->>DB: Cek status A1 -> "Invalidated"
        API->>DB: Insert audit_logs ("execution.blocked_invalidated_approval")
        API-->>Web: 409 Conflict (APPROVAL_INVALIDATED - Re-approval required)
    end
```

---

### F. Worker Timeout, Crash, Retry, dan Pembatalan

```mermaid
sequenceDiagram
    actor QA as QA Engineer
    participant API as Go API
    participant Exec as Execution Manager
    participant Docker as Docker Engine
    participant DB as PostgreSQL

    alt Case 1: Worker Timeout
        Exec->>Docker: Container berjalan melewati timeout_seconds
        Exec->>Docker: ContainerKill (SIGKILL) + ContainerRemove
        Exec->>DB: Update execution_jobs -> TimedOut, finished_at=NOW()
        Exec->>DB: Collect partial logs jika aman, tulis audit_logs ("execution.timed_out")
        Exec-->>QA: SSE event: status=TimedOut
    else Case 2: Worker Crash / OOM & Aturan Retry
        Docker-->>Exec: Container exited code 137 / Infra error
        Exec->>Docker: Cleanup container & temp job dir
        Exec->>DB: Update execution_jobs (J1) -> Failed, catat audit_logs ("execution.failed")
        Note over Exec,DB: Data proyek & tabel findings lain tetap utuh (NFR-008)
        alt J1.target_contacted == false AND attempt_number == 1 AND approval masih Approved/belum Expired
            QA->>API: POST /executions/J1/retry
            API->>DB: Insert execution_jobs baru (J2, parent_execution_id=J1, attempt_number=2)
            API->>DB: Insert audit_logs ("execution.retry_queued", execution_id=J2)
            API-->>QA: 202 Accepted (new execution_id=J2)
        else J1.target_contacted == true (request sudah dikirim ke target)
            QA->>API: POST /executions/J1/retry
            API->>DB: Insert audit_logs ("execution.retry_blocked_target_contacted")
            API-->>QA: 409 Conflict (Wajib mengajukan Approval baru)
        end
    else Case 3: Pembatalan oleh QA Engineer
        QA->>API: POST /executions/{id}/cancel
        API->>DB: Update status -> Cancelled (atau signal cancel token ke Exec)
        Exec->>Docker: Stop/Kill container jika sedang Running
        Exec->>DB: Tulis audit_logs ("execution.cancelled")
        Exec-->>QA: SSE event: status=Cancelled
    end
```

---

### G. Autonomous Execution Loop (`Observe → Think → Act → Verify → Replan`, ADR-016 & ADR-017)

```mermaid
sequenceDiagram
    actor QA as QA Supervisor
    participant API as Go Control Plane
    participant Orch as AI Orchestrator
    participant Exec as Execution Manager
    participant PW as Playwright Worker (--internal, 10001:10001)
    participant DB as PostgreSQL

    Note over QA,DB: QA menyetujui plan berisi autonomous_envelope terikat plan_hash v1.3
    QA->>API: POST /approvals/{id}/execute
    Exec->>PW: Spawn container + /work/spec.json (v1.1 :ro) + /work/control (:ro 0555) + /work/out (:rw)
    opt Authenticated Exploration (`authorized_account_ids` non-empty — independen dari OTP)
        PW->>PW: Login memakai /work/secrets/target_account.json (0400)
    end
    loop Turn seq = 1 .. envelope.max_reasoning_steps
        PW->>PW: Observe DOM + AX Tree + Screenshot + Console/XHR
        PW-->>Exec: Write .tmp -> fsync -> atomic rename /work/out/ipc/obs_<seq>.json (<=256 KiB)
        Exec->>Exec: os.Root + O_NOFOLLOW|O_NONBLOCK + S_ISREG + quota + monotonic seq + binding check
        Exec->>DB: Insert autonomous_turns (turn_state=OBSERVED)
        Exec->>Orch: Think & Replan (Untrusted Delimiter + QA/Automation Agent via Model Router)
        Orch->>Exec: Validate Tool-Call vs autonomous_envelope & target_scopes
        alt Membutuhkan perluasan domain/path/method/budget/mutation/account
            Exec->>DB: Update autonomous_turns (ENVELOPE_STOP) + audit_logs ("execution.envelope_expansion_blocked")
            Exec-->>PW: Atomic write .tmp -> fsync -> rename /work/control/cmd_<seq>.json (0444 :ro, action="stop")
        else Valid di dalam Envelope
            Exec->>DB: Update autonomous_turns (turn_state=CMD_ISSUED)
            Exec-->>PW: Atomic write .tmp -> fsync -> rename /work/control/cmd_<seq>.json (0444 :ro)
            PW->>PW: Re-validate cmd (exec_id, attempt, seq, scope/envelope) -> Act + Verify deterministik
        end
    end
    PW->>Exec: Atomic write /work/out/result.json (WC-01 v1.1) + trace/screenshots
    Exec->>DB: Simpan discovered_pages (IN/OUT_OF_SCOPE), interactive_elements (PENDING/HAS_TEST_CASE/...), draft test_cases (ai_suggested), test_case_element_links, & audit_logs
    Note over Exec,DB: Skenario delta TIDAK PERNAH menulis test_case_executions sebelum QA approve (trg_tc_exec_require_approved tetap aktif)
```

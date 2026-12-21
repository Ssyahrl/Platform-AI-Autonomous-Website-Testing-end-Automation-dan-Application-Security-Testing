# SENTRIQ — Hybrid AI Architecture (v1.4)

**Status:** Reconciled Pre-Implementation Baseline — System Design v1.4 *(Aligned with `ADR-015`, `ADR-016`, `ADR-017`, `WC-01`, `API-01`, & [SENTRIQ_AUTONOMOUS_PRODUCT_ALIGNMENT_AUDIT.md](../audits/SENTRIQ_AUTONOMOUS_PRODUCT_ALIGNMENT_AUDIT.md))*  
**Basis Hardware Terukur (Feasibility Audit + Revisi Hardware):**  
- GPU Diskrit: NVIDIA GeForce RTX 3050 6GB (**`~5.6 GiB` usable VRAM** tersedia via Ollama `0.40.3` CUDA)  
- System RAM: **`16 GB` physical RAM**  
- Model Lokal Terpasang: `qwen2.5-coder:3b` (1.9 GB), `llama3.2:3b` (2.0 GB), `qwen3:4b` (2.5 GB)

---

## 1. Arsitektur & Alur Kerja Hybrid AI

```mermaid
flowchart TB
    QA["QA Engineer\n(AI Assistant / Module Trigger)"]
    API["Go Control Plane API"]

    subgraph AILayer["Go AI Layer (No Direct Worker Execution Access)"]
        Orch["AI Orchestrator\n(Task Decomposition & Context Builder)"]
        Agents["5 Internal Agents\nQA | Automation | Security | SourceAudit | Reporting"]
        Gate["Privacy & Secret Sanitizer Gate\n(NFR-014)"]
        Router["AI Model Router\n(Policy + Context Size + Availability)"]
        CloudAdp["Cloud AI Adapter\n(Gemini / OpenAI-Compat / Anthropic)"]
        LocalAdp["Ollama Local Adapter\n(127.0.0.1:11434)"]
    end

    PlanDraft["Draft test_plans / Analysis\n(Persisted to PostgreSQL)"]
    Approval["Human Approval Gate\n(Mandatory before Execution)"]

    QA --> API --> Orch
    Orch --> Agents
    Agents --> Gate --> Router
    Router -->|"Complex Reasoning / Large Context\n(Only sanitized & standard privacy)"| CloudAdp
    Router -->|"Classification / Sensitive Data /\nShort Code Triage (<=8k ctx)"| LocalAdp
    Agents --> PlanDraft --> Approval
```

> **Invarian Governance & Prioritas Agent (`ADR-016`, `ADR-017`):** Tidak satu pun agent maupun AI Orchestrator memiliki akses ke Docker Engine API atau izin mengubah/menyetujui `plan_hash`. Pada mode otonom, AI Orchestrator menjalankan loop **`Observe → Think → Act → Verify → Replan`** dari dalam Go Control Plane melalui staged IPC (`cmd_<seq>.json` pada mount `:ro`) yang tervalidasi ketat terhadap `autonomous_envelope` ber-approval. **Prioritas Implementasi Agent:** **`QA Agent` & `Automation Agent` (`E7-T03`, P0) wajib diimplementasikan dan diverifikasi lebih dahulu** sebelum `Security Agent` (`E8`), `Source Audit Agent` (`E9`), dan `Reporting Agent` (`E10`).

### 1.1 Reasoning Loop & Tool-Calling Protocol (`Observe → Think → Act → Verify → Replan`)
1. **Observe:** Execution Manager membaca `/work/out/ipc/obs_<seq>.json` (`os.Root` + `O_NOFOLLOW | O_NONBLOCK`, `S_ISREG`, `<= 256 KiB`, `seq == expected_obs_seq`, terikat `execution_id` & `attempt_number`) berisi URL, `state_hash`, AX-Tree snapshot ter-sanitasi, delta DOM interaktif (`IN_SCOPE` / `OUT_OF_SCOPE`), status aksi sebelumnya, dan referensi screenshot.
2. **Think:** AI Orchestrator membungkus observasi dalam delimiter *untrusted target* (`<<<UNTRUSTED_TARGET_DOM>>>`), memilih model via `router.Router` (Cloud untuk reasoning/planning kompleks, Ollama untuk klasifikasi/triage singkat atau data `confidential`), lalu menghasilkan output terstruktur bertipe **`turn_tool_call.v1`** (`thought`, `action`, `target_locator`, `element_uid`, `value_ref`, `expected`, `replan_reason`, `delta_test_cases[]`). Peran `QA Agent` berfokus pada desain/replan delta skenario berbasis inventori, sedangkan `Automation Agent` hanya menganalisis hasil eksekusi setelah run selesai (tidak pernah menulis atau mengubah `PASS/FAIL`).
3. **Act:** Go Orchestrator memvalidasi tool-call (`goto`, `click`, `fill`, `select`, `press`, `expand_ui`, `assert`, `capture_state`, `authenticate`, `stop`) terhadap `autonomous_envelope` (`allowed_hosts`, `include_paths`, `exclude_paths`, `allowed_methods`, `mutation_policy`, `max_pages`, `max_reasoning_steps`, `max_replans`, `repeat_state_limit`, `authorized_account_ids`) & `target_scopes`. Hanya aksi sah yang ditulis atomik (`.tmp` → `fsync` → `rename`) ke `/work/control/cmd_<seq>.json` (`:ro` `0444`), lalu worker memvalidasi ulang `execution_id`, `attempt_number`, `seq`, & scope sebelum memanggil Playwright.
4. **Verify:** Playwright Worker mengeksekusi aksi deterministik + assertion; status `PASS`/`FAIL`/`BLOCKED`/`SKIPPED`/`ERROR` berasal mutlak dari eksekutor worker dan `test_case_executions`, bukan klaim LLM maupun `disposition_status`.
5. **Replan:** Jika muncul elemen/modal/alur baru di dalam `autonomous_envelope`, Orchestrator memperbarui `discovered_pages`, `interactive_elements`, serta menghasilkan kandidat draft `test_cases (review_status = 'ai_suggested')` + `test_case_element_links` terikat `max_replans` & `repeat_state_limit`. Skenario delta **tidak pernah** langsung dieksekusi ke `test_case_executions` (menjaga `trg_tc_exec_require_approved`). Jika tindakan membutuhkan perluasan host, path, method, budget, akun, atau mutation policy, loop berhenti aman (`409 ENVELOPE_EXPANSION_REQUIRES_APPROVAL`) untuk meminta plan revisi + QA Approval baru.

---

## 2. Model Routing Policy (Selaras PRD 3.2 & Hardware Lokal)

> **Catatan Kredensial Cloud AI:** Sistem menggunakan **Provider-Agnostic Adapter Pattern** (`LLMProvider`) dengan **Gemini API** sebagai kandidat provider primer, tanpa mengunci implementasi ke satu vendor. **Langganan aplikasi konsumen Gemini (web/app subscription) tidak boleh diasumsikan sebagai akses API** — integrasi wajib menggunakan kredensial API resmi (API Key / Billing Account) yang terdaftar di `ai_model_configs` dan selalu melewati Model Router + Privacy Gate.

| Jenis Tugas | Agent | Model Primer | Fallback | Alasan Teknis |
|---|---|---|---|---|
| **Test planning kompleks** (UI flow, multi-step Playwright) | `QA Agent` | **Cloud AI** (`gemini-2.5-pro` / setara) | `qwen3:4b` (mode template sederhana saja) | Memerlukan struktur JSON kompleks & pemahaman alur bisnis; model 3B–4B lokal rawan halusinasi selector. |
| **Analisis hasil automation** (triage error vs bug) | `Automation Agent` | **Hybrid:** `qwen3:4b` (klasifikasi awal) → **Cloud AI** (root-cause DOM/log besar) | `qwen3:4b` | Log pendek (<4k token) cepat diproses lokal; stack trace + DOM snapshot besar butuh Cloud AI. |
| **Perencanaan & analisis security testing** (ZAP/Nuclei) | `Security Agent` | **Hybrid:** `qwen3:4b` (dedup/triage alert) → **Cloud AI** (korelasi evidence & mitigasi) | `qwen3:4b` | Ratusan alert noisy disaring lokal dahulu untuk menghemat biaya token Cloud AI. |
| **Analisis source code** (GitHub audit) | `Source Audit Agent` | **Hybrid:** Static analyzer + `qwen2.5-coder:3b` (pre-screen per file / confidential) → **Cloud AI** (cross-file audit) | `qwen2.5-coder:3b` (per-chunk ≤4k token) | File berisi secret / `privacy_level=confidential` diproses lokal; analisis lintas-file butuh context window besar. |
| **Klasifikasi temuan** (severity/category/verdict) | `Security` / `SourceAudit` | **Local AI** (`qwen3:4b`) | Cloud AI (jika non-confidential & Ollama down) | Tugas klasifikasi terstruktur dengan prompt kecil cocok 100% di VRAM `5.6 GiB`. |
| **Pembuatan laporan komprehensif** | `Reporting Agent` | **Cloud AI** | `qwen3:4b` (ringkasan eksekutif ringkas) | Agregasi narasi lintas 3 modul membutuhkan context panjang. |
| **Pemrosesan data sensitif / confidential** | Semua Agent | **Local AI ONLY** (`qwen2.5-coder:3b` / `qwen3:4b`) | **FAIL CLOSED** (tidak boleh jatuh ke Cloud AI) | Menjamin kepatuhan **NFR-014**. |

---

## 3. Kontrak Input/Output & JSON Schema Setiap Agent

Seluruh agent berkomunikasi melalui kontrak terstruktur Go yang divalidasi dengan JSON Schema sebelum disimpan ke DB.

### 3.1 `QA Agent` *(Shared Engine untuk `/explorations/{id}/generate-test-cases` & `/projects/{id}/ai/generate-plan` — `API-01`)*
- **Input:** `project_context`, `target_metadata` (`web_url`, `auth_type`), `target_scope` (`include_paths`, `exclude_paths`), `discovered_pages`, `interactive_elements` (berstatus `discovery_status = 'ACTIVE'` & `scope_status = 'IN_SCOPE'`), `objective`.
- **Output Schema (`qa_plan_output.v1` + Element Disposition Mapping):**
  Menghasilkan skenario untuk **semua kategori wajib (`Positive`, `Negative`, `Boundary`, `Edge Case`)** serta pemetaan N:M eksplisit tiap `element_uid` (`HAS_TEST_CASE` ke satu atau lebih `scenario_codes`, atau `SKIPPED_WITH_REASON`/`BLOCKED`/`INACCESSIBLE` dengan alasan spesifik non-empty — `0` elemen `ACTIVE & IN_SCOPE` tertinggal di `PENDING` saat full-scope sign-off, dan **tanpa** nilai terlarang `TESTED` / `DISCOVERED`).
```json
{
  "type": "object",
  "required": ["plan_title", "assumptions", "scenarios", "element_dispositions"],
  "properties": {
    "plan_title": { "type": "string", "minLength": 3 },
    "assumptions": { "type": "array", "items": { "type": "string" } },
    "element_dispositions": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["element_uid", "disposition_status", "reason"],
        "properties": {
          "element_uid": { "type": "string" },
          "disposition_status": { "type": "string", "enum": ["HAS_TEST_CASE", "SKIPPED_WITH_REASON", "BLOCKED", "INACCESSIBLE"] },
          "scenario_codes": { "type": "array", "items": { "type": "string", "maxLength": 40 } },
          "reason": { "type": "string", "minLength": 3 }
        }
      }
    },
    "scenarios": {
      "type": "array",
      "minItems": 1,
      "items": {
        "type": "object",
        "required": ["code", "title", "classification", "category", "steps"],
        "properties": {
          "code": { "type": "string", "maxLength": 40, "pattern": "^(SCN|TC)-[A-Z0-9-]{3,36}$" },
          "title": { "type": "string", "minLength": 3, "maxLength": 250 },
          "classification": { "type": "string", "enum": ["Positive", "Negative", "Boundary", "Edge Case"] },
          "category": { "type": "string", "enum": ["ui", "navigation", "form", "validation", "api"] },
          "covered_element_uids": { "type": "array", "items": { "type": "string" } },
          "steps": {
            "type": "array",
            "minItems": 1,
            "items": {
              "type": "object",
              "required": ["action", "target", "expected"],
              "properties": {
                "action": { "type": "string", "enum": ["goto", "click", "fill", "select", "press", "expand_ui", "assert_text", "assert_visible", "assert", "api_request"] },
                "target": { "type": "string" },
                "value_ref": { "type": "string" },
                "expected": { "type": "string" }
              }
            }
          }
        }
      }
    }
  }
}
```
*(Catatan pemetaan aksi & schema turn: pada runtime `Observe → Think → Act`, Go Orchestrator memakai schema turn tunggal **`turn_tool_call.v1`** dengan vocabulary aksi IPC `["goto", "click", "fill", "select", "press", "expand_ui", "assert", "capture_state", "authenticate", "stop"]`.)*

### 3.2 `Automation Agent`
- **Input:** `execution_result_summary`, `failed_scenarios` (step error, console errors, network status, `evidence_ids`), serta bila eksekusi memakai mode otonom: riwayat `autonomous_turns` dan ringkasan `interactive_elements` terkait (`element_uid`, `disposition_status`, `execution_status`). **Batasan:** `Automation Agent` hanya menghasilkan analisis dan rekomendasi berbasis bukti; tidak pernah mengubah `outcome` atau `test_case_executions.status`.
- **Output Schema (`automation_analysis.v1`):**
```json
{
  "type": "object",
  "required": ["summary", "defect_analyses"],
  "properties": {
    "summary": { "type": "string" },
    "defect_analyses": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["scenario_code", "classification", "root_cause_hypothesis", "recommendation", "evidence_ids"],
        "properties": {
          "scenario_code": { "type": "string" },
          "classification": { "type": "string", "enum": ["app_defect", "flaky_selector", "environment_error", "auth_issue"] },
          "root_cause_hypothesis": { "type": "string" },
          "recommendation": { "type": "string" },
          "evidence_ids": { "type": "array", "minItems": 1, "items": { "type": "string" } }
        }
      }
    }
  }
}
```

### 3.3 `Security Agent`
- **Input:** `target_scope`, `scan_mode` (`passive`/`active`), atau raw alerts ZAP/Nuclei + `evidence_ids`.
- **Output Schema (`security_analysis.v1`):**
```json
{
  "type": "object",
  "required": ["triaged_findings"],
  "properties": {
    "triaged_findings": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["raw_alert_id", "severity", "confidence", "rationale", "remediation", "evidence_ids"],
        "properties": {
          "raw_alert_id": { "type": "string" },
          "severity": { "type": "string", "enum": ["Critical", "High", "Medium", "Low", "Informational"] },
          "confidence": { "type": "string", "enum": ["Confirmed", "High", "Medium", "Low", "FalsePositive"] },
          "rationale": { "type": "string" },
          "remediation": { "type": "string" },
          "evidence_ids": { "type": "array", "minItems": 1, "items": { "type": "string" } }
        }
      }
    }
  }
}
```

### 3.4 `Source Audit Agent` (Selaras Cloudflare Security Audit Skill)
- **Input:** Peta struktur repo, output static analyzer (`semgrep`, `gitleaks`), cuplikan file ter-redact (`file_path`, `line_start`, `line_end`).
- **Output Schema (`source_audit_output.v1` — aturan ketat: `needs_validation` tidak boleh diberi `severity`):**
```json
{
  "type": "object",
  "required": ["findings"],
  "properties": {
    "findings": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["fingerprint", "finding_category", "verdict", "title", "rationale", "file_path", "remediation"],
        "properties": {
          "fingerprint": { "type": "string" },
          "finding_category": { "type": "string", "enum": ["risky_pattern", "security_config", "hardcoded_secret", "dependency_risk", "boundary_violation"] },
          "verdict": { "type": "string", "enum": ["confirmed", "needs_validation", "rejected"] },
          "severity": { "type": ["string", "null"], "enum": ["Critical", "High", "Medium", "Low", "Informational", null] },
          "title": { "type": "string" },
          "rationale": { "type": "string" },
          "file_path": { "type": "string" },
          "line_start": { "type": ["integer", "null"], "minimum": 1 },
          "line_end": { "type": ["integer", "null"], "minimum": 1 },
          "remediation": { "type": "string" }
        }
      }
    }
  }
}
```

### 3.5 `Reporting Agent`
- **Input:** Agregat statistik `execution_results`, daftar `defects` (terpisah), daftar `security_findings` (terpisah), dan daftar `source_audit_findings` (terpisah).
- **Output Schema (`consolidated_report.v1`):**
```json
{
  "type": "object",
  "required": ["executive_summary", "functional_quality_section", "security_posture_section", "source_audit_section", "prioritized_actions"],
  "properties": {
    "executive_summary": { "type": "string" },
    "functional_quality_section": { "type": "string" },
    "security_posture_section": { "type": "string" },
    "source_audit_section": { "type": "string" },
    "prioritized_actions": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["domain", "priority_rank", "title", "action"],
        "properties": {
          "domain": { "type": "string", "enum": ["defect", "security_finding", "source_audit_finding"] },
          "priority_rank": { "type": "integer", "minimum": 1 },
          "title": { "type": "string" },
          "action": { "type": "string" }
        }
      }
    }
  }
}
```

---

## 4. Token/Context Budget, VRAM Concurrency, & Error Handling

### 4.1 Token & Context Budget
- **Local AI (`Ollama` pada RTX 3050 6GB):**
  - `num_ctx` dibatasi **4.096 – 8.192 token** per panggilan agar KV cache tetap muat di `5.6 GiB` VRAM tanpa *spill* ke RAM sistem.
  - Gunakan antrean serial (**semaphore = 1**) pada Ollama Adapter agar selaras dengan `OLLAMA_NUM_PARALLEL=1` dan mencegah *model swap thrashing* (gunakan max 2 model terstandar: `qwen2.5-coder:3b` dan `qwen3:4b`).
- **Cloud AI:**
  - Batas input default **32.000 token** untuk test planning / triage, dan hingga **128.000 token** untuk Source Audit / Reporting (dibatasi konfigurasi budget per sesi di Settings agar biaya terkontrol).

### 4.2 Fallback & Error Handling
1. **Schema Validation Failure:** Jika LLM mengembalikan JSON invalid atau melanggar schema (mis. memberi `severity` pada `needs_validation`), Go Orchestrator melakukan maksimal **1x repair retry** dengan pesan error schema; jika tetap gagal, kembalikan error terstruktur tanpa menyimpan data korup.
2. **Cloud AI Unavailable (Timeout / HTTP 429 / 5xx):**
   - Lakukan exponential backoff (maks 2 retry untuk 429/503).
   - Jika tetap gagal, fallback ke **Local AI (`qwen3:4b` / `qwen2.5-coder:3b`)** **hanya** untuk tugas yang masuk dalam batas kemampuan model lokal (klasifikasi, triage pendek, atau ringkasan chunk `<= 8.192` token) dan tandai metadata respons `degraded_mode: true`.
   - **Dilarang Mengarang Hasil:** Untuk tugas yang melampaui kemampuan model lokal (mis. test planning kompleks multi-halaman atau cross-file source audit skala besar), sistem **wajib menolak fallback spekulatif** dan mengembalikan status `degraded_unavailable` (`503`) agar QA Engineer mengetahui layanan AI penuh sedang tidak tersedia.
3. **Local AI Unavailable + Privacy Confidential:**
   - **Fail-closed:** Tolak fallback ke Cloud AI agar **NFR-014** tidak pernah dilanggar.

---

## 5. Arsitektur BYOAI Per-Pengguna & Owner-Only Local AI (v1.2)

### 5.1 Kategori Akses (Tanpa Menambah Role Baru)
Seluruh akun tetap menggunakan role tunggal `qa_engineer`. Pembedaan hak akses Local AI ditentukan oleh kolom `users.is_owner` (partial unique index `uq_users_single_owner` menjamin hanya satu Deployment Owner, yaitu akun pertama hasil `sentriq-cli seed-user`):

1. **Deployment Owner (`users.is_owner = TRUE`):**
   - Dapat mengonfigurasi dan memakai **Cloud AI** (`openai`, `gemini`, `anthropic`, `deepseek`, `nvidia_build`, `openai_compat`) maupun **Local AI** (`ollama`, `lmstudio`, `vllm`).
2. **Invited QA Engineer (`users.is_owner = FALSE`):**
   - Wajib mengonfigurasi **Cloud AI provider dan API Key pribadinya sendiri**.
   - **Dilarang keras** membuat, melihat, menguji, memilih, atau mengeksekusi Local AI maupun konfigurasi milik Owner/user lain (ditegakkan berlapis di trigger PostgreSQL `trg_ai_model_configs_local_owner_only`, HTTP API `403 LOCAL_AI_OWNER_ONLY`, `router.Router`, background execution, dan UI React).

### 5.2 Isolasi Per-User & Zero Cross-User Fallback
- Setiap baris `ai_model_configs` terikat ke `owner_user_id`, dan API Key dienkripsi dengan `crypto.Vault` menggunakan AAD `ai_model_configs:<config_id>:<owner_user_id>`.
- **Tidak ada shared global API key** di environment dan **tidak ada fallback lintas akun**. Jika seorang QA Engineer belum mengonfigurasi API key atau provider miliknya gagal, `router.Router` mengembalikan error eksplisit (`ErrNoProvider` / `ErrDegradedUnavailab`) tanpa pernah memakai kredensial Owner atau pengguna lain.
- **NVIDIA Build** diperlakukan murni sebagai Cloud AI provider (`https://integrate.api.nvidia.com/v1`, autentikasi `Bearer nvapi-...`, format OpenAI-compatible `/models` + `/chat/completions`).

### 5.3 Pemisahan Kebijakan Jaringan Cloud AI vs Local AI & Deployment Jarak Jauh
- **Cloud AI (`ValidateCloudAIURL` + `NewCloudAIHTTPClient`):** Wajib `https://`, hanya IP publik unicast, resolusi DNS tervalidasi, IP pinning pada `DialContext`, dan pemblokiran redirect lintas protokol/IP privat.
- **Local AI (`LocalAIPolicy` + `NewLocalAIHTTPClient` — Owner-only):** Hanya mengizinkan pasangan `host:port` yang terdaftar eksplisit pada `SENTRIQ_LOCAL_AI_ALLOWED_ENDPOINTS` (serta `SENTRIQ_OLLAMA_BASE_URL`). Tetap memblokir permanen metadata cloud (`169.254.0.0/16`, `fd00:ec2::254`), subnet worker/lab (`172.28.0.0/24`, `172.29.0.0/24`), port infrastruktur (`22`, `2375`, `2376`, `5432`, `5433`, `6379`, `8090`), DNS rebinding non-localhost ke loopback, dan redirect yang keluar dari `scheme://host:port` terotorisasi.
- **Konektivitas Deployment Remote:** Backend tidak pernah mengasumsikan `localhost` browser pengguna sama dengan `localhost` server. Pada deployment VPS/cloud jarak jauh, `SENTRIQ_LOCAL_AI_ALLOWED_ENDPOINTS` secara default kosong di `SENTRIQ_ENV=production`; apabila Deployment Owner ingin menghubungkan runtime GPU pribadinya ke Control Plane remote, koneksi wajib melalui **dedicated point-to-point WireGuard atau mTLS reverse tunnel** khusus Owner yang terminasinya berada di jaringan backend privat, lalu alamat peer tunnel tersebut (mis. `10.200.0.2:11434`) didaftarkan eksplisit pada `SENTRIQ_LOCAL_AI_ALLOWED_ENDPOINTS`.

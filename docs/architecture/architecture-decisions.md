# SENTRIQ — Architecture Decision Records (v1.4)

**Status:** Reconciled Pre-Implementation Baseline — System Design v1.4 (**ADR-015–017** + **WC-01** + **API-01**, reconciled against Final Architecture Consistency Review & [SENTRIQ_AUTONOMOUS_PRODUCT_ALIGNMENT_AUDIT.md](../audits/SENTRIQ_AUTONOMOUS_PRODUCT_ALIGNMENT_AUDIT.md))  
Dokumen ini mencatat keputusan arsitektur kunci beserta konteks, alternatif yang dipertimbangkan, serta konsekuensi teknisnya berdasarkan PRD v5, Technical Feasibility Audit, Decision Finalization v1.1, Architecture Gap Analysis v1.2, Autonomous Product Alignment Audit (18 Des 2026), dan Persetujuan Arsitektur Final (18 Des 2026). Keputusan historis (`ADR-001`–`ADR-014`) tetap dipertahankan secara utuh; bagian yang diperluas atau digantikan ditandai eksplisit dengan catatan superseding.

---

## ADR-001: Go sebagai Backend Control Plane
- **Status:** Accepted
- **Konteks:** SENTRIQ memerlukan control plane yang aman, *strongly typed*, mendukung concurrency untuk manajemen antrean job, integrasi Docker Engine API, SSE real-time, serta latency rendah.
- **Keputusan:** Menggunakan **Go** untuk seluruh Control Plane API, Approval Engine, AI Orchestrator, Execution Manager, dan Controlled Egress Proxy. *(Catatan operasional: Go SDK belum terpasang di host audit dan wajib diinstal sebelum Fase 3).*
- **Alternatif:** Python (FastAPI) atau Node.js (NestJS). Ditolak karena PRD v5 menetapkan Go Backend dan Go unggul dalam static binary, memory footprint rendah pada host `14 GiB` RAM *(catatan historis: dikoreksi menjadi `16 GB` physical RAM pada revisi v1.3 / NFR-016)*, serta native concurrency.
- **Konsekuensi:** Ekosistem Playwright tetap tidak menggunakan Go native (diatasi via ADR-004).

---

## ADR-002: React + TypeScript + Semi Design untuk Frontend
- **Status:** Accepted
- **Konteks:** Dashboard QA Engineer membutuhkan banyak komponen enterprise (tabel bertingkat, side sheet review diff, tree/file viewer, badge status, dan form kompleks).
- **Keputusan:** Menggunakan **React 18 LTS + TypeScript + Semi Design (`@douyinfe/semi-ui`, lisensi MIT)** yang dibangun dengan Vite (`npm`).
- **Alternatif:** React 19 langsung (memerlukan `@douyinfe/semi-ui/react19-adapter` tambahan) atau Ant Design / MUI. PRD v5 secara eksplisit memilih Semi Design.
- **Konsekuensi:** Stabilitas tinggi dengan ekosistem React 18 LTS; tetap siap di-upgrade ke React 19 bila adapter teruji di Fase 3.

---

## ADR-003: PostgreSQL Job Queue (`FOR UPDATE SKIP LOCKED`) dibanding Redis
- **Status:** Accepted (Final untuk Baseline KP)
- **Konteks:** Dibutuhkan mekanisme antrean untuk mendispatch `execution_jobs` secara aman ke worker container. PRD v5 Bagian 12 menempatkan *full enterprise-scale distributed execution* di luar scope KP, dan Technical Feasibility Audit mencatat batas RAM `14 GiB` *(historis; dikoreksi menjadi `16 GB` physical RAM pada revisi v1.3)*.
- **Keputusan:** Menggunakan tabel `execution_jobs` di PostgreSQL dengan query `SELECT ... FOR UPDATE SKIP LOCKED` ditambah Go worker semaphore (`MAX_CONCURRENT_WORKERS = 1–2`), tanpa mewajibkan Redis pada baseline KP.
- **Alternatif:** Redis + Asynq/BullMQ. Menambah komponen runtime baru dan duplikasi state antrean dengan DB relasional.
- **Konsekuensi:** Transaksi pembuatan job dan verifikasi `approval.plan_hash` bersifat atomik (ACID) di satu DB; antrean tetap dapat dimigrasikan ke Redis later via interface `JobQueue`.

---

## ADR-004: Node.js + Playwright Worker sebagai Container Ephemeral Terpisah
- **Status:** Accepted
- **Konteks:** Playwright tidak memiliki SDK resmi Microsoft untuk Go (`playwright-go` adalah port komunitas yang tertinggal), dan browser Chromium membutuhkan isolasi memori (`2 GiB`) serta `/dev/shm` (`--shm-size=1g`).
- **Keputusan:** Menjalankan Playwright di dalam container **Node.js 24 (`mcr.microsoft.com/playwright`, Apache 2.0)** yang bersifat ephemeral per `execution_id` dan berkomunikasi lewat kontrak JSON + volume `/evidence` terisolasi.
- **Alternatif:** Menggunakan `playwright-go` di dalam proses Go backend atau daemon Node.js bersama untuk semua target. Ditolak karena risiko kebocoran cookie/state antar target dan risiko OOM menjatuhkan Control Plane.
- **Konsekuensi:** Overhead start container ~1–2 detik per job, namun memberikan isolasi proses, memori, dan jaringan yang bersih (NFR-004, NFR-008).

---

## ADR-005: OWASP ZAP & Nuclei sebagai Container Ephemeral Terpisah
- **Status:** Accepted
- **Konteks:** Nuclei menyediakan Go SDK (`v3`), namun SDK tersebut tidak menjamin stabilitas LTS, cenderung menahan memori untuk GC, dan berisiko jika memproses payload target berbahaya secara *in-process*. OWASP ZAP berbasis JVM dan membutuhkan 2–4 GB RAM.
- **Keputusan:** Baik OWASP ZAP (`ghcr.io/zaproxy/zaproxy:stable`, Apache 2.0) maupun Nuclei (`ghcr.io/projectdiscovery/nuclei`, MIT) dijalankan melalui **ephemeral isolated Docker containers** dengan YAML/CLI flags terikat scope, bukan di-embed ke binary Go backend.
- **Alternatif:** Embed Nuclei Go SDK langsung di Go Control Plane. Ditolak karena melanggar isolasi eksekusi PRD 4.2 (crash/OOM atau bug parser akan menghentikan seluruh API server).
- **Konsekuensi:** Harus menjaga antrean serial untuk ZAP pada host `14 GiB` RAM *(historis; tetap berlaku dengan batas serial pada `16 GB` physical RAM di v1.3)* agar tidak terjadi OOM (`exit 137`).

---

## ADR-006: Local Evidence Storage dengan Redaction Pipeline & Retensi 30 Hari
- **Status:** Accepted (Final v1.1)
- **Konteks:** Sistem menghasilkan screenshot, video, HAR, HTTP logs, console logs, dan report JSON. Disk lokal tersedia `219 GB`, dan artefak berpotensi menangkap credential uji.
- **Keputusan:** Menyimpan artefak secara terstruktur di filesystem lokal (`/var/lib/sentriq/evidence/`) dengan indeks metadata + hash **SHA-256** di PostgreSQL (dibungkus Go interface `EvidenceStorage`), menerapkan **redaction pipeline** pada video/HAR/HTTP/console logs sebelum disimpan permanen, dan memberlakukan **default retention 30 hari** dengan pembersihan otomatis terjadwal.
- **Alternatif:** Menambahkan MinIO / S3 container sejak awal atau menyimpan evidence mentah tanpa redaksi/retensi. Ditolak karena menambah konsumsi RAM/kompleksitas deploy dan meningkatkan risiko kebocoran credential.
- **Konsekuensi:** Mudah di-swap ke S3/MinIO saat multi-node scaling dibutuhkan dan menjaga kepatuhan keamanan artefak uji.

---

## ADR-007: Hybrid AI (Provider-Agnostic Adapter + Ollama Lokal) dengan Privacy Gate
- **Status:** Accepted (Final v1.1)
- **Konteks:** Hardware aktual memiliki GPU RTX 3050 `5.6 GiB` VRAM tersedia dan `14 GiB` RAM *(historis; dikoreksi menjadi `16 GB` physical RAM & `~5.6 GiB` usable VRAM pada v1.3)*. Model lokal `7B+` spill ke CPU dengan latency tinggi, sedangkan `qwen2.5-coder:3b` dan `qwen3:4b` muat penuh di VRAM untuk konteks `4k–8k`.
- **Keputusan:** Menerapkan **Provider-Agnostic Adapter Pattern** (`LLMProvider`) dengan **Gemini API** sebagai kandidat provider primer (wajib memakai kredensial API resmi, bukan asumsi langganan aplikasi konsumen Gemini), dipadukan dengan Ollama lokal (`qwen2.5-coder:3b`, `qwen3:4b`) melalui **Model Router + Privacy Gate** (*fail-closed* untuk data sensitif). Jika provider cloud tidak tersedia, fallback mengikuti batas kemampuan model lokal dan dilarang mengarang hasil (`degraded_unavailable`).
- **Alternatif:** Full Local AI, Full Cloud AI, atau hardcode satu vendor SDK. Ditolak karena gagal memenuhi keseimbangan kualitas, privasi (NFR-014), dan fleksibilitas PRD v5 Bagian 3.2.
- **Konsekuensi:** Bebas vendor lock-in, biaya API terkendali, dan mencegah halusinasi atau kebocoran data sensitif.

---

## ADR-008: Controlled Egress Proxy untuk Pencegahan SSRF & DNS Rebinding
- **Status:** Accepted (Final v1.1)
- **Konteks:** Browser Playwright, crawler ZAP, dan scanner Nuclei memproses URL serta HTTP redirect dari target yang tidak sepenuhnya tepercaya. Validasi URL saat input saja rentan terhadap *DNS rebinding* dan HTTP `302` redirect ke `127.0.0.1` / `169.254.169.254`.
- **Keputusan:** Menempatkan seluruh worker di jaringan Docker `--internal` tanpa rute internet langsung dan mewajibkan trafik keluar melalui **Controlled Egress Proxy** yang melakukan resolusi DNS, validasi CIDR/host/port di socket dial-time, pelacakan status `target_contacted`, serta penegakan aturan khusus **Authorized Lab Target** (ADR-011).
- **Alternatif:** Mengandalkan firewall `iptables` host atau validasi URL di aplikasi saja. Lebih rapuh terhadap DNS rebinding dan sulit diaudit per `execution_id`.
- **Konsekuensi:** Seluruh worker wajib mendukung konfigurasi `HTTP_PROXY`/`HTTPS_PROXY` (Playwright, ZAP, Nuclei, dan Git/HTTP fetcher mendukungnya secara native).

---

## ADR-009: Tidak Menggunakan CyberStrikeAI (Membangun AI Orchestrator Mandiri)
- **Status:** Accepted
- **Konteks:** PRD v5 Bagian 16 mencantumkan CyberStrikeAI sebagai kandidat referensi opsional yang belum terverifikasi. Hasil Technical Feasibility Audit menemukan bahwa versi open-source CyberStrikeAI resmi **dihentikan pada 26 November 2026**, repository GitHub resminya **dihapus/diarsipkan**, fokusnya adalah offensive autonomous exploitation (bertentangan dengan batasan non-eksploitasi PRD v5), dan fork komunitas tidak terjamin keamanannya.
- **Keputusan:** **Tidak menggunakan atau mem-fork CyberStrikeAI.** SENTRIQ membangun **AI Orchestrator** mandiri di Go yang mengadopsi kontrak JSON terstruktur dan metodologi defensif 6-fase dari **Cloudflare Security Audit Skill** (MIT).
- **Alternatif:** Mengambil fork komunitas tidak resmi CyberStrikeAI. Ditolak karena risiko supply-chain, ketiadaan pemeliharaan upstream, dan mismatch governance.
- **Konsekuensi:** Kendali penuh atas security boundary, approval hash enforcement, dan kepatuhan ruang lingkup PRD v5.

---

## ADR-010: Approval Policy — 24h TTL, Single-Use, & Zero-Contact Infra Retry
- **Status:** Accepted (Final v1.1; *diperluas untuk mode otonom oleh **ADR-016***)
- **Konteks:** Dibutuhkan aturan pasti untuk masa berlaku approval, kuota eksekusi, dan penanganan retry apabila container worker gagal karena masalah infrastruktur.
- **Keputusan:** Menetapkan **TTL approval = 24 jam**, **Single-Use (`max_executions = 1`)**, serta mengizinkan **infra-error retry hanya jika worker gagal sebelum request pengujian dikirim ke target (`target_contacted = false`)**. Jika request sudah dikirim ke target (`target_contacted = true`), retry wajib melalui approval baru. Setiap execution attempt mendapat `execution_jobs.id` baru dan entri `audit_logs` terpisah.
- **Alternatif:** Multi-execution approval atau retry otomatis tanpa memeriksa kontak target. Ditolak karena berisiko mengulangi active security scan atau mutasi form ke target di luar intensi persetujuan awal.
- **Konsekuensi:** Controlled Egress Proxy wajib mencatat flag `target_contacted = true` secara atomik saat koneksi pertama diteruskan ke target.

---

## ADR-011: Isolated Docker Network (`sentriq-lab-targets`) & Pinning untuk Authorized Lab Target
- **Status:** Accepted (Final v1.1)
- **Konteks:** QA Engineer perlu menguji aplikasi dummy/staging lokal selama KP tanpa membuka celah akses ke `localhost`, LAN, atau layanan host Control Plane.
- **Keputusan:** Target lab lokal wajib dijalankan pada Docker network terisolasi **`sentriq-lab-targets`** dan didaftarkan menggunakan `is_private_lab = true` dengan **host, IP, dan port eksplisit** (`private_lab_endpoints`). Egress Proxy memvalidasi IP/port tersebut saat koneksi TCP dibuat dan tetap memblokir permanen `localhost`, LAN host, Control Plane (`:8090`), PostgreSQL (`:5432`), Ollama (`:11434`), dan Docker socket.
- **Alternatif:** Membuka `host.docker.internal` atau `network_mode: host`. Ditolak karena mengekspos seluruh port host ke worker yang memproses kode/halaman untrusted.
- **Konsekuensi:** Terdapat prosedur registrasi dan pencabutan resmi yang mendasari siklus hidup lab target.

---

## ADR-012: CLI Seed & Invitation-Only Authentication (Zero Public Self-Registration)
- **Status:** Accepted (Final v1.1)
- **Konteks:** SENTRIQ hanya memiliki satu role (`qa_engineer`) tanpa role Admin terpisah di aplikasi web, namun tetap harus mencegah pembuatan akun oleh pihak luar yang tidak berwenang.
- **Keputusan:** Akun QA Engineer pertama dibuat melalui **CLI seed** (`sentriq-cli seed-user`), **tidak ada public self-registration**, dan akun `qa_engineer` tambahan hanya dibuat melalui CLI provisioning atau token undangan sekali pakai ber-TTL dari pengguna terautentikasi. Seluruh aksi mencatat `user_id` di `audit_logs`.
- **Alternatif:** Menyediakan halaman `/register` terbuka atau menambahkan role `Admin` baru. Ditolak karena `/register` terbuka berisiko keamanan dan penambahan role Admin melanggar batasan single-role PRD v5.
- **Konsekuensi:** Deployment awal mewajibkan satu langkah CLI seed sebelum QA Engineer dapat login.

---

## ADR-013: Isolated Chromium Container (`--network=none`) untuk PDF Report Export
- **Status:** Accepted (Final v1.1)
- **Konteks:** PRD v5 (FR-054) mensyaratkan ekspor laporan termasuk format PDF, di samping Markdown, HTML, dan JSON. Rendering PDF di dalam proses Go API dapat membebani memori/CPU server utama dan membuka vektor SSRF jika HTML memuat aset eksternal.
- **Keputusan:** Rendering PDF dilakukan di **container Chromium terisolasi (`report-pdf-renderer`)** dengan **`--network=none`**, `--read-only`, dan limit `1 GiB` RAM / `1 CPU`, menerima bundle HTML self-contained (tanpa aset eksternal) dan mengeluarkan file PDF ke storage terverifikasi.
- **Alternatif:** Library PDF pure-Go sederhana (terbatas styling tabel kompleks/diagram) atau rendering Chromium in-process di API server (berisiko OOM & SSRF).
- **Konsekuensi:** Go API tetap ringan dan PDF memiliki layout konsisten dengan tampilan web, namun worker antrean harus menyisihkan 1 GiB slot sementara saat export PDF diminta.

---

## ADR-014: Domain Expansion v1.2 — Real Exploration, Unified Test Cases & Execution History, Isolated Target Accounts, dan Live Browser Monitoring

- **Status:** Accepted (Final — v1.2; *ketentuan batas 26 tabel dan model observasi flat diperluas/diamandemen secara forward-only oleh **ADR-015**, **ADR-016**, dan **ADR-017***)
- **Konteks:** System Design v1.1 mengunci batas maksimal 18 tabel (16 entitas inti PRD v5 + `reports` + `ai_messages`) dan memodelkan skenario pengujian secara terbatas melalui `test_scenarios`. Evaluasi mendalam pada `architecture-gap-analysis.md` serta kebutuhan produk QA Automation nyata menunjukkan lima kekurangan struktural bila batas 18 tabel dipertahankan:
  1. Tidak ada penyimpan sesi eksplorasi website nyata (`explorations`) dan bukti observasi DOM/route/form (`exploration_observations`) untuk mencegah AI mengarang skenario (*grounded provenance*).
  2. `test_scenarios` tidak mampu menyimpan struktur 12-kolom QA Spreadsheet, klasifikasi `[Positive]/[Negative]/[Boundary]`, status review (`ai_suggested`/`approved`/`rejected`), sumber pembuatan (`observed`/`ai_recommended`/`manual`), maupun riwayat eksekusi ulang tanpa menimpa hasil lama.
  3. Tidak ada pemisahan akun target website (`target_accounts`) dan provider email/OTP uji (`test_email_providers`) dari tabel autentikasi platform SENTRIQ (`users`).
  4. `execution_results` hanya menyimpan ringkasan job tingkat container, belum menyimpan riwayat eksekusi per test case (`test_case_executions`) dan telemetri per langkah (`execution_step_results`) maupun metadata sesi streaming browser (`browser_sessions`).
  5. `evidence.evidence_type` belum mencakup `playwright_trace`, `dom_snapshot`, dan `exploration_log`.
- **Keputusan:**
  1. **Amandemen Decision 7 (18 → 26 Tabel Terfokus):** Mengubah batas 18 tabel menjadi **26 tabel domain** melalui migrasi forward-only (`00006`–`00011`) tanpa memodifikasi migrasi `00001`–`00005` yang sudah diterapkan. Setiap tabel baru wajib memiliki tanggung jawab domain tunggal dan batas retensi jelas.
  2. **Penyatuan `test_scenarios` ke `test_cases` + `features`:** Menghapus konsep tabel terpisah `test_scenarios` sebelum migrasi Phase 3/4 dibuat dan menggantinya dengan `features` + `test_cases` yang menampung langkah Playwright, checklist keamanan, klasifikasi, provenance observasi, dan metadata 12-kolom QA Spreadsheet dalam satu entitas kanonikal. `defects` menaut ke `test_cases`, `test_case_executions`, dan `execution_step_results`.
  3. **Immutable Per-Case & Per-Step History:** Setiap eksekusi dan re-run wajib menulis baris baru pada `test_case_executions` serta `execution_step_results` tanpa menimpa riwayat sebelumnya. Status `PASS`/`FAIL`/`BLOCKED`/`SKIPPED`/`ERROR` ditetapkan secara deterministik oleh assertion engine Playwright, bukan oleh AI.
  4. **Isolasi Total Akun Target (`target_accounts` & `test_email_providers`):** Akun aplikasi target dan konfigurasi email/OTP sandbox (Mailpit/Mailhog lab atau webhook sandbox) disimpan terpisah dari `users` SENTRIQ, dienkripsi **AES-256-GCM dengan AAD** (`table:record_id:project_id`), dan dikirim ke worker hanya lewat file ephemeral `0400` di `tmpfs`. Halaman dengan CAPTCHA/anti-bot atau consent non-kebijakan wajib ditandai `BLOCKED` tanpa bypass.
  5. **Governance-First Execution Tanpa Pengecualian (Selaras ADR-010):** Eksplorasi website (`module='exploration'`), eksekusi test case (`module='automation'`), dan registrasi akun target otonom (`scan_mode='auto_registration'`) **wajib** melalui `test_plans` + `approvals` berstatus `Approved`, terikat `plan_hash` SHA-256 RFC 8785, TTL 24 jam, kuota single-use, dan `target_contacted` zero-contact retry guard.
  6. **Live Browser Monitoring Tanpa Port CDP Inbound (Selaras ADR-008):** `browser_sessions` mencatat status sesi live per `execution_job_id`. Worker Playwright hanya menjalankan screencast in-process (dengan DOM password masking terlebih dahulu) lewat saluran IPC/staging ke Go Execution Manager dan direlay ke UI via WebSocket/SSE terautentikasi (`RequireAuth` + `RequireResourceOwner`).
- **Alternatif yang Ditolak:** Mempertahankan 18 tabel v1.1 dengan menjejalkan observasi, riwayat eksekusi, dan kredensial target ke kolom `JSONB` besar di `test_plans`/`execution_results`, atau menjaga `test_scenarios` berjalan paralel dengan `test_cases`. Ditolak karena merusak integritas referensial, menyulitkan query metrik dinamis, mengaburkan tanggung jawab domain, dan berisiko menimpa histori eksekusi.
- **Konsekuensi:**
  - Jumlah total tabel arsitektur menjadi **26 tabel** (`00001`–`00005` tetap 2 tabel `users` & `audit_logs`, ditambah 24 tabel pada `00006`–`00011`).
  - Kontrak `packages/contracts/openapi/sentriq-v1.yaml` perlu disinkronkan ke v1.2 sebelum implementasi handler modul Phase 3–6 (khususnya mengganti skema `test_scenarios` ke `test_cases` dan menambah kontrak `explorations`, `target_accounts`, `test_email_providers`, `test_case_executions`, serta `live` monitoring).
  - Router HTTP Go (`apps/api/internal/http/router.go`) perlu memisahkan group timeout untuk endpoint streaming SSE/WS jangka panjang agar tidak terpotong middleware `chimw.Timeout(30s)`.

---

## ADR-015: Interactive Element Inventory, Scope Tracking, Relasi N:M, & Pemisahan Status

- **Status:** Accepted (Final Approved v1.4 — *mengamendemen batas 26 tabel `ADR-014` secara forward-only via `00014+`*)
- **Konteks Audit:** Audit (`SENTRIQ_AUTONOMOUS_PRODUCT_ALIGNMENT_AUDIT.md`) menemukan bahwa `workers/automation-playwright/src/inspector.ts` menghentikan ekstraksi kontrol DOM pada batas `60` item per halaman, hanya membaca kontrol terbatas tanpa Playwright Accessibility Tree, tidak mengeksplorasi elemen dinamis pasca-interaksi, dan hanya menyimpan catatan datar di `exploration_observations`. Pada review konsistensi arsitektur, rancangan awal `ADR-015` juga ditemukan memiliki tiga celah kritis: nilai `TESTED` pada `disposition_status` tumpang tindih dengan `execution_status`, ketiadaan tracking `OUT_OF_SCOPE`, dan FK tunggal `test_case_id` yang menghalangi skenario `Positive`/`Negative`/`Boundary`/`Edge Case` pada elemen yang sama.
- **Keputusan (Disetujui Formal):**
  1. **Normalisasi `discovered_pages`, `interactive_elements`, & `test_case_element_links` (Forward-Only `00014+`):** Mempertahankan `explorations` & `exploration_observations` sebagai log sesi/bukti observasi, sambil menambahkan inventaris kanonikal per `(target_id, state_hash, auth_context)` di `discovered_pages` dan `interactive_elements` dengan identitas lacak lengkap (`observed_url`, `element_uid`, `element_type`, `accessible_name`, `locator_strategy` & fallbacks, `is_visible`, `is_enabled`, `parent_component`, `discovery_timestamp`, `auth_context`, `associated_journey`, `evidence_id`). Relasi ke `test_cases` menggunakan tabel penghubung many-to-many **`test_case_element_links`** (bukan FK tunggal `test_case_id`) sehingga satu elemen dapat tercakup oleh banyak skenario `Positive`, `Negative`, `Boundary`, dan `Edge Case`.
  2. **Pelacakan Eksplisit `scope_status` & `out_of_scope_reason`:** Baik `discovered_pages` maupun `interactive_elements` wajib memiliki `scope_status` (`IN_SCOPE | OUT_OF_SCOPE`) dan `out_of_scope_reason` (wajib non-empty saat `OUT_OF_SCOPE`). Elemen/halaman `OUT_OF_SCOPE` tetap disimpan sebagai audit trail yang transparan, tetapi **dikecualikan dari denominator coverage**.
  3. **Pemisahan Tegas Tiga Sumbu Status (`discovery_status` ≠ `disposition_status` ≠ `execution_status`):**
     - `discovery_status` (`ACTIVE | STALE | ARCHIVED`): Keberadaan elemen pada pass discovery terbaru. `DISCOVERED` direpresentasikan oleh keberadaan record dengan `discovery_status = 'ACTIVE'`, **bukan** disposition.
     - `disposition_status` (`PENDING | HAS_TEST_CASE | BLOCKED | INACCESSIBLE | SKIPPED_WITH_REASON`): Status akuntabilitas perancangan pengujian tiap elemen `ACTIVE`. Nilai **`TESTED` dan `DISCOVERED` dihapus/dilarang keras** dari enum `disposition_status`. Elemen baru dimulai di `PENDING`, berpindah ke `HAS_TEST_CASE` saat tertaut minimal satu baris pada `test_case_element_links`, atau ke `BLOCKED` / `INACCESSIBLE` / `SKIPPED_WITH_REASON` dengan `disposition_reason` non-empty wajib.
     - `execution_status` (`NULL | NOT EXECUTED | QUEUED | RUNNING | PASS | FAIL | BLOCKED | SKIPPED | ERROR`): Outcome deterministik yang berasal **eksklusif** dari hasil worker dan tabel `test_case_executions` (tidak pernah disimpulkan dari `disposition_status` dan tidak pernah ditulis oleh AI).
  4. **Invarian Element Accounting & Full-Scope Sign-Off:**
     Untuk seluruh elemen berstatus **`discovery_status = 'ACTIVE' AND scope_status = 'IN_SCOPE'`**:
     `COUNT(ACTIVE & IN_SCOPE) = COUNT(PENDING) + COUNT(HAS_TEST_CASE) + COUNT(BLOCKED) + COUNT(INACCESSIBLE) + COUNT(SKIPPED_WITH_REASON)`
     - **Element Accounting / Disposition Completeness (%)** = `(COUNT(ACTIVE & IN_SCOPE) - COUNT(PENDING)) / COUNT(ACTIVE & IN_SCOPE) * 100%`.
     - **Full-scope sign-off** hanya boleh dinyatakan apabila **`PENDING == 0`** pada seluruh elemen `ACTIVE & IN_SCOPE` dan seluruh `BLOCKED`, `INACCESSIBLE`, serta `SKIPPED_WITH_REASON` memiliki `disposition_reason` yang tidak kosong.
     - **Deterministic Execution Coverage (%)** dihitung terpisah khusus atas elemen `ACTIVE & IN_SCOPE & HAS_TEST_CASE` berdasarkan `execution_status` aktual dari `test_case_executions`.
  5. **Pemisahan Jalur Auth Exploration vs OTP Provider (`E6-T02c` vs `E6-T03b`):** Exploration terautentikasi menggunakan kredensial terenkripsi `target_accounts` (`auth_secret_file`) berjalan mandiri tanpa bergantung pada polling OTP `test_email_providers`; ketiadaan OTP hanya menahan/mem-`BLOCKED` alur `register_account` yang memerlukan verifikasi email.
- **Alternatif yang Ditolak:** Mempertahankan `TESTED` di `disposition_status`, menghapus elemen `OUT_OF_SCOPE` tanpa jejak, atau memakai FK tunggal `interactive_elements.test_case_id`. Ditolak karena mengaburkan hasil eksekusi aktual dengan kesiapan desain, menghilangkan audit trail link luar scope, dan membatasi satu elemen hanya ke satu skenario.
- **Konsekuensi:** Menghapus cap keras `60` kontrol/halaman di `inspector.ts`, menambah ekstraksi Accessibility Tree + interaksi UI non-destruktif aman, menambah kategori `'Edge Case'` pada `test_cases.classification`, menambah tabel `test_case_element_links` + `scope_status` di `00014`, serta memperbarui agregasi `apps/api/internal/report/` untuk Page Coverage, Element Accounting, dan Execution Coverage.

---

## ADR-016: Bounded Autonomous Session Envelope dalam Canonical `plan_hash` (`v1.2` / `v1.3`)

- **Status:** Accepted (Final Approved v1.4 — *memperluas `ADR-010` dan selaras dengan `apps/api/internal/planhash/snapshot.go`*)
- **Konteks Audit & Kode Aktual:** Implementasi aktual di `apps/api/internal/planhash/snapshot.go` menggunakan `SchemaVersion = "1.2"` (`PlanSnapshot`, `TargetSnapshot`, `ScopeSnapshot` termasuk `allow_auto_register` & `consent_policy`, `PlanDetailSnapshot` dengan field `test_cases_digest`, dan RFC 8785 via `github.com/gowebpki/jcs` + `SetEscapeHTML(false)`). `execution_jobs.frozen_test_cases` (`00011`) dan trigger `trg_tc_exec_require_approved` (`00010`) menjamin eksekusi statis hanya berjalan atas `test_cases` yang sudah `approved`. Untuk mendukung loop otonom (`Observe → Think → Act → Verify → Replan`) tanpa merusak kompatibilitas `v1.2` dan tanpa membuka celah bypass approval, dibutuhkan versioning kanonikal dual-schema yang eksplisit.
- **Keputusan (Disetujui Formal):**
  1. **Dual-Version Canonical Plan Hash (`1.2` Static vs `1.3` Autonomous):**
     - **Static Execution (`schema_version: "1.2"`):** Dipertahankan tetap **identik secara bit-level** dengan `PlanSnapshot` aktual (`planhash.SchemaVersion = "1.2"`, `test_cases_digest`, tanpa field `autonomous_envelope`) untuk `exploration` (statis), `functional`, `auto_registration`, `passive`, `active`, dan `static_ai`. Seluruh hash `v1.2` yang sudah ada tetap valid 100%.
     - **Autonomous Execution (`schema_version: "1.3"`):** Menambahkan blok kanonikal non-null `plan.autonomous_envelope` ke `PlanDetailSnapshot` untuk mode `autonomous_discovery`, `autonomous_testing`, dan `autonomous_hybrid`. `BuildPlanHash` menegakkan validasi silang: `schema_version == "1.2"` **wajib** memiliki `autonomous_envelope == nil` (`omitempty` sehingga kunci JSON tidak dipancarkan), sedangkan `schema_version == "1.3"` **wajib** memiliki `autonomous_envelope != nil` dan `mode != "static_cases"`. Pemilihan versi bersifat deterministik berdasarkan execution mode pada `test_plans` dan tidak pernah dikendalikan oleh AI atau payload tidak terverifikasi.
  2. **Isi Wajib Kanonikal `autonomous_envelope` (Diserialisasi RFC 8785):**
     - `mode`: `"autonomous_discovery" | "autonomous_testing" | "autonomous_hybrid"`
     - `allowed_hosts`: `[]string` *(non-empty subset dari `scope.allowed_hosts`)*
     - `include_paths`: `[]string` *(subset dari `scope.include_paths`)*
     - `exclude_paths`: `[]string` *(superset atau sama dengan `scope.exclude_paths`; tidak boleh menghapus exclusion target)*
     - `allowed_methods`: `[]string` *(subset dari `scope.allowed_methods`)*
     - `mutation_policy`: `"read_only" | "form_test_bounded"` *(independen dari `allow_active_scan` security)*
     - `max_pages`: integer ≥ 1
     - `max_reasoning_steps`: integer ≥ 1
     - `max_replans`: integer ≥ 0
     - `repeat_state_limit`: integer ≥ 1
     - `authorized_account_ids`: `[]string` UUID `target_accounts` terotorisasi pada `(project_id, target_id)` berstatus non-revoked (`[]` jika publik; normalisasi non-nil empty array `[]` dan terurut kanonikal)
     *(Aturan kanonikal: seluruh slice tidak boleh `nil`, normalisasi ke `[]string{}` bila kosong, pengurutan deterministik pada himpunan tak berurutan `allowed_hosts`/`allowed_methods`/`authorized_account_ids`, dan pembulatan integer standar RFC 8785.)*
  3. **Invarian Anti-Ekspansi Saat Replanning:** Selama loop `Observe → Think → Act → Verify → Replan`, AI hanya boleh melakukan replanning di dalam batas `autonomous_envelope` ter-approve. Ekspansi `allowed_hosts`, `include_paths`, `exclude_paths`, `allowed_methods`, `mutation_policy`, `authorized_account_ids`, atau anggaran (`max_pages`, `max_reasoning_steps`, `max_replans`, `repeat_state_limit`, `timeout_seconds`) **wajib ditolak** dengan `409 ENVELOPE_EXPANSION_REQUIRES_APPROVAL`, dicatat di `audit_logs`, dan membutuhkan `test_plans` baru + QA Approval baru.
  4. **Governance Skenario Delta & Immutability `00010` Trigger:** Skenario delta yang ditemukan/disusun selama replanning **hanya** boleh direkam sebagai `autonomous_turns`, `evidence`, dan draft `test_cases` dengan `review_status = 'ai_suggested'`. Trigger PostgreSQL **`trg_tc_exec_require_approved` (`00010`) dilarang dilonggarkan**: baris `test_case_executions` **tidak pernah** dibuat untuk `test_cases` yang belum disetujui (`approved`) oleh QA Engineer.
- **Alternatif yang Ditolak:** Mengubah struct `v1.2` dengan menambahkan key baru (`"autonomous_envelope": null`) yang akan memecah `plan_hash` statis historis, atau menonaktifkan `trg_tc_exec_require_approved` agar AI dapat mengeksekusi kasus uji tidak disetujui.
- **Konsekuensi:** Pemisahan `"1.2"` vs `"1.3"` di `apps/api/internal/planhash/`, perluasan forward-only `00014` pada `test_plans.scan_mode` (dan snapshot `execution_jobs.autonomous_envelope`), serta sinkronisasi kontrak worker ke `WC-01` (`"1.1"`).

---

## ADR-017: Orchestrator–Worker Step Protocol & Hardened Host-Staged Turn IPC

- **Status:** Accepted (Final Approved v1.4 — *memperluas `ADR-008`, `ADR-009`, dan pola `workspace.go`/`live_ipc.go`*)
- **Konteks Audit:** Worker berjalan pada Docker network `sentriq-worker-internal` (`--internal`, non-root `10001:10001`, `--read-only`, tanpa rute ke `:8090`, tanpa API key AI). Sebaliknya `AI Orchestrator` berada di Go Control Plane bersama Vault, Model Router, dan PostgreSQL. Pola awal `O_NOFOLLOW` saja belum memadai terhadap symlink direktori induk, FIFO blocking, partial write race, duplicate/replay sequence, kehabisan kuota IPC, maupun crash di tengah turn.
- **Keputusan (Disetujui Formal):**
  1. **Control Plane sebagai Otak Tunggal, Worker sebagai Tangan Terisolasi:** Worker tidak pernah menerima API key AI dan tidak pernah dapat memodifikasi command Orchestrator (`/work/control/` `:ro`).
  2. **Direktori & Ownership/Permission Staged IPC Asimetris:**
     - **Control Plane → Worker (`/work/control/` di container, dari `/var/lib/sentriq/jobs/<execution_id>/a<attempt>/control/`):** Di-mount **Read-Only (`:ro`)** ke worker. Direktori host berizin `0555` (atau `0550` GID `10001`), file perintah `cmd_<seq>.json` berizin `0444` (atau `0440` GID `10001`) sehingga proses container `--user 10001:10001` hanya dapat membaca dan tidak dapat membuat/mengubah/menghapus command.
     - **Worker → Control Plane (`/work/out/ipc/` di container, di dalam staging `/work/out` `:rw`):** Direktori dimiliki UID/GID worker (`10001:10001`, mode `0750`), file `obs_<seq>.json` ditulis dengan mode `0640` sehingga Control Plane dapat memverifikasi dan membaca secara terbatas.
  3. **Tiga Belas Invarian Protokol & Keamanan Wajib:**
     1. **Atomic Write:** Baik `obs_<seq>.json` maupun `cmd_<seq>.json` **wajib** ditulis ke file sementara unik `.tmp-<name>-<pid>-<rand>` (`O_WRONLY | O_CREAT | O_EXCL`), di-`fsync()`, di-`close()`, lalu dipromosikan via atomic `rename()` (`fsync` direktori bila didukung).
     2. **Non-Partial Reader Discipline:** Baik Control Plane maupun Worker wajib mengabaikan seluruh entry `.tmp*` dan hanya memproses nama kanonikal final `obs_<seq>.json` / `cmd_<seq>.json`.
     3. **Payload Identity Binding:** Kedua payload `obs_<seq>.json` dan `cmd_<seq>.json` **wajib** memuat `schema_version`, `execution_id`, `attempt_number`, dan `seq` (serta `turn_state_hash` pada `obs`, dan `expected_obs_seq` pada `cmd`).
     4. **Monotonic Sequence Cursor:** Control Plane menjaga cursor persisten & in-memory `expected_obs_seq = last_acked_seq + 1` dan `next_cmd_seq = last_issued_cmd_seq + 1`; worker menjaga `expected_cmd_seq`.
     5. **Anti-Replay, Duplicate, Stale, & Out-of-Order Rejection:** Pesan dengan `seq <= last_acked_seq`, `seq > expected_seq`, duplikat `seq`, atau `(execution_id, attempt_number)` tidak cocok wajib ditolak (`ERR_IPC_SEQUENCE_VIOLATION`), dicatat di `audit_logs`, dan menghentikan turn/job secara fail-closed.
     6. **Safe Directory Traversal Beyond `O_NOFOLLOW`:** Control Plane **wajib** membuka file `/work/out/ipc/` menggunakan **`os.Root` (`OpenRoot` bertingkat per segmen direktori)** disertai `Lstat` + `syscall.O_NOFOLLOW | syscall.O_NONBLOCK` (mengikuti pola [workspace.go](file:///home/rylight/Documents/Kerja%20Praktik/apps/api/internal/execution/workspace.go)), bukan sekadar `O_NOFOLLOW` pada path string penuh. Seluruh path traversal (`..`, absolute path) dan symlink direktori induk wajib ditolak.
     7. **Regular-File-Only Check:** Setelah descriptor terbuka, reader wajib memverifikasi `fstat` `Mode().IsRegular()` dan `Nlink == 1`; FIFO (named pipe), Unix socket, character/block device, direktori, atau hardlink ilegal wajib ditolak tanpa hang.
     8. **Strict Permissions & Non-Root Isolation:** Terpenuhi lewat `--user 10001:10001`, `--read-only`, `/work/control` `:ro` (`0555`/`0444`), `/work/out/ipc` (`0750`/`0640`), `/work/secrets` `:ro` (`0400`).
     9. **Separate IPC Quota (Terpisah dari Artifact Quota):** `obs_<seq>.json <= 256 KiB`, `cmd_<seq>.json <= 64 KiB`, batas jumlah file pada `/work/out/ipc/` terpisah dari `MaxArtifacts` (mis. maks `max_reasoning_steps * 2 + 16` dengan hard cap `512` file termasuk file temp yatim), dan total ukuran direktori `/work/out/ipc/` dibatasi **maks `64 MiB`**. Pelanggaran memicu `ERR_IPC_QUOTA_EXCEEDED`.
     10. **Turn Timeout, Cancellation, & Idle Deadline:** Setiap turn dibatasi `max_action_time_seconds` (eksekusi aksi di Playwright, mis. 30–60s), `think_timeout_seconds` di AI Orchestrator (<= 60s), idle wait deadline jika worker/orchestrator tidak menulis turn berikutnya, `cmd.action = "stop"` untuk terminasi kooperatif, dan hard ceiling `execution_jobs.timeout_seconds` (`docker kill`).
     11. **Worker-Side Defense-in-Depth Command Re-Validation:** Worker wajib memvalidasi skema JSON `cmd_<seq>.json`, `execution_id`, `attempt_number`, `seq == expected_cmd_seq`, enum action (`goto`, `click`, `fill`, `select`, `press`, `expand_ui`, `assert`, `capture_state`, `authenticate`, `stop`), serta origin/path/method target terhadap `spec.scope` dan `spec.autonomous_envelope` **sebelum** menjalankan API Playwright.
     12. **Crash Recovery (`autonomous_turns` State Machine):** Setiap turn melacak state `OBSERVED → CMD_ISSUED → APPLIED | BLOCKED | ENVELOPE_STOP | FAILED`. Jika worker atau Control Plane berhenti saat ada turn berstatus `CMD_ISSUED` (perintah sudah diterbitkan dan berpotensi sudah menyentuh target melalui Egress Proxy) sebelum `obs_{seq+1}` diterima, job ditandai `Failed` (`worker_crash` atau `orchestrator_crash`) dan `autonomous_turns` terkait ditutup sebagai `FAILED` / `INCOMPLETE_TURN`.
     13. **Zero Duplicate Replay Post-Restart:** Saat recovery pasca-restart, Control Plane membaca `MAX(turn_seq)` & status terakhir pada `autonomous_turns` dan **dilarang mengulang pengiriman `cmd_<seq>.json`** untuk turn yang sudah `CMD_ISSUED`; jika `target_contacted == true`, zero-contact retry tetap diblokir `409 TARGET_ALREADY_CONTACTED` (`ADR-010`).
- **Alternatif yang Ditolak:** Memberi API key AI ke worker, membuka port RPC/WebSocket ke container `--internal`, atau mengandalkan `O_NOFOLLOW` tunggal tanpa `os.Root`, monotonic `seq`, kuota terpisah, dan crash recovery.
- **Konsekuensi:** Menambah tabel `autonomous_turns` (`00014`), mensyaratkan upgrade kontrak worker `WC-01` (`"1.1"`), dan mengikat seluruh action loop ke `tests/security/` (`E5-T03b`, `E11-T01`).

---

## WC-01 & API-01: Keputusan Pendukung Reconciled v1.4

- **WC-01 (Worker Contract Versioning — `"1.0"` Immutable + `"1.1"` Minor Extension):** Kontrak `job-spec.v1.schema.json` dan `worker-result.v1.schema.json` (`"schema_version": "1.0"`) memakai `"additionalProperties": false` dan divalidasi ketat oleh `builder.go`, `ingestion.go`, `sentriq-v1.yaml`, serta `workers/automation-playwright/src/spec.ts`. Oleh karena itu, ekstensi otonom (`autonomous_envelope`, `control_dir`, `ipc_dir`, inventory `discovered_pages`/`interactive_elements`, outcome job-level `"Blocked"`, dan klasifikasi `'Edge Case'`) ditempatkan pada **minor contract version `"1.1"`** dengan explicit version dispatch di Go & Worker, sementara skema & job `"1.0"` tetap immutable dan kompatibel mundur (rincian di [worker-implementation.md](../implementation/worker-implementation.md)).
- **API-01 (Pemisahan Endpoint AI):** Memisahkan tegas `POST /explorations/{explorationId}/generate-test-cases` (generasi skenario `Positive`/`Negative`/`Boundary`/`Edge Case` tertaut `interactive_elements` & `test_case_element_links` dari hasil discovery nyata) dan `POST /projects/{projectId}/ai/generate-plan` (perencanaan level proyek yang mewajibkan `exploration_id` valid bila `module = 'automation'` serta mendelegasikan generasi skenario ke service `QA Agent` tunggal tanpa duplikasi logika) (rincian di [api-specification.md](api-specification.md)).

---

## Changelog System Design: v1.3 → v1.4 (Pre-Implementation Architecture Reconciliation)

| Area | Perubahan Rekonsiliasi v1.3 → v1.4 | Dokumen Terdampak |
|---|---|---|
| **ADR-015 Inventory, Scope, & N:M Links** | Menghapus `TESTED` dari `disposition_status` (`PENDING \| HAS_TEST_CASE \| BLOCKED \| INACCESSIBLE \| SKIPPED_WITH_REASON`); menambah `scope_status` (`IN_SCOPE \| OUT_OF_SCOPE`) & `out_of_scope_reason`; mengganti FK tunggal `test_case_id` dengan tabel N:M `test_case_element_links`; menegakkan perhitungan `execution_status` murni dari `test_case_executions`. | `architecture-decisions.md`, `database-design.md`, `database-implementation.md`, `api-specification.md`, `hybrid-ai-architecture.md`, `testing-strategy.md` |
| **ADR-016 `plan_hash` `1.2`/`1.3` & Trigger Guard** | Menyelaraskan dokumentasi dengan kode aktual `apps/api/internal/planhash/snapshot.go` (`"1.2"`, `test_cases_digest`); menetapkan `"1.2"` immutable untuk `static_cases` & `"1.3"` untuk mode `autonomous_*` dengan 11 field wajib `autonomous_envelope`; mewajibkan skenario delta hanya berstatus `ai_suggested` tanpa melonggarkan `trg_tc_exec_require_approved` (`00010`). | `architecture-decisions.md`, `execution-workflow.md`, `database-design.md`, `database-implementation.md`, `implementation-backlog.md` |
| **ADR-017 Staged Turn IPC Hardening** | Menetapkan 13 invarian protokol lengkap: atomic temp+`fsync`+rename, `.tmp*` ignore, `(execution_id, attempt_number, seq)` binding, monotonic cursor & anti-replay, `os.Root` + `O_NOFOLLOW|O_NONBLOCK`, `S_ISREG` + `Nlink==1`, permissions (`0555`/`0444` vs `0750`/`0640`), quota IPC (`64 MiB`/`512` files), turn deadline, worker command validation, dan crash recovery `autonomous_turns`. | `architecture-decisions.md`, `security-architecture.md`, `worker-implementation.md`, `testing-strategy.md` |
| **WC-01 Worker Contract Versioning** | Mempertahankan `"1.0"` immutable & menetapkan minor version `"1.1"` dengan explicit dispatch untuk `autonomous_envelope`, `control_dir`, `ipc_dir`, inventory, job-level `Blocked`, dan `'Edge Case'`. | `architecture-decisions.md`, `worker-implementation.md`, `database-design.md`, `api-specification.md`, `testing-strategy.md` |
| **API-01 AI Endpoints & Cross-Doc Sync** | Memisahkan tanggung jawab `/explorations/{id}/generate-test-cases` vs `/projects/{id}/ai/generate-plan`; menyinkronkan `ui-information-architecture.md`, `implementation-roadmap.md`, `implementation-backlog.md`, `technical-stack.md`, `api-implementation.md`, dan `ai-implementation.md`. | Semua 17 dokumen arsitektur & implementasi di `docs/` |

---

## Changelog System Design: v1.2 → v1.3 (Autonomous Alignment Revision)

| Area | Perubahan dari v1.2 ke v1.3 | Dokumen Terdampak |
|---|---|---|
| **Interactive Element Inventory (`ADR-015`)** | *(Diperbarui di v1.4)* Pemisahan awal `discovery_status`, `disposition_status` (sempat mencantumkan `PLANNED\|TESTED` — diganti `HAS_TEST_CASE` tanpa `TESTED` di v1.4), dan `execution_status`; Accessibility Tree + safe UI expansion. | `architecture-decisions.md`, `system-architecture.md`, `database-design.md`, `database-implementation.md`, `api-specification.md`, `testing-strategy.md` |
| **Autonomous Session Envelope (`ADR-016`)** | Menambahkan blok immutable `autonomous_envelope` ke `plan_hash` RFC 8785 agar replanning tetap terkurung di host/path/method/action budget/mutation policy terotorisasi *(versi schema diselaraskan ke `1.2`/`1.3` di v1.4)*. | `architecture-decisions.md`, `execution-workflow.md`, `security-architecture.md`, `api-specification.md` |
| **Orchestrator–Worker Protocol (`ADR-017`)** | Menetapkan pola structured host-staged IPC (`obs_<seq>.json` `:rw` vs `cmd_<seq>.json` `:ro`), tool-calling contract, cycle/budget guard, & prioritas `QA/Automation Agent` sebelum `Security/SourceAudit/Reporting` *(diperketat 13 invarian di v1.4)*. | `architecture-decisions.md`, `system-architecture.md`, `hybrid-ai-architecture.md`, `execution-workflow.md`, `worker-implementation.md` |
| **Decoupling & Hardware Baseline** | Memisahkan authenticated exploration (`target_accounts`) dari polling OTP (`test_email_providers`); melepas PDF renderer (`workers/pdf-renderer/`) & Dashboard polish dari jalur kritis E6/E7; mengoreksi spesifikasi host menjadi **`16 GB physical RAM`** & **`~5.6 GiB usable VRAM`**. | `system-architecture.md`, `hybrid-ai-architecture.md`, `implementation-backlog.md`, `implementation-roadmap.md`, `testing-strategy.md` |

---

## Changelog System Design: v1.1 → v1.2 (ADR-014)

| Area | Perubahan dari v1.1 ke v1.2 | Dokumen Terdampak |
|---|---|---|
| **Database Capacity (Decision 7)** | Mengubah batas 18 tabel menjadi **26 tabel domain** secara terkendali: menambah `explorations`, `exploration_observations`, `features`, `test_cases` *(menggantikan `test_scenarios`)*, `test_case_executions`, `execution_step_results`, `target_accounts`, `test_email_providers`, dan `browser_sessions`. | `architecture-decisions.md`, `database-design.md`, `database-implementation.md`, `implementation-backlog.md` |
| **Test Case Unification** | Menggantikan `test_scenarios` dengan `test_cases` + `features` yang mendukung klasifikasi, provenance `observation_id`, 12-kolom QA Spreadsheet, dan tautan `defects` ke `test_case_executions`. | `database-design.md`, `api-specification.md` |
| **Target Accounts & Vault** | Menambah `target_accounts` dan `test_email_providers` terenkripsi AES-256-GCM + AAD; menambah `allow_auto_register` & `consent_policy` pada `target_scopes`; menetapkan aturan `BLOCKED` anti-bypass CAPTCHA. | `database-design.md`, `api-specification.md`, `database-implementation.md` |
| **Governance & Approvals** | Memperluas `test_plans.module` & `scan_mode` agar Website Exploration dan Auto-Registration ikut terkunci oleh `approvals` + canonical `plan_hash`. | `database-design.md`, `api-specification.md`, `execution-workflow.md` |
| **Evidence & Live Monitoring** | Menambah `playwright_trace`, `dom_snapshot`, `exploration_log` pada `evidence`; menambah `browser_sessions` serta endpoint `/executions/{id}/live`, `/steps`, dan `/trace`. | `database-design.md`, `api-specification.md`, `database-implementation.md` |
| **Migration Plan (`00006+`)** | Menyelaraskan urutan migrasi `00006`–`00011` bebas circular FK di atas migrasi `00001`–`00005` yang tidak diubah. | `database-implementation.md`, `implementation-backlog.md` |

---

## Changelog System Design: v1.0 → v1.1

| Area | Perubahan dari v1.0 ke v1.1 | Dokumen Terdampak |
|---|---|---|
| **Approval & Retry** | Mengunci TTL = 24 jam, `max_executions = 1`, dan aturan **zero-contact infra retry** (`target_contacted = false`) dengan `execution_jobs.id` & `audit_logs` tersendiri (`parent_execution_id`, `attempt_number`). | `database-design.md`, `api-specification.md`, `execution-workflow.md`, `ui-information-architecture.md`, `ADR-010` |
| **Authorized Lab Target** | Mengunci `is_private_lab = true` dengan `private_lab_endpoints` (host, IP, port eksplisit) pada Docker network khusus `sentriq-lab-targets`, memblokir akses bebas localhost/LAN/host, dan mendokumentasikan prosedur daftar & cabut. | `system-architecture.md`, `database-design.md`, `api-specification.md`, `security-architecture.md`, `ui-information-architecture.md`, `ADR-011` |
| **Authentication** | Menetapkan CLI seed untuk akun pertama, meniadakan public self-registration, menambah mekanisme invitation provisioning, dan menyimpan metadata undangan di `users`. | `database-design.md`, `api-specification.md`, `ui-information-architecture.md`, `ADR-012` |
| **Hybrid AI** | Menetapkan Provider-Agnostic Adapter dengan Gemini API sebagai kandidat primer, melarang asumsi langganan aplikasi Gemini sebagai akses API, dan mengunci fallback agar tidak mengarang hasil (`degraded_unavailable`). | `hybrid-ai-architecture.md`, `ADR-007` |
| **Report Export** | Memutuskan isolated Chromium container (`--network=none`) untuk PDF export di luar proses Go API, bersama Markdown/HTML/JSON. | `system-architecture.md`, `api-specification.md`, `security-architecture.md`, `ADR-013` |
| **Evidence & Repo Limits** | Mengunci retensi evidence 30 hari, batas repo 100 MB / 15.000 file / 250 MB extracted / 2 MB single file, exclusion folder dependency/artifacts, dan redaction pipeline video/HAR/HTTP/logs. | `database-design.md`, `api-specification.md`, `security-architecture.md`, `ADR-006` |
| **Database Entities** | Mengesahkan secara resmi 2 tabel pendukung (`reports`, `ai_messages`) di luar 16 entitas inti PRD v5 dan menghapus seluruh placeholder `[NEEDS CONFIRMATION]` yang telah diputuskan. | `database-design.md` |

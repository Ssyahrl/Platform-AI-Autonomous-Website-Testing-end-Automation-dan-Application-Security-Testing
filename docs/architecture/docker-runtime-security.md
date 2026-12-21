# SENTRIQ Docker Runtime Security Boundary (E5-T02-A)

Dokumen ini mendefinisikan batas keamanan akses Docker daemon, isolasi container worker, serta mitigasi risiko operasional pada lapisan eksekusi Phase 5.

## 1. Risiko Akses Docker Daemon
Akses ke Docker Engine socket (`/var/run/docker.sock`) atau Docker Engine API memiliki tingkat hak istimewa yang **setara dengan akses `root` pada host** (karena API Docker dapat me-mount filesystem host, memicu container privileged, atau memodifikasi namespace host jika tidak dibatasi).

### Mitigasi Wajib
1. **Isolasi Control Plane vs Worker Container:**
   - Hanya komponen `apps/api/internal/runtime` di dalam Control Plane yang diperbolehkan berkomunikasi dengan Docker daemon.
   - **Larangan Mutlak:** Worker container dilarang keras memiliki bind mount ke `/var/run/docker.sock`, `/run/docker.sock`, `/var/lib/docker`, maupun menerima variabel `DOCKER_HOST` atau endpoint Docker API.
2. **Larangan Eksposur TCP Tanpa Proteksi:**
   - Docker daemon tidak boleh dibuka pada TCP (`0.0.0.0:2375`) tanpa mutual TLS (mTLS) dan firewalling eksplisit. Pengembangan lokal menggunakan Unix domain socket milik user/group berizin.
3. **Fail-Closed Policy Enforcement di Adapter Runtime:**
   - `runtime.ValidateContainerSpec` menolak seluruh konfigurasi yang berupaya memakai `Privileged=true`, `ReadOnlyRootfs=false`, kurang dari `CapDrop=ALL`, `CapAdd` non-kosong, `no-new-privileges=false`, `host` network/PID/IPC/UTS/user namespace, UID `0`/`root`, atau mount path sensitif host.
4. **Immutable Image Digest Pinning & Container Ownership:**
   - Worker image wajib memakai digest SHA-256 (`@sha256:...`) dan diverifikasi terhadap daemon sebelum pembuatan container.
   - Operasi inspeksi, penghentian, dan penghapusan memverifikasi label kepemilikan SENTRIQ (`sentriq.managed=true`, `sentriq.component=worker`, `sentriq.execution_id`, `sentriq.worker_id`, `sentriq.attempt_number`). Container asing tidak pernah disentuh.
5. **Kejujuran Model Isolasi (Non-VM Boundary):**
   - Hardening container Linux (namespaces, cgroups v2, `cap-drop=ALL`, `no-new-privileges`, `read-only` rootfs, `--pids-limit`, network `internal: true`) memberikan **container-level OS isolation** dan pertahanan berlapis (*defense in depth*).
   - Isolasi ini **bukan VM-grade / hypervisor-grade isolation** karena kernel Linux tetap digunakan bersama antara host dan container; kerentanan kernel tetap menjadi batas risiko yang harus dimitigasi dengan patching kernel host dan tidak mengeksekusi arbitrary untrusted build scripts pada worker source-audit.

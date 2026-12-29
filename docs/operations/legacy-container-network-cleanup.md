# Prosedur Operasional — Legacy Docker Container & Network Tanpa Ownership Label

Dokumen ini mengatur prosedur **manual** untuk mengidentifikasi, memverifikasi, mencadangkan evidence, dan membersihkan container atau network Docker SENTRIQ legacy yang **tidak memiliki** label:

- `sentriq.db_scope` (fingerprint SHA-256 opaque 32 karakter hex dari database pemilik)
- `sentriq.instance_id` (identifier unik instance manager pemilik)

> **PERINGATAN:** Control Plane SENTRIQ menerapkan kebijakan **fail-closed** (`ErrContainerNotOwned`). Orphan reaper **tidak pernah** menghentikan atau menghapus resource legacy secara otomatis. Jangan pernah membuat skrip cleanup otomatis untuk resource tanpa `sentriq.db_scope` dan `sentriq.instance_id`.

---

## 1. Identifikasi Resource Legacy

Gunakan perintah **read-only** berikut untuk mendaftar seluruh container dan network yang berlabel `sentriq.managed=true` atau memakai prefix `sentriq-`:

```bash
# Container berlabel sentriq.managed=true beserta label kepemilikannya
docker ps -a \
  --filter "label=sentriq.managed=true" \
  --format 'table {{.ID}}\t{{.Names}}\t{{.Status}}\t{{.Label "sentriq.execution_id"}}\t{{.Label "sentriq.db_scope"}}\t{{.Label "sentriq.instance_id"}}'

# Container bernama sentriq-* tanpa atau dengan label parsial
docker ps -a \
  --filter "name=sentriq-" \
  --format '{{.ID}}\t{{.Names}}\t{{.Status}}\tmanaged={{.Label "sentriq.managed"}}\tdb_scope={{.Label "sentriq.db_scope"}}\tinstance={{.Label "sentriq.instance_id"}}'

# Network ephemeral sentriq-exec-*
docker network ls \
  --filter "name=sentriq-exec-" \
  --format 'table {{.ID}}\t{{.Name}}\t{{.Driver}}'
```

Klasifikasikan resource sebagai **legacy** hanya jika salah satu kondisi ini terpenuhi:
- `sentriq.db_scope` kosong atau tidak sesuai format `^[a-f0-9]{32}$`.
- `sentriq.instance_id` kosong atau tidak valid.

Untuk memeriksa detail lengkap tanpa modifikasi:

```bash
docker inspect <container_id_or_name> \
  --format '{"Id":{{json .Id}},"Name":{{json .Name}},"State":{{json .State}},"Labels":{{json .Config.Labels}},"Mounts":{{json .Mounts}},"Created":{{json .Created}}}'

docker network inspect <network_name> \
  --format '{"Id":{{json .Id}},"Name":{{json .Name}},"Internal":{{json .Internal}},"Labels":{{json .Labels}},"Containers":{{json .Containers}}}'
```

---

## 2. Verifikasi Pemilik Resource

Jangan menyimpulkan pemilik hanya dari nama container atau `sentriq.execution_id` karena database dev, staging, dan test dapat memiliki UUID yang kebetulan sama atau test fixture lama.

1. Catat `sentriq.execution_id`, `sentriq.worker_id`, `sentriq.attempt_number`, waktu pembuatan (`Created`), dan bind mount (`Mounts`).
2. Periksa setiap instance SENTRIQ/database yang diketahui berjalan di host tersebut (read-only):

```sql
SELECT id, project_id, module, worker_type, status, container_id, worker_id,
       attempt_number, started_at, finished_at, last_heartbeat_at
FROM execution_jobs
WHERE id = '<execution_id>'::uuid
   OR container_id = '<full_container_id>';
```

3. Bandingkan hasil query dengan:
   - `Created` / `State.StartedAt` pada Docker inspect.
   - Path bind mount host (misalnya direktori kerja `.../exec-work/<execution_id>-a<n>`).
   - Catatan log atau tiket operator/deployment terkait instance manager sebelumnya.
4. Pastikan **bukan** container infrastruktur/pre-existing (contoh: `sentriq-dev-postgres`, `sentriq-remed-pg`, `sentriq-wave2e-pg`, `searxng`, `sentriq-orch-lab-*`, atau network statis `sentriq-worker-internal`, `sentriq-lab-targets`, `sentriq-egress-external`).

> **Larangan Mutlak:** Jika pemilik resource **belum terbukti** secara jelas melalui bukti database + timestamp + mount path + konfirmasi operator, **hentikan prosedur**. Jangan menghentikan atau menghapus resource tersebut.

---

## 3. Penentuan Status Aktif / Tidak Aktif

Sebuah resource hanya boleh dianggap kandidat cleanup jika **seluruh** kriteria berikut terbukti:

1. **Tidak ada proses manager legacy** yang masih aktif dan terhubung ke container/network tersebut (`ps aux | grep sentriq-server`, cek port layanan aktif, dan konfirmasi tidak ada heartbeat baru).
2. Status record di database pemilik (jika ada) bersifat terminal (`Completed`, `Failed`, `Cancelled`, `TimedOut`) atau record dipastikan berasal dari eksekusi/test yang sudah dihentikan.
3. Tidak ada container aktif lain yang terpasang pada network `sentriq-exec-*` target (field `.Containers` pada `docker network inspect` kosong atau hanya berisi container legacy terkonfirmasi).
4. Tidak ada file evidence baru yang sedang ditulis ke direktori `/work/out` bind mount.

---

## 4. Prosedur Backup Evidence Sebelum Cleanup

Sebelum mengirim `stop` atau `rm` ke container legacy, cadangkan log dan artifact yang tersisa di lokasi backup terisolasi di luar direktori sementara:

```bash
BACKUP_DIR="<lokasi_backup_terisolasi>/legacy-<execution_id>-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$BACKUP_DIR"

# 1. Simpan metadata inspeksi lengkap (periksa ulang agar secret env tidak dibagikan ke publik)
docker inspect <container_id_or_name> \
  --format '{"Id":{{json .Id}},"Name":{{json .Name}},"State":{{json .State}},"Labels":{{json .Config.Labels}},"Mounts":{{json .Mounts}},"Created":{{json .Created}}}' \
  > "$BACKUP_DIR/container-inspect.json"

# 2. Cadangkan stdout/stderr container
docker logs --timestamps <container_id_or_name> \
  > "$BACKUP_DIR/container-stdio.log" 2>&1

# 3. Cadangkan direktori output jika bind mount /work/out masih tersedia
# (Gunakan --no-dereference / cp -a dan JANGAN ikuti symlink ke luar direktori)
if [ -d "<host_out_dir>" ]; then
  cp -aP "<host_out_dir>" "$BACKUP_DIR/out"
fi

# 4. Catat checksum integritas backup
(cd "$BACKUP_DIR" && find . -type f -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
sha256sum -c "$BACKUP_DIR/SHA256SUMS"
```

Jangan mempublikasikan atau menempelkan isi log/metadata mentah yang berpotensi mengandung token atau kredensial ke chat, tiket publik, atau repository.

---

## 5. Prosedur Manual Cleanup dengan Persetujuan Operator

Lakukan langkah ini **hanya setelah** mendapatkan persetujuan eksplisit dari operator yang mencakup daftar exact `<container_id>` / `<network_name>`, hasil verifikasi pemilik, dan lokasi backup terverifikasi.

1. Hentikan container secara graceful terlebih dahulu (jangan langsung `rm -f` bila masih berjalan):

```bash
docker stop --time 10 <full_container_id>
docker inspect <full_container_id> --format '{{.State.Status}} exit={{.State.ExitCode}}'
```

2. Hapus hanya container legacy yang telah disetujui menggunakan **full container ID**:

```bash
docker rm <full_container_id>
```

3. Jika ada network ephemeral `sentriq-exec-*` legacy yang telah disetujui dan tidak memiliki container terpasang (`Containers` kosong):

```bash
docker network inspect <network_name> --format '{{json .Containers}}'
# Pastikan output adalah {} sebelum menjalankan remove:
docker network rm <network_name>
```

4. Verifikasi pasca-cleanup:

```bash
# Pastikan target sudah hilang
docker inspect <full_container_id> || echo "confirmed removed"
docker network inspect <network_name> || echo "confirmed removed"

# Pastikan container/network milik instance aktif & pre-existing tetap utuh
docker ps -a --format 'table {{.ID}}\t{{.Names}}\t{{.Status}}'
```

5. Catat tindakan operator (waktu UTC, operator pemberi izin, full ID container/network yang dihapus, DB/instance pemilik yang terbukti, lokasi backup + SHA-256) pada log operasional/audit.

---

## 6. Larangan Operasional

- **DILARANG** menjalankan cleanup otomatis atau periodik terhadap container/network tanpa `sentriq.db_scope` dan `sentriq.instance_id`.
- **DILARANG** menghapus resource menggunakan wildcard massal (seperti `docker rm $(docker ps -aq)`, `docker system prune`, atau `docker network prune`).
- **DILARANG** menghapus resource yang kepemilikannya belum terbukti atau masih diduga aktif.
- **DILARANG** menghapus network statis SENTRIQ (`sentriq-worker-internal`, `sentriq-lab-targets`, `sentriq-egress-external`) atau container database/lab pre-existing.
- **DILARANG** melewati langkah backup evidence untuk container non-`Completed`.

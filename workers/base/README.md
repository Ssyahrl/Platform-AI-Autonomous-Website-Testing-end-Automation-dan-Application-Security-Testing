# SENTRIQ Worker Base Image (`workers/base`)

Minimal, reproducible, non-root runtime foundation for SENTRIQ worker containers (Phase 5 / E5-T02-A).

## Security Properties
- Pinned immutable base image digest (`alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab`).
- Non-root UID:GID (`10001:10001`) with login shell disabled (`/sbin/nologin`).
- Zero build-time secrets or host credentials.
- Compatible with `--read-only` root filesystem (`tmpfs /tmp:rw,noexec,nosuid,nodev`) and `--cap-drop=ALL` + `no-new-privileges:true`.
- Built-in non-root healthcheck (`/usr/local/bin/sentriq-healthcheck`).

## Build & Digest Verification
```bash
docker build --no-cache -t sentriq/worker-base:0.1.0 workers/base
docker inspect --format='{{.Id}}' sentriq/worker-base:0.1.0
```

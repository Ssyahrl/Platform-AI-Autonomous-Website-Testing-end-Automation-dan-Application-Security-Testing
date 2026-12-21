# SENTRIQ Controlled Egress Proxy (`workers/egress-proxy`)

Controlled HTTP/HTTPS forward proxy enforcing SENTRIQ E5-T01 egress isolation between sandboxed workers and approved targets.

## Architecture Summary

1. **Zero Database Access**: The proxy has no PostgreSQL credentials, DSN, or network path to PostgreSQL or Control Plane internals. Starting the binary with `SENTRIQ_DB_DSN`, `DATABASE_URL`, `POSTGRES_PASSWORD`, or `SENTRIQ_MASTER_KEY` fails closed at startup.
2. **Unix Domain Socket Control Plane Bridge**:
   - `admin.sock` (`0600`): Control Plane registers/revokes per-execution leases with Bearer admin token authentication.
   - `contact.sock`: Synchronous HMAC-SHA256-signed callback sent **only** after a target TCP connection succeeds (`DialPinned`) and **before** byte #1 is forwarded (or `200 Connection Established` is written). If notification fails, the connection is aborted fail-closed.
3. **Standard HTTP Forward + HTTPS `CONNECT` (No TLS MITM)**:
   - HTTP requests enforce approved host, port, HTTP method, `include_paths`/`exclude_paths`, and re-validate HTTP `3xx` `Location` redirects.
   - HTTPS `CONNECT` validates host, port, and inspects the initial TLS `ClientHello` SNI hostname to reject SNI mismatch/domain fronting before forwarding bytes.
4. **Shared SSRF Policy (`packages/ssrf`)**:
   - Blocks loopback, RFC1918, CGNAT, link-local, cloud metadata (`169.254.169.254`), multicast, unspecified, SENTRIQ internal subnets (`172.28.0.0/24`, `172.30.0.0/24`), and forbidden infrastructure ports.
   - Supports exact `(host, ip, port)` matching for approved `private_lab_endpoints`.
   - Enforces DNS resolution validation, IP pinning, and post-connect `net.Dialer.Control` socket verification.

## Build & Run

```bash
cd workers/egress-proxy
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/egress-proxy ./cmd/egress-proxy
docker build --no-cache -t sentriq/egress-proxy:0.1.0 .
```

See `deploy/docker-compose.proxy.yml` for hardened container deployment (`--read-only`, `--cap-drop=ALL`, `no-new-privileges`, `10001:10001`).

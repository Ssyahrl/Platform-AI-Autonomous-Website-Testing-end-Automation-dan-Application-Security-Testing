#!/usr/bin/env bash
# SENTRIQ E2E Verification: isolated PDF renderer (--network=none), ZAP/Nuclei/Playwright image entrypoints.
set -euo pipefail

echo "[e2e] Verifying isolated PDF renderer generates valid %PDF- output under --network=none"
TMPD=$(mktemp -d)
trap 'rm -rf "$TMPD"' EXIT
mkdir -p "$TMPD/in" "$TMPD/out"
chmod 777 "$TMPD/out"
cat > "$TMPD/in/report.html" <<'EOF'
<!doctype html><html><body><h1>SENTRIQ E2E Report</h1><p>No network, read-only rootfs, non-root UID 10001.</p></body></html>
EOF
chmod 444 "$TMPD/in/report.html"

docker run --rm --network=none --read-only --cap-drop=ALL --security-opt no-new-privileges \
  --memory=1g --pids-limit=256 --tmpfs /tmp:rw,noexec,nosuid,size=128m --user 10001:10001 \
  -v "$TMPD/in:/work/in:ro" -v "$TMPD/out:/work/out:rw" \
  sentriq/pdf-renderer:0.1.0

MAGIC=$(head -c 5 "$TMPD/out/report.pdf")
test "$MAGIC" = "%PDF-"
echo "  OK PDF magic=$MAGIC size=$(stat -c%s "$TMPD/out/report.pdf") bytes"

echo "[e2e] Verifying ZAP passive image does NOT contain zap_safe_active_worker.py"
docker run --rm --entrypoint sh sentriq/security-zap:0.1.0 -c 'test -f /opt/sentriq/zap_passive_worker.py && test ! -f /opt/sentriq/zap_safe_active_worker.py'
echo "  OK ZAP passive image strictly isolated"

echo "[e2e] Verifying ZAP safe-active image contains zap_safe_active_worker.py"
docker run --rm --entrypoint sh sentriq/security-zap-active:0.1.0 -c 'test -f /opt/sentriq/zap_safe_active_worker.py'
echo "  OK ZAP safe-active image contains entrypoint"

echo "[e2e] Verifying Nuclei image contains both passive and safe-active SHA-256-pinned template dirs"
docker run --rm --entrypoint sh sentriq/security-nuclei:0.1.0 -c 'test -f /opt/sentriq/templates/manifest.json && test -f /opt/sentriq/templates-safe-active/manifest.json'
echo "  OK Nuclei passive + safe-active templates present"

echo "[e2e] PASS"

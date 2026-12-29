#!/usr/bin/env python3
"""
SENTRIQ Hardened OWASP ZAP SAFE_ACTIVE Security Worker (Wave 2A / E8-D01).

Strictly restricted to explicitly approved, isolated private-lab targets:
- module == "security", worker_type == "zap", scan_mode == "active"
- scope.allow_active_scan == true AND target.is_private_lab == true
- refuses non-lab targets, internal/metadata/DB hosts & ports, and destructive profiles
- uses non-destructive activeScan profile (defaultStrength="low", defaultThreshold="medium",
  maxRuleDurationInMins=1, maxScanDurationInMins=2, disable attack/DoS rules)
- mandatory proxy_url + 0400 proxy_token_file (zero direct outbound)
- disabled ZAP management API, telemetry, and updates
- scrubbed report artifact + atomic worker-result.v1 result.json
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

import yaml

# Reuse hardened helpers from zap_passive_worker in same directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from zap_passive_worker import (  # noqa: E402
    HeartbeatLoop,
    SpecError,
    atomic_write_bytes,
    atomic_write_json,
    extract_normalized_items,
    is_url_in_scope,
    pattern_to_regex,
    read_proxy_credentials,
    redact_text,
    sanitize_seed_url,
    scrub_json_obj,
)

FORBIDDEN_HOSTS = {"169.254.169.254", "metadata.google.internal", "metadata.goog", "fd00:ec2::254"}
FORBIDDEN_PORTS = {5432, 5433, 3306, 6379, 27017, 9200, 11434, 2375, 2376, 8090}
# Destructive / high-noise ZAP rule IDs explicitly excluded in SAFE_ACTIVE.
EXCLUDED_DESTRUCTIVE_RULE_IDS = [
    "90024",  # Generic Padding Oracle (heavy probes)
    "20019",  # External Redirect heavy loop
    "40018",  # SQLi aggressive time-based variants
    "40019",  # SQLi MySQL heavy
    "40020",  # SQLi Hypersonic heavy
    "40021",  # SQLi Oracle heavy
    "40022",  # SQLi PostgreSQL heavy
]

ALLOWED_SAFE_ACTIVE_METHODS = {"GET", "HEAD", "OPTIONS", "POST"}


def _check_not_internal_or_db(raw_host_or_url: str) -> None:
    s = raw_host_or_url.strip().lower()
    if "://" in s:
        p = urllib.parse.urlsplit(s)
        host = (p.hostname or "").lower()
        port = p.port
    else:
        p = urllib.parse.urlsplit("http://" + s)
        host = (p.hostname or "").lower()
        port = p.port
    if host in FORBIDDEN_HOSTS:
        raise SpecError(f"forbidden internal/metadata host {host!r}")
    if port in FORBIDDEN_PORTS:
        raise SpecError(f"forbidden internal/database port {port}")


def validate_safe_active_spec(spec: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(spec, dict):
        raise SpecError("spec must be a JSON object")
    if spec.get("schema_version") != "1.0":
        raise SpecError(f"unsupported schema_version: {spec.get('schema_version')!r}")
    if spec.get("worker_type") != "zap":
        raise SpecError(f"unsupported worker_type: {spec.get('worker_type')!r}")
    if spec.get("module") != "security":
        raise SpecError(f"unsupported module: {spec.get('module')!r}")

    params = spec.get("parameters") or {}
    if params.get("scan_mode") != "active":
        raise SpecError(f"SAFE_ACTIVE worker requires scan_mode='active'; got {params.get('scan_mode')!r}")
    if str(params.get("active_profile") or "safe_active").lower() != "safe_active":
        raise SpecError("only active_profile='safe_active' is permitted (destructive profiles forbidden)")
    if params.get("allow_destructive") is True:
        raise SpecError("allow_destructive=true is unconditionally forbidden")

    target = spec.get("target") or {}
    if target.get("is_private_lab") is not True:
        raise SpecError("SAFE_ACTIVE ZAP scan requires target.is_private_lab=true (isolated lab only)")

    scope = spec.get("scope") or {}
    if scope.get("allow_active_scan") is not True:
        raise SpecError("SAFE_ACTIVE ZAP scan requires scope.allow_active_scan=true")
    allowed_hosts = scope.get("allowed_hosts") or []
    allowed_methods = scope.get("allowed_methods") or []
    if not allowed_hosts or not scope.get("include_paths") or not allowed_methods:
        raise SpecError("scope must define non-empty allowed_hosts, include_paths, and allowed_methods")
    for m in allowed_methods:
        if not isinstance(m, str) or m.strip().upper() not in ALLOWED_SAFE_ACTIVE_METHODS:
            raise SpecError(f"destructive or unsupported HTTP method {m!r} forbidden in SAFE_ACTIVE ZAP scan")
    for h in allowed_hosts:
        if isinstance(h, str):
            _check_not_internal_or_db(h)

    target_url = str(target.get("url") or "").strip()
    _check_not_internal_or_db(target_url)
    ok, reason = is_url_in_scope(target_url, scope)
    if not ok:
        raise SpecError(f"target URL rejected by scope: {reason}")

    runtime = spec.get("runtime") or {}
    proxy_url = str(runtime.get("proxy_url") or os.environ.get("HTTP_PROXY") or os.environ.get("HTTPS_PROXY") or "").strip()
    default_token_path = "/work/secrets/proxy.token"
    token_file = str(runtime.get("proxy_token_file") or (default_token_path if Path(default_token_path).is_file() else "")).strip()
    if not proxy_url or not token_file:
        raise SpecError("proxy-only enforcement requires runtime.proxy_url/HTTP_PROXY and proxy_token_file")
    parsed_proxy = urllib.parse.urlsplit(proxy_url)
    if parsed_proxy.scheme.lower() not in ("http", "https") or not parsed_proxy.hostname or not parsed_proxy.port:
        raise SpecError(f"invalid runtime.proxy_url: {proxy_url!r}")
    if parsed_proxy.username or parsed_proxy.password:
        raise SpecError("runtime.proxy_url must not contain embedded credentials")

    timeout_sec = int(spec.get("timeout_seconds") or 180)
    if timeout_sec < 30 or timeout_sec > 900:
        raise SpecError(f"SAFE_ACTIVE timeout_seconds out of bounds (30..900): {timeout_sec}")

    max_rps = max(1, min(10, int(scope.get("max_requests_per_sec") or 5)))
    raw_seeds = [target_url]
    extra_seeds = params.get("seed_urls") or []
    if isinstance(extra_seeds, list):
        raw_seeds.extend(str(u) for u in extra_seeds[:50] if isinstance(u, str) and u.strip())
    validated_seeds: list[str] = []
    seen: set[str] = set()
    for s in raw_seeds:
        try:
            _check_not_internal_or_db(s)
        except SpecError:
            continue
        ok_s, _ = is_url_in_scope(s, scope)
        if not ok_s:
            continue
        clean = sanitize_seed_url(s)
        if clean not in seen:
            seen.add(clean)
            validated_seeds.append(clean)

    return {
        "execution_id": str(spec["execution_id"]),
        "worker_id": str(spec.get("worker_id") or "zap-safe-active-01"),
        "target_url": sanitize_seed_url(target_url),
        "seed_urls": validated_seeds[:25],
        "scope": scope,
        "proxy_host": parsed_proxy.hostname,
        "proxy_port": int(parsed_proxy.port),
        "proxy_token_file": token_file,
        "output_dir": Path(str(runtime.get("output_dir") or "/work/out")),
        "heartbeat_path": Path(str(runtime.get("heartbeat_path") or "/work/out/heartbeat.json")),
        "result_path": Path(str(runtime.get("result_path") or "/work/out/result.json")),
        "heartbeat_interval": max(1, min(30, int(spec.get("heartbeat_interval_seconds") or 5))),
        "timeout_seconds": timeout_sec,
        "max_duration_minutes": max(1, min(5, max(1, (timeout_sec - 30) // 60))),
        "max_depth": max(1, min(3, int(scope.get("max_crawl_depth") or 2))),
        "max_rps": max_rps,
    }


def build_safe_active_zap_af_plan(cfg: dict[str, Any], report_dir: Path) -> dict[str, Any]:
    scope = cfg["scope"]
    allowed_hosts = [h.strip() for h in scope.get("allowed_hosts", []) if isinstance(h, str) and h.strip()]
    include_paths = [p.strip() for p in scope.get("include_paths", []) if isinstance(p, str) and p.strip()]
    exclude_paths = [p.strip() for p in (scope.get("exclude_paths", []) or []) if isinstance(p, str) and p.strip()]

    import re
    include_regexes = [rf"^https?://{re.escape(h)}{pattern_to_regex(p)}$" for h in allowed_hosts for p in include_paths]
    exclude_regexes = [rf"^https?://{re.escape(h)}{pattern_to_regex(p)}$" for h in allowed_hosts for p in exclude_paths]
    exclude_regexes.extend([r".*/logout($|\?.*)", r".*/signout($|\?.*)", r".*/delete($|\?.*)", r".*/destroy($|\?.*)", r".*/reset($|\?.*)"])

    return {
        "env": {
            "contexts": [
                {
                    "name": "sentriq-safe-active-lab",
                    "urls": [cfg["target_url"]],
                    "includePaths": include_regexes,
                    "excludePaths": exclude_regexes,
                    "authentication": {"parameters": {}},
                }
            ],
            "parameters": {"failOnError": False, "failOnWarning": False, "progressToStdout": False},
        },
        "jobs": [
            {
                "type": "passiveScan-config",
                "parameters": {"maxAlertsPerRule": 10, "scanOnlyInScope": True, "maxBodySizeInBytesToScan": 65536},
            },
            {
                "type": "requestor",
                "parameters": {"user": ""},
                "requests": [{"url": u, "method": "GET"} for u in cfg["seed_urls"]],
            },
            {
                "type": "spider",
                "parameters": {
                    "context": "sentriq-safe-active-lab",
                    "url": cfg["target_url"],
                    "maxDuration": 1,
                    "maxDepth": cfg["max_depth"],
                    "maxChildren": 20,
                    "acceptCookies": False,
                    "parseRobotsTxt": True,
                },
            },
            {
                "type": "activeScan-config",
                "parameters": {
                    "maxRuleDurationInMins": 1,
                    "maxScanDurationInMins": cfg["max_duration_minutes"],
                    "maxAlertsPerRule": 10,
                    "threadPerHost": 1,
                    "handleAntiCSRFTokens": False,
                },
            },
            {
                "type": "activeScan",
                "parameters": {
                    "context": "sentriq-safe-active-lab",
                    "maxRuleDurationInMins": 1,
                    "maxScanDurationInMins": cfg["max_duration_minutes"],
                    "threadPerHost": 1,
                    "delayInMs": max(100, int(1000 / cfg["max_rps"])),
                },
                "policyDefinition": {
                    "defaultStrength": "low",
                    "defaultThreshold": "medium",
                    "rules": [{"id": int(rid), "strength": "low", "threshold": "off"} for rid in EXCLUDED_DESTRUCTIVE_RULE_IDS],
                },
            },
            {"type": "passiveScan-wait", "parameters": {"maxDuration": 1}},
            {
                "type": "report",
                "parameters": {
                    "template": "traditional-json",
                    "reportDir": str(report_dir),
                    "reportFile": "zap-active-raw-report",
                    "reportTitle": "SENTRIQ ZAP SAFE_ACTIVE Lab Assessment",
                },
            },
        ],
    }


def run_worker(spec_path: Path) -> int:
    started = time.monotonic()
    raw_spec = json.loads(spec_path.read_text(encoding="utf-8"))
    cfg = validate_safe_active_spec(raw_spec)
    proxy_user, proxy_token = read_proxy_credentials(cfg["proxy_token_file"], cfg["execution_id"])
    extra_secrets = [proxy_token]

    hb = HeartbeatLoop(cfg["heartbeat_path"], cfg["execution_id"], cfg["worker_id"], cfg["heartbeat_interval"])
    hb.start()
    cancelled = threading.Event()
    proc_holder: list[subprocess.Popen[bytes] | None] = [None]

    def handle_signal(_signum: int, _frame: Any) -> None:
        cancelled.set()
        p = proc_holder[0]
        if p is not None and p.poll() is None:
            try:
                os.killpg(os.getpgid(p.pid), signal.SIGTERM)
            except OSError:
                pass

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

    zap_report_rel = "evidence/zap-safe-active-report.json"
    zap_report_dest = cfg["output_dir"] / zap_report_rel
    artifacts: list[dict[str, str]] = []
    outcome, failure_class, error_detail = "Error", None, None
    items: list[dict[str, Any]] = []
    total_alerts = 0
    timed_out = False

    with tempfile.TemporaryDirectory(prefix="sentriq-zap-active-") as tmpdir:
        tmp_path = Path(tmpdir)
        zap_home, report_dir = tmp_path / "zap-home", tmp_path / "zap-reports"
        zap_home.mkdir(parents=True, exist_ok=True)
        report_dir.mkdir(parents=True, exist_ok=True)

        plan_file = tmp_path / "zap-safe-active-plan.yaml"
        plan_file.write_text(yaml.safe_dump(build_safe_active_zap_af_plan(cfg, report_dir), sort_keys=False), encoding="utf-8")

        zap_cmd = [
            "/zap/zap.sh", "-cmd", "-nostdout", "-silent",
            "-dir", str(zap_home), "-autorun", str(plan_file),
            "-config", "api.enabled=false", "-config", "api.disablekey=false",
            "-config", "start.checkForUpdates=false", "-config", "start.checkAddonUpdates=false",
            "-config", "start.installAddonUpdates=false", "-config", "callhome.enabled=false",
            "-config", "stats.enabled=false", "-config", "connection.timeoutInSecs=15",
            "-config", "network.connection.dnsTtlSuccessfulQueries=0",
            "-config", "network.connection.httpProxy.enabled=true",
            "-config", f"network.connection.httpProxy.host={cfg['proxy_host']}",
            "-config", f"network.connection.httpProxy.port={cfg['proxy_port']}",
            "-config", "network.connection.httpProxy.authEnabled=true",
            "-config", f"network.connection.httpProxy.username={proxy_user}",
            "-config", f"network.connection.httpProxy.password={proxy_token}",
        ]
        env = os.environ.copy()
        env["HOME"] = str(tmp_path)
        env["JAVA_TOOL_OPTIONS"] = f"-Xmx768m -Duser.home={tmp_path}"

        hb.set_state("safe_active_scanning", f"running ZAP SAFE_ACTIVE lab scan ({len(cfg['seed_urls'])} seed URL(s))")
        try:
            proc = subprocess.Popen(zap_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, start_new_session=True)
            proc_holder[0] = proc
            try:
                out_bytes, stderr_bytes = proc.communicate(timeout=max(20, cfg["timeout_seconds"] - 10))
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                except OSError:
                    pass
                try:
                    out_bytes, stderr_bytes = proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                    except OSError:
                        pass
                    out_bytes, stderr_bytes = proc.communicate()

            raw_report_path = report_dir / "zap-active-raw-report.json"
            if cancelled.is_set():
                outcome, failure_class, error_detail = "Error", "cancelled", "ZAP SAFE_ACTIVE scan cancelled"
            elif timed_out:
                outcome, failure_class, error_detail = "Error", "timeout", f"ZAP SAFE_ACTIVE scan exceeded timeout ({cfg['timeout_seconds']}s)"
            elif raw_report_path.is_file():
                scrubbed = scrub_json_obj(json.loads(raw_report_path.read_text(encoding="utf-8")), extra_secrets)
                atomic_write_bytes(zap_report_dest, json.dumps(scrubbed, indent=2, ensure_ascii=False).encode("utf-8"), mode=0o640)
                artifacts.append({"evidence_type": "zap_report", "relative_path": zap_report_rel, "mime_type": "application/json"})
                items, total_alerts = extract_normalized_items(scrubbed, cfg["scope"], extra_secrets)
                outcome = "Passed"
            else:
                out_text = redact_text((out_bytes or b"").decode("utf-8", errors="replace"), extra_secrets)
                stderr_text = redact_text((stderr_bytes or b"").decode("utf-8", errors="replace"), extra_secrets)
                outcome, failure_class, error_detail = "Error", "worker_crash", f"ZAP SAFE_ACTIVE exited rc={proc.returncode}: out={out_text[-300:]} err={stderr_text[-300:]}"
        except Exception as exc:
            outcome, failure_class, error_detail = "Error", "worker_crash", redact_text(str(exc), extra_secrets)[:400]

    hb.set_state("finalizing", f"outcome={outcome} alerts={len(items)}")
    hb.stop()

    result_payload: dict[str, Any] = {
        "schema_version": "1.0",
        "execution_id": cfg["execution_id"],
        "outcome": outcome,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "metrics": {
            "worker_type": "zap",
            "scan_mode": "active",
            "active_profile": "safe_active",
            "seed_urls_count": len(cfg["seed_urls"]),
            "total_raw_alerts": total_alerts,
            "in_scope_alerts": len(items),
            "active_scan_executed": True,
            "destructive_rules_excluded": len(EXCLUDED_DESTRUCTIVE_RULE_IDS),
            "proxy_only": True,
            "api_exposed": False,
        },
        "items": items,
        "artifacts": artifacts,
    }
    if failure_class:
        result_payload["failure_classification"] = failure_class
    if error_detail:
        result_payload["error_message"] = redact_text(error_detail, extra_secrets)[:1000]
    atomic_write_json(cfg["result_path"], result_payload)
    return 0 if outcome == "Passed" else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="SENTRIQ Hardened ZAP SAFE_ACTIVE Lab Worker")
    parser.add_argument("--spec", required=True)
    args = parser.parse_args()
    try:
        return run_worker(Path(args.spec))
    except SpecError as exc:
        print(f"zap-safe-active-worker spec error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

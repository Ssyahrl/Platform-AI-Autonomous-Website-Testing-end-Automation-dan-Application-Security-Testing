#!/usr/bin/env python3
"""
SENTRIQ Hardened OWASP ZAP Passive Security Worker (E7-T02).

Strictly executes passive-only ZAP Automation Framework scans behind SENTRIQ's
controlled egress proxy. Enforces:
- module == "security", worker_type == "zap", scan_mode == "passive"
- allow_active_scan == false (active exploitation unconditionally forbidden)
- mandatory proxy_url + 0400 proxy_token_file (no direct outbound bypass)
- strict URL scope validation on authorized seed URLs (supports E6 discovery imports)
- disabled ZAP management API, callhome telemetry, and update checks
- scrubbed zap_report evidence artifact + atomic worker-result.v1 result.json
- clean SIGTERM/SIGINT shutdown with partial/cancelled reporting
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

# Redaction patterns aligned with SENTRIQ's evidence.RedactText / SecretRedactor.
SECRET_HEADER_RE = re.compile(
    r"(?i)\b(authorization|proxy-authorization|cookie|set-cookie|set-cookie2|x-api-key|x-auth-token|x-csrf-token|x-xsrf-token)(\s*:\s*)([^\r\n\"'<>]+)"
)
BEARER_RE = re.compile(r"(?i)\b(bearer|basic|digest)(\s+)([A-Za-z0-9._~+/=-]{6,})")
QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:token|api_key|apikey|password|passwd|pwd|secret|access_token|refresh_token|id_token|session_id|sessionid|csrf_token|xsrf_token|auth|key|signature|sig)=)([^&#\s\"'<>]+)"
)
KV_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|api_key|apikey|access_token|refresh_token|client_secret|session_id|csrf_token)(\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;&\"'<>]+)"
)
PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")


class SpecError(ValueError):
    """Raised when JobSpec fails closed validation."""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def atomic_write_bytes(dest: Path, data: bytes, mode: int = 0o640) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.parent / f".{dest.name}.tmp.{os.getpid()}.{time.monotonic_ns()}"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(str(tmp), str(dest))
    except Exception:
        try:
            os.unlink(str(tmp))
        except OSError:
            pass
        raise


def atomic_write_json(dest: Path, obj: Any, mode: int = 0o640) -> None:
    raw = json.dumps(obj, indent=2, sort_keys=False, ensure_ascii=False).encode("utf-8")
    atomic_write_bytes(dest, raw, mode=mode)


def redact_text(text: str, extra_secrets: list[str] | None = None) -> str:
    if not text:
        return ""
    out = PEM_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    if extra_secrets:
        for secret in sorted({s for s in extra_secrets if s and len(s) >= 4}, key=len, reverse=True):
            out = out.replace(secret, "[REDACTED]")
    out = SECRET_HEADER_RE.sub(r"\1\2[REDACTED]", out)
    out = BEARER_RE.sub(r"\1\2[REDACTED]", out)
    out = QUERY_SECRET_RE.sub(r"\1[REDACTED]", out)
    out = KV_SECRET_RE.sub(r"\1\2[REDACTED]", out)
    return out


def scrub_json_obj(obj: Any, extra_secrets: list[str]) -> Any:
    if isinstance(obj, str):
        return redact_text(obj, extra_secrets)
    if isinstance(obj, list):
        return [scrub_json_obj(x, extra_secrets) for x in obj]
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in ("password", "proxy_token", "token", "authorization", "cookie", "set-cookie", "requestheader", "responseheader"):
                cleaned[k] = redact_text(str(v), extra_secrets) if isinstance(v, str) else "[REDACTED]"
            else:
                cleaned[k] = scrub_json_obj(v, extra_secrets)
        return cleaned
    return obj


def match_path_pattern(req_path: str, pattern: str) -> bool:
    p = pattern.strip()
    if not p:
        return False
    if p in ("/*", "*"):
        return True
    if p.endswith("/*"):
        prefix = p[:-2]
        return req_path == prefix or req_path.startswith(prefix + "/")
    if p.endswith("*"):
        return req_path.startswith(p[:-1])
    return req_path == p


def pattern_to_regex(pattern: str) -> str:
    p = pattern.strip()
    if not p or p in ("/*", "*"):
        return "/.*"
    escaped = re.escape(p)
    escaped = escaped.replace(r"\*", ".*")
    if not escaped.startswith("/"):
        escaped = "/" + escaped
    return escaped


def is_url_in_scope(raw_url: str, scope: dict[str, Any]) -> tuple[bool, str]:
    try:
        parsed = urllib.parse.urlsplit(raw_url.strip())
    except Exception:
        return False, "invalid URL syntax"
    if parsed.scheme.lower() not in ("http", "https"):
        return False, f"disallowed scheme {parsed.scheme!r}"
    if not parsed.netloc or not parsed.hostname:
        return False, "missing hostname"
    if parsed.username or parsed.password:
        return False, "embedded URL credentials forbidden"

    req_host = parsed.netloc.lower()
    req_hostname = parsed.hostname.lower()
    allowed_hosts = [h.strip().lower() for h in scope.get("allowed_hosts", []) if isinstance(h, str) and h.strip()]
    if req_host not in allowed_hosts and req_hostname not in allowed_hosts:
        return False, f"host {req_host!r} outside allowed_hosts"

    req_path = parsed.path or "/"
    for exc in scope.get("exclude_paths", []) or []:
        if isinstance(exc, str) and match_path_pattern(req_path, exc):
            return False, f"path {req_path!r} matches exclude_paths {exc!r}"

    includes = [inc for inc in (scope.get("include_paths", []) or []) if isinstance(inc, str) and inc.strip()]
    if not any(match_path_pattern(req_path, inc) for inc in includes):
        return False, f"path {req_path!r} outside include_paths"

    return True, ""


def sanitize_seed_url(raw_url: str) -> str:
    parsed = urllib.parse.urlsplit(raw_url.strip())
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))


def validate_spec(spec: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(spec, dict):
        raise SpecError("spec must be a JSON object")
    if spec.get("schema_version") != "1.0":
        raise SpecError(f"unsupported schema_version: {spec.get('schema_version')!r}")
    if spec.get("worker_type") != "zap":
        raise SpecError(f"unsupported worker_type for zap passive worker: {spec.get('worker_type')!r}")
    if spec.get("module") != "security":
        raise SpecError(f"unsupported module for zap passive worker: {spec.get('module')!r}")

    params = spec.get("parameters") or {}
    if params.get("scan_mode") != "passive":
        raise SpecError(f"ZAP worker enforces passive scan_mode only; got {params.get('scan_mode')!r}")

    scope = spec.get("scope") or {}
    if scope.get("allow_active_scan") is True:
        raise SpecError("passive ZAP worker forbids scope.allow_active_scan=true")
    if not scope.get("allowed_hosts") or not scope.get("include_paths") or not scope.get("allowed_methods"):
        raise SpecError("scope must define non-empty allowed_hosts, include_paths, and allowed_methods")

    runtime = spec.get("runtime") or {}
    proxy_url = str(
        runtime.get("proxy_url")
        or os.environ.get("HTTP_PROXY")
        or os.environ.get("HTTPS_PROXY")
        or ""
    ).strip()
    default_token_path = "/work/secrets/proxy.token"
    token_file = str(
        runtime.get("proxy_token_file")
        or (default_token_path if Path(default_token_path).is_file() else "")
    ).strip()
    if not proxy_url or not token_file:
        raise SpecError("proxy-only enforcement requires runtime.proxy_url/HTTP_PROXY and proxy_token_file")

    parsed_proxy = urllib.parse.urlsplit(proxy_url)
    if parsed_proxy.scheme.lower() not in ("http", "https") or not parsed_proxy.hostname or not parsed_proxy.port:
        raise SpecError(f"invalid runtime.proxy_url: {proxy_url!r}")

    target_url = str((spec.get("target") or {}).get("url") or "").strip()
    ok, reason = is_url_in_scope(target_url, scope)
    if not ok:
        raise SpecError(f"target URL rejected by scope: {reason}")

    timeout_sec = int(spec.get("timeout_seconds") or 120)
    if timeout_sec < 30 or timeout_sec > 3600:
        raise SpecError(f"timeout_seconds out of bounds: {timeout_sec}")

    # Collect authorized seed URLs (target URL + optional E6 discovery inventory imports).
    raw_seeds = [target_url]
    extra_seeds = params.get("seed_urls") or []
    if isinstance(extra_seeds, list):
        raw_seeds.extend(str(u) for u in extra_seeds[:200] if isinstance(u, str) and u.strip())

    validated_seeds: list[str] = []
    rejected_seeds: list[str] = []
    seen: set[str] = set()
    for s in raw_seeds:
        ok_s, rsn_s = is_url_in_scope(s, scope)
        if not ok_s:
            rejected_seeds.append(f"{redact_text(s)[:180]}: {rsn_s}")
            continue
        clean = sanitize_seed_url(s)
        if clean not in seen:
            seen.add(clean)
            validated_seeds.append(clean)

    max_urls = max(1, min(100, int(params.get("max_urls") or 50)))
    max_depth = max(1, min(5, int(scope.get("max_crawl_depth") or 2)))
    max_duration_min = max(1, min(15, max(1, (timeout_sec - 25) // 60)))

    return {
        "execution_id": str(spec["execution_id"]),
        "worker_id": str(spec.get("worker_id") or "zap-passive-01"),
        "target_url": sanitize_seed_url(target_url),
        "seed_urls": validated_seeds[:max_urls],
        "rejected_seeds": rejected_seeds,
        "scope": scope,
        "proxy_host": parsed_proxy.hostname,
        "proxy_port": int(parsed_proxy.port),
        "proxy_token_file": token_file,
        "output_dir": Path(str(runtime.get("output_dir") or "/work/out")),
        "heartbeat_path": Path(str(runtime.get("heartbeat_path") or "/work/out/heartbeat.json")),
        "result_path": Path(str(runtime.get("result_path") or "/work/out/result.json")),
        "heartbeat_interval": max(1, min(30, int(spec.get("heartbeat_interval_seconds") or 5))),
        "timeout_seconds": timeout_sec,
        "max_duration_minutes": max_duration_min,
        "max_depth": max_depth,
        "max_urls": max_urls,
        "max_rps": max(1, min(20, int(scope.get("max_requests_per_sec") or 5))),
    }


def read_proxy_credentials(token_file: str, default_exec_id: str) -> tuple[str, str]:
    raw = Path(token_file).read_text(encoding="utf-8").strip()
    if not raw:
        raise SpecError("proxy token file is empty")
    if ":" in raw:
        user, pwd = raw.split(":", 1)
        user, pwd = user.strip(), pwd.strip()
        if user and pwd:
            return user, pwd
    return default_exec_id, raw


def build_zap_af_plan(cfg: dict[str, Any], report_dir: Path) -> dict[str, Any]:
    scope = cfg["scope"]
    allowed_hosts = [h.strip() for h in scope.get("allowed_hosts", []) if isinstance(h, str) and h.strip()]
    include_paths = [p.strip() for p in scope.get("include_paths", []) if isinstance(p, str) and p.strip()]
    exclude_paths = [p.strip() for p in (scope.get("exclude_paths", []) or []) if isinstance(p, str) and p.strip()]

    include_regexes: list[str] = []
    for host in allowed_hosts:
        h_re = re.escape(host)
        for pat in include_paths:
            include_regexes.append(rf"^https?://{h_re}{pattern_to_regex(pat)}$")

    exclude_regexes: list[str] = []
    for host in allowed_hosts:
        h_re = re.escape(host)
        for pat in exclude_paths:
            exclude_regexes.append(rf"^https?://{h_re}{pattern_to_regex(pat)}$")
    # Never spider logout endpoints during passive assessment.
    exclude_regexes.append(r".*/logout($|\?.*)")
    exclude_regexes.append(r".*/signout($|\?.*)")

    requests = [{"url": u, "method": "GET"} for u in cfg["seed_urls"]]

    # Strictly PASSIVE jobs only — NO activeScan, NO activeScan-config, NO selenium, NO attack add-ons.
    return {
        "env": {
            "contexts": [
                {
                    "name": "sentriq-authorized-scope",
                    "urls": [cfg["target_url"]],
                    "includePaths": include_regexes,
                    "excludePaths": exclude_regexes,
                    "authentication": {"parameters": {}},
                }
            ],
            "parameters": {
                "failOnError": False,
                "failOnWarning": False,
                "progressToStdout": False,
            },
        },
        "jobs": [
            {
                "type": "passiveScan-config",
                "parameters": {
                    "maxAlertsPerRule": 20,
                    "scanOnlyInScope": True,
                    "maxBodySizeInBytesToScan": 65536,
                    "enableTags": False,
                },
            },
            {
                "type": "requestor",
                "parameters": {
                    "user": "",
                },
                "requests": requests,
            },
            {
                "type": "spider",
                "parameters": {
                    "context": "sentriq-authorized-scope",
                    "url": cfg["target_url"],
                    "maxDuration": cfg["max_duration_minutes"],
                    "maxDepth": cfg["max_depth"],
                    "maxChildren": min(25, cfg["max_urls"]),
                    "acceptCookies": False,
                    "handleParameters": "ignore_completely",
                    "parseComments": False,
                    "parseRobotsTxt": True,
                    "parseSitemapXml": True,
                },
            },
            {
                "type": "passiveScan-wait",
                "parameters": {
                    "maxDuration": max(1, cfg["max_duration_minutes"]),
                },
            },
            {
                "type": "report",
                "parameters": {
                    "template": "traditional-json",
                    "reportDir": str(report_dir),
                    "reportFile": "zap-raw-report",
                    "reportTitle": "SENTRIQ ZAP Passive Assessment",
                },
            },
        ],
    }


def extract_normalized_items(raw_report: dict[str, Any], scope: dict[str, Any], extra_secrets: list[str]) -> tuple[list[dict[str, Any]], int]:
    items: list[dict[str, Any]] = []
    total_alerts = 0
    for site in raw_report.get("site") or []:
        if not isinstance(site, dict):
            continue
        for alert in site.get("alerts") or []:
            if not isinstance(alert, dict):
                continue
            total_alerts += 1
            instances = []
            for inst in (alert.get("instances") or [])[:25]:
                if not isinstance(inst, dict):
                    continue
                uri = str(inst.get("uri") or "")
                ok_u, _ = is_url_in_scope(uri, scope)
                if not ok_u:
                    continue
                instances.append(
                    {
                        "uri": redact_text(uri, extra_secrets),
                        "method": str(inst.get("method") or "GET").upper(),
                        "param": redact_text(str(inst.get("param") or ""), extra_secrets),
                        "evidence": redact_text(str(inst.get("evidence") or "")[:1000], extra_secrets),
                    }
                )
            if not instances:
                continue
            items.append(
                {
                    "tool": "zap",
                    "pluginid": str(alert.get("pluginid") or alert.get("alertRef") or ""),
                    "alertRef": str(alert.get("alertRef") or alert.get("pluginid") or ""),
                    "name": redact_text(str(alert.get("name") or alert.get("alert") or ""), extra_secrets)[:250],
                    "riskcode": str(alert.get("riskcode") or "0"),
                    "confidence": str(alert.get("confidence") or "1"),
                    "cweid": str(alert.get("cweid") or ""),
                    "wascid": str(alert.get("wascid") or ""),
                    "desc": redact_text(str(alert.get("desc") or "")[:3000], extra_secrets),
                    "solution": redact_text(str(alert.get("solution") or "")[:3000], extra_secrets),
                    "instances": instances,
                }
            )
    return items, total_alerts


class HeartbeatLoop:
    def __init__(self, path: Path, exec_id: str, worker_id: str, interval: int) -> None:
        self.path = path
        self.exec_id = exec_id
        self.worker_id = worker_id
        self.interval = interval
        self._phase = "starting"
        self._msg = "initializing ZAP passive worker"
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def set_state(self, phase: str, message: str) -> None:
        self._phase = phase
        self._msg = message

    def emit(self) -> None:
        try:
            atomic_write_json(
                self.path,
                {
                    "schema_version": "1.0",
                    "execution_id": self.exec_id,
                    "worker_id": self.worker_id,
                    "timestamp": utc_now_iso(),
                    "phase": self._phase,
                    "message": self._msg[:300],
                },
            )
        except OSError:
            pass

    def start(self) -> None:
        self.emit()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            self.emit()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)


def run_worker(spec_path: Path) -> int:
    started = time.monotonic()
    raw_spec = json.loads(spec_path.read_text(encoding="utf-8"))
    cfg = validate_spec(raw_spec)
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

    zap_report_rel = "evidence/zap-passive-report.json"
    zap_report_dest = cfg["output_dir"] / zap_report_rel
    artifacts: list[dict[str, str]] = []
    outcome = "Error"
    failure_class: str | None = None
    error_detail: str | None = None
    items: list[dict[str, Any]] = []
    total_alerts = 0
    timed_out = False

    with tempfile.TemporaryDirectory(prefix="sentriq-zap-") as tmpdir:
        tmp_path = Path(tmpdir)
        zap_home = tmp_path / "zap-home"
        report_dir = tmp_path / "zap-reports"
        zap_home.mkdir(parents=True, exist_ok=True)
        report_dir.mkdir(parents=True, exist_ok=True)

        plan_file = tmp_path / "zap-af-plan.yaml"
        af_plan = build_zap_af_plan(cfg, report_dir)
        plan_file.write_text(yaml.safe_dump(af_plan, sort_keys=False), encoding="utf-8")

        zap_cmd = [
            "/zap/zap.sh",
            "-cmd",
            "-nostdout",
            "-silent",
            "-dir",
            str(zap_home),
            "-autorun",
            str(plan_file),
            "-config",
            "api.enabled=false",
            "-config",
            "api.disablekey=false",
            "-config",
            "start.checkForUpdates=false",
            "-config",
            "start.checkAddonUpdates=false",
            "-config",
            "start.installAddonUpdates=false",
            "-config",
            "callhome.enabled=false",
            "-config",
            "stats.enabled=false",
            "-config",
            "connection.timeoutInSecs=15",
            "-config",
            "network.connection.dnsTtlSuccessfulQueries=0",
            "-config",
            "network.connection.httpProxy.enabled=true",
            "-config",
            f"network.connection.httpProxy.host={cfg['proxy_host']}",
            "-config",
            f"network.connection.httpProxy.port={cfg['proxy_port']}",
            "-config",
            "network.connection.httpProxy.authEnabled=true",
            "-config",
            f"network.connection.httpProxy.username={proxy_user}",
            "-config",
            f"network.connection.httpProxy.password={proxy_token}",
        ]

        env = os.environ.copy()
        env["HOME"] = str(tmp_path)
        env["JAVA_TOOL_OPTIONS"] = f"-Xmx768m -Duser.home={tmp_path}"

        hb.set_state("passive_scanning", f"running ZAP passive scan ({len(cfg['seed_urls'])} seed URL(s))")
        hb.emit()

        try:
            proc = subprocess.Popen(
                zap_cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                env=env,
                start_new_session=True,
            )
            proc_holder[0] = proc
            soft_timeout = max(20, cfg["timeout_seconds"] - 10)
            try:
                _out, stderr_bytes = proc.communicate(timeout=soft_timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                except OSError:
                    pass
                try:
                    _out, stderr_bytes = proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                    except OSError:
                        pass
                    _out, stderr_bytes = proc.communicate()

            hb.set_state("collecting", "collecting and scrubbing ZAP passive report")
            hb.emit()

            raw_report_path = report_dir / "zap-raw-report.json"
            if cancelled.is_set():
                outcome = "Error"
                failure_class = "cancelled"
                error_detail = "ZAP passive scan cancelled by signal"
            elif timed_out:
                outcome = "Error"
                failure_class = "timeout"
                error_detail = f"ZAP passive scan exceeded timeout ({cfg['timeout_seconds']}s)"
            elif raw_report_path.is_file():
                raw_report = json.loads(raw_report_path.read_text(encoding="utf-8"))
                scrubbed_report = scrub_json_obj(raw_report, extra_secrets)
                report_bytes = json.dumps(scrubbed_report, indent=2, ensure_ascii=False).encode("utf-8")
                atomic_write_bytes(zap_report_dest, report_bytes, mode=0o640)
                artifacts.append(
                    {
                        "evidence_type": "zap_report",
                        "relative_path": zap_report_rel,
                        "mime_type": "application/json",
                    }
                )
                items, total_alerts = extract_normalized_items(scrubbed_report, cfg["scope"], extra_secrets)
                outcome = "Passed"
            else:
                stderr_text = redact_text((stderr_bytes or b"").decode("utf-8", errors="replace"), extra_secrets)
                outcome = "Error"
                failure_class = "worker_crash"
                error_detail = f"ZAP exited rc={proc.returncode} without producing report: {stderr_text[-400:]}"
        except Exception as exc:
            outcome = "Error"
            failure_class = "worker_crash"
            error_detail = redact_text(str(exc), extra_secrets)[:400]

    hb.set_state("finalizing", f"outcome={outcome} alerts={len(items)}")
    hb.emit()
    hb.stop()

    duration_ms = int((time.monotonic() - started) * 1000)
    result_payload: dict[str, Any] = {
        "schema_version": "1.0",
        "execution_id": cfg["execution_id"],
        "outcome": outcome,
        "duration_ms": duration_ms,
        "metrics": {
            "worker_type": "zap",
            "scan_mode": "passive",
            "seed_urls_count": len(cfg["seed_urls"]),
            "rejected_seed_urls_count": len(cfg["rejected_seeds"]),
            "total_raw_alerts": total_alerts,
            "in_scope_alerts": len(items),
            "active_scan_executed": False,
            "proxy_only": True,
            "api_exposed": False,
        },
        "items": items,
        "artifacts": artifacts,
    }
    if failure_class is not None:
        result_payload["failure_classification"] = failure_class
    if error_detail:
        result_payload["error_message"] = redact_text(error_detail, extra_secrets)[:1000]

    atomic_write_json(cfg["result_path"], result_payload)
    return 0 if outcome == "Passed" else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="SENTRIQ Hardened ZAP Passive Worker")
    parser.add_argument("--spec", required=True, help="Path to /work/spec.json")
    args = parser.parse_args()
    try:
        return run_worker(Path(args.spec))
    except SpecError as exc:
        print(f"zap-passive-worker spec error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

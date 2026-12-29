import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import zap_passive_worker as z


def base_spec(overrides=None):
    spec = {
        "schema_version": "1.0",
        "execution_id": "11111111-1111-4111-8111-111111111111",
        "plan_hash": "a" * 64,
        "worker_type": "zap",
        "module": "security",
        "timeout_seconds": 120,
        "runtime": {
            "proxy_url": "http://sentriq-egress-proxy:3128",
            "proxy_token_file": "/work/secrets/proxy.token",
            "heartbeat_path": "/work/out/heartbeat.json",
            "result_path": "/work/out/result.json",
            "output_dir": "/work/out",
        },
        "target": {
            "url": "http://dummy-shop.lab:3000/",
            "is_private_lab": True,
            "private_lab_endpoints": [{"host": "dummy-shop.lab", "ip": "172.29.0.70", "port": 3000}],
        },
        "scope": {
            "allowed_hosts": ["dummy-shop.lab:3000"],
            "include_paths": ["/*"],
            "exclude_paths": ["/admin/*"],
            "allowed_methods": ["GET", "HEAD"],
            "allow_active_scan": False,
            "max_crawl_depth": 2,
            "max_requests_per_sec": 5,
        },
        "parameters": {
            "scan_mode": "passive",
            "seed_urls": [
                "http://dummy-shop.lab:3000/dashboard",
                "http://evil.example.com/steal",
                "http://dummy-shop.lab:3000/admin/secret",
            ],
        },
    }
    if overrides:
        spec.update(overrides)
    return spec


class TestZapPassiveWorker(unittest.TestCase):
    def test_validate_spec_accepts_passive_and_filters_seed_urls(self):
        cfg = z.validate_spec(base_spec())
        self.assertEqual(cfg["seed_urls"], ["http://dummy-shop.lab:3000/", "http://dummy-shop.lab:3000/dashboard"])
        self.assertEqual(len(cfg["rejected_seeds"]), 2)
        self.assertEqual(cfg["proxy_host"], "sentriq-egress-proxy")
        self.assertEqual(cfg["proxy_port"], 3128)

    def test_validate_spec_fails_closed_on_active_or_missing_proxy(self):
        active_mode = base_spec()
        active_mode["parameters"]["scan_mode"] = "active"
        with self.assertRaises(z.SpecError):
            z.validate_spec(active_mode)

        allow_active = base_spec()
        allow_active["scope"]["allow_active_scan"] = True
        with self.assertRaises(z.SpecError):
            z.validate_spec(allow_active)

        no_proxy = base_spec()
        no_proxy["runtime"]["proxy_url"] = ""
        with self.assertRaises(z.SpecError):
            z.validate_spec(no_proxy)

        wrong_worker = base_spec({"worker_type": "nuclei"})
        with self.assertRaises(z.SpecError):
            z.validate_spec(wrong_worker)

    def test_af_plan_is_strictly_passive_and_scoped(self):
        cfg = z.validate_spec(base_spec())
        plan = z.build_zap_af_plan(cfg, Path("/tmp/zap-reports"))
        job_types = [j["type"] for j in plan["jobs"]]
        self.assertIn("passiveScan-config", job_types)
        self.assertIn("passiveScan-wait", job_types)
        self.assertIn("report", job_types)
        self.assertNotIn("activeScan", job_types)
        self.assertNotIn("activeScan-config", job_types)
        self.assertTrue(plan["jobs"][0]["parameters"]["scanOnlyInScope"])
        self.assertTrue(any("logout" in p for p in plan["env"]["contexts"][0]["excludePaths"]))

    def test_redaction_and_alert_extraction(self):
        secret_tok = "proxy-secret-token-xyz123"
        raw = {
            "site": [
                {
                    "alerts": [
                        {
                            "pluginid": "10021",
                            "alertRef": "10021",
                            "name": "X-Content-Type-Options Header Missing",
                            "riskcode": "1",
                            "confidence": "2",
                            "cweid": "693",
                            "desc": f"Leak {secret_tok} Authorization: Bearer abcdefghij1234",
                            "solution": "Set X-Content-Type-Options: nosniff",
                            "instances": [
                                {
                                    "uri": "http://dummy-shop.lab:3000/?token=secretq123",
                                    "method": "GET",
                                    "evidence": "Cookie: sid=rawcookie999",
                                },
                                {
                                    "uri": "http://evil.example.com/outside",
                                    "method": "GET",
                                    "evidence": "should be dropped",
                                },
                            ],
                        }
                    ]
                }
            ]
        }
        scrubbed = z.scrub_json_obj(raw, [secret_tok])
        items, total = z.extract_normalized_items(scrubbed, base_spec()["scope"], [secret_tok])
        self.assertEqual(total, 1)
        self.assertEqual(len(items), 1)
        self.assertEqual(len(items[0]["instances"]), 1)
        serialized = str(items)
        self.assertNotIn(secret_tok, serialized)
        self.assertNotIn("secretq123", serialized)
        self.assertNotIn("rawcookie999", serialized)
        self.assertNotIn("abcdefghij1234", serialized)


if __name__ == "__main__":
    unittest.main()

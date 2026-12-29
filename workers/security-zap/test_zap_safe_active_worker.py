import unittest
from pathlib import Path
from unittest.mock import patch

import zap_safe_active_worker as w


def base_spec():
    return {
        "schema_version": "1.0",
        "execution_id": "11111111-1111-4111-8111-111111111111",
        "worker_type": "zap",
        "module": "security",
        "timeout_seconds": 180,
        "runtime": {
            "proxy_url": "http://172.30.0.2:8888",
            "proxy_token_file": "/tmp/fake.token",
        },
        "target": {
            "url": "http://dummy-shop.lab:3000/",
            "is_private_lab": True,
        },
        "scope": {
            "allowed_hosts": ["dummy-shop.lab:3000"],
            "include_paths": ["/*"],
            "exclude_paths": ["/admin/*"],
            "allowed_methods": ["GET", "HEAD", "POST"],
            "allow_active_scan": True,
            "max_requests_per_sec": 5,
            "max_crawl_depth": 2,
        },
        "parameters": {
            "scan_mode": "active",
            "active_profile": "safe_active",
        },
    }


class TestZapSafeActiveWorker(unittest.TestCase):
    def test_accepts_valid_isolated_lab_spec_and_excludes_destructive_rules(self):
        cfg = w.validate_safe_active_spec(base_spec())
        self.assertEqual(cfg["max_rps"], 5)
        plan = w.build_safe_active_zap_af_plan(cfg, Path("/tmp/rep"))
        job_types = [j["type"] for j in plan["jobs"]]
        self.assertIn("activeScan-config", job_types)
        self.assertIn("activeScan", job_types)
        ac_cfg = next(j for j in plan["jobs"] if j["type"] == "activeScan-config")
        self.assertEqual(ac_cfg["parameters"]["threadPerHost"], 1)
        self.assertEqual(ac_cfg["parameters"]["maxRuleDurationInMins"], 1)
        self.assertIs(ac_cfg["parameters"]["handleAntiCSRFTokens"], False)
        self.assertNotIn("addQueryParam", ac_cfg["parameters"])
        self.assertNotIn("delayInMs", ac_cfg["parameters"])
        self.assertNotIn("defaultStrength", ac_cfg["parameters"])
        self.assertNotIn("rules", ac_cfg)

        ac_job = next(j for j in plan["jobs"] if j["type"] == "activeScan")
        self.assertEqual(ac_job["parameters"]["context"], "sentriq-safe-active-lab")
        self.assertEqual(ac_job["parameters"]["threadPerHost"], 1)
        self.assertGreaterEqual(ac_job["parameters"]["delayInMs"], 100)
        self.assertNotIn("defaultStrength", ac_job["parameters"])
        self.assertNotIn("defaultThreshold", ac_job["parameters"])

        policy = ac_job["policyDefinition"]
        self.assertEqual(policy["defaultStrength"], "low")
        self.assertEqual(policy["defaultThreshold"], "medium")
        disabled_ids = {r["id"] for r in policy["rules"] if r["threshold"] == "off"}
        self.assertEqual(disabled_ids, {int(rid) for rid in w.EXCLUDED_DESTRUCTIVE_RULE_IDS})
        self.assertTrue({40018, 90024, 20019}.issubset(disabled_ids))

        excl = plan["env"]["contexts"][0]["excludePaths"]
        self.assertTrue(any("delete" in x for x in excl))
        self.assertTrue(any("logout" in x for x in excl))
        self.assertTrue(any("destroy" in x for x in excl))
        self.assertTrue(any("reset" in x for x in excl))

    def test_rejects_missing_proxy_wrong_scan_mode_and_overscoped_seeds(self):
        s = base_spec()
        s["parameters"]["scan_mode"] = "passive"
        with self.assertRaises(w.SpecError):
            w.validate_safe_active_spec(s)

        s = base_spec()
        s["runtime"]["proxy_url"] = ""
        with self.assertRaises(w.SpecError):
            w.validate_safe_active_spec(s)

        s = base_spec()
        s["runtime"]["proxy_url"] = "http://user:pass@172.30.0.2:8888"
        with self.assertRaises(w.SpecError):
            w.validate_safe_active_spec(s)

        s = base_spec()
        s["scope"]["allowed_methods"] = ["GET", "DELETE"]
        with self.assertRaises(w.SpecError):
            w.validate_safe_active_spec(s)

    def test_rejects_non_lab_and_unauthorized_and_destructive(self):
        # Non-lab rejected
        s = base_spec()
        s["target"]["is_private_lab"] = False
        with self.assertRaises(w.SpecError):
            w.validate_safe_active_spec(s)

        # allow_active_scan=false rejected
        s = base_spec()
        s["scope"]["allow_active_scan"] = False
        with self.assertRaises(w.SpecError):
            w.validate_safe_active_spec(s)

        # Destructive profile rejected
        s = base_spec()
        s["parameters"]["active_profile"] = "aggressive_exploit"
        with self.assertRaises(w.SpecError):
            w.validate_safe_active_spec(s)

        # allow_destructive=true rejected
        s = base_spec()
        s["parameters"]["allow_destructive"] = True
        with self.assertRaises(w.SpecError):
            w.validate_safe_active_spec(s)

        # Internal/DB/metadata targets rejected
        for bad_url, bad_host in [
            ("http://169.254.169.254/latest/meta-data/", "169.254.169.254"),
            ("http://dummy-shop.lab:5433/", "dummy-shop.lab:5433"),
            ("http://dummy-shop.lab:6379/", "dummy-shop.lab:6379"),
            ("http://dummy-shop.lab:11434/api/tags", "dummy-shop.lab:11434"),
        ]:
            s = base_spec()
            s["target"]["url"] = bad_url
            s["scope"]["allowed_hosts"] = [bad_host]
            with self.assertRaises(w.SpecError):
                w.validate_safe_active_spec(s)


if __name__ == "__main__":
    unittest.main()

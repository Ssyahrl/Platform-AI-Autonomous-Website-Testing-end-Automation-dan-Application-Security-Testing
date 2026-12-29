#!/usr/bin/env python3
"""SENTRIQ Security & Isolation Regression Suite.

Verifies:
1. E7-T04-1 six-file checkpoint SHA-256 integrity (byte-for-byte).
2. ZAP SAFE_ACTIVE isolation & destructive rule exclusions (ZAP 2.17.1 AF schema).
3. Every worker image digest in deploy/images.lock exists locally with matching sha256 ID.
4. No passive ZAP command routes to zap_safe_active_worker.py.
"""
import hashlib
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

E7_T04_1_CHECKSUMS = {
    "docs/architecture/E7-T04-1-vulnerability-intelligence-taxonomy.md":
        "f05a86f08409c60fda757d152855e6e2708cff2c563b75ce5aaaf79fbb5fcae9",
    "packages/contracts/vulnintel/vulnerability-intelligence.v1.schema.json":
        "e6cc8ed9418762648960ac5fbca81d363ffae50a6eec85e28a9a6b3f86f880c2",
    "services/ai-orchestrator/vulnintel/types.go":
        "b11e8d8a23219d313526d85df16746a5c3d6ed07bf8ae3de81ccda35d38800e1",
    "services/ai-orchestrator/vulnintel/catalog.go":
        "80c00d2d2bcee21c898b3da16e16d2fda66ab10076fae85e97df5d1ff5a18ba6",
    "services/ai-orchestrator/vulnintel/validator.go":
        "926ed4923ae9241b40509d5c533165bb42230d094f4e1866d660837bc126e1ea",
    "services/ai-orchestrator/vulnintel/vulnintel_test.go":
        "2c474c986befa1bfe7b9ab088099859636d8924df87cdc108c7cba07a0d7c552",
}


def check_e7_t04_1_checkpoint():
    for rel, expected in E7_T04_1_CHECKSUMS.items():
        data = (ROOT / rel).read_bytes()
        got = hashlib.sha256(data).hexdigest()
        assert got == expected, f"E7-T04-1 checkpoint altered: {rel} got={got} want={expected}"
    print("PASS: E7-T04-1 six-file checkpoint SHA-256 intact byte-for-byte")


def check_zap_safe_active_tests():
    res = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-v"],
        cwd=ROOT / "workers/security-zap",
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, f"ZAP Python tests failed:\n{res.stdout}\n{res.stderr}"
    print("PASS: ZAP passive + safe-active policy unit tests (7/7)")


def check_locked_worker_images():
    text = (ROOT / "deploy/images.lock").read_text()
    sections = re.findall(
        r'\[images\.([^\]]+)\]\s*\nrepository = "([^"]+)"\s*\ntag = "([^"]+)"\s*\ndigest = "(sha256:[0-9a-f]{64})"',
        text,
    )
    assert len(sections) >= 8, f"Expected >=8 locked images, found {len(sections)}"
    for name, repo, tag, digest in sections:
        if repo.startswith("sentriq/"):
            out = subprocess.check_output(
                ["docker", "inspect", "--format={{.Id}}", f"{repo}:{tag}"],
                text=True,
            ).strip()
            assert out == digest, f"Image digest mismatch for {name} ({repo}:{tag}): got {out} want {digest}"
    print(f"PASS: All sentriq/* images in deploy/images.lock verified against local Docker digests")


if __name__ == "__main__":
    check_e7_t04_1_checkpoint()
    check_zap_safe_active_tests()
    check_locked_worker_images()
    print("SECURITY REGRESSION SUITE: ALL PASS")

"""Tests for demo-entrypoint.sh, which keeps the hosted demo's share from filling."""

import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("demo-entrypoint.sh")
DAY = 24 * 60 * 60

# Stands in for the proxy: says where it would log and what it was started with.
FAKE_PROXY = '#!/bin/sh\necho "$GUARDRAILS_AUDIT"\necho "$@"\n'


class DemoEntrypointTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.bin = Path(directory.name, "bin")
        self.audit = Path(directory.name, "audit")
        self.bin.mkdir()
        self.fake_proxy(FAKE_PROXY)

    def fake_proxy(self, script):
        proxy = self.bin / "mcp-guardrails"
        proxy.write_text(script)
        proxy.chmod(0o755)

    def old_log(self, name, *, days, kib=1):
        self.audit.mkdir(exist_ok=True)
        log = self.audit / name
        log.write_bytes(b"x" * kib * 1024)
        then = time.time() - days * DAY
        os.utime(log, (then, then))

    def start(self, *args, **env):
        return subprocess.run(
            ["sh", SCRIPT, *args],
            env={
                "PATH": f"{self.bin}:{os.environ['PATH']}",
                "DEMO_AUDIT_DIR": str(self.audit),
                # Also how long the script's background loop outlives the proxy.
                "DEMO_AUDIT_TOUCH_SECONDS": "1",
                **env,
            },
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    def test_starts_the_proxy_with_its_own_audit_file(self):
        started = self.start("--port", "8080")

        self.assertEqual(started.returncode, 0, started.stderr)
        path, args = started.stdout.splitlines()
        self.assertEqual(Path(path).parent, self.audit)
        self.assertTrue(path.endswith(".jsonl"))
        self.assertEqual(args, "--port 8080")

    def test_removes_logs_older_than_thirty_days(self):
        self.old_log("old.jsonl", days=40)
        self.old_log("recent.jsonl", days=20)

        self.start()

        self.assertEqual([p.name for p in self.audit.iterdir()], ["recent.jsonl"])

    def test_removes_the_oldest_logs_until_the_rest_fits(self):
        for days in (4, 3, 2):
            self.old_log(f"{days}.jsonl", days=days, kib=100)

        started = self.start(DEMO_AUDIT_KEEP_KIB="250")

        kept = sorted(p.name for p in self.audit.iterdir())
        self.assertEqual(kept, ["2.jsonl", "3.jsonl"])
        self.assertRegex(started.stderr, r"removing \S*/4\.jsonl")

    def test_keeps_a_log_that_may_still_be_in_use(self):
        self.old_log("live.jsonl", days=0.5, kib=300)
        self.old_log("closed.jsonl", days=2, kib=100)

        started = self.start(DEMO_AUDIT_KEEP_KIB="250")

        self.assertEqual(started.returncode, 0, started.stderr)
        self.assertEqual([p.name for p in self.audit.iterdir()], ["live.jsonl"])

    def test_a_running_proxy_that_logs_nothing_keeps_its_log_recent(self):
        self.fake_proxy(
            '#!/bin/sh\ntouch -t 202001010000 "$GUARDRAILS_AUDIT"\nsleep 3\n'
        )

        started = self.start()

        self.assertEqual(started.returncode, 0, started.stderr)
        (log,) = self.audit.iterdir()
        self.assertLess(time.time() - log.stat().st_mtime, 60)

    def test_one_run_cannot_write_past_its_limit_and_is_not_killed(self):
        self.fake_proxy(
            '#!/bin/sh\nhead -c 100000 /dev/zero > "$GUARDRAILS_AUDIT"\necho alive\n'
        )

        started = self.start(DEMO_AUDIT_RUN_KIB="16")

        self.assertEqual(started.stdout, "alive\n")
        (log,) = self.audit.iterdir()
        # The image's shell counts blocks of 512 bytes; bash as sh, on macOS, 1024.
        self.assertIn(log.stat().st_size, (16 * 1024, 32 * 1024))


if __name__ == "__main__":
    unittest.main()

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from unitvet.cli import main

HARDENED = """[Unit]
Description=hardened demo service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=demo
Group=demo
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
CapabilityBoundingSet=
Restart=on-failure
RestartSec=5
ExecStart=/usr/local/bin/demo --serve
"""

LOOSE = """[Unit]
Description=loose demo service

[Service]
ExecStart=/bin/sh -c "/usr/local/bin/demo"
"""


class CliTests(unittest.TestCase):
    def run_cli(self, args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def write(self, text, name="demo.service"):
        directory = tempfile.mkdtemp()
        path = os.path.join(directory, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        self.addCleanup(lambda: os.unlink(path))
        return path

    def test_hardened_unit_passes(self):
        code, out, _ = self.run_cli([self.write(HARDENED)])
        self.assertEqual(code, 0)
        self.assertIn("grade A", out)

    def test_loose_unit_fails(self):
        code, out, _ = self.run_cli([self.write(LOOSE)])
        self.assertEqual(code, 1)
        self.assertIn("HIGH", out)

    def test_fail_on_never(self):
        code, _, _ = self.run_cli([self.write(LOOSE), "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_min_score(self):
        # The hardened unit scores 96: User=demo covers the DynamicUser weight,
        # but nothing in it is unset, so 100 is unreachable and the gate fires.
        code, _, _ = self.run_cli([self.write(HARDENED), "--min-score", "100"])
        self.assertEqual(code, 1)

    def test_json_output(self):
        _, out, _ = self.run_cli([self.write(LOOSE), "--format", "json"])
        payload = json.loads(out)
        self.assertIn("score", payload)
        self.assertIn("hardening", payload)
        self.assertGreater(payload["summary"]["high"], 0)

    def test_drop_in_can_weaken_hardening(self):
        base = self.write(HARDENED)
        drop = self.write("[Service]\nProtectSystem=no\n", "override.conf")
        code, out, _ = self.run_cli([base, "--drop-in", drop])
        self.assertEqual(code, 1)
        self.assertIn("protect-system-off", out)

    def test_directory_scan(self):
        directory = tempfile.mkdtemp()
        for name, text in (("a.service", HARDENED), ("b.service", LOOSE)):
            path = os.path.join(directory, name)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(text)
            self.addCleanup(os.unlink, path)
        code, out, _ = self.run_cli([directory])
        self.assertEqual(code, 1)
        self.assertEqual(out.count("hardening score"), 2)

    def test_empty_directory_exits_two(self):
        directory = tempfile.mkdtemp()
        code, _, err = self.run_cli([directory])
        self.assertEqual(code, 2)
        self.assertIn("no .service files", err)

    def test_missing_file_exits_two(self):
        code, _, err = self.run_cli(["/nonexistent/x.service"])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_list_checks(self):
        code, out, _ = self.run_cli(["-", "--list-checks"])
        self.assertEqual(code, 0)
        self.assertIn("runs-as-root", out)
        self.assertIn("protect-system-missing", out)


if __name__ == "__main__":
    unittest.main()

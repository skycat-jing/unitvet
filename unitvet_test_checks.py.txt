import unittest

from unitvet.checks import (
    check_exec,
    check_filesystem,
    check_network,
    check_privilege,
    check_restart,
    check_sandbox,
    check_unit_section,
    count_by_severity,
    grade,
    run_checks,
    score,
    sort_findings,
    worst_severity,
)
from unitvet.unit import parse_unit

HARDENED = """[Unit]
Description=hardened demo service
After=network-online.target
Wants=network-online.target
Requires=demo-db.service

[Service]
Type=simple
User=demo
Group=demo
DynamicUser=no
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
ExecStart=/bin/sh -c "/usr/local/bin/demo --serve"
"""


def unit_of(text, path="demo.service"):
    return parse_unit(path, text)


def ids(findings):
    return sorted(f.check for f in findings)


class PrivilegeTests(unittest.TestCase):
    def test_no_user_is_high(self):
        self.assertEqual(ids(check_privilege(unit_of(LOOSE))), ["caps-unset", "no-user"])

    def test_runs_as_root(self):
        text = "[Service]\nUser=root\nCapabilityBoundingSet=~CAP_SYS_ADMIN\n"
        self.assertEqual(ids(check_privilege(unit_of(text))), ["runs-as-root"])

    def test_user_prefix_dash(self):
        text = "[Service]\nUser=-app\nCapabilityBoundingSet=~CAP_SYS_ADMIN\n"
        self.assertEqual(ids(check_privilege(unit_of(text))), ["user-prefix-dash"])

    def test_group_root(self):
        text = "[Service]\nUser=app\nGroup=root\nCapabilityBoundingSet=~CAP_SYS_ADMIN\n"
        self.assertEqual(ids(check_privilege(unit_of(text))), ["group-root"])

    def test_caps_all(self):
        text = "[Service]\nUser=app\nCapabilityBoundingSet=ALL\n"
        self.assertEqual(ids(check_privilege(unit_of(text))), ["caps-all"])

    def test_dangerous_capability(self):
        text = "[Service]\nUser=app\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_SYS_ADMIN\n"
        self.assertEqual(ids(check_privilege(unit_of(text))), ["caps-dangerous"])

    def test_dynamic_user_counts_as_privilege_drop(self):
        text = "[Service]\nDynamicUser=yes\nCapabilityBoundingSet=~CAP_SYS_ADMIN\n"
        self.assertNotIn("no-user", ids(check_privilege(unit_of(text))))


class SandboxTests(unittest.TestCase):
    def test_hardened_unit_is_clean(self):
        self.assertEqual(check_sandbox(unit_of(HARDENED)), [])

    def test_missing_no_new_privileges_is_high(self):
        found = check_sandbox(unit_of(LOOSE))
        self.assertIn("no-new-privileges-off", ids(found))
        high = [f for f in found if f.check == "no-new-privileges-off"]
        self.assertEqual(high[0].severity, "high")

    def test_explicitly_disabled_sandbox(self):
        text = HARDENED.replace("PrivateTmp=yes", "PrivateTmp=no")
        self.assertIn("sandbox-explicitly-off", ids(check_sandbox(unit_of(text))))

    def test_missing_setting_is_reported(self):
        text = HARDENED.replace("PrivateDevices=yes\n", "")
        self.assertIn("sandbox-missing", ids(check_sandbox(unit_of(text))))

    def test_protect_system_missing(self):
        text = HARDENED.replace("ProtectSystem=strict\n", "")
        self.assertIn("protect-system-missing", ids(check_sandbox(unit_of(text))))

    def test_protect_system_off(self):
        text = HARDENED.replace("ProtectSystem=strict", "ProtectSystem=no")
        self.assertIn("protect-system-off", ids(check_sandbox(unit_of(text))))

    def test_protect_system_yes_is_weak(self):
        text = HARDENED.replace("ProtectSystem=strict", "ProtectSystem=yes")
        self.assertIn("protect-system-weak", ids(check_sandbox(unit_of(text))))

    def test_protect_home_tmpfs(self):
        text = HARDENED.replace("ProtectHome=yes", "ProtectHome=tmpfs")
        self.assertIn("protect-home-tmpfs", ids(check_sandbox(unit_of(text))))

    def test_restrict_namespaces_off(self):
        text = HARDENED.replace("RestrictNamespaces=yes", "RestrictNamespaces=no")
        self.assertIn("restrict-namespaces-off", ids(check_sandbox(unit_of(text))))


class FilesystemTests(unittest.TestCase):
    def test_root_path_is_high(self):
        text = "[Service]\nReadWritePaths=/\n"
        found = check_filesystem(unit_of(text))
        self.assertEqual(ids(found), ["path-root"])
        self.assertEqual(found[0].severity, "high")

    def test_home_path(self):
        text = "[Service]\nReadWritePaths=/home/app/data\n"
        self.assertEqual(ids(check_filesystem(unit_of(text))), ["path-home"])

    def test_readwrite_root_undoes_protect_system(self):
        text = "[Service]\nProtectSystem=strict\nReadWritePaths=/\n"
        self.assertIn("readwrite-root-with-protect", ids(check_filesystem(unit_of(text))))

    def test_clean_paths(self):
        text = "[Service]\nProtectSystem=strict\nReadWritePaths=/var/lib/demo\n"
        self.assertEqual(check_filesystem(unit_of(text)), [])


class ExecTests(unittest.TestCase):
    def test_no_exec_start(self):
        self.assertEqual(ids(check_exec(unit_of("[Service]\nUser=app\n"))), ["no-exec-start"])

    def test_shell_is_medium(self):
        found = check_exec(unit_of(LOOSE))
        self.assertIn("exec-shell", ids(found))

    def test_relative_command(self):
        text = "[Service]\nExecStart=demo --serve\n"
        self.assertEqual(ids(check_exec(unit_of(text))), ["exec-not-absolute"])

    def test_binary_from_tmp_is_high(self):
        text = "[Service]\nExecStart=/tmp/demo\n"
        found = check_exec(unit_of(text))
        self.assertEqual(ids(found), ["exec-from-tmp"])
        self.assertEqual(found[0].severity, "high")

    def test_dash_prefix(self):
        text = "[Service]\nExecStart=-/usr/local/bin/demo\n"
        self.assertEqual(ids(check_exec(unit_of(text))), ["exec-prefix-dash"])

    def test_clean_exec(self):
        text = "[Service]\nExecStart=/usr/local/bin/demo --serve\n"
        self.assertEqual(check_exec(unit_of(text)), [])

    def test_semicolon_commands(self):
        text = "[Service]\nExecStart=/usr/local/bin/a ; /usr/local/bin/b\n"
        self.assertIn("exec-multiple-commands", ids(check_exec(unit_of(text))))


class RestartTests(unittest.TestCase):
    def test_no_restart_is_low(self):
        found = check_restart(unit_of("[Service]\nType=simple\n"))
        self.assertEqual(ids(found), ["no-restart"])

    def test_restartsec_zero(self):
        text = "[Service]\nRestart=always\nRestartSec=0\n"
        self.assertEqual(ids(check_restart(unit_of(text))), ["restartsec-zero"])

    def test_clean_restart(self):
        text = "[Service]\nRestart=on-failure\nRestartSec=5\n"
        self.assertEqual(check_restart(unit_of(text)), [])

    def test_oneshot_needs_no_restart(self):
        self.assertEqual(check_restart(unit_of("[Service]\nType=oneshot\n")), [])


class NetworkTests(unittest.TestCase):
    def test_unset_families(self):
        self.assertIn("address-families-unset", ids(check_network(unit_of("[Service]\n"))))

    def test_unix_only_note(self):
        text = "[Service]\nRestrictAddressFamilies=AF_UNIX\n"
        self.assertEqual(ids(check_network(unit_of(text))), ["address-families-unix-only"])

    def test_ip_deny_any_without_allow(self):
        text = "[Service]\nRestrictAddressFamilies=AF_INET\nIPAddressDeny=any\n"
        self.assertEqual(ids(check_network(unit_of(text))), ["ip-deny-any-without-allow"])


class UnitSectionTests(unittest.TestCase):
    def test_missing_description(self):
        self.assertIn("no-description", ids(check_unit_section(unit_of("[Unit]\n[Service]\n"))))

    def test_ordering_without_dependency(self):
        text = "[Unit]\nDescription=x\nAfter=network-online.target\n"
        self.assertIn("ordering-without-dependency", ids(check_unit_section(unit_of(text))))

    def test_clean_unit_section(self):
        self.assertEqual(check_unit_section(unit_of(HARDENED)), [])


class ScoreTests(unittest.TestCase):
    def test_hardened_scores_high(self):
        total, credits = score(unit_of(HARDENED))
        self.assertGreaterEqual(total, 85)
        self.assertEqual(grade(total), "A")
        self.assertTrue(all(v == 100 for v in credits.values()))

    def test_loose_scores_low(self):
        total, _ = score(unit_of(LOOSE))
        self.assertLess(total, 30)
        self.assertEqual(grade(total), "F")

    def test_partial_protect_system_scores_half(self):
        text = HARDENED.replace("ProtectSystem=strict", "ProtectSystem=yes")
        _, credits = score(unit_of(text))
        self.assertEqual(credits["ProtectSystem"], 50)

    def test_unset_setting_scores_zero(self):
        text = HARDENED.replace("PrivateTmp=yes\n", "")
        _, credits = score(unit_of(text))
        self.assertEqual(credits["PrivateTmp"], 0)

    def test_score_is_bounded(self):
        total, _ = score(unit_of(HARDENED))
        self.assertGreaterEqual(total, 0)
        self.assertLessEqual(total, 100)

    def test_grade_bands(self):
        self.assertEqual(grade(100), "A")
        self.assertEqual(grade(70), "B")
        self.assertEqual(grade(50), "C")
        self.assertEqual(grade(30), "D")
        self.assertEqual(grade(29), "F")


class RunnerTests(unittest.TestCase):
    def test_loose_unit_has_high_findings(self):
        findings = run_checks(unit_of(LOOSE))
        self.assertEqual(worst_severity(findings), "high")
        counts = count_by_severity(findings)
        self.assertGreater(counts["high"], 0)

    def test_sorting_is_high_first(self):
        findings = sort_findings(run_checks(unit_of(LOOSE)))
        self.assertEqual(findings[0].severity, "high")


if __name__ == "__main__":
    unittest.main()

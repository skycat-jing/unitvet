"""Hardening checks for a service unit, plus a weighted score.

Each check produces findings. Separately, a set of hardening settings is scored
so the report ends with a single number that can be tracked over time.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

from .unit import Unit, parse_bool, split_words

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}
SEVERITY_TAG = {"high": "HIGH", "medium": "MED", "low": "LOW"}

# Weight of each hardening setting in the 0-100 score. The weights sum to 100.
HARDENING_WEIGHTS: Tuple[Tuple[str, int], ...] = (
    ("NoNewPrivileges", 12),
    ("ProtectSystem", 12),
    ("ProtectHome", 8),
    ("PrivateTmp", 6),
    ("PrivateDevices", 6),
    ("ProtectKernelTunables", 6),
    ("ProtectKernelModules", 6),
    ("ProtectControlGroups", 6),
    ("RestrictAddressFamilies", 6),
    ("RestrictNamespaces", 5),
    ("RestrictRealtime", 5),
    ("RestrictSUIDSGID", 5),
    ("LockPersonality", 4),
    ("MemoryDenyWriteExecute", 4),
    ("DynamicUser", 4),
    ("CapabilityBoundingSet", 5),
)

# Values that count as "set" for boolean-style settings.
STRICT_VALUES = {"yes", "true", "1", "on", "strict", "full"}

# Settings whose value can be a prefix list; "yes" is not enough for full credit.
PREFIX_SETTINGS = {"ProtectSystem", "ProtectHome"}

SHELLS = ("/bin/sh", "/bin/bash", "/usr/bin/sh", "/usr/bin/bash", "/bin/dash")

# Capabilities that defeat most of the sandbox on their own.
DANGEROUS_CAPS = {
    "CAP_SYS_ADMIN",
    "CAP_SYS_PTRACE",
    "CAP_SYS_MODULE",
    "CAP_DAC_READ_SEARCH",
    "CAP_DAC_OVERRIDE",
    "CAP_SYS_RAWIO",
    "CAP_SYS_BOOT",
}

EXEC_SAFE_RE = re.compile(r"^[/@!-]?[A-Za-z0-9._+-]*:?/")


@dataclass(frozen=True)
class Finding:
    check: str
    severity: str
    message: str
    key: str = ""

    def as_dict(self) -> dict:
        return {
            "check": self.check,
            "severity": self.severity,
            "message": self.message,
            "key": self.key,
        }


def _rank(severity: str) -> int:
    return SEVERITY_ORDER.get(severity, 0)


def _bool_setting(unit: Unit, key: str) -> Optional[bool]:
    return parse_bool(unit.value(key, "Service"))


def check_privilege(unit: Unit) -> List[Finding]:
    findings: List[Finding] = []
    user = unit.value("User", "Service")
    dynamic = _bool_setting(unit, "DynamicUser")

    if user is None and not dynamic:
        findings.append(
            Finding(
                check="no-user",
                severity="high",
                message=(
                    "the service runs as root because neither User= nor DynamicUser= is set"
                ),
                key="User",
            )
        )
    elif user in ("root", "0"):
        findings.append(
            Finding(
                check="runs-as-root",
                severity="high",
                message="User=root gives the service full privilege for no reason",
                key="User",
            )
        )
    elif user is not None and user.startswith("-"):
        findings.append(
            Finding(
                check="user-prefix-dash",
                severity="medium",
                message=(
                    f"User={user} is prefixed with '-', so a missing user is not an error "
                    "and the service falls back to root"
                ),
                key="User",
            )
        )

    group = unit.value("Group", "Service")
    if user not in (None, "root", "0") and group in ("root", "0"):
        findings.append(
            Finding(
                check="group-root",
                severity="medium",
                message="the service runs as an unprivileged user but in group root",
                key="Group",
            )
        )

    caps = unit.value("CapabilityBoundingSet", "Service")
    if caps is not None:
        lowered = caps.upper()
        if "ALL" in lowered.split() and not lowered.startswith("~"):
            findings.append(
                Finding(
                    check="caps-all",
                    severity="medium",
                    message="CapabilityBoundingSet=ALL grants every capability explicitly",
                    key="CapabilityBoundingSet",
                )
            )
        dangerous = sorted(DANGEROUS_CAPS & {c.upper() for c in split_words(caps)})
        if dangerous:
            findings.append(
                Finding(
                    check="caps-dangerous",
                    severity="medium",
                    message=f"the bounding set keeps powerful capabilities: {', '.join(dangerous)}",
                    key="CapabilityBoundingSet",
                )
            )
    else:
        findings.append(
            Finding(
                check="caps-unset",
                severity="low",
                message=(
                    "CapabilityBoundingSet= is not set, so the process inherits the "
                    "full set available to its user"
                ),
                key="CapabilityBoundingSet",
            )
        )

    ambient = unit.value("AmbientCapabilities", "Service")
    if ambient:
        dangerous = sorted(DANGEROUS_CAPS & {c.upper() for c in split_words(ambient)})
        if dangerous:
            findings.append(
                Finding(
                    check="ambient-dangerous-caps",
                    severity="medium",
                    message=f"AmbientCapabilities keeps {', '.join(dangerous)} across exec",
                    key="AmbientCapabilities",
                )
            )
    return findings


def check_sandbox(unit: Unit) -> List[Finding]:
    findings: List[Finding] = []
    nnp = _bool_setting(unit, "NoNewPrivileges")
    if nnp is not True:
        findings.append(
            Finding(
                check="no-new-privileges-off",
                severity="high",
                message=(
                    "NoNewPrivileges=yes is not set, so setuid binaries and file "
                    "capabilities can still escalate the process"
                ),
                key="NoNewPrivileges",
            )
        )

    for key, severity in (
        ("PrivateTmp", "medium"),
        ("PrivateDevices", "medium"),
        ("ProtectKernelTunables", "medium"),
        ("ProtectKernelModules", "medium"),
        ("ProtectControlGroups", "low"),
        ("RestrictRealtime", "low"),
        ("RestrictSUIDSGID", "medium"),
        ("LockPersonality", "low"),
        ("MemoryDenyWriteExecute", "low"),
    ):
        value = _bool_setting(unit, key)
        if value is True:
            continue
        if value is False:
            findings.append(
                Finding(
                    check="sandbox-explicitly-off",
                    severity=severity,
                    message=f"{key}=no turns off a sandbox systemd would otherwise apply",
                    key=key,
                )
            )
        else:
            findings.append(
                Finding(
                    check="sandbox-missing",
                    severity=severity,
                    message=f"{key}= is not set",
                    key=key,
                )
            )

    protect_system = unit.value("ProtectSystem", "Service")
    if protect_system is None:
        findings.append(
            Finding(
                check="protect-system-missing",
                severity="high",
                message=(
                    "ProtectSystem= is not set; the whole filesystem is writable to the service"
                ),
                key="ProtectSystem",
            )
        )
    elif protect_system.strip().lower() in ("no", "false", "0"):
        findings.append(
            Finding(
                check="protect-system-off",
                severity="high",
                message="ProtectSystem=no leaves the root filesystem writable",
                key="ProtectSystem",
            )
        )
    elif protect_system.strip().lower() not in ("strict", "full"):
        findings.append(
            Finding(
                check="protect-system-weak",
                severity="low",
                message=(
                    f"ProtectSystem={protect_system} mounts the filesystem read-only but "
                    "leaves /dev, /proc and /sys writable; strict closes those too"
                ),
                key="ProtectSystem",
            )
        )

    protect_home = unit.value("ProtectHome", "Service")
    if protect_home is None:
        findings.append(
            Finding(
                check="protect-home-missing",
                severity="medium",
                message="ProtectHome= is not set, so /home, /root and /run/user stay visible",
                key="ProtectHome",
            )
        )
    elif protect_home.strip().lower() in ("no", "false", "0"):
        findings.append(
            Finding(
                check="protect-home-off",
                severity="medium",
                message="ProtectHome=no keeps user home directories readable",
                key="ProtectHome",
            )
        )
    elif protect_home.strip().lower() == "tmpfs":
        findings.append(
            Finding(
                check="protect-home-tmpfs",
                severity="low",
                message="ProtectHome=tmpfs hides the directories but still mounts empty tmpfs over them; 'yes' is cheaper",
                key="ProtectHome",
            )
        )

    ns = unit.value("RestrictNamespaces", "Service")
    if ns is None:
        findings.append(
            Finding(
                check="restrict-namespaces-missing",
                severity="low",
                message="RestrictNamespaces= is not set; the service can create any namespace",
                key="RestrictNamespaces",
            )
        )
    elif ns.strip().lower() in ("no", "false", "0"):
        findings.append(
            Finding(
                check="restrict-namespaces-off",
                severity="medium",
                message="RestrictNamespaces=no allows user and mount namespaces",
                key="RestrictNamespaces",
            )
        )
    return findings


def check_filesystem(unit: Unit) -> List[Finding]:
    findings: List[Finding] = []
    for key in ("ReadWritePaths", "ReadOnlyPaths", "InaccessiblePaths", "BindPaths", "BindReadOnlyPaths"):
        values = unit.values(key, "Service")
        for value in values:
            if value.strip() in ("/", "-/"):
                findings.append(
                    Finding(
                        check="path-root",
                        severity="high",
                        message=f"{key}={value} exposes the whole filesystem",
                        key=key,
                    )
                )
            for word in split_words(value):
                if word.lstrip("-").startswith(("/home", "/root", "/run/user")):
                    findings.append(
                        Finding(
                            check="path-home",
                            severity="medium",
                            message=f"{key} reaches into a user home directory: {word}",
                            key=key,
                        )
                    )
    protect_system = (unit.value("ProtectSystem", "Service") or "").strip().lower()
    if protect_system in ("strict", "full"):
        rw = unit.values("ReadWritePaths", "Service")
        if any(w.strip() == "/" for value in rw for w in split_words(value)):
            findings.append(
                Finding(
                    check="readwrite-root-with-protect",
                    severity="medium",
                    message="ReadWritePaths=/ undoes ProtectSystem=strict",
                    key="ReadWritePaths",
                )
            )
    return findings


def check_exec(unit: Unit) -> List[Finding]:
    findings: List[Finding] = []
    exec_start = unit.values("ExecStart", "Service")
    if not exec_start:
        findings.append(
            Finding(
                check="no-exec-start",
                severity="high",
                message="the unit has no ExecStart=, so it cannot start anything",
                key="ExecStart",
            )
        )
        return findings

    for value in exec_start:
        words = split_words(value)
        if not words:
            continue
        command = words[0]
        if command.startswith(("-", "@", "+", "!", ":")):
            prefix = command[0]
            if prefix == "-":
                findings.append(
                    Finding(
                        check="exec-prefix-dash",
                        severity="low",
                        message=(
                            "ExecStart is prefixed with '-', so a failure to start the "
                            "binary is ignored"
                        ),
                        key="ExecStart",
                    )
                )
            command = command[1:]
        if not command.startswith("/"):
            findings.append(
                Finding(
                    check="exec-not-absolute",
                    severity="medium",
                    message=f"ExecStart uses a relative or PATH-resolved command: {command}",
                    key="ExecStart",
                )
            )
        if command in SHELLS:
            findings.append(
                Finding(
                    check="exec-shell",
                    severity="medium",
                    message=(
                        "ExecStart runs a shell; quoting bugs in the command line turn "
                        "into arbitrary execution and systemd cannot track the process"
                    ),
                    key="ExecStart",
                )
            )
        if command.startswith("/tmp/") or command.startswith("/var/tmp/"):
            findings.append(
                Finding(
                    check="exec-from-tmp",
                    severity="high",
                    message=f"ExecStart runs a binary from a world-writable directory: {command}",
                    key="ExecStart",
                )
            )
        if ";" in value and unit.value("Type", "Service") not in ("oneshot",):
            findings.append(
                Finding(
                    check="exec-multiple-commands",
                    severity="low",
                    message=(
                        "several commands are joined with ';' in one ExecStart; "
                        "use separate ExecStart= lines so failures are visible"
                    ),
                    key="ExecStart",
                )
            )
    return findings


def check_restart(unit: Unit) -> List[Finding]:
    findings: List[Finding] = []
    restart = unit.value("Restart", "Service")
    restart_sec = unit.value("RestartSec", "Service")
    unit_type = unit.value("Type", "Service")

    if restart is None and unit_type != "oneshot":
        findings.append(
            Finding(
                check="no-restart",
                severity="low",
                message="Restart= is not set, so the service stays down after a crash",
                key="Restart",
            )
        )
    if restart_sec is not None:
        match = re.fullmatch(r"(\d+)(ms|s|min|m|h)?", restart_sec.strip())
        if match and not restart_sec.strip().endswith("ms"):
            amount = int(match.group(1))
            unit_name = (match.group(2) or "s").lower()
            seconds = amount * {"s": 1, "m": 60, "min": 60, "h": 3600}.get(unit_name, 1)
            if seconds == 0:
                findings.append(
                    Finding(
                        check="restartsec-zero",
                        severity="medium",
                        message="RestartSec=0 restarts immediately, which turns a crash loop into a fork bomb",
                        key="RestartSec",
                    )
                )
    return findings


def check_network(unit: Unit) -> List[Finding]:
    findings: List[Finding] = []
    families = unit.value("RestrictAddressFamilies", "Service")
    if families is None:
        findings.append(
            Finding(
                check="address-families-unset",
                severity="low",
                message="RestrictAddressFamilies= is not set; the service can use every socket family",
                key="RestrictAddressFamilies",
            )
        )
    else:
        if "AF_UNIX" in families and "AF_INET" not in families and "AF_INET6" not in families:
            findings.append(
                Finding(
                    check="address-families-unix-only",
                    severity="low",
                    message=(
                        "only AF_UNIX is allowed; this is usually intended, but confirm the "
                        "service never needs a network socket"
                    ),
                    key="RestrictAddressFamilies",
                )
            )
    private_network = _bool_setting(unit, "PrivateNetwork")
    if private_network is True:
        findings.append(
            Finding(
                check="private-network",
                severity="low",
                message="PrivateNetwork=yes gives the service no network at all; confirm it is intended",
                key="PrivateNetwork",
            )
        )
    ip_deny = unit.value("IPAddressDeny", "Service")
    ip_allow = unit.value("IPAddressAllow", "Service")
    if ip_deny is not None and ip_allow is None and ip_deny.strip() in ("any", "0.0.0.0/0", "::/0"):
        findings.append(
            Finding(
                check="ip-deny-any-without-allow",
                severity="medium",
                message="IPAddressDeny=any with no IPAddressAllow blocks all traffic, including loopback",
                key="IPAddressDeny",
            )
        )
    return findings


def check_unit_section(unit: Unit) -> List[Finding]:
    findings: List[Finding] = []
    description = unit.value("Description", "Unit")
    if not description:
        findings.append(
            Finding(
                check="no-description",
                severity="low",
                message="[Unit] has no Description=, which makes the unit hard to identify in logs",
                key="Description",
            )
        )
    after = unit.value("After", "Unit")
    if after is None:
        findings.append(
            Finding(
                check="no-ordering",
                severity="low",
                message="[Unit] has no After=, so start order against the network and filesystems is undefined",
                key="After",
            )
        )
    elif "network-online.target" in after and unit.value("Wants", "Unit") is None and unit.value("Requires", "Unit") is None:
        findings.append(
            Finding(
                check="ordering-without-dependency",
                severity="medium",
                message="After=network-online.target without Wants= or Requires= does not pull the target in",
                key="After",
            )
        )
    if unit.value("Requires", "Unit") is None and unit.value("Wants", "Unit") is None:
        findings.append(
            Finding(
                check="no-dependency",
                severity="low",
                message="the unit declares no Requires= or Wants=, so nothing pulls it in",
                key="Requires",
            )
        )
    return findings


def check_timer_like(unit: Unit) -> List[Finding]:
    """Warn about settings that are meaningless or dangerous for a oneshot service."""
    findings: List[Finding] = []
    if unit.value("Type", "Service") != "oneshot":
        return findings
    if _bool_setting(unit, "RemainAfterExit") is True:
        findings.append(
            Finding(
                check="oneshot-remain-after-exit",
                severity="low",
                message="Type=oneshot with RemainAfterExit=yes keeps the unit active forever; make sure that is intended",
                key="RemainAfterExit",
            )
        )
    if _bool_setting(unit, "NoNewPrivileges") is None:
        return findings
    return findings


CHECKS = (
    check_privilege,
    check_sandbox,
    check_filesystem,
    check_exec,
    check_restart,
    check_network,
    check_unit_section,
    check_timer_like,
)

CHECK_IDS = (
    "no-user",
    "runs-as-root",
    "user-prefix-dash",
    "group-root",
    "caps-all",
    "caps-dangerous",
    "caps-unset",
    "ambient-dangerous-caps",
    "no-new-privileges-off",
    "sandbox-missing",
    "sandbox-explicitly-off",
    "protect-system-missing",
    "protect-system-off",
    "protect-system-weak",
    "protect-home-missing",
    "protect-home-off",
    "protect-home-tmpfs",
    "restrict-namespaces-missing",
    "restrict-namespaces-off",
    "path-root",
    "path-home",
    "readwrite-root-with-protect",
    "no-exec-start",
    "exec-prefix-dash",
    "exec-not-absolute",
    "exec-shell",
    "exec-from-tmp",
    "exec-multiple-commands",
    "no-restart",
    "restartsec-zero",
    "address-families-unset",
    "address-families-unix-only",
    "private-network",
    "ip-deny-any-without-allow",
    "no-description",
    "no-ordering",
    "ordering-without-dependency",
    "no-dependency",
    "oneshot-remain-after-exit",
)


def run_checks(unit: Unit) -> List[Finding]:
    findings: List[Finding] = []
    for check in CHECKS:
        findings.extend(check(unit))
    return findings


def _setting_credit(unit: Unit, key: str) -> int:
    """Full weight when set safely, half when set weakly, zero when unset."""
    value = unit.value(key, "Service")
    if value is None:
        return 0
    lowered = value.strip().lower()
    if key == "ProtectSystem":
        # "yes" makes /usr and /boot read-only but leaves /etc, /dev, /proc
        # and /sys writable, so it earns half the weight.
        if lowered in ("strict", "full"):
            return 100
        if lowered in ("no", "false", "0"):
            return 0
        return 50
    if key == "ProtectHome":
        if lowered == "yes":
            return 100
        if lowered in ("no", "false", "0"):
            return 0
        return 50
    if key == "DynamicUser":
        if parse_bool(value) is True:
            return 100
        # A static unprivileged User= achieves the same goal; DynamicUser is
        # one way to drop privilege, not the only way.
        user = (unit.value("User", "Service") or "").strip()
        if user and user not in ("root", "0") and not user.startswith("-"):
            return 100
        return 0
    if key == "RestrictAddressFamilies":
        return 100 if lowered and lowered != "all" else 0
    if key == "CapabilityBoundingSet":
        if lowered.startswith("~"):
            return 100
        if lowered in ("all",):
            return 0
        return 100
    if key in PREFIX_SETTINGS:
        return 100 if lowered in STRICT_VALUES else 50
    if key == "RestrictNamespaces":
        if parse_bool(value) is True:
            return 100
        if lowered in ("no", "false", "0"):
            return 0
        return 50
    parsed = parse_bool(value)
    if parsed is True:
        return 100
    if parsed is False:
        return 0
    return 50


def score(unit: Unit) -> Tuple[int, Dict[str, int]]:
    """Return (0-100 score, per-setting credit in 0-100)."""
    credits: Dict[str, int] = {}
    total = 0
    for key, weight in HARDENING_WEIGHTS:
        credit = _setting_credit(unit, key)
        credits[key] = credit
        total += weight * credit // 100
    return total, credits


def grade(total: int) -> str:
    if total >= 85:
        return "A"
    if total >= 70:
        return "B"
    if total >= 50:
        return "C"
    if total >= 30:
        return "D"
    return "F"


def sort_findings(findings: Sequence[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: (-_rank(f.severity), f.check))


def count_by_severity(findings: Sequence[Finding]) -> Dict[str, int]:
    counts = {"high": 0, "medium": 0, "low": 0}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts


def worst_severity(findings: Sequence[Finding]) -> Optional[str]:
    if not findings:
        return None
    return max((f.severity for f in findings), key=_rank)

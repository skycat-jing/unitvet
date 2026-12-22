# unitvet

Static hardening review for systemd service units. It reads a unit file (plus
any drop-ins you give it), reports the settings that leave a service more
privileged or less contained than it needs to be, and prints a 0-100 hardening
score so you can track the unit over time.

Standard library only. It parses the unit file; it never calls `systemd-analyze`
and never needs root.

## What it parses

- `[Section]` headers, `Key=Value` pairs, whitespace trimmed around the value.
- `#` and `;` comments only at the start of a line, so `Environment=HASH=#tag`
  keeps its `#`.
- Backslash line continuation, joined the way systemd joins it.
- Repeated keys kept in order: `ExecStart=` can appear several times, and
  `ExecStart=` with an empty value resets the list.
- Section scope: `After=` in `[Unit]` and `After=` in `[Service]` are different
  settings and are not confused.
- Drop-ins (`--drop-in`) merged over the base unit, later values winning for
  scalar keys.

## Checks

| Check | Severity | What it catches |
| --- | --- | --- |
| `no-user` | high | Neither `User=` nor `DynamicUser=` is set, so the service runs as root. |
| `runs-as-root` | high | `User=root`. |
| `user-prefix-dash` | medium | `User=-app`: a missing user silently falls back to root. |
| `group-root` | medium | Unprivileged user but `Group=root`. |
| `caps-all` | medium | `CapabilityBoundingSet=ALL`. |
| `caps-dangerous` | medium | The bounding set keeps `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, `CAP_SYS_MODULE`, `CAP_DAC_*`, `CAP_SYS_RAWIO` or `CAP_SYS_BOOT`. |
| `caps-unset` | low | `CapabilityBoundingSet=` is not set at all. |
| `ambient-dangerous-caps` | medium | `AmbientCapabilities=` keeps a dangerous capability across exec. |
| `no-new-privileges-off` | high | `NoNewPrivileges=yes` is missing or off. |
| `sandbox-missing` | medium / low | A sandbox setting is not set (`PrivateTmp`, `PrivateDevices`, `ProtectKernel*`, `ProtectControlGroups`, `RestrictRealtime`, `RestrictSUIDSGID`, `LockPersonality`, `MemoryDenyWriteExecute`). |
| `sandbox-explicitly-off` | medium / low | The same settings written as `no`, i.e. turned off on purpose. |
| `protect-system-missing` | high | `ProtectSystem=` absent, so the filesystem is writable. |
| `protect-system-off` | high | `ProtectSystem=no`. |
| `protect-system-weak` | low | `ProtectSystem=yes`: read-only `/usr` and `/boot`, but `/etc`, `/dev`, `/proc` and `/sys` stay writable. |
| `protect-home-missing` | medium | `ProtectHome=` absent. |
| `protect-home-off` | medium | `ProtectHome=no`. |
| `protect-home-tmpfs` | low | `ProtectHome=tmpfs` mounts empty tmpfs where `yes` would suffice. |
| `restrict-namespaces-missing` | low | `RestrictNamespaces=` absent. |
| `restrict-namespaces-off` | medium | `RestrictNamespaces=no`. |
| `path-root` | high | `ReadWritePaths=`, `BindPaths=` etc. expose `/`. |
| `path-home` | medium | A path setting reaches `/home`, `/root` or `/run/user`. |
| `readwrite-root-with-protect` | medium | `ReadWritePaths=/` cancels `ProtectSystem=strict`. |
| `no-exec-start` | high | No `ExecStart=`. |
| `exec-prefix-dash` | low | `ExecStart=-…` ignores a start failure. |
| `exec-not-absolute` | medium | `ExecStart` uses a relative or PATH-resolved command. |
| `exec-shell` | medium | `ExecStart` runs `/bin/sh`, `/bin/bash`, `/bin/dash`. |
| `exec-from-tmp` | high | `ExecStart` runs a binary under `/tmp` or `/var/tmp`. |
| `exec-multiple-commands` | low | Several commands joined with `;` in one `ExecStart`. |
| `no-restart` | low | `Restart=` absent on a non-oneshot service. |
| `restartsec-zero` | medium | `RestartSec=0`, which turns a crash loop into a restart storm. |
| `address-families-unset` | low | `RestrictAddressFamilies=` absent. |
| `address-families-unix-only` | low | Only `AF_UNIX` allowed; fine if intended, worth confirming. |
| `private-network` | low | `PrivateNetwork=yes` gives no network at all. |
| `ip-deny-any-without-allow` | medium | `IPAddressDeny=any` with no allow list blocks loopback too. |
| `no-description` | low | No `Description=`. |
| `no-ordering` | low | No `After=`. |
| `ordering-without-dependency` | medium | `After=network-online.target` without `Wants=`/`Requires=` does not pull it in. |
| `no-dependency` | low | No `Requires=` or `Wants=`. |
| `oneshot-remain-after-exit` | low | `Type=oneshot` with `RemainAfterExit=yes`. |

## Hardening score

Sixteen settings are weighted, summing to 100:

| Setting | Weight |
| --- | --- |
| `NoNewPrivileges` | 12 |
| `ProtectSystem` | 12 |
| `ProtectHome` | 8 |
| `PrivateTmp` | 6 |
| `PrivateDevices` | 6 |
| `ProtectKernelTunables` | 6 |
| `ProtectKernelModules` | 6 |
| `ProtectControlGroups` | 6 |
| `RestrictAddressFamilies` | 6 |
| `RestrictNamespaces` | 5 |
| `RestrictRealtime` | 5 |
| `RestrictSUIDSGID` | 5 |
| `CapabilityBoundingSet` | 5 |
| `LockPersonality` | 4 |
| `MemoryDenyWriteExecute` | 4 |
| `DynamicUser` | 4 |

Each setting earns its full weight when set safely, half when set weakly
(`ProtectSystem=yes`, `ProtectHome=tmpfs`, a partial value) and nothing when
unset or explicitly off. `DynamicUser` also counts as satisfied by a static
unprivileged `User=`, since that reaches the same goal.

Grades: A ≥ 85, B ≥ 70, C ≥ 50, D ≥ 30, otherwise F.

## Install

```console
$ pip install .
```

or from the source tree:

```console
$ PYTHONPATH=src python3 -m unitvet --help
```

## Usage

```console
$ unitvet examples/web-api.service
$ unitvet /etc/systemd/system/            # every *.service in a directory
$ unitvet app.service --drop-in /etc/systemd/system/app.service.d/override.conf
$ unitvet app.service --format json
$ unitvet app.service --fail-on medium --min-score 60
$ unitvet --list-checks
```

Options:

- `--drop-in FILE` — apply a drop-in over the unit. Repeatable; later files win.
- `--format text|json` — default `text`.
- `--fail-on low|medium|high|never` — lowest severity that makes the exit
  code 1. Default `high`.
- `--min-score N` — also fail when the score is below `N`.
- `--list-checks` — print every check id and exit.

Exit codes: `0` clean or below threshold, `1` a finding at or above the
threshold or a score below `--min-score`, `2` unreadable input or no units found.

## Example

`examples/web-api.service`:

```ini
[Unit]
Description=Internal web API
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/bin/sh -c "/opt/api/bin/api --port 8080"
ReadWritePaths=/
PrivateTmp=no
RestartSec=0
```

```console
$ PYTHONPATH=src python3 -m unitvet examples/web-api.service
```

```
unit: examples/web-api.service
hardening score: 0/100 (grade F)

missing or partial hardening:
  NoNewPrivileges            unset    weight 12
  ProtectSystem              unset    weight 12
  ProtectHome                unset    weight 8
  PrivateTmp                 unset    weight 6
  PrivateDevices             unset    weight 6
  ProtectKernelTunables      unset    weight 6
  ProtectKernelModules       unset    weight 6
  ProtectControlGroups       unset    weight 6
  RestrictAddressFamilies    unset    weight 6
  RestrictNamespaces         unset    weight 5
  RestrictRealtime           unset    weight 5
  RestrictSUIDSGID           unset    weight 5
  LockPersonality            unset    weight 4
  MemoryDenyWriteExecute     unset    weight 4
  DynamicUser                unset    weight 4
  CapabilityBoundingSet      unset    weight 5

findings:
  HIGH no-new-privileges-off  NoNewPrivileges
       NoNewPrivileges=yes is not set, so setuid binaries and file capabilities can still escalate the process
  HIGH no-user  User
       the service runs as root because neither User= nor DynamicUser= is set
  HIGH path-root  ReadWritePaths
       ReadWritePaths=/ exposes the whole filesystem
  HIGH protect-system-missing  ProtectSystem
       ProtectSystem= is not set; the whole filesystem is writable to the service
  MED  exec-shell  ExecStart
       ExecStart runs a shell; quoting bugs in the command line turn into arbitrary execution and systemd cannot track the process
  MED  protect-home-missing  ProtectHome
       ProtectHome= is not set, so /home, /root and /run/user stay visible
  MED  restartsec-zero  RestartSec
       RestartSec=0 restarts immediately, which turns a crash loop into a fork bomb
  MED  sandbox-explicitly-off  PrivateTmp
       PrivateTmp=no turns off a sandbox systemd would otherwise apply
  MED  sandbox-missing  PrivateDevices
       PrivateDevices= is not set
  MED  sandbox-missing  ProtectKernelTunables
       ProtectKernelTunables= is not set
  MED  sandbox-missing  ProtectKernelModules
       ProtectKernelModules= is not set
  MED  sandbox-missing  RestrictSUIDSGID
       RestrictSUIDSGID= is not set
  LOW  address-families-unset  RestrictAddressFamilies
       RestrictAddressFamilies= is not set; the service can use every socket family
  LOW  caps-unset  CapabilityBoundingSet
       CapabilityBoundingSet= is not set, so the process inherits the full set available to its user
  LOW  no-restart  Restart
       Restart= is not set, so the service stays down after a crash
  LOW  restrict-namespaces-missing  RestrictNamespaces
       RestrictNamespaces= is not set; the service can create any namespace
  LOW  sandbox-missing  ProtectControlGroups
       ProtectControlGroups= is not set
  LOW  sandbox-missing  RestrictRealtime
       RestrictRealtime= is not set
  LOW  sandbox-missing  LockPersonality
       LockPersonality= is not set
  LOW  sandbox-missing  MemoryDenyWriteExecute
       MemoryDenyWriteExecute= is not set

summary: 4 high, 8 medium, 8 low, score 0/100
```

A hardened version of the same unit scores 96/100 with no findings:

```ini
[Service]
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
```

## In CI

```console
$ pip install .
$ unitvet deploy/*.service --fail-on high --min-score 60
```

## What it does not do

- It does not run the unit, query the systemd manager or resolve `%i`
  specifiers; it only reads what the file says.
- It does not verify that a path or user actually exists on the host.
- It does not check `socket`/`timer`/`path` units, only `*.service`.
- It does not merge a full drop-in directory automatically. Pass each file with
  `--drop-in` in the order you want them applied.

## Layout

```
src/unitvet/
  unit.py     parser, Entry/Unit model, drop-in merge
  checks.py   checks, hardening weights, score and grade
  report.py   text and JSON rendering
  cli.py      argument parsing, directory scan, exit codes
tests/
  test_unit.py  test_checks.py  test_cli.py
examples/
  web-api.service
```

## Development

```console
$ PYTHONPATH=src python3 -m unittest discover -s tests
```

## License

MIT. See `LICENSE`.

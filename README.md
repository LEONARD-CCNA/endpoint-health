# endpoint-health

[![tests](https://github.com/LEONARD-CCNA/endpoint-health/actions/workflows/tests.yml/badge.svg)](https://github.com/LEONARD-CCNA/endpoint-health/actions/workflows/tests.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB)
![Windows and Linux](https://img.shields.io/badge/runs%20on-Windows%20%7C%20Linux-555)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)

Checks a Windows or Linux machine for the problems an IT support team gets called about, and the security
gaps they should find first. It looks at disk space, memory, updates, the firewall, antivirus, disk encryption,
remote access and admin accounts. Each problem comes with what was found and how to fix it.

Run it on every machine in an office, collect the JSON files in one folder, and `endpoint-health fleet` turns
them into a single report: which machines are at risk, the most common problems, and every machine at a glance.

![Fleet report](docs/fleet.png)

**[Open the example fleet report](https://leonard-ccna.github.io/endpoint-health/fleet-report.html)**. The six
machines in it are invented: four Windows PCs and laptops and two Linux servers in a small office.

It only reads settings. It never changes anything on the machine, and it needs nothing installed besides Python.

## Quick start

```bash
pip install git+https://github.com/LEONARD-CCNA/endpoint-health.git

endpoint-health check                    # problems only
endpoint-health check --all              # include what passed
endpoint-health check --html me.html --json me.json
```

```
fileserver  Ubuntu 22.04.4 LTS
Checked 2026-12-18T06:00:00Z  ·  At risk

FAIL    UPD-01  Pending updates
                14 security updates waiting, 31 in total.
                Fix: Install them with 'sudo apt update && sudo apt upgrade'.
FAIL    SSH-01  SSH root login
                PermitRootLogin is yes, so root can log in over SSH directly.
                Fix: Set 'PermitRootLogin no' in /etc/ssh/sshd_config and run 'sudo systemctl reload ssh'.
WARN    STG-01  Free space on /srv
                224 GB free of 1863 GB (12%).
...
```

It works as a normal user. A few checks need more: BitLocker status on Windows needs an administrator
PowerShell, and on Linux the nftables ruleset can only be read with sudo. When a check can't read what it
needs, it's reported as unknown, with a note saying how to include it. It never guesses.

## What it checks

| Area | Windows | Linux |
| --- | --- | --- |
| Storage | free space on every fixed drive | free space and free inodes on every real filesystem (read-only and snap mounts skipped) |
| Memory | available memory, including the standby cache like Task Manager | `MemAvailable` from `/proc/meminfo` |
| CPU | processor load | 15-minute load average per core |
| Updates | days since the last update was installed, restart pending, automatic updates turned off by policy | pending updates from apt or dnf, security updates counted separately, restart required, unattended-upgrades or dnf-automatic, stale package lists |
| Uptime | days since the last restart | same |
| Firewall | Windows Firewall on all three profiles | ufw, firewalld or nftables |
| Antivirus | Microsoft Defender, plus any product registered with Security Center; real-time protection and definition age | not checked |
| Encryption | BitLocker on the system drive | whether `/` sits on a LUKS volume |
| Time | `w32tm` source | `timedatectl` or chrony |
| Remote access | Remote Desktop and Network Level Authentication, SMBv1 | SSH root login and password logins, read from `sshd_config` and its includes the way sshd does (first value wins, `Match` blocks ignored). Keyboard-interactive logins through PAM count as password logins |
| Accounts | members of Administrators (found by SID, so any language works), Guest account | sudo/wheel members, extra accounts with UID 0 |
| Services | | failed systemd units |

Fails need fixing now (firewall off, security updates waiting, no antivirus running, SMBv1 on). Warnings need
attention soon (disk 80% full, no restart for a month, disk not encrypted).

## Checking a whole office

Save each machine's report into one shared folder, named after the machine:

```powershell
# Windows: daily at 09:30, as SYSTEM so every check can run
schtasks /Create /TN "endpoint-health" /SC DAILY /ST 09:30 /RU SYSTEM ^
  /TR "\"C:\Program Files\Python312\Scripts\endpoint-health.exe\" check -q --save-to \\fileserver\it\health"
```

```bash
# Linux: /etc/cron.d/endpoint-health
30 9 * * * root /usr/local/bin/endpoint-health check -q --save-to /mnt/it/health
```

A task running as SYSTEM reaches the share as the computer account, so give `Domain Computers` write access
to that folder. Then build the report:

```bash
endpoint-health fleet /mnt/it/health --html health.html --csv health.csv
```

The fleet command recalculates every finding from the saved facts, so a change to the limits applies to old
reports too. If a machine reported more than once it uses the newest report, and it flags any report more than
seven days old, because that usually means the scheduled task stopped running.

To see what changed on one machine, compare two of its saved reports:

```bash
endpoint-health compare fileserver-monday.json fileserver-friday.json
```

It lists what's new or worse, what was fixed and what's still waiting. With `--fail-on fail` it exits with status 2
only when something has newly got that bad, so a known problem doesn't raise an alarm every day.

## Changing the limits

```toml
# limits.toml
[disk]
warn_free_percent = 25
fail_free_percent = 10

[updates]
warn_days_since_install = 30

[accounts]
warn_admins = 2
```

```bash
endpoint-health check --thresholds limits.toml
```

Every setting and its default is in [`DEFAULTS` in checks.py](endpointhealth/checks.py). A misspelt setting is
an error rather than being silently ignored.

## Using it in scripts

`--fail-on warn` or `--fail-on fail` makes the command exit with status 2 when a machine is at that level, so a
monitoring job or a CI pipeline can act on it. JSON reports keep the raw facts and the findings:

```json
{
  "overall": "fail",
  "counts": {"fail": 2, "warn": 7, "unknown": 0, "info": 0, "pass": 6},
  "results": [{"id": "SSH-01", "area": "Remote access", "status": "fail", "detail": "...", "fix": "..."}],
  "facts": {"host": {"hostname": "fileserver", "os": "Ubuntu 22.04.4 LTS"}, "disks": ["..."]}
}
```

## How it works

```
collect.ps1  ──► windows.py ──┐
                              ├──► facts ──► checks.py ──► findings ──► text / JSON / HTML / CSV
/proc, /etc, systemctl ──► linux.py ──┘
```

- **Collectors** gather facts and nothing else. On Windows, [`collect.ps1`](endpointhealth/collect.ps1) reads
  everything in one PowerShell run and prints JSON. Each block is wrapped on its own, so one that needs
  administrator rights fails alone and is listed under "couldn't be collected".
- **Facts** have the same shape on both systems. A value of `None` means "couldn't read", never "no".
- **Checks** compare facts with the limits and write the findings, including the fix for that operating system.

Keeping these apart is what makes the fleet report possible, and lets the checks be tested without a real
machine.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

95 tests:

- The Linux collector is tested against a fake machine: recorded `/proc` files, `apt-get -s` output, `lsblk`
  trees with and without LUKS, `sshd_config` with includes and `Match` blocks, and files it isn't allowed to read.
- The Windows normaliser is tested against recorded `collect.ps1` output, including PowerShell's habit of
  turning one-item lists into single values.
- Every check is tested at its limits.
- The reports are tested for HTML escaping, since hostnames and service names come from the machine.

GitHub Actions also runs the tool for real on an Ubuntu and a Windows Server machine on every push.
[`tools/verify_report.py`](tools/verify_report.py) then fails the build if a collector stopped returning
facts every machine has, and the reports are kept as build artifacts.

The example reports come from [`tools/make_samples.py`](tools/make_samples.py), and a test checks they're up to date.

## Privacy

Reports contain hostnames, operating system versions and the usernames of administrators. Keep the shared
folder readable by IT staff only.

## What I practised

| Course | Where it shows up |
| --- | --- |
| Google IT Support: Operating Systems | Windows and Linux internals: `/proc`, the registry, services, package managers |
| Google IT Support: System Administration | scheduled tasks, local admin rights, checking a fleet of machines from one place |
| Google IT Support: IT Security | firewalls, disk encryption, antivirus, least privilege, patching |
| Cisco Network Defense | hardening endpoints, attack surface (RDP, SMBv1, SSH), keeping logs and clocks trustworthy |
| KCA University: Software Testing | test doubles for the operating system, boundary tests for every limit, CI on two operating systems |

## Limitations

- Windows and Linux only; macOS isn't supported yet.
- On Windows it reports when the last update was installed, not how many are waiting. Counting waiting
  updates means asking Windows Update online, which can take minutes.
- Antivirus isn't checked on Linux.
- It reports problems and how to fix them; it doesn't fix anything itself.

## License

[MIT](LICENSE) © 2026 Leonard Kiprotich

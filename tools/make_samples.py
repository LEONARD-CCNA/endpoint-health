"""Writes the example office reports in examples/office/.

The six machines are invented. Windows machines are built from the same
raw JSON shape that collect.ps1 prints, so they go through the real
normalize() code; Linux machines are written as facts directly.

    python tools/make_samples.py
"""

from __future__ import annotations

import copy
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from endpointhealth import windows  # noqa: E402
from endpointhealth.checks import evaluate  # noqa: E402
from endpointhealth.facts import iso, new_facts  # noqa: E402
from endpointhealth.report import Host, to_json  # noqa: E402

NOW = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)
GB = 1024**3


def at(hours_ago: float) -> str:
    return iso(NOW - timedelta(hours=hours_ago))


def win_raw(name, caption, version, *, collected, boot_days, disk_total, disk_free, mem_total_gb, mem_avail_gb,
            hotfix_days, defender=None, security_center=None, firewall=(True, True, True), bitlocker="On",
            rdp_deny=1, nla=1, smb1=False, admins=("Administrator", "itadmin"), guest=False, reboot=False,
            time_source="time.windows.com,0x9", errors=()):
    now = NOW - timedelta(hours=collected)
    raw = {
        "errors": [{"collector": c, "message": m} for c, m in errors],
        "os": {
            "hostname": name, "caption": caption, "version": version, "build": version.split(".")[-1],
            "last_boot": iso(now - timedelta(days=boot_days)), "now": iso(now),
            "total_kb": mem_total_gb * 1024 * 1024, "free_kb": int(mem_avail_gb * 0.6 * 1024 * 1024),
            "is_admin": True,
        },
        "memory": {"available": int(mem_avail_gb * GB)},
        "cpu": {"count": 8, "load_percent": 14},
        "disks": [{"id": "C:", "fs": "NTFS", "size": disk_total * GB, "free": int(disk_free * GB)}],
        "firewall": [
            {"name": "Domain", "enabled": firewall[0]},
            {"name": "Private", "enabled": firewall[1]},
            {"name": "Public", "enabled": firewall[2]},
        ],
        "hotfix": {"id": "KB5048685", "installed": iso(now - timedelta(days=hotfix_days))},
        "reboot": {"pending": reboot},
        "windows_update": {"no_auto_update": None, "service_start": "Manual"},
        "rdp": {"deny": rdp_deny, "nla": nla},
        "smb1": {"enabled": smb1},
        "admins": list(admins),
        "guest": {"name": "Guest", "enabled": guest},
        "time": {"text": f"Leap Indicator: 0(no warning)\r\nSource: {time_source}\r\n", "exit": 0},
    }
    if defender is not None:
        raw["defender"] = defender
    if security_center is not None:
        raw["security_center"] = security_center
    if bitlocker is not None:
        raw["bitlocker"] = {"protection": bitlocker, "status": "FullyEncrypted" if bitlocker == "On" else "FullyDecrypted"}
    return raw


def defender(age=0, enabled=True):
    return {"antivirus_enabled": enabled, "realtime": enabled, "signature_age_days": age,
            "signature_updated": iso(NOW - timedelta(days=age))}


def linux_facts(name, os_name, version, *, collected, uptime_days, disks, mem_total_gb, mem_avail_gb, load,
                pending, security, reboot, automatic, firewall, firewall_detail, encrypted, root_login,
                password_auth, admins, failed, lists_age=0.5):
    f = new_facts("linux")
    f["host"].update(hostname=name, os=os_name, os_version=version, kernel="6.1.0-28-amd64",
                     collected_at=at(collected), is_admin=True)
    f["uptime_seconds"] = int(uptime_days * 86400)
    f["cpu"].update(count=4, load=load)
    f["memory"].update(total=mem_total_gb * GB, available=int(mem_avail_gb * GB), swap_total=2 * GB, swap_free=2 * GB)
    f["disks"] = [
        {"mount": m, "fstype": "ext4", "total": int(t * GB), "free": int(fr * GB),
         "inodes_total": 6_000_000, "inodes_free": 5_100_000}
        for m, t, fr in disks
    ]
    f["updates"].update(manager="apt", pending=pending, security=security, lists_age_days=lists_age,
                        reboot_required=reboot, automatic=automatic)
    f["firewall"].update(enabled=firewall, detail=firewall_detail)
    f["antivirus"] = {"applicable": False, "products": None}
    f["encryption"].update(system_encrypted=encrypted,
                           detail="/ is on a LUKS volume" if encrypted else "/ is not on an encrypted volume")
    f["time_sync"].update(synchronized=True, detail="timedatectl reports NTPSynchronized=yes")
    f["remote_access"].update(ssh_installed=True, ssh_root_login=root_login, ssh_password_auth=password_auth)
    f["accounts"].update(admins=admins, extra_uid0=[])
    f["services"]["failed"] = failed
    return f


def machines() -> list[dict]:
    out = []
    out.append(windows.normalize(win_raw(
        "RECEPTION-PC", "Microsoft Windows 10 Pro", "10.0.19045", collected=2, boot_days=3,
        disk_total=238, disk_free=9.4, mem_total_gb=8, mem_avail_gb=2.1, hotfix_days=71,
        defender=defender(age=9), bitlocker="Off")))
    out.append(windows.normalize(win_raw(
        "ACCOUNTS-LT01", "Microsoft Windows 11 Pro", "10.0.22631", collected=1, boot_days=6,
        disk_total=476, disk_free=211, mem_total_gb=16, mem_avail_gb=7.8, hotfix_days=12,
        defender=defender(), firewall=(True, True, False), rdp_deny=0, nla=1, reboot=True,
        admins=("Administrator", "itadmin", "accounts1", "intern"))))
    out.append(windows.normalize(win_raw(
        "ACCOUNTS-LT02", "Microsoft Windows 11 Pro", "10.0.22631", collected=1.5, boot_days=2,
        disk_total=476, disk_free=302, mem_total_gb=16, mem_avail_gb=9.2, hotfix_days=9,
        defender=defender())))
    manager = win_raw(
        "MANAGER-LT", "Microsoft Windows 11 Pro", "10.0.22631", collected=12 * 24, boot_days=1,
        disk_total=953, disk_free=640, mem_total_gb=32, mem_avail_gb=18, hotfix_days=20,
        defender=defender(enabled=False),
        security_center=[{"name": "ESET Security", "state": 266240}],  # 0x041000: on, up to date
        time_source="Local CMOS Clock")
    out.append(windows.normalize(manager))
    out.append(linux_facts(
        "fileserver", "Ubuntu 22.04.4 LTS", "22.04", collected=3, uptime_days=97,
        disks=[("/", 98, 41), ("/srv", 1863, 224)], mem_total_gb=16, mem_avail_gb=11.2, load=[0.4, 0.31, 0.28],
        pending=31, security=14, reboot=True, automatic=False, firewall=True, firewall_detail="ufw is enabled",
        encrypted=False, root_login="yes", password_auth=True, admins=["itadmin", "root"],
        failed=["backup-sync.service"], lists_age=1.0))
    out.append(linux_facts(
        "backup01", "Debian GNU/Linux 12 (bookworm)", "12", collected=2.5, uptime_days=8,
        disks=[("/", 58, 37), ("/backup", 3726, 1980)], mem_total_gb=8, mem_avail_gb=6.1, load=[0.05, 0.08, 0.06],
        pending=0, security=0, reboot=False, automatic=True, firewall=True,
        firewall_detail="the nftables service is running", encrypted=True, root_login="no",
        password_auth=False, admins=["itadmin", "root"], failed=[]))
    return out


def main() -> None:
    target = ROOT / "examples" / "office"
    target.mkdir(parents=True, exist_ok=True)
    for old in target.glob("*.json"):
        old.unlink()
    for facts in machines():
        facts = copy.deepcopy(facts)
        host = Host(facts, evaluate(facts, now=NOW))
        (target / f"{host.name}.json").write_text(to_json(host), encoding="utf-8")
        print(f"wrote examples/office/{host.name}.json  {host.overall}")


if __name__ == "__main__":
    main()

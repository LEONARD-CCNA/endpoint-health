"""Collects facts on Windows.

The reading is done by collect.ps1, which prints raw values as JSON.
normalize() turns those into the common facts format; it's kept separate
so it can be tested on any operating system with recorded output.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from importlib import resources

from .facts import new_facts, parse_iso

SCRIPT = "collect.ps1"


def run_script(timeout: int = 180) -> dict:
    shell = shutil.which("powershell") or shutil.which("pwsh")
    if shell is None:
        raise RuntimeError("PowerShell wasn't found")
    script = resources.files("endpointhealth").joinpath(SCRIPT)
    with resources.as_file(script) as path:
        done = subprocess.run(
            [shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(path)],
            capture_output=True,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
        )
    text = done.stdout.decode("utf-8-sig", "replace").strip()
    if not text:
        raise RuntimeError("collect.ps1 printed nothing: " + done.stderr.decode("utf-8", "replace")[:500])
    return json.loads(text)


def collect() -> dict:
    return normalize(run_script())


def as_list(value) -> list:
    """PowerShell turns one-item arrays into a single value; undo that."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def decode_product_state(state: int) -> tuple[bool, bool]:
    """Security Center productState -> (enabled, definitions up to date).

    The value is undocumented but stable: in its six hex digits, the middle
    byte is 0x10 or 0x11 when real-time protection is on, and the last byte
    is 0x00 when definitions are current.
    """
    text = f"{int(state):06x}"[-6:]
    return text[2:4] in ("10", "11"), text[4:6] == "00"


def parse_w32tm(text: str) -> tuple[bool | None, str | None]:
    if not text:
        return None, None
    source = re.search(r"^Source:\s*(.+)$", text, re.M)
    if not source:
        return None, None
    value = source.group(1).strip()
    if value.lower() in ("local cmos clock", "free-running system clock"):
        return False, f"the clock isn't synchronised (source: {value})"
    return True, f"time comes from {value}"


def normalize(raw: dict) -> dict:
    facts = new_facts("windows")
    facts["errors"] = [
        {"collector": e.get("collector"), "message": e.get("message")} for e in as_list(raw.get("errors"))
    ]
    host = facts["host"]

    os_info = raw.get("os") or {}
    if os_info:
        host["hostname"] = os_info.get("hostname")
        host["os"] = os_info.get("caption")
        host["os_version"] = os_info.get("version")
        host["kernel"] = os_info.get("build")
        host["is_admin"] = os_info.get("is_admin")
        if os_info.get("now"):
            host["collected_at"] = os_info["now"]
        boot, now = parse_iso(os_info.get("last_boot")), parse_iso(os_info.get("now"))
        if boot and now:
            facts["uptime_seconds"] = int((now - boot).total_seconds())
        if os_info.get("total_kb"):
            facts["memory"]["total"] = int(os_info["total_kb"]) * 1024
            facts["memory"]["available"] = int(os_info.get("free_kb") or 0) * 1024
    memory = raw.get("memory") or {}
    if memory.get("available"):
        facts["memory"]["available"] = int(memory["available"])

    cpu = raw.get("cpu") or {}
    facts["cpu"]["count"] = cpu.get("count")
    if cpu.get("load_percent") is not None:
        facts["cpu"]["load_percent"] = round(float(cpu["load_percent"]), 1)

    if "disks" in raw:
        facts["disks"] = [
            {
                "mount": d.get("id"),
                "fstype": d.get("fs"),
                "total": int(d.get("size") or 0),
                "free": int(d.get("free") or 0),
                "inodes_total": None,
                "inodes_free": None,
            }
            for d in as_list(raw["disks"])
            if d.get("size")
        ]

    _antivirus(raw, facts)

    if "firewall" in raw:
        profiles = {p.get("name"): bool(p.get("enabled")) for p in as_list(raw["firewall"])}
        facts["firewall"]["profiles"] = profiles
        if profiles:
            off = sorted(name for name, on in profiles.items() if not on)
            facts["firewall"]["enabled"] = not off
            facts["firewall"]["detail"] = (
                "Windows Firewall is on for every profile" if not off
                else "Windows Firewall is off for the " + " and ".join(off) + " profile" + ("s" if len(off) > 1 else "")
            )

    updates = facts["updates"]
    updates["manager"] = "windows-update"
    hotfix = raw.get("hotfix")
    if "hotfix" in raw:
        updates["last_installed"] = hotfix.get("installed") if hotfix else None
    if raw.get("reboot"):
        updates["reboot_required"] = bool(raw["reboot"].get("pending"))
    wu = raw.get("windows_update")
    if wu:
        disabled = wu.get("no_auto_update") == 1 or (wu.get("service_start") or "").lower() == "disabled"
        updates["automatic"] = not disabled

    bitlocker = raw.get("bitlocker")
    if bitlocker:
        on = (bitlocker.get("protection") or "").lower() == "on"
        facts["encryption"]["system_encrypted"] = on
        facts["encryption"]["detail"] = (
            f"BitLocker protection is {bitlocker.get('protection')}, volume {bitlocker.get('status')}"
        )

    ra = facts["remote_access"]
    rdp = raw.get("rdp")
    if rdp and rdp.get("deny") is not None:
        ra["rdp_enabled"] = int(rdp["deny"]) == 0
        if rdp.get("nla") is not None:
            ra["rdp_nla"] = int(rdp["nla"]) == 1
    if raw.get("smb1") and raw["smb1"].get("enabled") is not None:
        ra["smb1_enabled"] = bool(raw["smb1"]["enabled"])
    ra["ssh_installed"] = False

    acc = facts["accounts"]
    if "admins" in raw:
        acc["admins"] = sorted(str(a) for a in as_list(raw["admins"]))
    if "guest" in raw:
        guest = raw.get("guest")
        acc["guest_enabled"] = bool(guest.get("enabled")) if guest else False
    acc["extra_uid0"] = []

    time_info = raw.get("time")
    if time_info:
        synced, detail = parse_w32tm(time_info.get("text") or "")
        facts["time_sync"]["synchronized"] = synced
        facts["time_sync"]["detail"] = detail

    return facts


def _antivirus(raw: dict, facts: dict) -> None:
    products = []
    defender = raw.get("defender")
    if defender:
        products.append({
            "name": "Microsoft Defender Antivirus",
            "enabled": bool(defender.get("antivirus_enabled")),
            "realtime": bool(defender.get("realtime")),
            "signature_age_days": defender.get("signature_age_days"),
        })
    for product in as_list(raw.get("security_center")):
        name = product.get("name") or "unknown product"
        if "defender" in name.lower() and defender:
            continue  # already described in more detail above
        enabled, current = decode_product_state(product.get("state") or 0)
        products.append({
            "name": name,
            "enabled": enabled,
            "realtime": enabled,
            "signature_age_days": 0 if current else None,
            "out_of_date": not current,
        })
    if defender or "security_center" in raw:
        facts["antivirus"]["products"] = products

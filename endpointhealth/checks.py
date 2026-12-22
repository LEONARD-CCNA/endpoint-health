"""Turns facts into findings.

Each check looks at the facts, decides pass / warn / fail, and says in
plain words what it found and how to fix it. When a fact couldn't be read
the check says "unknown" instead of guessing.
"""

from __future__ import annotations

import copy
import tomllib
from dataclasses import asdict, dataclass
from datetime import datetime

from .facts import parse_iso, utc_now

PASS, INFO, UNKNOWN, WARN, FAIL = "pass", "info", "unknown", "warn", "fail"
RANK = {PASS: 0, INFO: 1, UNKNOWN: 2, WARN: 3, FAIL: 4}
VERDICT = {PASS: "Healthy", WARN: "Needs attention", FAIL: "At risk"}

AREAS = [
    "Storage", "Memory", "CPU", "Updates", "Firewall", "Antivirus",
    "Encryption", "Time", "Remote access", "Accounts", "Services", "Report",
]

DEFAULTS = {
    "disk": {"warn_free_percent": 20, "fail_free_percent": 10,
             "warn_inodes_free_percent": 10, "fail_inodes_free_percent": 5},
    "memory": {"warn_available_percent": 15, "fail_available_percent": 5},
    "cpu": {"warn_load_per_core": 1.5, "fail_load_per_core": 3.0, "warn_percent": 90},
    "uptime": {"warn_days": 30},
    "updates": {"warn_days_since_install": 35, "fail_days_since_install": 60, "stale_lists_days": 7},
    "antivirus": {"warn_signature_days": 3, "fail_signature_days": 7},
    "accounts": {"warn_admins": 3},
    "report": {"stale_days": 7},
}


class ThresholdError(ValueError):
    pass


def load_thresholds(path: str | None = None) -> dict:
    values = copy.deepcopy(DEFAULTS)
    if path is None:
        return values
    with open(path, "rb") as fh:
        try:
            data = tomllib.load(fh)
        except tomllib.TOMLDecodeError as exc:
            raise ThresholdError(f"{path}: {exc}") from None
    for section, settings in data.items():
        if section not in values or not isinstance(settings, dict):
            raise ThresholdError(f"{path}: unknown section [{section}]")
        for key, value in settings.items():
            if key not in values[section]:
                known = ", ".join(sorted(values[section]))
                raise ThresholdError(f"{path}: unknown setting {section}.{key} (known: {known})")
            if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
                raise ThresholdError(f"{path}: {section}.{key} must be a positive number")
            values[section][key] = value
    return values


@dataclass
class Result:
    id: str
    area: str
    title: str
    status: str
    detail: str
    fix: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


# --- helpers ----------------------------------------------------------------

def gb(n: int | None) -> str:
    if n is None:
        return "?"
    if n < 1024**3:
        return f"{n / 1024**2:.0f} MB"
    value = n / 1024**3
    if value >= 100:
        return f"{value:.0f} GB"
    return f"{value:.1f} GB"


def pct(part: float, whole: float) -> float:
    return 100.0 * part / whole if whole else 0.0


def plural(n: int, word: str, many: str | None = None) -> str:
    return f"{n} {word if n == 1 else (many or word + 's')}"


def _windows(facts: dict) -> bool:
    return facts["host"].get("platform") == "windows"


def _unknown(facts: dict, rid: str, area: str, title: str, what: str) -> Result:
    detail = f"Couldn't read {what}."
    fix = ""
    if facts["host"].get("is_admin") is False:
        fix = ("Run endpoint-health from an administrator PowerShell to include this check."
               if _windows(facts) else "Run endpoint-health with sudo to include this check.")
    return Result(rid, area, title, UNKNOWN, detail, fix)


# --- checks -----------------------------------------------------------------

def check_disks(facts, th):
    disks = facts.get("disks")
    if disks is None:
        yield _unknown(facts, "STG-01", "Storage", "Free disk space", "the list of disks")
        return
    t = th["disk"]
    for d in disks:
        if not d.get("total"):
            continue  # an empty card reader or DVD drive isn't a full disk
        free_pct = pct(d["free"], d["total"])
        title = f"Free space on {d['mount']}"
        detail = f"{gb(d['free'])} free of {gb(d['total'])} ({free_pct:.0f}%)."
        if free_pct < t["fail_free_percent"]:
            status = FAIL
        elif free_pct < t["warn_free_percent"]:
            status = WARN
        else:
            status = PASS
        fix = ""
        if status != PASS:
            fix = ("Empty the Recycle Bin, run Disk Cleanup (cleanmgr) including system files, and move large "
                   "user files to the file server or OneDrive." if _windows(facts) else
                   "Find what's large with 'sudo du -xh --max-depth=2 " + d["mount"] + " | sort -h | tail', "
                   "then clear old logs ('sudo journalctl --vacuum-size=200M') and caches ('sudo apt clean').")
        yield Result("STG-01", "Storage", title, status, detail, fix)

        if d.get("inodes_total"):
            free = pct(d["inodes_free"], d["inodes_total"])
            if free < t["warn_inodes_free_percent"]:
                yield Result(
                    "STG-02", "Storage", f"Free file slots (inodes) on {d['mount']}",
                    FAIL if free < t["fail_inodes_free_percent"] else WARN,
                    f"Only {free:.0f}% of inodes are free. When they run out, no new file can be created "
                    "even if there's space left.",
                    "Look for folders with huge numbers of small files (mail queues, session or cache "
                    "directories) with 'sudo du --inodes -x " + d["mount"] + " | sort -n | tail'.",
                )


def check_memory(facts, th):
    mem = facts["memory"]
    if not mem.get("total") or mem.get("available") is None:
        yield _unknown(facts, "MEM-01", "Memory", "Available memory", "memory usage")
        return
    free = pct(mem["available"], mem["total"])
    t = th["memory"]
    status = FAIL if free < t["fail_available_percent"] else WARN if free < t["warn_available_percent"] else PASS
    detail = f"{gb(mem['available'])} of {gb(mem['total'])} available ({free:.0f}%)."
    fix = ""
    if status != PASS:
        fix = ("Check Task Manager's Processes tab sorted by memory. If it's always this full, "
               "the machine needs more RAM." if _windows(facts) else
               "See what's using it with 'ps aux --sort=-rss | head'. If it's always this full, add RAM or swap.")
    yield Result("MEM-01", "Memory", "Available memory", status, detail, fix)


def check_cpu(facts, th):
    cpu, t = facts["cpu"], th["cpu"]
    if cpu.get("load") and cpu.get("count"):
        per_core = cpu["load"][2] / cpu["count"]
        status = FAIL if per_core > t["fail_load_per_core"] else WARN if per_core > t["warn_load_per_core"] else PASS
        detail = (f"15-minute load average is {cpu['load'][2]:.2f} on {plural(cpu['count'], 'CPU core')} "
                  f"({per_core:.2f} per core).")
        fix = "" if status == PASS else "Find the busy processes with 'top' or 'ps aux --sort=-%cpu | head'."
        yield Result("CPU-01", "CPU", "Processor load", status, detail, fix)
    elif cpu.get("load_percent") is not None:
        load = cpu["load_percent"]
        status = WARN if load > t["warn_percent"] else PASS
        detail = f"The processor was {load:.0f}% busy when the check ran."
        fix = "" if status == PASS else "Open Task Manager and sort by CPU to see what's using it."
        yield Result("CPU-01", "CPU", "Processor load", status, detail, fix)
    else:
        yield _unknown(facts, "CPU-01", "CPU", "Processor load", "the processor load")


def check_uptime(facts, th):
    seconds = facts.get("uptime_seconds")
    if seconds is None:
        return
    days = seconds / 86400
    limit = th["uptime"]["warn_days"]
    if days > limit:
        yield Result(
            "UPT-01", "Updates", "Time since last restart", WARN,
            f"Running for {days:.0f} days without a restart. Many updates only take effect after one.",
            "Schedule a restart outside working hours.",
        )
    else:
        yield Result("UPT-01", "Updates", "Time since last restart", PASS, f"Restarted {days:.0f} days ago.")


def check_updates(facts, th, now):
    up, t = facts["updates"], th["updates"]
    if _windows(facts):
        installed = parse_iso(up.get("last_installed"))
        if installed is None:
            yield _unknown(facts, "UPD-01", "Updates", "Windows updates", "the date of the last installed update")
        else:
            age = (now - installed).days
            status = FAIL if age > t["fail_days_since_install"] else WARN if age > t["warn_days_since_install"] else PASS
            detail = f"The last update was installed {plural(age, 'day')} ago ({installed:%d %b %Y})."
            fix = ("" if status == PASS else
                   "Open Settings > Windows Update and install everything offered, then restart. "
                   "If updates keep failing, run the Windows Update troubleshooter.")
            yield Result("UPD-01", "Updates", "Windows updates", status, detail, fix)
    elif up.get("manager") in ("apt", "dnf"):
        tool = up["manager"]
        if up.get("pending") is None:
            yield _unknown(facts, "UPD-01", "Updates", "Pending updates", f"pending updates from {tool}")
        else:
            pending, security = up["pending"], up.get("security") or 0
            stale = up.get("lists_age_days")
            stale_note = ""
            if stale is not None and stale > t["stale_lists_days"]:
                stale_note = (f" The package lists were last refreshed {stale:.0f} days ago, "
                              "so there may be more.")
            upgrade = "sudo apt update && sudo apt upgrade" if tool == "apt" else "sudo dnf upgrade"
            if security:
                yield Result("UPD-01", "Updates", "Pending updates", FAIL,
                             f"{plural(security, 'security update')} waiting, {pending} in total." + stale_note,
                             f"Install them with '{upgrade}'.")
            elif pending:
                yield Result("UPD-01", "Updates", "Pending updates", WARN,
                             f"{plural(pending, 'update')} waiting, none of them security fixes." + stale_note,
                             f"Install them with '{upgrade}'.")
            elif stale_note:
                yield Result("UPD-01", "Updates", "Pending updates", WARN,
                             "No updates found." + stale_note, f"Refresh and install with '{upgrade}'.")
            else:
                yield Result("UPD-01", "Updates", "Pending updates", PASS, "Everything is up to date.")
    else:
        yield Result("UPD-01", "Updates", "Pending updates", INFO,
                     "No supported package manager (apt or dnf) was found, so updates weren't checked.")

    if up.get("reboot_required"):
        yield Result("UPD-02", "Updates", "Restart needed", WARN,
                     "Updates have been installed but need a restart to take effect.",
                     "Restart the machine outside working hours.")

    if up.get("automatic") is False:
        fix = ("Remove the 'NoAutoUpdate' group policy and set the Windows Update service back to Manual."
               if _windows(facts) else
               "sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades"
               if up.get("manager") == "apt" else
               "sudo dnf install dnf-automatic && sudo systemctl enable --now dnf-automatic-install.timer")
        yield Result("UPD-03", "Updates", "Automatic updates", WARN,
                     "Automatic updates are turned off, so fixes depend on someone remembering to install them.",
                     fix)
    elif up.get("automatic") is True:
        yield Result("UPD-03", "Updates", "Automatic updates", PASS, "Updates install automatically.")


def check_firewall(facts, th):
    fw = facts["firewall"]
    if fw.get("enabled") is None:
        r = _unknown(facts, "FW-01", "Firewall", "Firewall", "the firewall state")
        if fw.get("detail"):
            r.detail = fw["detail"][0].upper() + fw["detail"][1:] + "."
        yield r
    elif fw["enabled"]:
        yield Result("FW-01", "Firewall", "Firewall", PASS, fw["detail"][0].upper() + fw["detail"][1:] + ".")
    else:
        fix = ("Turn it back on with 'Set-NetFirewallProfile -All -Enabled True' in an administrator PowerShell."
               if _windows(facts) else
               "Allow what the machine needs, then turn it on: 'sudo ufw allow OpenSSH && sudo ufw enable'.")
        yield Result("FW-01", "Firewall", "Firewall", FAIL,
                     fw["detail"][0].upper() + fw["detail"][1:] + ". Every listening service is exposed to the network.",
                     fix)


def check_antivirus(facts, th):
    av = facts["antivirus"]
    if not av.get("applicable"):
        return
    products = av.get("products")
    if products is None:
        yield _unknown(facts, "AV-01", "Antivirus", "Antivirus", "the antivirus status")
        return
    active = [p for p in products if p.get("enabled") and p.get("realtime")]
    if not active:
        names = ", ".join(p["name"] for p in products) or "none found"
        yield Result("AV-01", "Antivirus", "Antivirus", FAIL,
                     f"No antivirus has real-time protection on (installed: {names}).",
                     "Turn on real-time protection in Windows Security > Virus & threat protection, "
                     "or check why your antivirus product is disabled.")
        return
    t = th["antivirus"]
    worst = None
    for p in active:
        age = p.get("signature_age_days")
        if age is not None and age > t["warn_signature_days"]:
            status = FAIL if age > t["fail_signature_days"] else WARN
            problem = (status, f"{p['name']} definitions are {plural(int(age), 'day')} old.")
        elif p.get("out_of_date"):
            problem = (WARN, f"{p['name']} reports its definitions are out of date.")
        else:
            continue
        if worst is None or RANK[problem[0]] > RANK[worst[0]]:
            worst = problem
    if worst:
        yield Result("AV-01", "Antivirus", "Antivirus definitions", worst[0], worst[1],
                     "Run 'Update-MpSignature' in an administrator PowerShell, or update from Windows Security. "
                     "If it keeps falling behind, check the machine can reach Windows Update.")
    else:
        yield Result("AV-01", "Antivirus", "Antivirus", PASS,
                     ", ".join(p["name"] for p in active) + " is on with current definitions.")


def check_encryption(facts, th):
    enc = facts["encryption"]
    if enc.get("system_encrypted") is None:
        yield _unknown(facts, "ENC-01", "Encryption", "Disk encryption", "whether the system disk is encrypted")
    elif enc["system_encrypted"]:
        yield Result("ENC-01", "Encryption", "Disk encryption", PASS, enc["detail"] + ".")
    else:
        fix = ("Turn on BitLocker (manage-bde -on C: or Control Panel > BitLocker) and keep the recovery key "
               "somewhere other than the laptop." if _windows(facts) else
               "Encryption has to be chosen when Linux is installed. For a laptop, plan a reinstall with "
               "LUKS; for a server in a locked room this may be acceptable.")
        yield Result("ENC-01", "Encryption", "Disk encryption", WARN,
                     enc["detail"][0].upper() + enc["detail"][1:] + ". Anyone who takes the disk can read it.", fix)


def check_time(facts, th):
    ts = facts["time_sync"]
    if ts.get("synchronized") is None:
        return
    if ts["synchronized"]:
        yield Result("TIM-01", "Time", "Clock synchronisation", PASS, ts["detail"][0].upper() + ts["detail"][1:] + ".")
    else:
        fix = ("Run 'w32tm /resync' as administrator; on a domain the clock should follow the domain controller."
               if _windows(facts) else "Turn on NTP with 'sudo timedatectl set-ntp true'.")
        yield Result("TIM-01", "Time", "Clock synchronisation", WARN,
                     "The clock isn't synchronised. Wrong time breaks logins (Kerberos, TOTP), certificates "
                     "and log timelines.", fix)


def check_remote_access(facts, th):
    ra = facts["remote_access"]
    if ra.get("ssh_installed"):
        root = ra.get("ssh_root_login")
        if root == "yes":
            yield Result("SSH-01", "Remote access", "SSH root login", FAIL,
                         "PermitRootLogin is yes, so root can log in over SSH directly.",
                         "Set 'PermitRootLogin no' in /etc/ssh/sshd_config and run 'sudo systemctl reload ssh'.")
        elif root is not None:
            words = {"no": "root can't log in over SSH.",
                     "prohibit-password": "root can only log in over SSH with a key.",
                     "without-password": "root can only log in over SSH with a key.",
                     "forced-commands-only": "root can only run fixed commands over SSH."}
            yield Result("SSH-01", "Remote access", "SSH root login", PASS, words.get(root, f"PermitRootLogin is {root}."))
        if ra.get("ssh_password_auth"):
            yield Result("SSH-02", "Remote access", "SSH password logins", WARN,
                         "SSH accepts passwords, so anyone can try to guess them.",
                         "Give each admin an SSH key, then set 'PasswordAuthentication no' and "
                         "'KbdInteractiveAuthentication no' and reload sshd.")
        elif ra.get("ssh_password_auth") is False:
            yield Result("SSH-02", "Remote access", "SSH password logins", PASS, "SSH only accepts keys.")

    if ra.get("rdp_enabled"):
        if ra.get("rdp_nla") is False:
            yield Result("RDP-01", "Remote access", "Remote Desktop", FAIL,
                         "Remote Desktop is on without Network Level Authentication, so anyone can reach the "
                         "login screen and its bugs.",
                         "Turn on 'Allow connections only from computers running Remote Desktop with Network "
                         "Level Authentication' in System Properties > Remote.")
        else:
            yield Result("RDP-01", "Remote access", "Remote Desktop", INFO,
                         "Remote Desktop is on, with Network Level Authentication.",
                         "Make sure port 3389 isn't forwarded from the internet; use a VPN instead.")
    elif ra.get("rdp_enabled") is False:
        yield Result("RDP-01", "Remote access", "Remote Desktop", PASS, "Remote Desktop is off.")

    if ra.get("smb1_enabled"):
        yield Result("SMB-01", "Remote access", "SMB version 1", FAIL,
                     "The SMBv1 file-sharing protocol is on. WannaCry and NotPetya spread through it.",
                     "Run 'Set-SmbServerConfiguration -EnableSMB1Protocol $false' as administrator.")
    elif ra.get("smb1_enabled") is False:
        yield Result("SMB-01", "Remote access", "SMB version 1", PASS, "SMBv1 is off.")


def check_accounts(facts, th):
    acc = facts["accounts"]
    if acc.get("extra_uid0"):
        yield Result("ACC-01", "Accounts", "Hidden root accounts", FAIL,
                     "These accounts have user ID 0, which makes them root: " + ", ".join(acc["extra_uid0"]) + ".",
                     "Unless you created them on purpose, treat this as a compromise: lock them "
                     "('sudo usermod -L NAME') and investigate.")
    if acc.get("guest_enabled"):
        yield Result("ACC-02", "Accounts", "Guest account", FAIL,
                     "The built-in Guest account is enabled, so anyone can log in without a password.",
                     "Run 'Disable-LocalUser -SID (Get-LocalUser | ? SID -like \"*-501\").SID' as administrator.")
    admins = acc.get("admins")
    if admins is None:
        yield _unknown(facts, "ACC-03", "Accounts", "Administrators", "the list of administrators")
    else:
        limit = th["accounts"]["warn_admins"]
        names = ", ".join(admins) or "none"
        if len(admins) > limit:
            yield Result("ACC-03", "Accounts", "Administrators", WARN,
                         f"{len(admins)} accounts have administrator rights: {names}.",
                         "Check each one still needs it. Day-to-day work should use a standard account.")
        else:
            yield Result("ACC-03", "Accounts", "Administrators", PASS, f"Administrators: {names}.")


def check_services(facts, th):
    failed = facts["services"].get("failed")
    if failed is None:
        return
    if failed:
        yield Result("SVC-01", "Services", "Failed services", WARN,
                     f"{plural(len(failed), 'service')} failed: " + ", ".join(failed) + ".",
                     "See why with 'systemctl status NAME' and 'journalctl -u NAME -b'.")
    else:
        yield Result("SVC-01", "Services", "Failed services", PASS, "No services have failed.")


def check_report_age(facts, th, now):
    collected = parse_iso(facts["host"].get("collected_at"))
    if collected is None:
        return
    days = (now - collected).total_seconds() / 86400
    if days > th["report"]["stale_days"]:
        yield Result("RPT-01", "Report", "Report age", WARN,
                     f"This report is {days:.0f} days old, so the machine may have changed since.",
                     "Check that the scheduled check still runs on this machine.")


def evaluate(facts: dict, thresholds: dict | None = None, now: datetime | None = None) -> list[Result]:
    th = thresholds or load_thresholds()
    now = now or utc_now()
    results: list[Result] = []
    for check in (check_disks, check_memory, check_cpu, check_uptime):
        results.extend(check(facts, th))
    results.extend(check_updates(facts, th, now))
    for check in (check_firewall, check_antivirus, check_encryption, check_time,
                  check_remote_access, check_accounts, check_services):
        results.extend(check(facts, th))
    results.extend(check_report_age(facts, th, now))
    return results


def overall(results: list[Result]) -> str:
    worst = max((RANK[r.status] for r in results), default=0)
    if worst >= RANK[FAIL]:
        return FAIL
    if worst >= RANK[WARN]:
        return WARN
    return PASS


def changes(before: list[Result], after: list[Result]) -> dict:
    """What got worse, what got better, and what's still wrong, between two checks of one machine."""
    old = {(r.id, r.title): r for r in before}
    new = {(r.id, r.title): r for r in after}
    bad = (WARN, FAIL)
    worse = [r for k, r in new.items() if r.status in bad and (k not in old or RANK[r.status] > RANK[old[k].status])]
    better = [r for k, r in old.items() if r.status in bad and (k not in new or RANK[new[k].status] < RANK[r.status])
              and not (k in new and new[k].status == UNKNOWN)]
    moved = {(r.id, r.title) for r in worse + better}
    still = [r for k, r in new.items() if r.status in bad and k not in moved]
    return {"worse": worse, "better": better, "still": still}


def counts(results: list[Result]) -> dict:
    out = {s: 0 for s in (FAIL, WARN, UNKNOWN, INFO, PASS)}
    for r in results:
        out[r.status] += 1
    return out

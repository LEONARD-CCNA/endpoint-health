"""Collects facts on Linux.

Everything here works as a normal user. A few facts (the nftables
ruleset, for example) need root; without it they stay None and the
report says which check to rerun with sudo.
"""

from __future__ import annotations

import fnmatch
import json
import re
import time

from .facts import new_facts
from .system import System

# Filesystems that hold real data. Pseudo filesystems (proc, tmpfs,
# squashfs for snaps, ...) are skipped.
REAL_FS = {
    "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "reiserfs",
    "vfat", "exfat", "ntfs", "ntfs3", "fuseblk", "bcachefs",
}

APT_LISTS_STAMP = "/var/lib/apt/periodic/update-success-stamp"
APT_LISTS_DIR = "/var/lib/apt/lists"


def collect(system: System | None = None) -> dict:
    system = system or System()
    facts = new_facts("linux")
    steps = [
        ("host", _host),
        ("uptime", _uptime),
        ("cpu", _cpu),
        ("memory", _memory),
        ("disks", _disks),
        ("updates", _updates),
        ("firewall", _firewall),
        ("time_sync", _time_sync),
        ("encryption", _encryption),
        ("ssh", _ssh),
        ("accounts", _accounts),
        ("services", _services),
    ]
    facts["antivirus"] = {"applicable": False, "products": None}
    for name, step in steps:
        try:
            step(system, facts)
        except PermissionError as exc:
            facts["errors"].append({"collector": name, "message": f"permission denied: {exc.filename or exc}"})
        except Exception as exc:  # one broken collector must not stop the rest
            facts["errors"].append({"collector": name, "message": f"{type(exc).__name__}: {exc}"})
    return facts


# --- host -----------------------------------------------------------------

def parse_os_release(text: str) -> dict:
    values = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key.strip()] = value
    return values


def _host(system: System, facts: dict) -> None:
    host = facts["host"]
    host["hostname"] = system.hostname()
    host["kernel"] = system.kernel()
    host["is_admin"] = system.is_admin()
    text = system.read_text("/etc/os-release") or system.read_text("/usr/lib/os-release")
    if text:
        info = parse_os_release(text)
        host["os"] = info.get("PRETTY_NAME") or info.get("NAME")
        host["os_version"] = info.get("VERSION_ID")


def _uptime(system: System, facts: dict) -> None:
    text = system.read_text("/proc/uptime")
    if text:
        facts["uptime_seconds"] = int(float(text.split()[0]))


def _cpu(system: System, facts: dict) -> None:
    facts["cpu"]["count"] = system.cpu_count()
    load = system.getloadavg()
    if load is not None:
        facts["cpu"]["load"] = [round(x, 2) for x in load]


# --- memory ---------------------------------------------------------------

def parse_meminfo(text: str) -> dict:
    values = {}
    for line in text.splitlines():
        match = re.match(r"(\w+):\s+(\d+)(?:\s+kB)?", line)
        if match:
            values[match.group(1)] = int(match.group(2)) * 1024
    return values


def _memory(system: System, facts: dict) -> None:
    text = system.read_text("/proc/meminfo")
    if not text:
        return
    info = parse_meminfo(text)
    mem = facts["memory"]
    mem["total"] = info.get("MemTotal")
    available = info.get("MemAvailable")
    if available is None and "MemFree" in info:  # kernels older than 3.14
        available = info["MemFree"] + info.get("Buffers", 0) + info.get("Cached", 0)
    mem["available"] = available
    mem["swap_total"] = info.get("SwapTotal")
    mem["swap_free"] = info.get("SwapFree")


# --- disks ----------------------------------------------------------------

def _unescape_mount(field: str) -> str:
    # /proc/mounts writes spaces and tabs in paths as octal escapes.
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), field)


def parse_mounts(text: str) -> list[dict]:
    """Real filesystems from /proc/mounts, one entry per device."""
    seen: dict[str, dict] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        device, mount, fstype = _unescape_mount(parts[0]), _unescape_mount(parts[1]), parts[2]
        options = parts[3].split(",") if len(parts) > 3 else []
        real = fstype in REAL_FS or (fstype == "overlay" and mount == "/")
        if not real or "ro" in options:
            continue  # a read-only filesystem can't fill up
        # btrfs subvolumes and bind mounts show the same device many times;
        # keep the shortest mount point, which is the one people recognise.
        key = device if device.startswith("/dev/") else f"{device}:{mount}"
        current = seen.get(key)
        if current is None or len(mount) < len(current["mount"]):
            seen[key] = {"device": device, "mount": mount, "fstype": fstype}
    return sorted(seen.values(), key=lambda d: d["mount"])


def _disks(system: System, facts: dict) -> None:
    text = system.read_text("/proc/mounts")
    if text is None:
        return
    disks = []
    for entry in parse_mounts(text):
        try:
            st = system.statvfs(entry["mount"])
        except OSError:
            continue
        total = st.f_blocks * st.f_frsize
        if total == 0:
            continue
        disks.append({
            "mount": entry["mount"],
            "fstype": entry["fstype"],
            "total": total,
            "free": st.f_bavail * st.f_frsize,
            "inodes_total": st.f_files or None,
            "inodes_free": st.f_favail if st.f_files else None,
        })
    facts["disks"] = disks


# --- updates --------------------------------------------------------------

def parse_apt_simulation(text: str) -> tuple[int, int]:
    """Count upgrades in `apt-get -s upgrade` output: (all, security)."""
    pending = security = 0
    for line in text.splitlines():
        if line.startswith("Inst "):
            pending += 1
            if "-security" in line or "Debian-Security" in line:
                security += 1
    return pending, security


def apt_automatic(system: System) -> bool | None:
    files = system.glob("/etc/apt/apt.conf.d", "*")
    if not files:
        return None
    value = None
    for path in files:  # later files override earlier ones, as in apt
        text = system.read_text(path) or ""
        for match in re.finditer(r'APT::Periodic::Unattended-Upgrade\s+"(\d+)"', text):
            value = match.group(1) != "0"
    if value is None:
        return False
    return value and system.exists("/usr/bin/unattended-upgrade")


def _updates(system: System, facts: dict) -> None:
    updates = facts["updates"]
    if system.exists("/usr/bin/apt-get"):
        updates["manager"] = "apt"
        done = system.run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"], timeout=120)
        if done is not None and done.returncode == 0:
            updates["pending"], updates["security"] = parse_apt_simulation(done.stdout)
        stamp = system.mtime(APT_LISTS_STAMP) or system.mtime(APT_LISTS_DIR)
        if stamp:
            updates["lists_age_days"] = round((time.time() - stamp) / 86400, 1)
        updates["reboot_required"] = system.exists("/var/run/reboot-required") or system.exists("/run/reboot-required")
        updates["automatic"] = apt_automatic(system)
    elif system.exists("/usr/bin/dnf"):
        updates["manager"] = "dnf"
        done = system.run(["dnf", "-q", "--cacheonly", "check-update"], timeout=120)
        if done is not None and done.returncode in (0, 100):
            updates["pending"] = _count_dnf_packages(done.stdout)
        done = system.run(["dnf", "-q", "--cacheonly", "updateinfo", "list", "--security"], timeout=120)
        if done is not None and done.returncode == 0:
            updates["security"] = _count_dnf_packages(done.stdout, advisory=True)
        done = system.run(["needs-restarting", "-r"])
        if done is not None and done.returncode in (0, 1):
            updates["reboot_required"] = done.returncode == 1
        updates["automatic"] = any(
            _is_enabled(system, unit) for unit in ("dnf-automatic.timer", "dnf-automatic-install.timer")
        )


def _count_dnf_packages(text: str, advisory: bool = False) -> int:
    count = 0
    for line in text.splitlines():
        parts = line.split()
        if not parts or line.startswith(("Last metadata", "Obsoleting", " ")):
            continue
        if advisory and len(parts) >= 3:
            count += 1
        elif not advisory and len(parts) == 3 and "." in parts[0]:
            count += 1
    return count


# --- firewall -------------------------------------------------------------

def _is_active(system: System, unit: str) -> bool:
    done = system.run(["systemctl", "is-active", unit])
    return done is not None and done.stdout.strip() == "active"


def _is_enabled(system: System, unit: str) -> bool:
    done = system.run(["systemctl", "is-enabled", unit])
    return done is not None and done.stdout.strip() == "enabled"


def _firewall(system: System, facts: dict) -> None:
    fw = facts["firewall"]
    if system.exists("/etc/ufw/ufw.conf"):
        text = system.read_text("/etc/ufw/ufw.conf") or ""
        enabled = re.search(r"^\s*ENABLED\s*=\s*yes\b", text, re.M | re.I) is not None
        if enabled:
            fw["enabled"], fw["detail"] = True, "ufw is enabled"
            return
        fw["enabled"], fw["detail"] = False, "ufw is installed but disabled"
    if _is_active(system, "firewalld"):
        fw["enabled"], fw["detail"] = True, "firewalld is running"
        return
    if _is_active(system, "nftables"):
        fw["enabled"], fw["detail"] = True, "the nftables service is running"
        return
    if system.is_admin():
        done = system.run(["nft", "list", "ruleset"])
        if done is not None and done.returncode == 0:
            if "hook input" in done.stdout:
                fw["enabled"], fw["detail"] = True, "nftables rules filter incoming traffic"
            elif fw["enabled"] is None:
                fw["enabled"], fw["detail"] = False, "no nftables rules filter incoming traffic"
            return
    if fw["enabled"] is None:
        fw["detail"] = "no ufw, firewalld or nftables service found; raw iptables rules can only be read as root"


# --- time -----------------------------------------------------------------

def _time_sync(system: System, facts: dict) -> None:
    ts = facts["time_sync"]
    done = system.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"])
    if done is not None and done.returncode == 0 and done.stdout.strip() in ("yes", "no"):
        ts["synchronized"] = done.stdout.strip() == "yes"
        ts["detail"] = "timedatectl reports NTPSynchronized=" + done.stdout.strip()
        return
    done = system.run(["chronyc", "tracking"])
    if done is not None and done.returncode == 0:
        match = re.search(r"Leap status\s*:\s*(.+)", done.stdout)
        if match:
            ts["synchronized"] = match.group(1).strip() == "Normal"
            ts["detail"] = "chrony leap status: " + match.group(1).strip()


# --- encryption -----------------------------------------------------------

def root_is_encrypted(lsblk_json: str) -> bool | None:
    """True if the block device holding / sits on a LUKS (crypt) layer."""
    data = json.loads(lsblk_json)

    def walk(node, chain):
        chain = chain + [node.get("type")]
        mounts = node.get("mountpoints") or [node.get("mountpoint")]
        if "/" in mounts:
            return "crypt" in chain
        for child in node.get("children") or []:
            found = walk(child, chain)
            if found is not None:
                return found
        return None

    for device in data.get("blockdevices", []):
        found = walk(device, [])
        if found is not None:
            return found
    return None


def _encryption(system: System, facts: dict) -> None:
    done = system.run(["lsblk", "-J", "-o", "NAME,TYPE,MOUNTPOINT"])
    if done is None or done.returncode != 0:
        return
    encrypted = root_is_encrypted(done.stdout)
    enc = facts["encryption"]
    enc["system_encrypted"] = encrypted
    if encrypted is None:
        enc["detail"] = "couldn't find the device mounted at /"
    else:
        enc["detail"] = "/ is on a LUKS volume" if encrypted else "/ is not on an encrypted volume"


# --- ssh ------------------------------------------------------------------

def sshd_options(system: System, path: str = "/etc/ssh/sshd_config", _depth: int = 0) -> dict:
    """Effective global sshd options. As in sshd, the first value wins."""
    options: dict[str, str] = {}
    text = system.read_text(path)
    if text is None or _depth > 4:
        return options
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.replace("=", " ", 1).split(None, 1)
        key = parts[0].lower()
        value = parts[1].strip() if len(parts) > 1 else ""
        if key == "match":
            break  # everything after a Match line applies only to some connections
        if key == "include":
            for pattern in value.split():
                if not pattern.startswith("/"):
                    pattern = "/etc/ssh/" + pattern
                directory, _, name = pattern.rpartition("/")
                for included in system.glob(directory, "*"):
                    if fnmatch.fnmatch(included.rpartition("/")[2], name):
                        for k, v in sshd_options(system, included, _depth + 1).items():
                            options.setdefault(k, v)
            continue
        options.setdefault(key, value)
    return options


def _ssh(system: System, facts: dict) -> None:
    ra = facts["remote_access"]
    installed = system.exists("/usr/sbin/sshd") and system.exists("/etc/ssh/sshd_config")
    ra["ssh_installed"] = installed
    if not installed:
        return
    options = sshd_options(system)
    # OpenSSH defaults since 7.0
    ra["ssh_root_login"] = options.get("permitrootlogin", "prohibit-password").lower()
    ra["ssh_password_auth"] = accepts_passwords(options)


def accepts_passwords(options: dict) -> bool:
    """Whether someone can log in to sshd by typing a password.

    PasswordAuthentication isn't the whole story: with UsePAM on, keyboard-interactive logins ask PAM for the same
    password, and that is on unless KbdInteractiveAuthentication (ChallengeResponseAuthentication before
    OpenSSH 8.7) turns it off. If AuthenticationMethods makes every login use a key as well, a password alone
    isn't enough.
    """
    methods = options.get("authenticationmethods", "any").lower().split()
    if methods and methods != ["any"] and all("publickey" in m.split(",") for m in methods):
        return False
    if options.get("passwordauthentication", "yes").lower() == "yes":
        return True
    keyboard = options.get("kbdinteractiveauthentication", options.get("challengeresponseauthentication", "yes"))
    return keyboard.lower() == "yes" and options.get("usepam", "no").lower() == "yes"


# --- accounts -------------------------------------------------------------

def _accounts(system: System, facts: dict) -> None:
    acc = facts["accounts"]
    passwd = system.read_text("/etc/passwd") or ""
    uid0 = []
    for line in passwd.splitlines():
        parts = line.split(":")
        if len(parts) >= 3 and parts[2] == "0":
            uid0.append(parts[0])
    acc["extra_uid0"] = [name for name in uid0 if name != "root"]
    group = system.read_text("/etc/group") or ""
    admins = set(uid0)
    for line in group.splitlines():
        parts = line.split(":")
        if len(parts) >= 4 and parts[0] in ("sudo", "wheel", "admin"):
            admins.update(name for name in parts[3].split(",") if name)
    acc["admins"] = sorted(admins)


# --- services -------------------------------------------------------------

def _services(system: System, facts: dict) -> None:
    done = system.run(["systemctl", "--failed", "--no-legend", "--plain", "--no-pager"])
    if done is None or done.returncode != 0:
        return
    failed = []
    for line in done.stdout.splitlines():
        parts = line.lstrip("●* ").split()
        if parts:
            failed.append(parts[0])
    facts["services"]["failed"] = failed

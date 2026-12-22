import json

from endpointhealth import linux
from tests.conftest import FakeSystem

UBUNTU_OS_RELEASE = '''PRETTY_NAME="Ubuntu 24.04.1 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
ID=ubuntu
'''

MEMINFO = """MemTotal:       16303424 kB
MemFree:         1203424 kB
MemAvailable:    8151712 kB
Buffers:          304000 kB
Cached:          6000000 kB
SwapTotal:       2097148 kB
SwapFree:        2097148 kB
"""

MOUNTS = r"""/dev/nvme0n1p2 / ext4 rw,relatime 0 0
proc /proc proc rw 0 0
tmpfs /run tmpfs rw 0 0
/dev/loop3 /snap/core22/1380 squashfs ro 0 0
/dev/nvme0n1p1 /boot/efi vfat rw 0 0
/dev/sda1 /mnt/Shared\040Drive ext4 rw 0 0
/dev/sdb1 /home btrfs rw,subvol=/@home 0 0
/dev/sdb1 /home/user/.snapshots btrfs rw 0 0
/dev/sr0 /media/cdrom ext4 ro 0 0
"""

APT_SIM = """NOTE: This is only a simulation!
Reading package lists...
Inst libssl3 [3.0.13-0ubuntu3.1] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst openssl [3.0.13-0ubuntu3.1] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst snapd [2.63] (2.66 Ubuntu:24.04/noble-updates [amd64])
Conf libssl3 (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
"""

LSBLK_LUKS = {
    "blockdevices": [{
        "name": "nvme0n1", "type": "disk", "mountpoint": None,
        "children": [
            {"name": "nvme0n1p1", "type": "part", "mountpoint": "/boot/efi"},
            {"name": "nvme0n1p3", "type": "part", "mountpoint": None, "children": [
                {"name": "dm_crypt-0", "type": "crypt", "mountpoint": None, "children": [
                    {"name": "ubuntu--vg-ubuntu--lv", "type": "lvm", "mountpoint": "/"},
                ]},
            ]},
        ],
    }]
}

LSBLK_PLAIN = {
    "blockdevices": [{
        "name": "sda", "type": "disk", "mountpoints": [None],
        "children": [{"name": "sda1", "type": "part", "mountpoints": ["/", "/var/snap/x"]}],
    }]
}


def ubuntu(**extra_files):
    files = {
        "/etc/os-release": UBUNTU_OS_RELEASE,
        "/proc/uptime": "864123.45 1600000.00\n",
        "/proc/meminfo": MEMINFO,
        "/proc/mounts": MOUNTS,
        "/usr/bin/apt-get": "",
        "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n",
        "/etc/group": "root:x:0:\nsudo:x:27:alice,bob\nadm:x:4:syslog,alice\n",
    }
    files.update(extra_files)
    return files


def make(files=None, commands=None, **kw):
    statvfs = {
        "/": (100, 30, 6_000_000, 5_000_000),
        "/boot/efi": (1, 0.9, 0, 0),
        "/mnt/Shared Drive": (500, 10, 1000, 900),
        "/home": (900, 400, 0, 0),
    }
    return FakeSystem(files=files or ubuntu(), commands=commands or {}, statvfs=statvfs, **kw)


def test_host_details():
    facts = linux.collect(make())
    host = facts["host"]
    assert host["os"] == "Ubuntu 24.04.1 LTS"
    assert host["os_version"] == "24.04"
    assert host["hostname"] == "testhost"
    assert host["is_admin"] is False
    assert facts["uptime_seconds"] == 864123


def test_os_release_quotes_and_comments():
    info = linux.parse_os_release("# comment\nNAME='Fedora Linux'\nVERSION_ID=40\n\nBROKEN\n")
    assert info == {"NAME": "Fedora Linux", "VERSION_ID": "40"}


def test_memory_uses_memavailable():
    facts = linux.collect(make())
    assert facts["memory"]["total"] == 16303424 * 1024
    assert facts["memory"]["available"] == 8151712 * 1024
    assert facts["memory"]["swap_free"] == 2097148 * 1024


def test_memory_falls_back_without_memavailable():
    text = "\n".join(line for line in MEMINFO.splitlines() if not line.startswith("MemAvailable"))
    info = make(files=ubuntu(**{"/proc/meminfo": text}))
    facts = linux.collect(info)
    assert facts["memory"]["available"] == (1203424 + 304000 + 6000000) * 1024


def test_mounts_keep_real_filesystems_only():
    mounts = linux.parse_mounts(MOUNTS)
    assert [m["mount"] for m in mounts] == ["/", "/boot/efi", "/home", "/mnt/Shared Drive"]


def test_disks_report_space_and_inodes():
    facts = linux.collect(make())
    by_mount = {d["mount"]: d for d in facts["disks"]}
    assert by_mount["/"]["free"] == 30 * 1024**3
    assert by_mount["/"]["inodes_free"] == 5_000_000
    assert by_mount["/home"]["inodes_total"] is None  # btrfs has no fixed inode count


def test_apt_simulation_counts_security_updates():
    assert linux.parse_apt_simulation(APT_SIM) == (3, 2)


def test_updates_from_apt(tmp_path):
    files = ubuntu(**{
        "/var/run/reboot-required": "*** System restart required ***\n",
        "/etc/apt/apt.conf.d/20auto-upgrades": 'APT::Periodic::Update-Package-Lists "1";\n'
                                               'APT::Periodic::Unattended-Upgrade "1";\n',
        "/usr/bin/unattended-upgrade": "",
    })
    system = make(files=files, commands={"apt-get -s -o Debug::NoLocking=1 upgrade": (0, APT_SIM)})
    facts = linux.collect(system)
    up = facts["updates"]
    assert (up["manager"], up["pending"], up["security"]) == ("apt", 3, 2)
    assert up["reboot_required"] is True
    assert up["automatic"] is True


def test_automatic_updates_switched_off_by_later_file():
    files = ubuntu(**{
        "/etc/apt/apt.conf.d/20auto-upgrades": 'APT::Periodic::Unattended-Upgrade "1";\n',
        "/etc/apt/apt.conf.d/99local": 'APT::Periodic::Unattended-Upgrade "0";\n',
        "/usr/bin/unattended-upgrade": "",
    })
    assert linux.apt_automatic(make(files=files)) is False


def test_ufw_read_from_config_without_root():
    files = ubuntu(**{"/etc/ufw/ufw.conf": "# comment\nENABLED=yes\nLOGLEVEL=low\n"})
    facts = linux.collect(make(files=files))
    assert facts["firewall"]["enabled"] is True
    assert facts["firewall"]["detail"] == "ufw is enabled"


def test_ufw_disabled_but_firewalld_running():
    files = ubuntu(**{"/etc/ufw/ufw.conf": "ENABLED=no\n"})
    system = make(files=files, commands={"systemctl is-active firewalld": (0, "active\n")})
    facts = linux.collect(system)
    assert facts["firewall"]["enabled"] is True
    assert "firewalld" in facts["firewall"]["detail"]


def test_ufw_disabled_and_nothing_else():
    files = ubuntu(**{"/etc/ufw/ufw.conf": "ENABLED=no\n"})
    system = make(files=files, commands={"systemctl is-active firewalld": (3, "inactive\n"),
                                         "systemctl is-active nftables": (3, "inactive\n")})
    assert linux.collect(system)["firewall"]["enabled"] is False


def test_firewall_unknown_without_root():
    facts = linux.collect(make())
    assert facts["firewall"]["enabled"] is None
    assert "root" in facts["firewall"]["detail"]


def test_firewall_from_nft_ruleset_as_root():
    ruleset = "table inet filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n }\n}\n"
    system = make(commands={"nft list ruleset": (0, ruleset)}, admin=True)
    assert linux.collect(system)["firewall"]["enabled"] is True


def test_time_sync_from_timedatectl():
    system = make(commands={"timedatectl show -p NTPSynchronized --value": (0, "no\n")})
    assert linux.collect(system)["time_sync"]["synchronized"] is False


def test_time_sync_from_chrony():
    system = make(commands={"chronyc tracking": (0, "Reference ID    : A9FEA97B\nLeap status     : Normal\n")})
    assert linux.collect(system)["time_sync"]["synchronized"] is True


def test_root_on_luks():
    assert linux.root_is_encrypted(json.dumps(LSBLK_LUKS)) is True


def test_root_not_encrypted_with_new_lsblk_format():
    assert linux.root_is_encrypted(json.dumps(LSBLK_PLAIN)) is False


def test_root_not_found():
    assert linux.root_is_encrypted('{"blockdevices": []}') is None


SSHD = """# Ubuntu default
Include /etc/ssh/sshd_config.d/*.conf
PermitRootLogin yes
PasswordAuthentication yes
Match User backup
    PasswordAuthentication no
"""


def test_sshd_include_wins_because_first_value_counts():
    files = ubuntu(**{
        "/usr/sbin/sshd": "",
        "/etc/ssh/sshd_config": SSHD,
        "/etc/ssh/sshd_config.d/50-cloud-init.conf": "PasswordAuthentication no\n",
        "/etc/ssh/sshd_config.d/notes.txt": "PermitRootLogin no\n",
    })
    facts = linux.collect(make(files=files))
    ra = facts["remote_access"]
    assert ra["ssh_installed"] is True
    assert ra["ssh_password_auth"] is False   # from the drop-in, read first
    assert ra["ssh_root_login"] == "yes"      # .txt doesn't match *.conf


def test_sshd_defaults_and_match_block_ignored():
    files = ubuntu(**{"/usr/sbin/sshd": "", "/etc/ssh/sshd_config": "Port 22\nMatch Address 10.0.0.0/8\n PermitRootLogin yes\n"})
    ra = linux.collect(make(files=files))["remote_access"]
    assert ra["ssh_root_login"] == "prohibit-password"
    assert ra["ssh_password_auth"] is True


def test_accounts():
    files = ubuntu(**{"/etc/passwd": "root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/root:/bin/sh\nbob:x:1001:1001::/home/bob:/bin/bash\n"})
    acc = linux.collect(make(files=files))["accounts"]
    assert acc["extra_uid0"] == ["toor"]
    assert acc["admins"] == ["alice", "bob", "root", "toor"]


def test_failed_services():
    out = "● backup-sync.service loaded failed failed Nightly sync\nsnapd.seeded.service loaded failed failed Wait\n"
    system = make(commands={"systemctl --failed --no-legend --plain --no-pager": (0, out)})
    assert linux.collect(system)["services"]["failed"] == ["backup-sync.service", "snapd.seeded.service"]


def test_no_systemd_leaves_services_unknown():
    system = make(commands={"systemctl --failed --no-legend --plain --no-pager": (1, "")})
    assert linux.collect(system)["services"]["failed"] is None


def test_permission_error_is_recorded_not_raised():
    files = ubuntu(**{"/etc/passwd": PermissionError(13, "Permission denied", "/etc/passwd")})
    facts = linux.collect(make(files=files))
    assert facts["accounts"]["admins"] is None
    assert facts["errors"] == [{"collector": "accounts", "message": "permission denied: /etc/passwd"}]
    assert facts["memory"]["total"]  # the rest still ran


def test_empty_machine_does_not_crash():
    facts = linux.collect(FakeSystem())
    assert facts["host"]["hostname"] == "testhost"
    assert facts["disks"] is None
    assert facts["antivirus"]["applicable"] is False


def test_keyboard_interactive_is_a_password_login_too():
    from endpointhealth.linux import accepts_passwords
    base = {"passwordauthentication": "no", "usepam": "yes"}
    assert accepts_passwords(base) is True
    assert accepts_passwords(base | {"kbdinteractiveauthentication": "no"}) is False
    assert accepts_passwords(base | {"challengeresponseauthentication": "no"}) is False
    assert accepts_passwords({"passwordauthentication": "no"}) is False  # UsePAM is off by default
    assert accepts_passwords({"authenticationmethods": "publickey,password"}) is False

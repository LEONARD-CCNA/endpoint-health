"""The facts a collector gathers about one machine.

Both collectors fill in the same structure, so the checks don't care
which operating system the facts came from. A value of None means the
fact couldn't be read (usually missing permissions); the checks report
that as "unknown" rather than guessing.
"""

from __future__ import annotations

from datetime import datetime, timezone

from . import __version__

SCHEMA = 1


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(text: str | None) -> datetime | None:
    if not text:
        return None
    text = text.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    # PowerShell's round-trip format has 7 fractional digits; Python takes 6.
    if "." in text:
        head, _, rest = text.partition(".")
        digits = ""
        while rest and rest[0].isdigit():
            digits, rest = digits + rest[0], rest[1:]
        text = f"{head}.{digits[:6]}{rest}" if digits else head + rest
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def new_facts(platform: str) -> dict:
    return {
        "schema": SCHEMA,
        "host": {
            "hostname": None,
            "platform": platform,
            "os": None,
            "os_version": None,
            "kernel": None,
            "collected_at": iso(utc_now()),
            "tool_version": __version__,
            "is_admin": None,
        },
        "uptime_seconds": None,
        "cpu": {"count": None, "load": None, "load_percent": None},
        "memory": {"total": None, "available": None, "swap_total": None, "swap_free": None},
        "disks": None,
        "updates": {
            "manager": None,
            "pending": None,
            "security": None,
            "lists_age_days": None,
            "last_installed": None,
            "reboot_required": None,
            "automatic": None,
        },
        "firewall": {"enabled": None, "detail": None, "profiles": None},
        "antivirus": {"applicable": True, "products": None},
        "encryption": {"system_encrypted": None, "detail": None},
        "time_sync": {"synchronized": None, "detail": None},
        "remote_access": {
            "ssh_installed": None,
            "ssh_root_login": None,
            "ssh_password_auth": None,
            "rdp_enabled": None,
            "rdp_nla": None,
            "smb1_enabled": None,
        },
        "accounts": {"admins": None, "extra_uid0": None, "guest_enabled": None},
        "services": {"failed": None},
        "errors": [],
    }

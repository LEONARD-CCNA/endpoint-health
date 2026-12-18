"""Fails if a real run left out facts every machine should have.

CI runs endpoint-health on real Ubuntu and Windows machines and then runs
this, so a collector that silently stops working is caught.

    python tools/verify_report.py report.json
"""

import json
import sys


def main(path: str) -> int:
    facts = json.load(open(path, encoding="utf-8"))["facts"]
    host = facts["host"]
    print(f"{host['hostname']}: {host['os']} ({host['platform']}), admin={host['is_admin']}")
    for error in facts["errors"]:
        print(f"  couldn't collect {error['collector']}: {error['message']}")

    required = {
        "hostname": host["hostname"],
        "os": host["os"],
        "uptime": facts["uptime_seconds"],
        "cpu count": facts["cpu"]["count"],
        "memory total": facts["memory"]["total"],
        "memory available": facts["memory"]["available"],
        "disks": facts["disks"],
        "administrators": facts["accounts"]["admins"],
        "update manager": facts["updates"]["manager"],
    }
    if host["platform"] == "windows":
        required.update({
            "firewall profiles": facts["firewall"]["profiles"],
            "last installed update": facts["updates"]["last_installed"],
            "processor load": facts["cpu"]["load_percent"],
        })
    else:
        required["load average"] = facts["cpu"]["load"]

    missing = [name for name, value in required.items() if value in (None, [], "")]
    for name, value in required.items():
        print(f"  {name}: {value!r}"[:160])
    if missing:
        print("MISSING: " + ", ".join(missing))
        return 1
    print("all required facts collected")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))

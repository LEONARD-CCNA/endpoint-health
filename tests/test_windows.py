import json
from pathlib import Path

from endpointhealth import windows
from endpointhealth.checks import evaluate
from endpointhealth.facts import parse_iso

RAW = json.loads((Path(__file__).parent / "fixtures" / "windows-raw.json").read_text())


def facts():
    return windows.normalize(json.loads(json.dumps(RAW)))


def test_host_and_uptime():
    f = facts()
    assert f["host"]["hostname"] == "FRONTDESK-01"
    assert f["host"]["platform"] == "windows"
    assert f["host"]["is_admin"] is False
    assert f["host"]["collected_at"] == "2026-12-18T08:30:00Z"
    assert f["uptime_seconds"] == 8 * 86400 + 2 * 3600


def test_available_memory_prefers_performance_counter():
    assert facts()["memory"]["available"] == 7340032000


def test_single_disk_not_wrapped_in_a_list_still_works():
    disks = facts()["disks"]
    assert disks == [{"mount": "C:", "fstype": "NTFS", "total": 255230791680, "free": 21474836480,
                      "inodes_total": None, "inodes_free": None}]


def test_single_admin_not_wrapped_in_a_list_still_works():
    assert facts()["accounts"]["admins"] == ["FRONTDESK-01\\Administrator"]


def test_firewall_profiles():
    fw = facts()["firewall"]
    assert fw["enabled"] is False
    assert fw["profiles"] == {"Domain": True, "Private": False, "Public": False}
    assert fw["detail"] == "Windows Firewall is off for the Private and Public profiles"


def test_updates():
    up = facts()["updates"]
    assert up["last_installed"] == "2026-11-20T00:00:00Z"
    assert up["reboot_required"] is True
    assert up["automatic"] is False  # NoAutoUpdate policy


def test_remote_access_and_accounts():
    f = facts()
    assert f["remote_access"]["rdp_enabled"] is True
    assert f["remote_access"]["rdp_nla"] is False
    assert f["remote_access"]["smb1_enabled"] is False
    assert f["accounts"]["guest_enabled"] is True


def test_bitlocker_without_admin_is_unknown_and_error_kept():
    f = facts()
    assert f["encryption"]["system_encrypted"] is None
    assert {"collector": "bitlocker", "message": "Access denied"} in f["errors"]


def test_defender_product():
    products = facts()["antivirus"]["products"]
    assert products == [{"name": "Microsoft Defender Antivirus", "enabled": True, "realtime": True,
                         "signature_age_days": 1}]


def test_third_party_antivirus_from_security_center():
    raw = json.loads(json.dumps(RAW))
    raw["defender"] = {"antivirus_enabled": False, "realtime": False, "signature_age_days": 30}
    raw["security_center"] = [
        {"name": "Windows Defender", "state": 393472},
        {"name": "Sophos Endpoint", "state": 266256},  # 0x041010: on, out of date
    ]
    products = windows.normalize(raw)["antivirus"]["products"]
    assert [p["name"] for p in products] == ["Microsoft Defender Antivirus", "Sophos Endpoint"]
    assert products[1]["enabled"] is True
    assert products[1]["out_of_date"] is True


def test_product_state_decoding():
    assert windows.decode_product_state(397568) == (True, True)    # 0x061100 Defender on, current
    assert windows.decode_product_state(393472) == (False, True)   # 0x060100 Defender off
    assert windows.decode_product_state(266256) == (True, False)   # 0x041010 on, out of date


def test_w32tm_parsing():
    assert windows.parse_w32tm("Source: Local CMOS Clock\r\n")[0] is False
    assert windows.parse_w32tm("Source: dc01.office.local\r\n") == (True, "time comes from dc01.office.local")
    assert windows.parse_w32tm("The following error occurred: The service has not been started.") == (None, None)


def test_missing_blocks_stay_unknown():
    f = windows.normalize({"errors": [], "os": RAW["os"]})
    assert f["disks"] is None
    assert f["firewall"]["enabled"] is None
    assert f["antivirus"]["products"] is None
    assert f["accounts"]["admins"] is None


def test_powershell_seven_digit_fractions_parse():
    assert parse_iso("2026-12-18T08:30:00.1234567Z").microsecond == 123456


def test_whole_windows_machine_evaluates():
    f = facts()
    results = {r.id: r for r in evaluate(f, now=parse_iso("2026-12-18T09:00:00Z"))}
    assert results["FW-01"].status == "fail"
    assert results["RDP-01"].status == "fail"
    assert results["ACC-02"].status == "fail"
    assert results["ENC-01"].status == "unknown"
    assert "administrator PowerShell" in results["ENC-01"].fix
    assert results["UPD-03"].status == "warn"
    assert results["AV-01"].status == "pass"

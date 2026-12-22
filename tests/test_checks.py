from datetime import timedelta

import pytest

from endpointhealth.checks import (
    DEFAULTS, FAIL, PASS, UNKNOWN, WARN, ThresholdError, changes, counts, evaluate, load_thresholds, overall,
)
from endpointhealth.facts import iso, new_facts, parse_iso

NOW = parse_iso("2026-12-18T09:00:00Z")
GB = 1024**3


def healthy_linux():
    f = new_facts("linux")
    f["host"].update(hostname="ok", collected_at=iso(NOW), is_admin=True)
    f["uptime_seconds"] = 3 * 86400
    f["cpu"].update(count=4, load=[0.5, 0.4, 0.3])
    f["memory"].update(total=16 * GB, available=8 * GB)
    f["disks"] = [{"mount": "/", "fstype": "ext4", "total": 100 * GB, "free": 50 * GB,
                   "inodes_total": 1000, "inodes_free": 900}]
    f["updates"].update(manager="apt", pending=0, security=0, lists_age_days=1, reboot_required=False, automatic=True)
    f["firewall"].update(enabled=True, detail="ufw is enabled")
    f["antivirus"] = {"applicable": False, "products": None}
    f["encryption"].update(system_encrypted=True, detail="/ is on a LUKS volume")
    f["time_sync"].update(synchronized=True, detail="timedatectl reports NTPSynchronized=yes")
    f["remote_access"].update(ssh_installed=True, ssh_root_login="no", ssh_password_auth=False)
    f["accounts"].update(admins=["root", "alice"], extra_uid0=[])
    f["services"]["failed"] = []
    return f


def by_id(facts, **kw):
    out = {}
    for r in evaluate(facts, now=NOW, **kw):
        out.setdefault(r.id, r)
    return out


def test_healthy_machine_passes_everything():
    results = evaluate(healthy_linux(), now=NOW)
    assert overall(results) == PASS
    assert counts(results)[PASS] == len(results)


@pytest.mark.parametrize("free,status", [(50, PASS), (20, PASS), (19.9, WARN), (10, WARN), (9.9, FAIL)])
def test_disk_thresholds(free, status):
    f = healthy_linux()
    f["disks"][0]["free"] = int(free * GB)
    assert by_id(f)["STG-01"].status == status


def test_inode_check_only_appears_when_low():
    f = healthy_linux()
    assert "STG-02" not in by_id(f)
    f["disks"][0]["inodes_free"] = 40
    assert by_id(f)["STG-02"].status == FAIL


def test_memory():
    f = healthy_linux()
    f["memory"]["available"] = int(1.6 * GB)
    assert by_id(f)["MEM-01"].status == WARN
    f["memory"]["available"] = int(0.5 * GB)
    assert by_id(f)["MEM-01"].status == FAIL


def test_cpu_uses_fifteen_minute_load_per_core():
    f = healthy_linux()
    f["cpu"]["load"] = [20.0, 10.0, 6.4]
    r = by_id(f)["CPU-01"]
    assert r.status == WARN and "1.60 per core" in r.detail


def test_security_updates_fail_and_other_updates_warn():
    f = healthy_linux()
    f["updates"].update(pending=5, security=2)
    assert by_id(f)["UPD-01"].status == FAIL
    f["updates"].update(pending=5, security=0)
    assert by_id(f)["UPD-01"].status == WARN


def test_stale_package_lists_are_mentioned():
    f = healthy_linux()
    f["updates"]["lists_age_days"] = 40
    r = by_id(f)["UPD-01"]
    assert r.status == WARN and "40 days ago" in r.detail


def test_restart_and_automatic_updates():
    f = healthy_linux()
    f["updates"].update(reboot_required=True, automatic=False)
    f["uptime_seconds"] = 45 * 86400
    results = by_id(f)
    assert results["UPD-02"].status == WARN
    assert results["UPD-03"].status == WARN
    assert results["UPT-01"].status == WARN


def test_firewall_states():
    f = healthy_linux()
    f["firewall"].update(enabled=False, detail="ufw is installed but disabled")
    assert by_id(f)["FW-01"].status == FAIL
    f["firewall"].update(enabled=None, detail=None)
    f["host"]["is_admin"] = False
    r = by_id(f)["FW-01"]
    assert r.status == UNKNOWN and "sudo" in r.fix


def test_ssh_root_login_and_passwords():
    f = healthy_linux()
    f["remote_access"].update(ssh_root_login="yes", ssh_password_auth=True)
    results = by_id(f)
    assert results["SSH-01"].status == FAIL
    assert results["SSH-02"].status == WARN
    f["remote_access"]["ssh_root_login"] = "prohibit-password"
    assert by_id(f)["SSH-01"].status == PASS


def test_ssh_checks_skipped_when_sshd_missing():
    f = healthy_linux()
    f["remote_access"]["ssh_installed"] = False
    assert "SSH-01" not in by_id(f)


def test_accounts():
    f = healthy_linux()
    f["accounts"].update(extra_uid0=["toor"], admins=["a", "b", "c", "d"])
    results = by_id(f)
    assert results["ACC-01"].status == FAIL
    assert results["ACC-03"].status == WARN


def test_failed_services():
    f = healthy_linux()
    f["services"]["failed"] = ["nginx.service"]
    assert by_id(f)["SVC-01"].status == WARN


def windows_facts():
    f = healthy_linux()
    f["host"]["platform"] = "windows"
    f["cpu"].update(load=None, load_percent=12)
    f["updates"].update(manager="windows-update", pending=None, security=None,
                        last_installed=iso(NOW - timedelta(days=10)))
    f["antivirus"] = {"applicable": True, "products": [
        {"name": "Microsoft Defender Antivirus", "enabled": True, "realtime": True, "signature_age_days": 0}]}
    f["remote_access"].update(ssh_installed=False, rdp_enabled=False, smb1_enabled=False)
    f["accounts"]["guest_enabled"] = False
    f["services"]["failed"] = None
    return f


def test_windows_machine_passes():
    assert overall(evaluate(windows_facts(), now=NOW)) == PASS


@pytest.mark.parametrize("days,status", [(10, PASS), (36, WARN), (61, FAIL)])
def test_windows_update_age(days, status):
    f = windows_facts()
    f["updates"]["last_installed"] = iso(NOW - timedelta(days=days))
    assert by_id(f)["UPD-01"].status == status


@pytest.mark.parametrize("age,status", [(0, PASS), (4, WARN), (8, FAIL)])
def test_antivirus_signature_age(age, status):
    f = windows_facts()
    f["antivirus"]["products"][0]["signature_age_days"] = age
    assert by_id(f)["AV-01"].status == status


def test_no_antivirus_running_fails():
    f = windows_facts()
    f["antivirus"]["products"][0].update(enabled=False, realtime=False)
    r = by_id(f)["AV-01"]
    assert r.status == FAIL and "Microsoft Defender Antivirus" in r.detail


def test_third_party_antivirus_counts():
    f = windows_facts()
    f["antivirus"]["products"] = [
        {"name": "Microsoft Defender Antivirus", "enabled": False, "realtime": False, "signature_age_days": 40},
        {"name": "ESET Security", "enabled": True, "realtime": True, "signature_age_days": 0, "out_of_date": False},
    ]
    assert by_id(f)["AV-01"].status == PASS


def test_smb1_and_rdp_without_nla():
    f = windows_facts()
    f["remote_access"].update(smb1_enabled=True, rdp_enabled=True, rdp_nla=False)
    results = by_id(f)
    assert results["SMB-01"].status == FAIL
    assert results["RDP-01"].status == FAIL


def test_stale_report_warns():
    f = healthy_linux()
    f["host"]["collected_at"] = iso(NOW - timedelta(days=9))
    r = by_id(f)["RPT-01"]
    assert r.status == WARN and "9 days old" in r.detail


def test_unknowns_do_not_make_a_machine_unhealthy():
    f = healthy_linux()
    f["firewall"]["enabled"] = None
    results = evaluate(f, now=NOW)
    assert counts(results)[UNKNOWN] == 1
    assert overall(results) == PASS


def test_thresholds_file(tmp_path):
    path = tmp_path / "limits.toml"
    path.write_text("[disk]\nwarn_free_percent = 60\n")
    th = load_thresholds(str(path))
    assert th["disk"]["warn_free_percent"] == 60
    assert th["disk"]["fail_free_percent"] == DEFAULTS["disk"]["fail_free_percent"]
    assert by_id(healthy_linux(), thresholds=th)["STG-01"].status == WARN


@pytest.mark.parametrize("text,message", [
    ("[disks]\nwarn_free_percent = 1\n", "unknown section"),
    ("[disk]\nwarn_free = 1\n", "unknown setting disk.warn_free"),
    ("[disk]\nwarn_free_percent = 'lots'\n", "must be a positive number"),
    ("[disk\n", "limits.toml"),
])
def test_bad_thresholds_file(tmp_path, text, message):
    path = tmp_path / "limits.toml"
    path.write_text(text)
    with pytest.raises(ThresholdError, match=message):
        load_thresholds(str(path))


def test_defaults_are_not_modified():
    th = load_thresholds()
    th["disk"]["warn_free_percent"] = 99
    assert DEFAULTS["disk"]["warn_free_percent"] == 20


def _windows_av(*products):
    f = healthy_linux()
    f["host"]["platform"] = "windows"
    f["updates"]["last_installed"] = iso(NOW)
    f["antivirus"] = {"applicable": True, "products": list(products)}
    return by_id(f)["AV-01"]


def test_old_definitions_arent_hidden_by_a_second_products_warning():
    stale = {"name": "Defender", "enabled": True, "realtime": True, "signature_age_days": 30, "out_of_date": True}
    other = {"name": "Other AV", "enabled": True, "realtime": True, "out_of_date": True}
    for products in ([stale, other], [other, stale]):
        r = _windows_av(*products)
        assert r.status == FAIL and "30 days old" in r.detail


def test_an_empty_drive_isnt_a_full_one():
    f = healthy_linux()
    f["disks"].append({"mount": "D:", "total": 0, "free": 0})
    assert [r.title for r in evaluate(f, now=NOW) if r.id == "STG-01"] == ["Free space on /"]


def test_changes_between_two_checks():
    before, after = healthy_linux(), healthy_linux()
    before["firewall"].update(enabled=False, detail="ufw is installed but disabled")
    before["updates"]["reboot_required"] = after["updates"]["reboot_required"] = True
    after["services"]["failed"] = ["nginx.service"]
    c = changes(evaluate(before, now=NOW), evaluate(after, now=NOW))
    assert [r.id for r in c["worse"]] == ["SVC-01"]
    assert [r.id for r in c["better"]] == ["FW-01"]
    assert [r.id for r in c["still"]] == ["UPD-02"]


def test_a_problem_that_can_no_longer_be_read_isnt_called_fixed():
    before, after = healthy_linux(), healthy_linux()
    before["firewall"].update(enabled=False, detail="off")
    after["firewall"].update(enabled=None, detail=None)
    assert changes(evaluate(before, now=NOW), evaluate(after, now=NOW))["better"] == []

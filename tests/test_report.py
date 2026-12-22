import csv
import io
import json
import sys
from pathlib import Path

import pytest

from endpointhealth import cli
from endpointhealth.checks import evaluate
from endpointhealth.facts import parse_iso
from endpointhealth.report import Host, common_problems, read_facts, to_csv, to_html, to_json, to_text
from tests.test_checks import NOW, healthy_linux

EXAMPLES = Path(__file__).resolve().parent.parent / "examples" / "office"


def host(facts):
    return Host(facts, evaluate(facts, now=NOW))


def test_json_round_trip_recomputes_findings():
    f = healthy_linux()
    f["firewall"].update(enabled=False, detail="ufw is installed but disabled")
    doc = json.loads(to_json(host(f)))
    assert doc["overall"] == "fail"
    assert read_facts(json.dumps(doc)) == f


def test_read_facts_rejects_other_json():
    with pytest.raises(ValueError):
        read_facts('{"hello": 1}')


def test_html_escapes_everything_from_the_machine():
    f = healthy_linux()
    f["host"]["hostname"] = "<script>alert(1)</script>"
    f["services"]["failed"] = ["<img src=x onerror=alert(1)>.service"]
    f["errors"] = [{"collector": "x", "message": "<b>boom</b>"}]
    page = to_html([host(f)])
    assert "<script>alert" not in page
    assert "<img src=x" not in page
    assert "<b>boom" not in page
    assert "&lt;script&gt;" in page
    assert "default-src 'none'" in page


def test_fleet_html_and_common_problems():
    a, b = healthy_linux(), healthy_linux()
    a["host"]["hostname"], b["host"]["hostname"] = "alpha", "beta"
    for f in (a, b):
        f["updates"].update(pending=3, security=1)
    b["disks"][0]["free"] = 1024**3
    hosts = [host(a), host(b)]
    common = common_problems(hosts)
    assert common[0]["id"] in ("UPD-01", "STG-01")
    updates = next(g for g in common if g["id"] == "UPD-01")
    assert updates["hosts"] == ["alpha", "beta"]
    assert updates["title"] == "Updates not installed"
    page = to_html(hosts)
    assert "2 machines checked: 2 at risk, 0 need attention, 0 healthy." in page
    assert 'href="#alpha"' in page and 'id="beta"' in page


def test_duplicate_hostnames_get_unique_anchors():
    a, b = healthy_linux(), healthy_linux()
    page = to_html([host(a), host(b)])
    assert 'id="ok"' in page and 'id="ok-2"' in page


def test_csv_has_one_row_per_machine():
    a = healthy_linux()
    rows = list(csv.reader(io.StringIO(to_csv([host(a)]))))
    assert rows[0][:4] == ["host", "os", "collected_at", "overall"]
    assert rows[1][0] == "ok" and rows[1][3] == "pass"


def test_text_lists_problems_and_fixes():
    f = healthy_linux()
    f["remote_access"]["ssh_root_login"] = "yes"
    text = to_text(host(f))
    assert "FAIL" in text and "SSH-01" in text and "Fix: Set 'PermitRootLogin no'" in text
    assert "1 failed" in text


# --- command line -----------------------------------------------------------

def test_fleet_command_on_examples(tmp_path, capsys):
    html, csv_path = tmp_path / "fleet.html", tmp_path / "fleet.csv"
    code = cli.main(["fleet", str(EXAMPLES), "--now", "2026-12-18T09:00:00Z",
                     "--html", str(html), "--csv", str(csv_path), "--fail-on", "fail"])
    assert code == 2
    page = html.read_text()
    assert "6 machines checked: 3 at risk, 1 needs attention, 2 healthy." in page
    assert "MANAGER-LT" in page and "This report is 12 days old" in page
    assert len(csv_path.read_text().strip().splitlines()) == 7
    assert "fileserver" in capsys.readouterr().out


def test_fleet_keeps_newest_report_per_machine(tmp_path):
    old, new = healthy_linux(), healthy_linux()
    old["host"]["collected_at"] = "2026-12-01T09:00:00Z"
    old["firewall"].update(enabled=False, detail="ufw is installed but disabled")
    (tmp_path / "a.json").write_text(to_json(host(old)))
    (tmp_path / "b.json").write_text(to_json(host(new)))
    (tmp_path / "junk.json").write_text("{}")
    code = cli.main(["fleet", str(tmp_path), "--fail-on", "warn", "--now", "2026-12-18T10:00:00Z", "-q"])
    assert code == 0


def test_fleet_with_no_reports(tmp_path, capsys):
    assert cli.main(["fleet", str(tmp_path)]) == 1
    assert "no report files found" in capsys.readouterr().err


def test_bad_now(capsys):
    assert cli.main(["fleet", str(EXAMPLES), "--now", "yesterday"]) == 1


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="runs the real Linux collector")
def test_check_command_on_this_machine(tmp_path, capsys):
    out = tmp_path / "me.json"
    code = cli.main(["check", "--json", str(out), "--save-to", str(tmp_path / "share"),
                     "--html", str(tmp_path / "me.html"), "--no-colour"])
    assert code == 0
    facts = read_facts(out.read_text())
    assert facts["memory"]["total"] > 0
    assert facts["host"]["platform"] == "linux"
    assert list((tmp_path / "share").glob("*.json"))
    assert "passed." in capsys.readouterr().out


def test_examples_are_up_to_date():
    """examples/office must match what tools/make_samples.py writes."""
    sys.path.insert(0, str(EXAMPLES.parent.parent / "tools"))
    import make_samples
    for facts in make_samples.machines():
        saved = read_facts((EXAMPLES / f"{facts['host']['hostname']}.json").read_text())
        facts["host"]["tool_version"] = saved["host"]["tool_version"]
        assert saved == json.loads(json.dumps(facts))
    assert parse_iso("2026-12-18T09:00:00Z") == make_samples.NOW


def test_compare_command(tmp_path, capsys):
    import json

    from endpointhealth.cli import main
    source = next((Path(__file__).resolve().parent.parent / "examples" / "office").glob("fileserver.json"))
    before = json.loads(source.read_text(encoding="utf-8"))
    after = json.loads(source.read_text(encoding="utf-8"))
    facts = after.get("facts", after)
    facts["services"]["failed"] = (facts["services"]["failed"] or []) + ["smbd.service"]
    facts["accounts"]["extra_uid0"] = ["backdoor"]
    old, new = tmp_path / "old.json", tmp_path / "new.json"
    old.write_text(json.dumps(before)), new.write_text(json.dumps(after))
    assert main(["compare", str(old), str(new)]) == 0
    out = capsys.readouterr().out
    assert "New or worse" in out and "Hidden root accounts" in out
    assert main(["compare", str(old), str(new), "--fail-on", "fail"]) == 2
    assert main(["compare", str(old), str(old), "--fail-on", "fail"]) == 0
    other = source.with_name("backup01.json")
    assert main(["compare", str(old), str(other)]) == 1
    assert "different machines" in capsys.readouterr().err

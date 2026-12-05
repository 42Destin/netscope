"""End-to-end CLI behaviour on the offline paths (no nmap, no network)."""

import json
import os

import pytest

from netscope import cli


def test_import_prints_report(run_cli, xml_file):
    code, out, err = run_cli("--import", xml_file, "--no-color")
    assert code == 0
    assert "network attack-surface report" in out
    assert "10.0.0.5" in out
    assert "authorized" not in err


def test_json_export_writes_findings(run_cli, xml_file, out_path):
    code, _, _ = run_cli("--import", xml_file, "--json", out_path, "--no-color")
    assert code == 0
    payload = json.loads(open(out_path, encoding="utf-8").read())
    assert payload
    assert {"host", "port", "cve", "score", "severity"} <= set(payload[0])


def test_md_export_writes_markdown(run_cli, xml_file, out_path):
    code, _, _ = run_cli("--import", xml_file, "--md", out_path, "--no-color")
    assert code == 0
    text = open(out_path, encoding="utf-8").read()
    assert text.startswith("# netscope report")
    assert "## 10.0.0.5" in text


def test_csv_export_writes_one_row_per_finding(run_cli, xml_file, out_path):
    code, _, _ = run_cli("--import", xml_file, "--csv", out_path, "--no-color")
    assert code == 0
    lines = open(out_path, encoding="utf-8").read().splitlines()
    assert lines[0].startswith("severity,score,host,port")
    assert len(lines) > 1
    assert "\r" not in open(out_path, "rb").read().decode("utf-8")


def test_unwritable_export_reports_error(run_cli, xml_file, tmp_path):
    code, out, err = run_cli("--import", xml_file, "--json", str(tmp_path / "missing" / "x.json"),
                             "--no-color")
    assert code == 2
    assert "cannot write" in err
    assert "Traceback" not in err


def test_min_filters_low_findings(run_cli, xml_file, out_path):
    run_cli("--import", xml_file, "--min", "critical", "--json", out_path, "--no-color")
    severities = {f["severity"] for f in json.loads(open(out_path, encoding="utf-8").read())}
    assert severities == {"critical"}


def test_fail_on_returns_one_when_severity_present(run_cli, xml_file):
    code, _, err = run_cli("--import", xml_file, "--fail-on", "critical", "--no-color")
    assert code == 1
    assert "at or above critical" in err


def test_fail_on_returns_zero_when_nothing_matches(run_cli, tmp_path):
    clean = tmp_path / "clean.xml"
    clean.write_text(
        '<?xml version="1.0"?><nmaprun><host><status state="up"/>'
        '<address addr="10.0.0.5" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="22"><state state="open"/>'
        '<service name="ssh" product="OpenSSH" version="9.6p1"/></port>'
        '</ports></host></nmaprun>', encoding="utf-8")
    code, _, err = run_cli("--import", str(clean), "--fail-on", "critical", "--no-color")
    assert code == 0
    assert "at or above" not in err


def test_print_cmd_builds_nmap_command(run_cli):
    code, out, _ = run_cli("--print-cmd", "-p", "top", "--ports", "1-100", "10.0.0.1")
    assert code == 0
    assert out.startswith("nmap -sV")
    assert "-p 1-100" in out
    assert "--top-ports" not in out
    assert out.strip().endswith("10.0.0.1")


def test_print_cmd_requires_a_target(run_cli):
    with pytest.raises(SystemExit) as exc:
        run_cli("--print-cmd")
    assert exc.value.code == 2


def test_missing_import_file_exits_two(run_cli, tmp_path):
    code, _, err = run_cli("--import", str(tmp_path / "nope.xml"), "--no-color")
    assert code == 2
    assert "error:" in err


def test_diff_compares_two_scans(run_cli, xml_file, tmp_path):
    later = tmp_path / "later.xml"
    later.write_text(
        '<?xml version="1.0"?><nmaprun><host><status state="up"/>'
        '<address addr="10.0.0.5" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="22"><state state="open"/>'
        '<service name="ssh" product="OpenSSH" version="9.6p1"/></port>'
        '</ports></host></nmaprun>', encoding="utf-8")
    code, out, _ = run_cli("--diff", xml_file, str(later), "--no-color")
    assert code == 0
    assert "scan diff" in out
    assert "10.0.0.5 tcp/21 closed" in out
    assert "gone [" in out


def test_diff_with_missing_file_exits_two(run_cli, xml_file, tmp_path):
    code, _, err = run_cli("--diff", xml_file, str(tmp_path / "nope.xml"), "--no-color")
    assert code == 2
    assert "error:" in err


def test_diff_reports_no_change_for_same_file(run_cli, xml_file):
    code, out, _ = run_cli("--diff", xml_file, xml_file, "--no-color")
    assert code == 0
    assert "no change" in out


def test_watch_with_import_is_a_usage_error(run_cli, xml_file):
    with pytest.raises(SystemExit) as exc:
        run_cli("--watch", "60", "--import", xml_file)
    assert exc.value.code == 2


def test_version_flag(run_cli):
    with pytest.raises(SystemExit) as exc:
        run_cli("--version")
    assert exc.value.code == 0


def test_no_arguments_outside_a_tty_is_a_usage_error(run_cli):
    with pytest.raises(SystemExit) as exc:
        run_cli()
    assert exc.value.code == 2


def test_rc_script_is_staged_with_check_only(run_cli, xml_file, out_path):
    code, _, err = run_cli("--import", xml_file, "--rc", out_path, "--no-color")
    assert code == 0
    text = open(out_path, encoding="utf-8").read()
    assert "check" in text
    assert "# run" in text
    assert "\nrun\n" not in text
    assert "wrote Metasploit resource script" in err


def test_exploit_plan_lists_commands(run_cli, xml_file):
    code, out, _ = run_cli("--import", xml_file, "-x", "--no-color")
    assert code == 0
    assert "exploitation plan" in out
    assert "set RHOSTS" in out


def test_analyze_file_accepts_path(xml_file):
    hosts, findings = cli.analyze_file(xml_file)
    assert len(hosts) == 2
    assert findings

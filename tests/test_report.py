"""Report writers: terminal, JSON, Markdown, CSV and the change list."""

import csv
import io
import json

from netscope import report
from netscope.model import Finding, Host, Service


def _host(ip="10.0.0.5", hostname="", ports=(80,)):
    h = Host(ip=ip, hostname=hostname)
    for p in ports:
        h.services.append(Service(port=p, proto="tcp", state="open", name="http"))
    return h


def _finding(**kw):
    base = dict(host="10.0.0.5", port=80, proto="tcp", service="Apache httpd 2.4.49",
                title="path traversal", cvss=9.8, access="remote/unauth",
                confidence="likely", kev=True,
                exploit={"public": True, "msf": "exploit/x", "edb": "50383"},
                howto="curl it", refs=["https://nvd.nist.gov/vuln/detail/CVE-2021-41773"],
                cve="CVE-2021-41773", score=90, severity="critical")
    base.update(kw)
    return Finding(**base)


def test_terminal_counts_hosts_ports_and_findings():
    out = report.terminal([_host(ports=(80, 443))], [_finding()], color=False)
    assert "1 host(s) up" in out
    assert "2 open port(s)" in out
    assert "1 finding(s)" in out
    assert "1 critical" in out
    assert "[CRITICAL 90]" in out
    assert "CVE-2021-41773" in out


def test_terminal_marks_host_without_findings():
    out = report.terminal([_host(ip="10.0.0.99")], [], color=False)
    assert "10.0.0.99" in out
    assert "no known exploitable issue" in out


def test_terminal_shows_hostname_and_flags():
    out = report.terminal([_host(hostname="web-01")], [_finding()], color=False)
    assert "10.0.0.5  (web-01)" in out
    assert "CISA-KEV" in out
    assert "public exploit" in out
    assert "msf: exploit/x" in out
    assert "tcp/80" in out


def test_terminal_without_color_has_no_escapes():
    assert "\x1b[" not in report.terminal([_host()], [_finding()], color=False)


def test_json_round_trip():
    payload = json.loads(report.to_json([_finding()]))
    assert payload[0]["cve"] == "CVE-2021-41773"
    assert payload[0]["score"] == 90
    assert payload[0]["exploit"]["edb"] == "50383"


def test_csv_has_header_and_one_row_per_finding():
    rows = list(csv.reader(io.StringIO(report.to_csv([_finding(), _finding(cve="CVE-2")]))))
    assert rows[0] == report.CSV_COLUMNS
    assert len(rows) == 3
    assert rows[1][report.CSV_COLUMNS.index("cve")] == "CVE-2021-41773"
    assert rows[2][report.CSV_COLUMNS.index("cve")] == "CVE-2"


def test_csv_marks_kev_and_public_exploit():
    rows = list(csv.reader(io.StringIO(report.to_csv([_finding()]))))
    row = dict(zip(report.CSV_COLUMNS, rows[1]))
    assert row["kev"] == "yes"
    assert row["public_exploit"] == "yes"
    assert row["msf"] == "exploit/x"


def test_csv_uses_lf_only():
    assert "\r" not in report.to_csv([_finding()])


def test_csv_quotes_fields_containing_commas():
    text = report.to_csv([_finding(service="Apache httpd 2.4.49, (Unix)")])
    rows = list(csv.reader(io.StringIO(text)))
    assert rows[1][report.CSV_COLUMNS.index("service")] == "Apache httpd 2.4.49, (Unix)"


def test_markdown_escapes_table_pipes():
    text = report.to_md([_host()], [_finding(service="Apache | OpenSSL")])
    line = [ln for ln in text.splitlines() if "CVE-2021-41773" in ln][0]
    assert "Apache \\| OpenSSL" in line
    assert line.count("|") - line.count("\\|") == 8  # 7 columns -> 8 delimiters


def test_markdown_counts_and_empty_host():
    text = report.to_md([_host(), _host(ip="10.0.0.9")], [_finding()])
    assert "- findings: **1** (1 critical, 0 high, 0 medium, 0 low)" in text
    assert "_No known exploitable issue matched the detected versions._" in text


def test_changes_renders_summary_and_signs():
    text = report.changes([("+", "new host 10.0.0.9 (2 open ports)"),
                           ("-", "host gone 10.0.0.8"),
                           ("~", "severity medium -> critical CVE-1  on 10.0.0.5 tcp/80")],
                          color=False)
    assert "1 added" in text and "1 removed" in text and "1 changed" in text
    assert "+ new host 10.0.0.9" in text
    assert "- host gone 10.0.0.8" in text
    assert "~ severity medium -> critical" in text


def test_changes_with_no_changes_says_so():
    assert "no change" in report.changes([], color=False)

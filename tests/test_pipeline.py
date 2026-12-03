import json
from datetime import UTC, datetime, timedelta
from itertools import count
from pathlib import Path

import pytest
from typer.testing import CliRunner

from indexcase.cli import app
from indexcase.normalize.schema import empty_row, read_events, write_events
from indexcase.pipeline import trace
from indexcase.profile.models import load_profile
from indexcase.report.html import _tree, render_html
from indexcase.report.json_out import dumps

PROFILE = Path(__file__).resolve().parents[1] / "profiles" / "labworm.yaml"
T0 = datetime(2026, 11, 1, 9, 0, tzinfo=UTC)
WORM = r"C:\Windows\Temp\svchost32.exe"
WORM_SHA256 = "85a7bef889d2be5d3ff145fc8e1d1af1250431fd70bd4f17de47b0edfb64ee2b"
SEC, SYS = "Security", "System"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
_ids = count(1)


@pytest.fixture(scope="module")
def labworm():
    return load_profile(PROFILE)


def ev(host, ts, category, channel=SEC, **fields):
    r = empty_row()
    r.update(
        event_ref=f"{host}:{channel}:{next(_ids)}",
        ts_utc=ts,
        host=host,
        channel=channel,
        category=category,
        event_id=0,
        **fields,
    )
    return r


def at(s):
    return T0 + timedelta(seconds=s)


def start(host, t, parent=r"C:\Windows\System32\services.exe"):
    return ev(host, t, "process", SYSMON, process_path=WORM, parent_path=parent, sha256=WORM_SHA256)


def psexec_push(src, dst, t, lid):
    return [
        ev(dst, at(t), "logon", logon_type=3, logon_id=lid, user="lab\\helpdesk1", src_host=src),
        ev(dst, at(t + 1), "share_access", logon_id=lid, file_path="\\\\*\\ADMIN$"),
        ev(dst, at(t + 2), "service_install", logon_id=lid, service_name="LabWormSvc",
           process_path=WORM),
        ev(dst, at(t + 2), "service_install", SYS, service_name="LabWormSvc", process_path=WORM),
        start(dst, at(t + 3)),
    ]  # fmt: skip


def outbreak():
    """ws01 infected first, then pushes to ws02, which pushes to ws03."""
    events = [
        ev(h, T0 - timedelta(hours=1), "process", SYSMON, process_path="x.exe")
        for h in ("ws01", "ws02", "ws03")
    ]
    events.append(start("ws01", at(0), r"C:\Windows\explorer.exe"))
    events += psexec_push("ws01", "ws02", 60, "0xa1")
    events += psexec_push("ws02", "ws03", 120, "0xa2")
    return sorted(events, key=lambda e: e["ts_utc"])


def test_trace_end_to_end(labworm):
    result = trace(outbreak(), labworm)
    assert result["profile"] == "LabWorm-v1"
    assert result["summary"] == {
        "events": 14,
        "hosts_with_logs": 3,
        "infected": 3,
        "suspected": 0,
        "edges": 2,
    }
    assert [(e["src"], e["dst"], e["label"]) for e in result["edges"]] == [
        ("ws01", "ws02", "confirmed"),
        ("ws02", "ws03", "confirmed"),
    ]
    assert result["patient_zero"][0]["host"] == "ws01"
    assert result["baseline"]["host"] == "ws01"
    assert result["warnings"] == []
    assert {n["id"]: n["parent"] for n in result["nodes"]} == {
        "ws01": None,
        "ws02": "ws01",
        "ws03": "ws02",
    }


def test_warns_when_nothing_is_infected(labworm):
    events = [ev("ws01", T0, "process", SYSMON, process_path=r"C:\Windows\notepad.exe")]
    result = trace(events, labworm)
    assert result["patient_zero"] == []
    assert result["warnings"] == ["No host reached the infected threshold for this profile."]


def test_warns_when_origin_is_outside_log_coverage(labworm):
    events = [ev("ws02", T0 - timedelta(hours=1), "process", SYSMON, process_path="x.exe")]
    events += psexec_push(None, "ws02", 60, "0xb1")
    events[1]["src_ip"] = "10.10.10.100"
    result = trace(events, labworm)
    assert result["patient_zero"][0]["host"] == "ip:10.10.10.100"
    assert any("outside log coverage" in w for w in result["warnings"])


def test_cli_hunt_and_trace(tmp_path):
    case = tmp_path / "case.parquet"
    write_events(outbreak(), case)
    runner = CliRunner()

    hunt_out = tmp_path / "hunt.json"
    res = runner.invoke(app, ["hunt", str(case), "-p", str(PROFILE), "-o", str(hunt_out)])
    assert res.exit_code == 0, res.output
    assert set(json.loads(hunt_out.read_text())["hosts"]) == {"ws01", "ws02", "ws03"}

    result = tmp_path / "result.json"
    res = runner.invoke(app, ["trace", str(case), "-p", str(PROFILE), "-o", str(result)])
    assert res.exit_code == 0, res.output
    assert "Patient zero candidates" in res.output
    data = json.loads(result.read_text())
    assert data["patient_zero"][0]["host"] == "ws01"
    assert data["edges"][0]["t_exec"] == "2026-11-01T09:01:02.000Z"


def test_cli_report_renders_html(tmp_path):
    case, result, html = (tmp_path / n for n in ("case.parquet", "result.json", "report.html"))
    write_events(outbreak(), case)
    runner = CliRunner()
    res = runner.invoke(app, ["trace", str(case), "-p", str(PROFILE), "-o", str(result)])
    assert res.exit_code == 0, res.output
    res = runner.invoke(app, ["report", str(result), "--html", str(html)])
    assert res.exit_code == 0, res.output
    page = html.read_text(encoding="utf-8")
    assert page.lower().startswith("<!doctype html>")
    assert "Patient zero candidates" in page
    assert "Log coverage" in page
    assert "<script" not in page  # self-contained, no external or inline scripts


def test_report_tree_and_escaping(labworm):
    events = outbreak()
    for e in events:
        if e["user"]:
            e["user"] = "lab\\<b>helpdesk1</b>"
    result = json.loads(dumps(trace(events, labworm)))
    (root,) = _tree(result)
    assert root["node"]["id"] == "ws01"
    assert [c["node"]["id"] for c in root["children"]] == ["ws02"]
    assert [c["node"]["id"] for c in root["children"][0]["children"]] == ["ws03"]
    page = render_html(result)
    assert "<b>helpdesk1</b>" not in page
    assert "&lt;b&gt;helpdesk1&lt;/b&gt;" in page


def _record(rid, eid, data):
    return {
        "Event": {
            "System": {
                "EventID": eid,
                "EventRecordID": rid,
                "Channel": "Security",
                "Computer": "WS02.lab.local",
                "TimeCreated": {"#attributes": {"SystemTime": "2026-11-01T09:00:00.000000Z"}},
            },
            "EventData": data,
        }
    }


def test_cli_ingest_jsonl(tmp_path):
    logs = tmp_path / "logs" / "ws02"
    logs.mkdir(parents=True)
    logon = {
        "TargetUserName": "helpdesk1",
        "TargetDomainName": "LAB",
        "TargetLogonId": "0xa1",
        "LogonType": 3,
        "IpAddress": "10.10.10.21",
        "WorkstationName": "WS01",
    }
    lines = [json.dumps(_record(1, 4624, logon)), json.dumps(_record(2, 4624, logon))]
    (logs / "security.jsonl").write_text("\n".join(lines), encoding="utf-8")
    hosts = tmp_path / "hosts.csv"
    hosts.write_text("ip,host\n10.10.10.21,ws01\n", encoding="utf-8")

    case = tmp_path / "case.parquet"
    runner = CliRunner()
    args = ["ingest", str(tmp_path / "logs"), "-o", str(case), "--hosts-map", str(hosts)]
    res = runner.invoke(app, args)
    assert res.exit_code == 0, res.output
    rows = read_events(case)
    assert [(r["host"], r["category"], r["src_host"]) for r in rows] == [
        ("ws02", "logon", "ws01"),
        ("ws02", "logon", "ws01"),
    ]


def test_cli_ingest_empty_folder(tmp_path):
    res = CliRunner().invoke(app, ["ingest", str(tmp_path)])
    assert res.exit_code == 1
    assert "No .evtx or .jsonl files" in res.output

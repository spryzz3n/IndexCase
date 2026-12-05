from datetime import UTC, datetime

from indexcase.normalize.mappers import normalize_record
from indexcase.normalize.resolve import HostResolver
from indexcase.pipeline import normalize
from indexcase.synth import T0, WORM_SHA256, Lab, secs


def _one(lab: Lab) -> dict:
    return normalize_record(lab.records[-1])


def test_4624_fields():
    lab = Lab({"ws01": "10.0.0.11", "ws02": "10.0.0.12"})
    lid = lab.logon("ws02", "ws01", "helpdesk1", T0)
    row = _one(lab)
    assert row["host"] == "ws02"
    assert row["category"] == "logon"
    assert row["user"] == "lab\\helpdesk1"
    assert row["logon_id"] == lid
    assert row["logon_type"] == 3
    assert row["src_ip"] == "10.0.0.11"
    assert row["src_host"] is None  # WorkstationName was "-"
    assert row["ts_utc"] == datetime(2026, 3, 2, 9, 0, tzinfo=UTC)
    assert row["event_ref"].startswith("ws02:Security:")


def test_sysmon_process_hash_and_guids():
    lab = Lab({"ws01": "10.0.0.11"})
    lab.worm_run("ws01", T0, r"C:\Windows\System32\services.exe")
    row = normalize_record(lab.records[0])
    assert row["category"] == "process"
    assert row["sha256"] == WORM_SHA256.lower()
    assert row["process_guid"] and row["parent_guid"]
    assert row["user"] == "nt authority\\system"


def test_task_content_command_extracted():
    lab = Lab({"ws01": "10.0.0.11"})
    lab.task("ws01", "\\Updater", r"C:\x\a.exe", "bob", "0x1", T0)
    row = _one(lab)
    assert row["category"] == "task_create"
    assert row["cmdline"] == r"C:\x\a.exe"


def test_unmapped_and_malformed_records_are_dropped():
    lab = Lab({"ws01": "10.0.0.11"})
    lab.emit("ws01", "Security", 4634, T0, {})
    assert _one(lab) is None
    assert normalize_record({"Event": {}}) is None
    assert normalize_record({}) is None


def test_event_id_with_qualifiers():
    lab = Lab({"ws01": "10.0.0.11"})
    lab.service("ws01", "X", "C:\\x.exe", T0, audit_4697=False)
    rec = lab.records[-1]
    rec["Event"]["System"]["EventID"] = {"#attributes": {"Qualifiers": 16384}, "#text": 7045}
    assert normalize_record(rec)["category"] == "service_install"


def test_source_ip_resolved_from_sysmon():
    lab = Lab({"ws01": "10.0.0.11", "ws02": "10.0.0.12"})
    lab.net("ws01", "ws02", 445, T0)
    lab.logon("ws02", "ws01", "helpdesk1", T0 + secs(1), workstation="SPOOFED")
    rows = normalize(lab.records)
    logon = next(r for r in rows if r["category"] == "logon")
    assert logon["src_host"] == "ws01"  # the resolved IP beats the client-supplied name


def test_resolver_picks_nearest_in_time():
    res = HostResolver()
    res.observe("10.0.0.50", "old", T0)
    res.observe("10.0.0.50", "new", T0 + secs(3600))
    assert res.resolve("10.0.0.50", T0 + secs(60)) == "old"
    assert res.resolve("10.0.0.50", T0 + secs(3500)) == "new"
    assert res.resolve("10.9.9.9", T0) is None

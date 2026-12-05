import json

from typer.testing import CliRunner

from conftest import ROOT
from indexcase.cli import app
from indexcase.normalize.schema import read_events, write_events
from indexcase.pipeline import normalize
from indexcase.synth import T0, make_lab, secs

PROFILE = str(ROOT / "profiles" / "labworm.yaml")


def test_parquet_round_trip_and_cli(tmp_path):
    lab = make_lab(3)
    lab.phish("ws01", T0)
    lab.smb_hop("ws01", "ws02", T0 + secs(60))
    lab.wmi_hop("ws02", "ws03", T0 + secs(120))
    rows = normalize(lab.records)

    case = tmp_path / "case.parquet"
    write_events(rows, case)
    assert read_events(case) == rows

    runner = CliRunner()
    hunt_out = tmp_path / "hunt.json"
    res = runner.invoke(app, ["hunt", str(case), "-p", PROFILE, "-o", str(hunt_out)])
    assert res.exit_code == 0, res.output
    assert set(json.loads(hunt_out.read_text())["hosts"]) == {"ws01", "ws02", "ws03"}

    result = tmp_path / "result.json"
    res = runner.invoke(app, ["trace", str(case), "-p", PROFILE, "-o", str(result)])
    assert res.exit_code == 0, res.output
    data = json.loads(result.read_text())
    assert data["patient_zero"][0]["host"] == "ws01"
    assert len(data["edges"]) == 2

    html = tmp_path / "report.html"
    res = runner.invoke(app, ["report", str(result), "--html", str(html)])
    assert res.exit_code == 0, res.output
    page = html.read_text(encoding="utf-8")
    assert "Patient zero candidates" in page and "ws01" in page

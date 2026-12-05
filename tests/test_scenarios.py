"""Every evaluation scenario, written to disk as JSONL and read back through ingest."""

import sys

import pytest

from conftest import ROOT
from indexcase.ingest.evtx_reader import find_logs, iter_records
from indexcase.pipeline import normalize, trace

sys.path.insert(0, str(ROOT / "eval"))
from scenarios import SCENARIOS  # noqa: E402


@pytest.mark.parametrize("name", SCENARIOS)
def test_scenario_origin_and_edges(name, profile, tmp_path):
    lab = SCENARIOS[name][0]()
    lab.write(tmp_path)
    records = [rec for f in find_logs(tmp_path) for rec in iter_records(f)]
    assert len(records) == len(lab.records)

    result = trace(normalize(records, {ip: host for host, ip in lab.ips.items()}), profile)
    truth = lab.ground_truth(name)

    origins = set(truth["patient_zero"])
    ranked = [c["host"] for c in result["patient_zero"]]
    assert set(ranked[: len(origins)]) == origins

    found = {(e["src"], e["dst"]) for e in result["edges"]}
    assert found == {(e["src"], e["dst"]) for e in truth["edges"]}

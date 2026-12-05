"""Run IndexCase on every generated scenario and compare with the naive baseline.

python eval/generate.py
python eval/evaluate.py
"""

from __future__ import annotations

import json
from pathlib import Path

from rich.console import Console
from rich.table import Table

from indexcase.ingest.evtx_reader import find_logs, iter_records
from indexcase.normalize.resolve import load_static_map
from indexcase.pipeline import normalize, trace
from indexcase.profile.models import load_profile

ROOT = Path(__file__).resolve().parents[1]
SCENARIO_DIR = ROOT / "eval" / "scenarios"


def precision_recall(predicted: set, truth: set) -> tuple[float, float]:
    hit = len(predicted & truth)
    return (hit / len(predicted) if predicted else 1.0, hit / len(truth) if truth else 1.0)


def score(result: dict, truth: dict) -> dict:
    infected = {h for h, v in result["hunt"]["hosts"].items() if v["status"] == "infected"}
    edges = {(e["src"], e["dst"]) for e in result["edges"]}
    true_edges = {(e["src"], e["dst"]) for e in truth["edges"]}
    origins = set(truth["patient_zero"])
    ranked = [c["host"] for c in result["patient_zero"]]
    baseline = result["baseline"]["host"] if result["baseline"] else None

    host_p, host_r = precision_recall(infected, set(truth["infected"]))
    edge_p, edge_r = precision_recall(edges, true_edges)
    return {
        "host_p": host_p,
        "host_r": host_r,
        "edge_p": edge_p,
        "edge_r": edge_r,
        # with several true origins, every one of them has to be at the top
        "top1": set(ranked[: len(origins)]) == origins,
        "top3": origins <= set(ranked[: max(3, len(origins))]),
        "baseline": {baseline} == origins,
        "answer": ", ".join(ranked[: len(origins)]) or "-",
        "baseline_answer": baseline or "-",
    }


def run_scenario(path: Path, profile) -> dict:
    files = find_logs(path / "logs")
    records = (rec for f in files for rec in iter_records(f))
    hosts = path / "hosts.csv"
    events = normalize(records, load_static_map(hosts) if hosts.exists() else None)
    return trace(events, profile)


def main() -> None:
    profile = load_profile(ROOT / "profiles" / "labworm.yaml")
    dirs = sorted(
        (d for d in SCENARIO_DIR.iterdir() if (d / "ground_truth.json").exists()),
        key=lambda d: int(d.name[1:]),
    )
    if not dirs:
        raise SystemExit("No scenarios found. Run: python eval/generate.py")

    table = Table(title="IndexCase vs naive baseline")
    for col in ("Scenario", "Set", "Host P/R", "Edge P/R", "Top-1", "Top-3", "Baseline",
                "IndexCase says", "Baseline says", "Truth"):  # fmt: skip
        table.add_column(col)

    def mark(ok: bool) -> str:
        return "[green]yes[/green]" if ok else "[red]no[/red]"

    held_out = []
    for d in dirs:
        truth = json.loads((d / "ground_truth.json").read_text(encoding="utf-8"))
        s = score(run_scenario(d, profile), truth)
        if truth["set"] == "held-out":
            held_out.append(s)
        table.add_row(
            d.name, truth["set"],
            f"{s['host_p']:.2f} / {s['host_r']:.2f}", f"{s['edge_p']:.2f} / {s['edge_r']:.2f}",
            mark(s["top1"]), mark(s["top3"]), mark(s["baseline"]),
            s["answer"], s["baseline_answer"], ", ".join(truth["patient_zero"]),
        )  # fmt: skip

    console = Console(width=160)
    console.print(table)
    n = len(held_out)
    if n:
        top1 = sum(s["top1"] for s in held_out)
        base = sum(s["baseline"] for s in held_out)
        console.print(f"Held-out top-1: IndexCase {top1}/{n}, baseline {base}/{n}")
        console.print(
            "Synthetic logs only. These numbers show the logic works on clean, simplified "
            "records; they are not a measure of accuracy on real event logs."
        )


if __name__ == "__main__":
    main()

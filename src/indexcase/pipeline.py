"""Glue between the stages, usable from the CLI, tests and notebooks."""

from __future__ import annotations

from collections.abc import Iterable

from indexcase import __version__
from indexcase.config import DEFAULT, Config
from indexcase.correlate.chains import Correlator
from indexcase.correlate.index import EventIndex
from indexcase.graph.build import build_forest
from indexcase.graph.patient_zero import naive_baseline, rank
from indexcase.hunt.matcher import Matcher, hunt
from indexcase.normalize.mappers import normalize_record
from indexcase.normalize.resolve import apply_resolution, build_resolver
from indexcase.profile.models import MalwareProfile


def normalize(records: Iterable[dict], static_hosts: dict[str, str] | None = None) -> list[dict]:
    """Raw EVTX records -> NormalizedEvent rows with IPs resolved to hosts."""
    rows = [row for rec in records if (row := normalize_record(rec)) is not None]
    apply_resolution(rows, build_resolver(rows, static_hosts))
    rows.sort(key=lambda r: r["ts_utc"])
    return rows


def _warnings(hunt_result: dict, candidates: list[dict], nodes: list[dict]) -> list[str]:
    out = []
    if not any(h["status"] == "infected" for h in hunt_result["hosts"].values()):
        out.append("No host reached the infected threshold for this profile.")
        return out
    top = candidates[0]
    if top["kind"] not in ("infected", "suspected"):
        out.append(
            f"The top candidate {top['host']} is outside log coverage or shows no profile match. "
            f"The first infected host in its tree is {top['first_infected_host']}; "
            "treat that as the earliest observed host, not as the origin."
        )
    by_id = {n["id"]: n for n in nodes}
    if by_id[top["host"]]["first_seen_at_log_start"]:
        out.append(
            f"{top['host']} is first seen at the very start of its log. Its logs have probably "
            "rolled over, so the infection may be older than shown."
        )
    if len(candidates) > 1 and candidates[0]["score"] - candidates[1]["score"] < 0.05:
        out.append("The top two candidates are within 0.05 of each other; do not rely on rank 1.")
    return out


def trace(
    events: list[dict],
    profile: MalwareProfile,
    cfg: Config = DEFAULT,
) -> dict:
    """Run hunt, correlation, graph pruning and patient-zero ranking."""
    matcher = Matcher(profile)
    idx = EventIndex(events)
    hunt_result = hunt(events, profile, matcher, cfg)
    corr = Correlator(events, hunt_result, profile, matcher, cfg, idx)
    edges = corr.edges()
    nodes, tree, alt = build_forest(edges, hunt_result)
    candidates = rank(nodes, tree, idx, matcher, corr.unexplained_inbound(edges), cfg)

    statuses = [h["status"] for h in hunt_result["hosts"].values()]
    return {
        "indexcase_version": __version__,
        "profile": profile.name,
        "summary": {
            "events": len(events),
            "hosts_with_logs": len(hunt_result["coverage"]),
            "infected": statuses.count("infected"),
            "suspected": statuses.count("suspected"),
            "edges": len(tree),
        },
        "warnings": _warnings(hunt_result, candidates, nodes),
        "patient_zero": candidates,
        "baseline": naive_baseline(hunt_result),
        "nodes": nodes,
        "edges": tree,
        "alt_parents": alt,
        "candidate_edges": [e for e in edges if e["label"] == "candidate"],
        "hunt": hunt_result,
    }

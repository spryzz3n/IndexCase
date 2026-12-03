from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from indexcase.hunt.matcher import hunt as run_hunt
from indexcase.ingest.evtx_reader import find_logs, iter_records
from indexcase.normalize.resolve import load_static_map
from indexcase.normalize.schema import read_events, write_events
from indexcase.pipeline import normalize
from indexcase.pipeline import trace as run_trace
from indexcase.profile.models import load_profile
from indexcase.report.html import write_html
from indexcase.report.json_out import read_json, write_json

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Trace malware propagation and identify patient zero in Active Directory.",
)
console = Console()

_STYLE = {"infected": "green", "suspected": "yellow", "confirmed": "green", "probable": "yellow"}


def _tag(text: str) -> str:
    style = _STYLE.get(text, "dim")
    return f"[{style}]{text}[/{style}]"


@app.command()
def ingest(
    evtx_dir: Path = typer.Argument(
        ..., exists=True, help="Folder of .evtx or .jsonl logs (searched recursively)."
    ),
    out: Path = typer.Option(Path("case.parquet"), "--out", "-o"),
    hosts_map: Path | None = typer.Option(
        None, "--hosts-map", exists=True, help="CSV of ip,host from DHCP or DNS."
    ),
) -> None:
    """Parse event logs into one normalized Parquet case file."""
    files = find_logs(evtx_dir)
    if not files:
        console.print(f"[red]No .evtx or .jsonl files under {evtx_dir}[/red]")
        raise typer.Exit(1)

    def records():
        for f in files:
            n = 0
            try:
                for rec in iter_records(f):
                    n += 1
                    yield rec
            except Exception as exc:  # a damaged file should not stop the case
                console.print(f"[yellow]{f.name}: stopped after {n:,} records ({exc})[/yellow]")
            else:
                console.print(f"{f.name}: {n:,} records")

    rows = normalize(records(), load_static_map(hosts_map) if hosts_map else None)
    write_events(rows, out)
    hosts = {r["host"] for r in rows}
    console.print(f"Wrote {len(rows):,} normalized events from {len(hosts)} hosts to {out}")


@app.command()
def hunt(
    case: Path = typer.Argument(..., exists=True),
    profile: Path = typer.Option(..., "--profile", "-p", exists=True),
    out: Path | None = typer.Option(None, "--out", "-o", help="Write hunt.json here."),
) -> None:
    """List hosts that match the malware profile, with first-seen time."""
    result = run_hunt(read_events(case), load_profile(profile))
    table = Table(title=f"Hosts matching {result['profile']}")
    for col in ("Host", "Status", "Score", "First seen (UTC)", "Indicators"):
        table.add_column(col)
    for host, h in result["hosts"].items():
        first = h["t_first_seen"]
        if h["first_seen_at_log_start"]:
            first += " [red](log start)[/red]"
        inds = ", ".join(m["indicator"] for m in h["matches"])
        table.add_row(host, _tag(h["status"]), f"{h['score']:.2f}", first, inds)
    console.print(table)
    if out:
        write_json(result, out)
        console.print(f"Wrote {out}")


@app.command()
def trace(
    case: Path = typer.Argument(..., exists=True),
    profile: Path = typer.Option(..., "--profile", "-p", exists=True),
    out: Path = typer.Option(Path("result.json"), "--out", "-o"),
) -> None:
    """Reconstruct propagation edges and rank patient zero candidates."""
    result = run_trace(read_events(case), load_profile(profile))
    write_json(result, out)

    edges = Table(title="Propagation edges")
    for col in ("Source", "Target", "Technique", "Label", "Score", "Executed (UTC)"):
        edges.add_column(col)
    for e in result["edges"]:
        edges.add_row(
            e["src"], e["dst"], e["technique_name"], _tag(e["label"]),
            f"{e['score']:.2f}", e["t_exec"].strftime("%Y-%m-%d %H:%M:%S"),
        )  # fmt: skip
    console.print(edges)

    ranking = Table(title="Patient zero candidates")
    for col in ("#", "Host", "Kind", "Score", "Why"):
        ranking.add_column(col)
    for c in result["patient_zero"]:
        ranking.add_row(
            str(c["rank"]), c["host"], _tag(c["kind"]), f"{c['score']:.2f}", c["reason"]
        )
    console.print(ranking)

    if result["baseline"]:
        console.print(f"Naive baseline (earliest infected host): {result['baseline']['host']}")
    for w in result["warnings"]:
        console.print(f"[red]Warning:[/red] {w}")
    console.print(f"Wrote {out}")


@app.command()
def report(
    result: Path = typer.Argument(..., exists=True),
    html: Path = typer.Option(Path("report.html"), "--html"),
) -> None:
    """Render result.json as a static HTML report."""
    write_html(read_json(result), html)
    console.print(f"Wrote {html}")


if __name__ == "__main__":
    app()

"""Static, self-contained HTML report rendered from result.json."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape


def _tree(result: dict) -> list[dict]:
    """Nested {node, edge, children} structure for the propagation forest."""
    nodes = {n["id"]: n for n in result["nodes"]}
    children: dict[str, list[dict]] = defaultdict(list)
    for e in result["edges"]:
        children[e["src"]].append(e)

    def build(name: str, edge: dict | None) -> dict:
        kids = sorted(children.get(name, []), key=lambda e: e["t_exec"])
        return {
            "node": nodes[name],
            "edge": edge,
            "children": [build(e["dst"], e) for e in kids],
        }

    roots = [n for n in result["nodes"] if n["parent"] is None]
    roots.sort(key=lambda n: (n["t_first_seen"] is None, n["t_first_seen"] or "", n["id"]))
    return [build(n["id"], None) for n in roots]


def render_html(result: dict) -> str:
    env = Environment(
        loader=PackageLoader("indexcase.report", "templates"),
        autoescape=select_autoescape(["html", "j2"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    return env.get_template("report.html.j2").render(r=result, forest=_tree(result))


def write_html(result: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html(result), encoding="utf-8")

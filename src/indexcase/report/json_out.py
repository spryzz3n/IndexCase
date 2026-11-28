from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from indexcase.timeutil import iso


def _default(obj):
    if isinstance(obj, datetime):
        return iso(obj)
    raise TypeError(f"not JSON serializable: {type(obj).__name__}")


def dumps(data: dict) -> str:
    return json.dumps(data, indent=2, default=_default)


def write_json(data: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dumps(data), encoding="utf-8")


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))

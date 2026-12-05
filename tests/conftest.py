from pathlib import Path

import pytest

from indexcase.pipeline import normalize, trace
from indexcase.profile.models import load_profile

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def profile():
    return load_profile(ROOT / "profiles" / "labworm.yaml")


@pytest.fixture
def run(profile):
    def _run(lab):
        return trace(normalize(lab.records), profile)

    return _run


def edge(result: dict, src: str, dst: str) -> dict:
    for e in result["edges"]:
        if (e["src"], e["dst"]) == (src, dst):
            return e
    found = [(e["src"], e["dst"], e["label"]) for e in result["edges"]]
    raise AssertionError(f"no edge {src} -> {dst}; have {found}")

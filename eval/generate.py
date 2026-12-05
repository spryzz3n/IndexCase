"""Write every scenario to eval/scenarios/<id>/ as JSONL logs plus ground truth.

python eval/generate.py
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from scenarios import SCENARIOS

OUT = Path(__file__).resolve().parent / "scenarios"


def main() -> None:
    for name, (build, split, description) in SCENARIOS.items():
        lab = build()
        target = OUT / name
        if target.exists():
            shutil.rmtree(target)
        lab.write(target / "logs")

        truth = lab.ground_truth(name)
        truth["set"] = split
        truth["description"] = description
        (target / "ground_truth.json").write_text(json.dumps(truth, indent=2), encoding="utf-8")

        # what an analyst would export from DHCP: every domain host, never the attacker
        hosts = "".join(f"{ip},{host}\n" for host, ip in sorted(lab.ips.items()))
        (target / "hosts.csv").write_text(hosts, encoding="utf-8")
        print(f"{name}: {len(lab.records):>5} records  {description}")


if __name__ == "__main__":
    main()

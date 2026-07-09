from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gyges.gpu import probe_piranha, write_json  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Probe CUDA and Piranha for Gyges GPU runs")
    parser.add_argument("--piranha-home", type=Path)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts" / "gpu" / "probe.json")
    args = parser.parse_args()

    result = probe_piranha(args.piranha_home)
    write_json(args.output, asdict(result))
    print(json.dumps(asdict(result), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

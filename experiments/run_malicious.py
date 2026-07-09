from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gyges.malicious import MaliciousConfig, run_malicious  # noqa: E402


def load_cases(path: Path | None) -> list[dict[str, Any]]:
    if path is None:
        return [{"name": "malicious-demo", "scenario": "all"}]
    data = json.loads(path.read_text(encoding="utf-8"))
    return data.get("runs", [data])


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Gyges malicious-state scenarios")
    parser.add_argument("--config", type=Path, default=ROOT / "experiments" / "configs" / "malicious-smoke.json")
    args = parser.parse_args()

    results = []
    for case in load_cases(args.config):
        name = case.get("name", "malicious-demo")
        clients = int(case.get("clients", 8))
        message_bytes = int(case.get("message_bytes", 32))
        if clients <= 0:
            raise SystemExit("malicious clients must be positive")
        if message_bytes <= 0:
            raise SystemExit("malicious message_bytes must be positive")
        config = MaliciousConfig(
            name=name,
            clients=clients,
            message_bytes=message_bytes,
            seed=int(case.get("seed", 0x4759474553)),
            output_dir=ROOT / "artifacts" / "malicious" / name,
            scenario=case.get("scenario", "all"),
        )
        results.append(run_malicious(config))
    print(json.dumps(results, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

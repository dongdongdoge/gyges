from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gyges.gpu import GpuRunConfig, run_gpu  # noqa: E402


def load_cases(path: Path | None) -> list[dict[str, Any]]:
    if path is None:
        return [
            {
                "name": "gpu-piranha",
                "clients": 100_000,
                "message_bytes": 8,
                "iterations": 3,
            }
        ]
    data = json.loads(path.read_text(encoding="utf-8"))
    return data.get("runs", [data])


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Gyges GPU experiments through Piranha")
    parser.add_argument("--config", type=Path, default=ROOT / "experiments" / "configs" / "gpu-smoke.json")
    parser.add_argument("--piranha-home", type=Path)
    parser.add_argument("--party-ips", default="127.0.0.1,127.0.0.1,127.0.0.1,127.0.0.1")
    parser.add_argument("--gpus", default="")
    parser.add_argument("--timeout-seconds", type=float, default=600.0)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--install-adapter", action="store_true")
    parser.add_argument("--require", action="store_true")
    parser.add_argument("--jobs", type=int, default=8)
    args = parser.parse_args()

    party_ips = [item.strip() for item in args.party_ips.split(",") if item.strip()]
    if len(party_ips) != 4:
        raise SystemExit("--party-ips must contain exactly four addresses")
    gpus = [item.strip() for item in args.gpus.split(",") if item.strip()]

    results = []
    for case in load_cases(args.config):
        name = case.get("name", "gpu-piranha")
        clients = int(case.get("clients", case.get("n", 100_000)))
        message_bytes = int(case.get("message_bytes", 8))
        if clients <= 0:
            raise SystemExit("GPU clients/n must be positive")
        if message_bytes <= 0:
            raise SystemExit("GPU message_bytes must be positive")
        config = GpuRunConfig(
            name=name,
            clients=clients,
            message_bytes=message_bytes,
            iterations=max(1, int(case.get("iterations", 3))),
            piranha_home=args.piranha_home,
            output_dir=ROOT / "artifacts" / "gpu" / name,
            party_ips=party_ips,
            gpus=gpus,
            timeout_seconds=max(1.0, args.timeout_seconds),
            build=args.build,
            install_adapter=args.install_adapter,
            require=args.require,
            jobs=max(1, args.jobs),
        )
        results.append(run_gpu(config))

    print(json.dumps(results, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

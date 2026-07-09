from __future__ import annotations

import argparse
import csv
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "build" / "gyges_core"
RESULTS = ROOT / "artifacts" / "results"


def ensure_core() -> None:
    if CORE.exists():
        return
    subprocess.run(["make"], cwd=ROOT, check=True)


def validate_csv(path: Path) -> None:
    with path.open("r", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        raise SystemExit(f"{path} is empty")
    if "gpu_seconds" in rows[0]:
        validate_gpu_csv(path, rows)
        return
    for i, row in enumerate(rows):
        if row["online_server_comm_mb"] not in {"0", "0.000000"}:
            raise SystemExit(f"{path}: row {i} violates silent online communication")
        if row["shuffle_valid"].lower() != "true":
            raise SystemExit(f"{path}: row {i} shuffle validation failed")
        if row["trace_valid"].lower() != "true":
            raise SystemExit(f"{path}: row {i} trace validation failed")
        if row.get("party_projection_valid", "true").lower() != "true":
            raise SystemExit(f"{path}: row {i} party projection validation failed")


def validate_gpu_csv(path: Path, rows: list[dict[str, str]]) -> None:
    for i, row in enumerate(rows):
        if row.get("backend") != "piranha-p-fantasticfour":
            raise SystemExit(f"{path}: row {i} is not a Piranha/P-FantasticFour result")
        if row.get("sparsity") != "w/o-sparsity":
            raise SystemExit(f"{path}: row {i} is not labeled as the expected GPU path")
        if float(row["gpu_seconds"]) <= 0:
            raise SystemExit(f"{path}: row {i} has non-positive GPU time")
        if row.get("correctness_valid", "false").lower() != "true":
            raise SystemExit(f"{path}: row {i} did not pass GPU correctness checks")


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate Gyges artifact outputs")
    parser.add_argument("--skip-csv", action="store_true")
    args = parser.parse_args()

    ensure_core()
    subprocess.run([str(CORE), "selftest"], cwd=ROOT, check=True)

    if not args.skip_csv:
        csvs = sorted(RESULTS.glob("*.csv"))
        if not csvs:
            raise SystemExit("no result CSV files found; run experiments/run_all.py first")
        for path in csvs:
            validate_csv(path)
    print("validation: ok")


if __name__ == "__main__":
    main()

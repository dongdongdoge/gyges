from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "build" / "gyges_core"
RESULTS = ROOT / "artifacts" / "results"
TABLES = ROOT / "artifacts" / "tables"


def ensure_core() -> None:
    if CORE.exists():
        return
    subprocess.run(["make"], cwd=ROOT, check=True)


def run_case(case: dict[str, Any]) -> dict[str, Any]:
    cmd = [
        str(CORE),
        "run",
        "--n",
        str(case["n"]),
        "--message-bytes",
        str(case["message_bytes"]),
    ]
    if "alpha" in case:
        cmd.extend(["--alpha", str(case["alpha"])])
    cmd.extend(
        [
        "--threads",
        str(case.get("threads", 1)),
        "--party",
        str(case.get("party", 0)),
        "--trace-row",
        str(case.get("trace_row", 0)),
        "--reports",
        str(case.get("reports", 1)),
        "--threshold",
        str(case.get("threshold", 1)),
        ]
    )
    if case.get("verify_protocol_trace"):
        cmd.append("--verify-protocol-trace")
    if case.get("precompute_bpc") is False:
        cmd.append("--stream-bpc")
    if case.get("inject_client_fault"):
        cmd.append("--inject-client-fault")
    if case.get("inject_server_fault"):
        cmd.append("--inject-server-fault")
    if case.get("policy_accept") is False:
        cmd.append("--policy-reject")
    completed = subprocess.run(cmd, cwd=ROOT, check=True, text=True, capture_output=True)
    return json.loads(completed.stdout)


def write_markdown(path: Path, rows: list[dict[str, Any]]) -> None:
    headers = [
        "n",
        "message_bytes",
        "alpha",
        "threads",
        "shuffle_party",
        "precompute_bpc",
        "bpc_provider",
        "offline_comm_actual_bytes",
        "offline_comm_actual_mb",
        "message_upload_comm_bytes",
        "message_upload_comm_mb",
        "commitment_comm_bytes",
        "commitment_comm_mb",
        "online_server_comm_mb",
        "shuffle_seconds",
        "full_protocol_validation_seconds",
        "trace_seconds",
        "trace_comm_bytes",
        "trace_comm_mb",
        "reports",
        "report_threshold",
        "policy_accept",
        "trace_aborted",
        "party_projection_valid",
        "shuffle_valid",
        "trace_valid",
    ]
    with path.open("w", encoding="utf-8") as f:
        f.write("| " + " | ".join(headers) + " |\n")
        f.write("| " + " | ".join(["---"] * len(headers)) + " |\n")
        for row in rows:
            f.write("| " + " | ".join(str(row[h]) for h in headers) + " |\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Gyges artifact experiments")
    parser.add_argument("--config", default="experiments/configs/quick.json")
    args = parser.parse_args()

    config_path = (ROOT / args.config).resolve()
    config = json.loads(config_path.read_text(encoding="utf-8"))
    name = config["name"]

    ensure_core()
    RESULTS.mkdir(parents=True, exist_ok=True)
    TABLES.mkdir(parents=True, exist_ok=True)

    rows: list[dict[str, Any]] = []
    for case in config["runs"]:
        alpha_label = case.get("alpha", "default")
        print(
            f"[gyges] running n={case['n']} bytes={case['message_bytes']} alpha={alpha_label}",
            file=sys.stderr,
        )
        rows.append(run_case(case))

    csv_path = RESULTS / f"{name}.csv"
    md_path = TABLES / f"{name}.md"
    with csv_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    write_markdown(md_path, rows)
    print(f"wrote {csv_path}")
    print(f"wrote {md_path}")


if __name__ == "__main__":
    main()

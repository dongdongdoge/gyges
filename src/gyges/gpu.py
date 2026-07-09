from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import subprocess
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
PIRANHA_REPO = "https://github.com/ucbrise/piranha.git"
PIRANHA_COMMIT = "dfbcb59d4e24ab69eb3606b49a102e602fdbee87"
ADAPTER_SOURCE = ROOT / "gpu" / "piranha" / "Gyges.cu"
RESULTS = ROOT / "artifacts" / "results"
TABLES = ROOT / "artifacts" / "tables"


@dataclass(frozen=True)
class GpuRunConfig:
    name: str
    clients: int
    message_bytes: int
    iterations: int
    piranha_home: Path | None
    output_dir: Path
    party_ips: list[str]
    gpus: list[str]
    timeout_seconds: float
    build: bool = False
    install_adapter: bool = False
    require: bool = False
    jobs: int = 8


@dataclass
class ProbeResult:
    cuda_available: bool
    piranha_home: str | None
    piranha_binary: str | None
    piranha_commit: str | None
    piranha_adapter_installed: bool
    can_run: bool
    reasons: list[str] = field(default_factory=list)
    tools: dict[str, Any] = field(default_factory=dict)


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def run_capture(cmd: list[str], *, cwd: Path | None = None, timeout: float = 10.0) -> dict[str, Any]:
    try:
        completed = subprocess.run(
            cmd,
            cwd=cwd,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return {"found": False, "returncode": None, "stdout": "", "stderr": ""}
    except subprocess.TimeoutExpired as exc:
        return {
            "found": True,
            "returncode": None,
            "stdout": exc.stdout or "",
            "stderr": (exc.stderr or "") + "\nTIMEOUT",
        }
    return {
        "found": True,
        "returncode": completed.returncode,
        "stdout": completed.stdout.strip(),
        "stderr": completed.stderr.strip(),
    }


def resolve_piranha_home(path: Path | None) -> Path | None:
    if path is not None:
        return path.expanduser().resolve()
    env = os.environ.get("PIRANHA_HOME")
    if env:
        return Path(env).expanduser().resolve()
    candidate = ROOT / "third_party" / "piranha"
    return candidate.resolve() if candidate.exists() else None


def piranha_binary(piranha_home: Path | None) -> Path | None:
    if piranha_home is None:
        return None
    candidate = piranha_home / "piranha"
    return candidate if candidate.exists() else None


def piranha_git_commit(piranha_home: Path | None) -> str | None:
    if piranha_home is None or not (piranha_home / ".git").exists():
        return None
    result = run_capture(["git", "rev-parse", "HEAD"], cwd=piranha_home)
    if result["returncode"] != 0:
        return None
    return result["stdout"].strip()


def detect_cuda() -> tuple[bool, dict[str, Any], list[str]]:
    reasons: list[str] = []
    tools: dict[str, Any] = {}
    nvcc = shutil.which("nvcc")
    nvidia_smi = shutil.which("nvidia-smi")
    tools["nvcc"] = {"path": nvcc, **run_capture([nvcc, "--version"])} if nvcc else {"path": None}
    tools["nvidia_smi"] = (
        {"path": nvidia_smi, **run_capture([nvidia_smi, "-L"])}
        if nvidia_smi
        else {"path": None}
    )
    cuda_available = bool(
        nvcc
        and nvidia_smi
        and tools["nvcc"].get("returncode") == 0
        and tools["nvidia_smi"].get("returncode") == 0
    )
    if not nvcc:
        reasons.append("nvcc was not found")
    if not nvidia_smi:
        reasons.append("nvidia-smi was not found")
    if nvcc and tools["nvcc"].get("returncode") != 0:
        reasons.append("nvcc did not run successfully")
    if nvidia_smi and tools["nvidia_smi"].get("returncode") != 0:
        reasons.append("nvidia-smi did not report an NVIDIA GPU")
    return cuda_available, tools, reasons


def probe_piranha(path: Path | None = None) -> ProbeResult:
    home = resolve_piranha_home(path)
    cuda_available, tools, reasons = detect_cuda()
    binary = piranha_binary(home)
    commit = piranha_git_commit(home)
    adapter = home / "src" / "test" / "Gyges.cu" if home is not None else None

    if home is None:
        reasons.append("PIRANHA_HOME is not set and third_party/piranha is absent")
    elif not (home / "Makefile").exists():
        reasons.append(f"{home} does not look like a Piranha checkout")
    if home is not None and not (home / "src" / "mpc" / "FPC.h").exists():
        reasons.append("Piranha P-FantasticFour header src/mpc/FPC.h is missing")
    if binary is None:
        reasons.append("Piranha binary was not built")
    if adapter is None or not adapter.exists():
        reasons.append("Gyges Piranha adapter src/test/Gyges.cu is not installed")

    can_run = cuda_available and home is not None and binary is not None and adapter is not None and adapter.exists()
    return ProbeResult(
        cuda_available=cuda_available,
        piranha_home=str(home) if home is not None else None,
        piranha_binary=str(binary) if binary is not None else None,
        piranha_commit=commit,
        piranha_adapter_installed=bool(adapter and adapter.exists()),
        can_run=can_run,
        reasons=reasons,
        tools=tools,
    )


def install_piranha_adapter(piranha_home: Path) -> dict[str, Any]:
    piranha_home = piranha_home.expanduser().resolve()
    if not (piranha_home / "src" / "test" / "unitTests.h").exists():
        raise SystemExit(f"{piranha_home} does not look like a Piranha checkout")
    if not ADAPTER_SOURCE.exists():
        raise SystemExit(f"missing adapter source: {ADAPTER_SOURCE}")
    destination = piranha_home / "src" / "test" / "Gyges.cu"
    destination.write_text(ADAPTER_SOURCE.read_text(encoding="utf-8"), encoding="utf-8")
    metadata = {
        "adapter": "Gyges.cu",
        "destination": str(destination),
        "piranha_repo": PIRANHA_REPO,
        "recommended_commit": PIRANHA_COMMIT,
        "build_flags": "-DFLOAT_PRECISION=0 -DFOURPC",
        "gtest_filter": "GygesTest.FourPartyPi4PS64",
    }
    write_json(piranha_home / "gyges_piranha_integration.json", metadata)
    return metadata


def build_piranha(piranha_home: Path, *, jobs: int) -> None:
    cmd = [
        "make",
        f"-j{jobs}",
        'PIRANHA_FLAGS=-DFLOAT_PRECISION=0 -DFOURPC',
    ]
    subprocess.run(cmd, cwd=piranha_home, check=True)


def make_piranha_config(config: GpuRunConfig) -> dict[str, Any]:
    return {
        "num_parties": 4,
        "party_ips": config.party_ips,
        "party_users": [],
        "run_unit_tests": True,
        "unit_test_only": True,
        "debug_print": False,
        "debug_overflow": False,
        "debug_sqrt": False,
        "run_name": config.name,
        "network": "files/models/secureml-norelu.json",
        "custom_epochs": True,
        "custom_epoch_count": 1,
        "custom_iterations": True,
        "custom_iteration_count": 1,
        "custom_batch_size": True,
        "custom_batch_size_count": 1,
        "nn_seed": 343934585,
        "preload": False,
        "preload_path": "",
        "lr_schedule": [3],
        "test_only": True,
        "inference_only": True,
        "no_test": True,
        "last_test": False,
        "iteration_snapshots": False,
        "test_iteration_snapshots": False,
        "epoch_snapshots": False,
        "eval_accuracy": False,
        "eval_inference_stats": False,
        "eval_train_stats": False,
        "eval_fw_peak_memory": False,
        "eval_bw_peak_memory": False,
        "eval_epoch_stats": False,
        "print_activations": False,
        "print_deltas": False,
        "debug_all_forward": False,
        "debug_all_backward": False,
    }


def make_workload(config: GpuRunConfig) -> dict[str, Any]:
    chunks = max(1, (config.message_bytes + 7) // 8)
    lanes = config.clients * chunks
    return {
        "name": config.name,
        "protocol": "Pi_Scale vertical -> Pi_4PS",
        "backend": "piranha-p-fantasticfour",
        "parties": 4,
        "clients": config.clients,
        "message_bytes": config.message_bytes,
        "message_chunks_64bit": chunks,
        "device_lanes_64bit": lanes,
        "iterations": config.iterations,
        "sparsity": "w/o-sparsity",
        "bpc_operand_bits": 64,
        "message_operand_bits": 64,
        "workload_mapping": {
            "framework": "Piranha",
            "protocol_layer": "P-FantasticFour",
            "kernel": "64-bit integer",
        },
    }


def launch_piranha(config: GpuRunConfig, probe: ProbeResult) -> dict[str, Any]:
    if probe.piranha_home is None or probe.piranha_binary is None:
        raise RuntimeError("Piranha is not runnable")

    piranha_home = Path(probe.piranha_home)
    binary = Path(probe.piranha_binary)
    run_config = make_piranha_config(config)
    workload = make_workload(config)
    config_path = config.output_dir / "piranha_config.json"
    workload_path = config.output_dir / "gyges_gpu_workload.json"
    result_path = config.output_dir / "gyges_gpu_result.jsonl"
    write_json(config_path, run_config)
    write_json(workload_path, workload)
    if result_path.exists():
        result_path.unlink()

    processes: list[tuple[int, subprocess.Popen[str], Path]] = []
    env_base = os.environ.copy()
    env_base.update(
        {
            "PIRANHA_GYGES_N": str(config.clients),
            "PIRANHA_GYGES_MESSAGE_BYTES": str(config.message_bytes),
            "PIRANHA_GYGES_ITERATIONS": str(config.iterations),
            "PIRANHA_GYGES_OUT": str(result_path),
            "PIRANHA_GYGES_WORKLOAD": str(workload_path),
        }
    )

    start = time.perf_counter()
    for party in [3, 2, 1, 0]:
        env = env_base.copy()
        if config.gpus:
            env["CUDA_VISIBLE_DEVICES"] = config.gpus[party % len(config.gpus)]
        log_path = config.output_dir / f"piranha-party-{party}.log"
        log_handle = log_path.open("w", encoding="utf-8")
        cmd = [
            str(binary),
            "-p",
            str(party),
            "-c",
            str(config_path),
            "--gtest_filter=GygesTest.FourPartyPi4PS64",
        ]
        proc = subprocess.Popen(
            cmd,
            cwd=piranha_home,
            env=env,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            text=True,
        )
        log_handle.close()
        processes.append((party, proc, log_path))
        time.sleep(0.15)

    deadline = time.perf_counter() + config.timeout_seconds
    failures: list[str] = []
    for party, proc, log_path in processes:
        remaining = max(0.1, deadline - time.perf_counter())
        try:
            code = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            proc.kill()
            failures.append(f"P{party} timed out after {config.timeout_seconds:.1f}s")
            continue
        if code != 0:
            failures.append(f"P{party} exited with code {code}; see {log_path}")

    elapsed = time.perf_counter() - start
    result_records: list[dict[str, Any]] = []
    if result_path.exists():
        for raw in result_path.read_text(encoding="utf-8").splitlines():
            if raw.strip():
                result_records.append(json.loads(raw))

    if failures:
        raise RuntimeError("; ".join(failures))
    if not result_records:
        raise RuntimeError("Piranha run completed but did not write a Gyges GPU result")

    best = min(result_records, key=lambda row: float(row["gpu_seconds"]))
    best["elapsed_seconds"] = elapsed
    best["workload"] = workload
    return best


def write_gpu_csv(path: Path, row: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    clients = int(row["clients"])
    seconds = float(row["gpu_seconds"])
    throughput = (clients * 60.0 / seconds) / 10_000_000.0 if seconds > 0 else 0.0
    fields = [
        "name",
        "backend",
        "protocol",
        "n",
        "message_bytes",
        "chunks",
        "parties",
        "servers_per_party",
        "sparsity",
        "gpu_seconds",
        "throughput_1e7_entries_per_min",
        "iterations",
        "correctness_valid",
        "piranha_commit",
        "status",
    ]
    out_row = {
        "name": row.get("name", "gpu-piranha"),
        "backend": "piranha-p-fantasticfour",
        "protocol": "Pi_4PS/Pi_Scale",
        "n": clients,
        "message_bytes": row["message_bytes"],
        "chunks": row["chunks"],
        "parties": 4,
        "servers_per_party": 1,
        "sparsity": "w/o-sparsity",
        "gpu_seconds": f"{seconds:.9f}",
        "throughput_1e7_entries_per_min": f"{throughput:.9f}",
        "iterations": row["iterations"],
        "correctness_valid": str(bool(row.get("correctness_valid", False))).lower(),
        "piranha_commit": row.get("piranha_commit", ""),
        "status": "ran",
    }
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerow(out_row)


def run_gpu(config: GpuRunConfig) -> dict[str, Any]:
    config.output_dir.mkdir(parents=True, exist_ok=True)
    if config.install_adapter:
        home = resolve_piranha_home(config.piranha_home)
        if home is None:
            raise SystemExit("cannot install adapter: pass --piranha-home or set PIRANHA_HOME")
        install_piranha_adapter(home)
    probe = probe_piranha(config.piranha_home)
    write_json(config.output_dir / "gpu-probe.json", asdict(probe))

    if config.build:
        if probe.piranha_home is None:
            raise SystemExit("cannot build Piranha without --piranha-home or PIRANHA_HOME")
        build_piranha(Path(probe.piranha_home), jobs=config.jobs)
        probe = probe_piranha(config.piranha_home)
        write_json(config.output_dir / "gpu-probe.json", asdict(probe))

    if not probe.can_run:
        status = {
            "name": config.name,
            "status": "requires-external",
            "reason": "; ".join(probe.reasons),
            "probe": asdict(probe),
        }
        write_json(config.output_dir / "status.json", status)
        if config.require:
            raise SystemExit(status["reason"])
        return status

    result = launch_piranha(config, probe)
    result["name"] = config.name
    result["piranha_commit"] = probe.piranha_commit or ""
    result["status"] = "ran"
    write_json(config.output_dir / "status.json", result)
    write_gpu_csv(RESULTS / "gpu-piranha.csv", result)
    return result


def build_probe_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Probe CUDA and Piranha/P-FantasticFour")
    parser.add_argument("--piranha-home", type=Path)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts" / "gpu" / "probe.json")
    return parser


def build_install_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Install the Gyges adapter into a Piranha checkout")
    parser.add_argument("--piranha-home", type=Path, required=True)
    return parser


def build_run_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run the Gyges GPU path through Piranha")
    parser.add_argument("--name", default="gpu-piranha")
    parser.add_argument("--clients", type=int, default=100_000)
    parser.add_argument("--message-bytes", type=int, default=8)
    parser.add_argument("--iterations", type=int, default=3)
    parser.add_argument("--piranha-home", type=Path)
    parser.add_argument("--party-ips", default="127.0.0.1,127.0.0.1,127.0.0.1,127.0.0.1")
    parser.add_argument("--gpus", default="", help="comma-separated CUDA_VISIBLE_DEVICES assignment")
    parser.add_argument("--timeout-seconds", type=float, default=600.0)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--install-adapter", action="store_true")
    parser.add_argument("--require", action="store_true")
    parser.add_argument("--jobs", type=int, default=8)
    parser.add_argument("--output-dir", type=Path)
    return parser


def config_from_args(args: argparse.Namespace) -> GpuRunConfig:
    if args.clients <= 0:
        raise SystemExit("--clients must be positive")
    if args.message_bytes <= 0:
        raise SystemExit("--message-bytes must be positive")
    party_ips = [item.strip() for item in args.party_ips.split(",") if item.strip()]
    if len(party_ips) != 4:
        raise SystemExit("--party-ips must contain exactly four addresses")
    output_dir = args.output_dir or (ROOT / "artifacts" / "gpu" / args.name)
    gpus = [item.strip() for item in args.gpus.split(",") if item.strip()]
    return GpuRunConfig(
        name=args.name,
        clients=args.clients,
        message_bytes=args.message_bytes,
        iterations=max(1, args.iterations),
        piranha_home=args.piranha_home,
        output_dir=output_dir,
        party_ips=party_ips,
        gpus=gpus,
        timeout_seconds=max(1.0, args.timeout_seconds),
        build=args.build,
        install_adapter=args.install_adapter,
        require=args.require,
        jobs=max(1, args.jobs),
    )

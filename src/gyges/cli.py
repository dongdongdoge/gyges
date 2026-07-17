from __future__ import annotations

import argparse
import json
import subprocess
from dataclasses import asdict
from pathlib import Path

from gyges.flow import (
    build_arg_parser as build_flow_arg_parser,
    config_from_args as flow_config_from_args,
    run_flow,
)
from gyges.network import (
    build_arg_parser as build_network_arg_parser,
    build_distributed_arg_parser,
    build_relay_arg_parser,
    config_from_args as network_config_from_args,
    helper_client_from_args,
    parse_nodes,
    run_distributed,
    run_local_cluster,
    run_network,
    serve_relay,
)
from gyges.helper import build_arg_parser as build_helper_arg_parser, serve_helper
from gyges.gpu import (
    build_install_arg_parser as build_gpu_install_arg_parser,
    build_probe_arg_parser as build_gpu_probe_arg_parser,
    build_run_arg_parser as build_gpu_run_arg_parser,
    config_from_args as gpu_config_from_args,
    install_piranha_adapter,
    probe_piranha,
    run_gpu,
    write_json as write_gpu_json,
)
from gyges.malicious import (
    build_arg_parser as build_malicious_arg_parser,
    config_from_args as malicious_config_from_args,
    run_malicious,
)
from gyges.tdx import (
    build_probe_arg_parser as build_tdx_probe_arg_parser,
    probe_from_args,
)


ROOT = Path(__file__).resolve().parents[2]
CORE = ROOT / "build" / "gyges_core"


def ensure_core() -> None:
    if CORE.exists():
        return
    subprocess.run(["make"], cwd=ROOT, check=True)


def run_core(args: list[str]) -> None:
    ensure_core()
    cmd = [str(CORE)] + (args if args else ["selftest"])
    subprocess.run(cmd, cwd=ROOT, check=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Gyges protocol runner")
    parser.add_argument("command", nargs="?")
    parser.add_argument("args", nargs=argparse.REMAINDER)
    ns = parser.parse_args()

    if ns.command == "flow":
        flow_parser = build_flow_arg_parser()
        flow_args = flow_parser.parse_args(ns.args)
        result = run_flow(flow_config_from_args(flow_args))
        print(json.dumps(result, indent=2, sort_keys=True))
        return

    if ns.command == "network":
        network_parser = build_network_arg_parser()
        network_args = network_parser.parse_args(ns.args)
        result = run_network(network_config_from_args(network_args))
        print(json.dumps(result, indent=2, sort_keys=True))
        return

    if ns.command == "cluster":
        cluster_parser = build_network_arg_parser()
        cluster_parser.description = "Run Gyges with four relay subprocesses"
        cluster_args = cluster_parser.parse_args(ns.args)
        result = run_local_cluster(network_config_from_args(cluster_args))
        print(json.dumps(result, indent=2, sort_keys=True))
        return

    if ns.command == "distributed":
        distributed_parser = build_distributed_arg_parser()
        distributed_args = distributed_parser.parse_args(ns.args)
        result = run_distributed(
            network_config_from_args(distributed_args),
            parse_nodes(distributed_args.nodes),
            helper_client_from_args(distributed_args),
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return

    if ns.command == "helper":
        helper_parser = build_helper_arg_parser()
        helper_args = helper_parser.parse_args(ns.args)
        serve_helper(
            host=helper_args.host,
            port=helper_args.port,
            mode=helper_args.mode,
            ready_file=helper_args.ready_file,
            tls_certificate=helper_args.tls_cert,
            tls_private_key=helper_args.tls_key,
            relay_ca=helper_args.relay_ca,
        )
        return

    if ns.command == "tdx-probe":
        probe_parser = build_tdx_probe_arg_parser()
        probe_args = probe_parser.parse_args(ns.args)
        print(json.dumps(probe_from_args(probe_args), indent=2, sort_keys=True))
        return

    if ns.command == "relay":
        relay_parser = build_relay_arg_parser()
        relay_args = relay_parser.parse_args(ns.args)
        serve_relay(
            party=relay_args.party,
            host=relay_args.host,
            port=relay_args.port,
            ready_file=relay_args.ready_file,
            tls_certificate=relay_args.tls_cert,
            tls_private_key=relay_args.tls_key,
        )
        return

    if ns.command == "gpu-probe":
        probe_parser = build_gpu_probe_arg_parser()
        probe_args = probe_parser.parse_args(ns.args)
        result = probe_piranha(probe_args.piranha_home)
        write_gpu_json(probe_args.output, asdict(result))
        print(json.dumps(asdict(result), indent=2, sort_keys=True))
        return

    if ns.command == "gpu-install":
        install_parser = build_gpu_install_arg_parser()
        install_args = install_parser.parse_args(ns.args)
        result = install_piranha_adapter(install_args.piranha_home)
        print(json.dumps(result, indent=2, sort_keys=True))
        return

    if ns.command == "gpu-run":
        gpu_parser = build_gpu_run_arg_parser()
        gpu_args = gpu_parser.parse_args(ns.args)
        result = run_gpu(gpu_config_from_args(gpu_args))
        print(json.dumps(result, indent=2, sort_keys=True))
        return

    if ns.command == "malicious":
        malicious_parser = build_malicious_arg_parser()
        malicious_args = malicious_parser.parse_args(ns.args)
        result = run_malicious(malicious_config_from_args(malicious_args))
        print(json.dumps(result, indent=2, sort_keys=True))
        return

    if ns.command == "core":
        run_core(ns.args)
        return

    if ns.command is None:
        run_core(["selftest"])
        return

    run_core([ns.command] + ns.args)


if __name__ == "__main__":
    main()

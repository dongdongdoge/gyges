from __future__ import annotations

import argparse
import asyncio
import csv
import hashlib
import json
import math
import os
import signal
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from gyges.flow import (
    MASK64,
    ROOT,
    SplitMix64,
    chunks_for_bytes,
    chunks_to_bytes,
    digest_bytes,
    digest_ints,
    decode_message_text,
    load_message_batch,
    mix_seed,
    share_message_chunks,
    write_input_messages,
    write_json,
    write_message_shares,
    write_reconstructed_output,
    write_reconstruction_check,
    write_shuffle_mapping,
)


def ceil_div(value: int, divisor: int) -> int:
    return (value + divisor - 1) // divisor


def sorted_toggle(values: list[int], value: int) -> list[int]:
    out = list(values)
    try:
        out.remove(value)
    except ValueError:
        out.append(value)
    out.sort()
    return out


def sorted_unique(values: list[int]) -> list[int]:
    return sorted(set(values))


def make_base_rotation(n: int, seed: int) -> tuple[list[int], list[int], list[int], list[int]]:
    base = list(range(n))
    helper_rng = SplitMix64(mix_seed(seed, 0xB9C0, 1))
    for i in range(n, 1, -1):
        j = helper_rng.uniform_u32(i)
        base[i - 1], base[j] = base[j], base[i - 1]

    rotation = list(range(n))
    relay_rng = SplitMix64(mix_seed(seed, 0xB9C0, 2))
    for i in range(n, 1, -1):
        j = relay_rng.uniform_u32(i)
        rotation[i - 1], rotation[j] = rotation[j], rotation[i - 1]

    row_for_column = [0] * n
    column_for_row = [0] * n
    for col in range(n):
        row = rotation[base[col]]
        row_for_column[col] = row
        column_for_row[row] = col
    return base, rotation, row_for_column, column_for_row


def sample_sparse_set(
    *, bound: int, target: int, seed: int, column: int, domain: int
) -> list[int]:
    target = min(target, bound)
    if target * 2 >= bound:
        out = list(range(bound))
        rng = SplitMix64(mix_seed(seed, column, domain, 0x5A7))
        for i in range(bound, 1, -1):
            j = rng.uniform_u32(i)
            out[i - 1], out[j] = out[j], out[i - 1]
        return sorted(out[:target])

    out: list[int] = []
    rng = SplitMix64(mix_seed(seed, column, domain, 0x5A7))
    while len(out) < target:
        need = target - len(out)
        draw = need + need // 8 + 4
        for _ in range(draw):
            out.append(rng.uniform_u32(bound))
        out = sorted_unique(out)
    return out[:target]


@dataclass(frozen=True)
class NetworkConfig:
    name: str
    clients: int
    message_bytes: int
    alpha: int
    threads: int
    seed: int
    trace_row: int
    reports: int
    threshold: int
    policy_accept: bool
    output_dir: Path
    host: str = "127.0.0.1"
    sample_messages: int = 64
    messages_file: Path | None = None


@dataclass
class NetworkEvent:
    round: int
    phase: str
    src: str
    dst: str
    kind: str
    bytes: int
    direction: str
    metadata: dict[str, Any] = field(default_factory=dict)


class NetworkRecorder:
    def __init__(self) -> None:
        self.events: list[NetworkEvent] = []

    def record(
        self,
        *,
        round_id: int,
        phase: str,
        src: str,
        dst: str,
        kind: str,
        bytes_count: int,
        direction: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self.events.append(
            NetworkEvent(
                round=round_id,
                phase=phase,
                src=src,
                dst=dst,
                kind=kind,
                bytes=bytes_count,
                direction=direction,
                metadata=metadata or {},
            )
        )

    def totals_by_phase(self) -> dict[str, int]:
        totals: dict[str, int] = {}
        for event in self.events:
            totals[event.phase] = totals.get(event.phase, 0) + event.bytes
        return totals

    def totals_by_kind(self) -> dict[str, int]:
        totals: dict[str, int] = {}
        for event in self.events:
            totals[event.kind] = totals.get(event.kind, 0) + event.bytes
        return totals


def matrix_params(n: int, alpha: int) -> dict[str, int]:
    matrix_rows = math.ceil(math.sqrt(n))
    matrix_cols = ceil_div(n, matrix_rows)
    row_weight = min(matrix_rows, max(1, math.ceil(math.sqrt(alpha))))
    col_weight = min(matrix_cols, max(1, ceil_div(alpha, row_weight)))
    return {
        "matrix_rows": matrix_rows,
        "matrix_cols": matrix_cols,
        "row_weight": row_weight,
        "col_weight": col_weight,
    }


def column_key_tuple(
    *, config: NetworkConfig, base: list[int], column: int, params: dict[str, int]
) -> list[dict[str, list[int]]]:
    point = base[column]
    target_row = point // params["matrix_cols"]
    target_col = point % params["matrix_cols"]
    row_mask = sample_sparse_set(
        bound=params["matrix_rows"],
        target=params["row_weight"],
        seed=config.seed,
        column=column,
        domain=0xD0F00D01,
    )
    col_mask = sample_sparse_set(
        bound=params["matrix_cols"],
        target=params["col_weight"],
        seed=config.seed,
        column=column,
        domain=0xD0F00D02,
    )
    return [
        {
            "row_mask": sorted_toggle(row_mask, target_row),
            "col_mask": sorted_toggle(col_mask, target_col),
        },
        {"row_mask": row_mask, "col_mask": col_mask},
        {"row_mask": row_mask, "col_mask": sorted_toggle(col_mask, target_col)},
        {"row_mask": sorted_toggle(row_mask, target_row), "col_mask": col_mask},
    ]


def build_bpc_key_shares(
    config: NetworkConfig, base: list[int], params: dict[str, int]
) -> list[dict[str, Any]]:
    by_party = [{"party": party, "components": {}} for party in range(4)]
    for component in range(4):
        for party in range(4):
            if component != party:
                by_party[party]["components"][str(component)] = []

    for column in range(config.clients):
        tuple_keys = column_key_tuple(config=config, base=base, column=column, params=params)
        for party in range(4):
            for component in range(4):
                if component != party:
                    by_party[party]["components"][str(component)].append(
                        tuple_keys[component]
                    )
    return by_party


def serialized_dpf_key_bytes(config: NetworkConfig, params: dict[str, int]) -> int:
    per_key = 8 + ceil_div(params["matrix_rows"], 8) + ceil_div(params["matrix_cols"], 8)
    return config.clients * 4 * per_key


def eval_key_rows(key: dict[str, list[int]], *, rotation: list[int], matrix_cols: int) -> list[int]:
    rows: list[int] = []
    for matrix_row in key["row_mask"]:
        base = matrix_row * matrix_cols
        for matrix_col in key["col_mask"]:
            base_index = base + matrix_col
            if base_index < len(rotation):
                rows.append(rotation[base_index])
    return sorted_unique(rows)


def term_id_diag(component: int) -> str:
    return f"d{component}"


def term_id_cross(left: int, right: int) -> str:
    a, b = sorted((left, right))
    return f"c{a}{b}"


def empty_terms(n: int, chunks: int, term_ids: list[str]) -> dict[str, list[list[int]]]:
    return {term: [[0] * chunks for _ in range(n)] for term in term_ids}


def xor_chunks_into(dst: list[int], src: list[int]) -> None:
    for idx, value in enumerate(src):
        dst[idx] = (dst[idx] ^ value) & MASK64


class RelayServer:
    def __init__(self, party: int) -> None:
        self.party = party
        self.config: dict[str, Any] = {}
        self.rotation: list[int] = []
        self.params: dict[str, int] = {}
        self.message_components: dict[int, list[list[int]]] = {}
        self.bpc_components: dict[int, list[dict[str, list[int]]]] = {}
        self.shutdown_event: asyncio.Event | None = None

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        raw = await reader.readline()
        request = json.loads(raw.decode("utf-8"))
        command = request["command"]
        shutdown_requested = False
        if command == "CONFIG":
            self.config = request["config"]
            self.rotation = request["rotation"]
            self.params = request["matrix_params"]
            response = {"ok": True, "party": self.party, "listening": True}
        elif command == "BPC_KEYS":
            self.bpc_components = {
                int(component): keys
                for component, keys in request["components"].items()
            }
            response = {
                "ok": True,
                "party": self.party,
                "bpc_components": sorted(self.bpc_components),
                "keys": sum(len(keys) for keys in self.bpc_components.values()),
            }
        elif command == "MESSAGE_SHARES":
            self.message_components = {
                int(component): shares
                for component, shares in request["components"].items()
            }
            response = {
                "ok": True,
                "party": self.party,
                "message_components": sorted(self.message_components),
                "shares": sum(len(shares) for shares in self.message_components.values()),
            }
        elif command == "RUN_SHUFFLE":
            response = self.run_shuffle()
        elif command == "SHUTDOWN":
            shutdown_requested = True
            response = {"ok": True, "party": self.party, "shutdown": True}
        else:
            response = {"ok": False, "error": f"unknown command {command}"}
        encoded = (json.dumps(response, sort_keys=True) + "\n").encode("utf-8")
        writer.write(encoded)
        await writer.drain()
        writer.close()
        await writer.wait_closed()
        if shutdown_requested and self.shutdown_event is not None:
            self.shutdown_event.set()

    def run_shuffle(self) -> dict[str, Any]:
        start = time.perf_counter()
        n = int(self.config["clients"])
        chunks = int(self.config["chunks"])
        known = [component for component in range(4) if component != self.party]
        term_ids = [term_id_diag(component) for component in known]
        for i, left in enumerate(known):
            for right in known[i + 1 :]:
                term_ids.append(term_id_cross(left, right))
        terms = empty_terms(n, chunks, term_ids)

        for column in range(n):
            for bpc_component in known:
                key = self.bpc_components[bpc_component][column]
                rows = eval_key_rows(
                    key,
                    rotation=self.rotation,
                    matrix_cols=int(self.params["matrix_cols"]),
                )
                diag_share = self.message_components[bpc_component][column]
                diag_term = term_id_diag(bpc_component)
                for row in rows:
                    xor_chunks_into(terms[diag_term][row], diag_share)
                for message_component in known:
                    if message_component == bpc_component:
                        continue
                    cross_term = term_id_cross(bpc_component, message_component)
                    message_share = self.message_components[message_component][column]
                    for row in rows:
                        xor_chunks_into(terms[cross_term][row], message_share)

        term_digest = hashlib.sha256(
            json.dumps(terms, sort_keys=True).encode("utf-8")
        ).hexdigest()
        return {
            "ok": True,
            "party": self.party,
            "known_components": known,
            "seconds": time.perf_counter() - start,
            "term_digest": term_digest,
            "terms": terms,
        }


async def send_request(
    *,
    host: str,
    port: int,
    request: dict[str, Any],
    recorder: NetworkRecorder,
    round_id: int,
    phase: str,
    src: str,
    dst: str,
    kind: str,
) -> dict[str, Any]:
    reader, writer = await asyncio.open_connection(host, port)
    payload = (json.dumps(request, sort_keys=True) + "\n").encode("utf-8")
    writer.write(payload)
    await writer.drain()
    recorder.record(
        round_id=round_id,
        phase=phase,
        src=src,
        dst=dst,
        kind=kind,
        bytes_count=len(payload),
        direction="send",
        metadata={"port": port},
    )
    raw = await reader.readline()
    recorder.record(
        round_id=round_id,
        phase=phase,
        src=dst,
        dst=src,
        kind=f"{kind}-ack",
        bytes_count=len(raw),
        direction="recv",
        metadata={"port": port},
    )
    writer.close()
    await writer.wait_closed()
    return json.loads(raw.decode("utf-8"))


def write_network_events(path: Path, events: list[NetworkEvent]) -> None:
    with path.open("w", encoding="utf-8") as f:
        for event in events:
            f.write(json.dumps(asdict(event), sort_keys=True) + "\n")


def write_network_csv(path: Path, events: list[NetworkEvent]) -> None:
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "round",
                "phase",
                "src",
                "dst",
                "kind",
                "direction",
                "bytes",
                "metadata",
            ],
        )
        writer.writeheader()
        for event in events:
            row = asdict(event)
            row["metadata"] = json.dumps(row["metadata"], sort_keys=True)
            writer.writerow(row)


def select_global_terms(server_results: list[dict[str, Any]]) -> tuple[dict[str, Any], bool]:
    selected: dict[str, Any] = {}
    duplicates_match = True
    for result in server_results:
        for term_id, rows in result["terms"].items():
            if term_id not in selected:
                selected[term_id] = rows
            elif selected[term_id] != rows:
                duplicates_match = False
    return selected, duplicates_match


def reconstruct_from_terms(
    *, config: NetworkConfig, terms: dict[str, list[list[int]]]
) -> list[bytes]:
    output: list[bytes] = []
    expected_terms = ["d0", "d1", "d2", "d3", "c01", "c02", "c03", "c12", "c13", "c23"]
    missing = [term for term in expected_terms if term not in terms]
    if missing:
        raise RuntimeError(f"missing terms from relay servers: {missing}")
    chunks = chunks_for_bytes(config.message_bytes)
    for row in range(config.clients):
        out_chunks = [0] * chunks
        for term in expected_terms:
            xor_chunks_into(out_chunks, terms[term][row])
        output.append(chunks_to_bytes(out_chunks, config.message_bytes))
    return output


def write_output_from_bytes(path: Path, output: list[bytes], column_for_row: list[int]) -> None:
    with path.open("w", encoding="utf-8") as f:
        for row, message in enumerate(output):
            record = {
                "row": row,
                "reconstructed_from_client": column_for_row[row],
                "message_hex": message.hex(),
                "message_sha256": hashlib.sha256(message).hexdigest(),
            }
            text = decode_message_text(message)
            if text is not None:
                record["message_text"] = text
            f.write(json.dumps(record, sort_keys=True) + "\n")


def write_network_summary(
    path: Path,
    *,
    config: NetworkConfig,
    ports: list[int],
    recorder: NetworkRecorder,
    reconstruction_check: dict[str, Any],
    server_results: list[dict[str, Any]],
    offline_key_bytes: int,
    duplicates_match: bool,
) -> None:
    totals = recorder.totals_by_phase()
    max_shuffle = max(result["seconds"] for result in server_results)
    lines = [
        "# Gyges Localhost Network Flow",
        "",
        "## Servers",
        "",
    ]
    for party, port in enumerate(ports):
        lines.append(f"- `P{party}` listens on `127.0.0.1:{port}`")
    lines.extend(
        [
            "",
            "## Protocol",
            "",
            "1. Driver sends config and rotated BPC matrix-DPF keys to four TCP relay servers.",
            "2. Clients send RSS message components over TCP to the relay servers.",
            "3. Each relay server computes its local `Pi_4PS` terms from received shares.",
            "4. Relay servers return output terms for reconstruction.",
            "",
            "## Checks",
            "",
            f"- Actual offline BPC key bytes: `{offline_key_bytes}`",
            f"- Max relay shuffle time: `{max_shuffle:.6f}s`",
            f"- Duplicate replicated terms match: `{duplicates_match}`",
            f"- Input/output multiset equal: `{reconstruction_check['multiset_equal']}`",
            f"- Output order changed: `{reconstruction_check['order_changed']}`",
            f"- Moved messages: `{reconstruction_check['moved_messages']}`",
            f"- Online server-server shuffle bytes: `0`",
            "",
            "## Communication",
            "",
        ]
    )
    for phase, bytes_count in sorted(totals.items()):
        lines.append(f"- `{phase}`: `{bytes_count}` TCP JSONL bytes")
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


async def drive_nodes_async(
    config: NetworkConfig,
    nodes: list[tuple[str, int]],
    *,
    transport_name: str,
    start_time: float,
    shutdown_on_finish: bool = False,
) -> dict[str, Any]:
    start = time.perf_counter()
    config.output_dir.mkdir(parents=True, exist_ok=True)
    chunks = chunks_for_bytes(config.message_bytes)
    message_chunks, messages = load_message_batch(config)
    message_components = [
        share_message_chunks(client, message_chunks[client], config.seed)
        for client in range(config.clients)
    ]
    base, rotation, row_for_column, column_for_row = make_base_rotation(
        config.clients, config.seed
    )
    params = matrix_params(config.clients, config.alpha)
    bpc_keys = build_bpc_key_shares(config, base, params)
    offline_key_bytes = serialized_dpf_key_bytes(config, params)

    recorder = NetworkRecorder()

    config_payload = {
        "clients": config.clients,
        "message_bytes": config.message_bytes,
        "chunks": chunks,
        "alpha": config.alpha,
        "seed": config.seed,
    }

    for party, (host, port) in enumerate(nodes):
        await send_request(
            host=host,
            port=port,
            request={
                "command": "CONFIG",
                "config": config_payload,
                "rotation": rotation,
                "matrix_params": params,
            },
            recorder=recorder,
            round_id=0,
            phase="setup",
            src="driver",
            dst=f"P{party}",
            kind="config",
        )

    for party, (host, port) in enumerate(nodes):
        await send_request(
            host=host,
            port=port,
            request={"command": "BPC_KEYS", **bpc_keys[party]},
            recorder=recorder,
            round_id=1,
            phase="offline-bpc",
            src="H",
            dst=f"P{party}",
            kind="bpc-dpf-key-share",
        )

    for party, (host, port) in enumerate(nodes):
        components: dict[str, list[list[int]]] = {}
        for component in range(4):
            if component == party:
                continue
            components[str(component)] = [
                message_components[client][component]
                for client in range(config.clients)
            ]
        await send_request(
            host=host,
            port=port,
            request={"command": "MESSAGE_SHARES", "components": components},
            recorder=recorder,
            round_id=2,
            phase="client-share",
            src="clients",
            dst=f"P{party}",
            kind="pi-msg-rss-components",
        )

    server_results = []
    for party, (host, port) in enumerate(nodes):
        response = await send_request(
            host=host,
            port=port,
            request={"command": "RUN_SHUFFLE"},
            recorder=recorder,
            round_id=3,
            phase="relay-compute",
            src="driver",
            dst=f"P{party}",
            kind="run-pi4ps",
        )
        server_results.append(response)

    if shutdown_on_finish:
        for party, (host, port) in enumerate(nodes):
            await send_request(
                host=host,
                port=port,
                request={"command": "SHUTDOWN"},
                recorder=recorder,
                round_id=9,
                phase="shutdown",
                src="driver",
                dst=f"P{party}",
                kind="shutdown",
            )

    selected_terms, duplicates_match = select_global_terms(server_results)
    output_messages = reconstruct_from_terms(config=config, terms=selected_terms)
    expected_output = [messages[column_for_row[row]] for row in range(config.clients)]
    output_matches_expected = output_messages == expected_output

    write_json(
        config.output_dir / "network-servers.json",
        {
            "nodes": [{"party": i, "host": host, "port": port} for i, (host, port) in enumerate(nodes)],
            "server_results": [
                {
                    "party": row["party"],
                    "known_components": row["known_components"],
                    "seconds": row["seconds"],
                    "term_digest": row["term_digest"],
                }
                for row in server_results
            ],
        },
    )
    write_json(
        config.output_dir / "scenario.json",
        {
            "name": config.name,
            "transport": transport_name,
            "clients": config.clients,
            "message_bytes": config.message_bytes,
            "alpha": config.alpha,
            "seed": config.seed,
            "bpc_provider": "matrix-dpf-sparse-v1",
            "offline_comm_actual_bytes": offline_key_bytes,
            "message_batch_sha256": digest_bytes(messages),
            "permutation_sha256": digest_ints(row_for_column),
            "messages_file": None if config.messages_file is None else str(config.messages_file),
        },
    )
    write_network_events(config.output_dir / "network-transcript.jsonl", recorder.events)
    write_network_csv(config.output_dir / "network-communication.csv", recorder.events)
    write_json(
        config.output_dir / "network-communication-summary.json",
        {
            "by_phase": recorder.totals_by_phase(),
            "by_kind": recorder.totals_by_kind(),
            "online_server_shuffle_bytes": 0,
            "actual_tcp_jsonl_bytes": sum(event.bytes for event in recorder.events),
        },
    )
    write_input_messages(config.output_dir / "input_messages.jsonl", config=config, messages=messages)
    write_message_shares(
        config.output_dir / "message_shares.jsonl",
        config=config,
        message_chunks=message_chunks,
        messages=messages,
    )
    write_shuffle_mapping(
        config.output_dir / "shuffle_mapping.jsonl",
        config=config,
        output_messages=output_messages,
        column_for_row=column_for_row,
    )
    write_output_from_bytes(
        config.output_dir / "reconstructed_output.jsonl", output_messages, column_for_row
    )
    reconstruction_check = write_reconstruction_check(
        config.output_dir / "reconstruction-check.json",
        config=config,
        messages=messages,
        output_messages=output_messages,
        row_for_column=row_for_column,
        column_for_row=column_for_row,
        core_results=[
            {
                "shuffle_valid": output_matches_expected,
                "party_projection_valid": duplicates_match,
            }
        ],
    )
    reconstruction_check["network_reconstruction_matches_expected"] = output_matches_expected
    reconstruction_check["duplicate_terms_match"] = duplicates_match
    write_json(config.output_dir / "reconstruction-check.json", reconstruction_check)
    write_network_summary(
        config.output_dir / "summary.md",
        config=config,
        ports=[port for _, port in nodes],
        recorder=recorder,
        reconstruction_check=reconstruction_check,
        server_results=server_results,
        offline_key_bytes=offline_key_bytes,
        duplicates_match=duplicates_match,
    )

    return {
        "output_dir": str(config.output_dir),
        "transport": transport_name,
        "server_ports": [port for _, port in nodes],
        "server_nodes": [f"{host}:{port}" for host, port in nodes],
        "clients": config.clients,
        "message_bytes": config.message_bytes,
        "actual_tcp_jsonl_bytes": sum(event.bytes for event in recorder.events),
        "online_server_shuffle_bytes": 0,
        "offline_comm_actual_bytes": offline_key_bytes,
        "input_output_multiset_equal": reconstruction_check["multiset_equal"],
        "order_changed": reconstruction_check["order_changed"],
        "moved_messages": reconstruction_check["moved_messages"],
        "duplicate_terms_match": duplicates_match,
        "network_reconstruction_matches_expected": output_matches_expected,
        "elapsed_seconds": time.perf_counter() - start_time,
    }


async def run_network_async(config: NetworkConfig) -> dict[str, Any]:
    start = time.perf_counter()
    relay_states = [RelayServer(party) for party in range(4)]
    servers = [
        await asyncio.start_server(state.handle, host=config.host, port=0)
        for state in relay_states
    ]
    try:
        nodes = [
            (config.host, server.sockets[0].getsockname()[1])
            for server in servers
            if server.sockets
        ]
        return await drive_nodes_async(
            config,
            nodes,
            transport_name="localhost-tcp-jsonl-inprocess-listeners",
            start_time=start,
        )
    finally:
        for server in servers:
            server.close()
            await server.wait_closed()


def run_network(config: NetworkConfig) -> dict[str, Any]:
    return asyncio.run(run_network_async(config))


def parse_nodes(nodes_text: str) -> list[tuple[str, int]]:
    nodes: list[tuple[str, int]] = []
    for raw in nodes_text.split(","):
        item = raw.strip()
        if not item:
            continue
        host, port_text = item.rsplit(":", 1)
        nodes.append((host, int(port_text)))
    if len(nodes) != 4:
        raise SystemExit("--nodes must contain exactly four host:port entries")
    return nodes


async def run_distributed_async(
    config: NetworkConfig, nodes: list[tuple[str, int]]
) -> dict[str, Any]:
    return await drive_nodes_async(
        config,
        nodes,
        transport_name="tcp-jsonl-external-relays",
        start_time=time.perf_counter(),
    )


def run_distributed(config: NetworkConfig, nodes: list[tuple[str, int]]) -> dict[str, Any]:
    return asyncio.run(run_distributed_async(config, nodes))


async def serve_relay_async(
    *, party: int, host: str, port: int, ready_file: Path | None = None
) -> None:
    relay = RelayServer(party)
    relay.shutdown_event = asyncio.Event()
    server = await asyncio.start_server(relay.handle, host=host, port=port)
    actual_host, actual_port = server.sockets[0].getsockname()[:2]
    ready = {"party": party, "host": actual_host, "port": actual_port}
    if ready_file is not None:
        ready_file.parent.mkdir(parents=True, exist_ok=True)
        write_json(ready_file, ready)
    print(json.dumps(ready, sort_keys=True), flush=True)
    async with server:
        await relay.shutdown_event.wait()
    server.close()
    await server.wait_closed()


def serve_relay(*, party: int, host: str, port: int, ready_file: Path | None = None) -> None:
    asyncio.run(serve_relay_async(party=party, host=host, port=port, ready_file=ready_file))


async def wait_for_ready_files(files: list[Path], timeout: float = 10.0) -> list[tuple[str, int]]:
    deadline = time.perf_counter() + timeout
    while time.perf_counter() < deadline:
        if all(path.exists() for path in files):
            nodes = []
            for path in files:
                data = json.loads(path.read_text(encoding="utf-8"))
                nodes.append((data["host"], int(data["port"])))
            return nodes
        await asyncio.sleep(0.05)
    missing = [str(path) for path in files if not path.exists()]
    raise TimeoutError(f"relay nodes did not become ready: {missing}")


async def run_local_cluster_async(config: NetworkConfig) -> dict[str, Any]:
    start = time.perf_counter()
    ready_dir = config.output_dir / "relay-ready"
    ready_dir.mkdir(parents=True, exist_ok=True)
    ready_files = [ready_dir / f"p{party}.json" for party in range(4)]
    for path in ready_files:
        if path.exists():
            path.unlink()
    env = os.environ.copy()
    src_path = str(ROOT / "src")
    env["PYTHONPATH"] = (
        src_path if not env.get("PYTHONPATH") else src_path + os.pathsep + env["PYTHONPATH"]
    )
    procs: list[asyncio.subprocess.Process] = []
    try:
        for party, ready_file in enumerate(ready_files):
            proc = await asyncio.create_subprocess_exec(
                sys.executable,
                "-m",
                "gyges.cli",
                "relay",
                "--party",
                str(party),
                "--host",
                config.host,
                "--port",
                "0",
                "--ready-file",
                str(ready_file),
                cwd=ROOT,
                env=env,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )
            procs.append(proc)
        nodes = await wait_for_ready_files(ready_files)
        result = await drive_nodes_async(
            config,
            nodes,
            transport_name="localhost-tcp-jsonl-subprocess-relays",
            start_time=start,
            shutdown_on_finish=True,
        )
        for proc in procs:
            try:
                await asyncio.wait_for(proc.wait(), timeout=3.0)
            except asyncio.TimeoutError:
                proc.terminate()
        return result
    finally:
        for proc in procs:
            if proc.returncode is None:
                proc.terminate()
                try:
                    await asyncio.wait_for(proc.wait(), timeout=1.0)
                except asyncio.TimeoutError:
                    proc.kill()


def run_local_cluster(config: NetworkConfig) -> dict[str, Any]:
    return asyncio.run(run_local_cluster_async(config))


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run Gyges over four localhost TCP relays")
    parser.add_argument("--name", default="quick-network")
    parser.add_argument("--clients", type=int, default=128)
    parser.add_argument("--message-bytes", type=int, default=32)
    parser.add_argument("--alpha", type=int, default=0)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--seed", type=lambda value: int(value, 0), default=0x4759474553)
    parser.add_argument("--trace-row", type=int, default=7)
    parser.add_argument("--reports", type=int, default=5)
    parser.add_argument("--threshold", type=int, default=3)
    parser.add_argument("--policy-reject", action="store_true")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--sample-messages", type=int, default=64)
    parser.add_argument("--messages-file", type=Path)
    parser.add_argument("--output-dir", type=Path)
    return parser


def build_distributed_arg_parser() -> argparse.ArgumentParser:
    parser = build_arg_parser()
    parser.description = "Run Gyges against four externally managed relay nodes"
    parser.add_argument(
        "--nodes",
        required=True,
        help="comma-separated relay addresses, for example 127.0.0.1:9000,127.0.0.1:9001,127.0.0.1:9002,127.0.0.1:9003",
    )
    return parser


def build_relay_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run one Gyges relay TCP node")
    parser.add_argument("--party", type=int, required=True, choices=range(4))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--ready-file", type=Path)
    return parser


def config_from_args(args: argparse.Namespace) -> NetworkConfig:
    if args.clients <= 0:
        raise SystemExit("--clients must be positive")
    if args.message_bytes <= 0:
        raise SystemExit("--message-bytes must be positive")
    alpha = args.alpha or math.ceil(math.sqrt(args.clients))
    output_dir = args.output_dir or (ROOT / "artifacts" / "network" / args.name)
    return NetworkConfig(
        name=args.name,
        clients=args.clients,
        message_bytes=args.message_bytes,
        alpha=alpha,
        threads=max(1, args.threads),
        seed=args.seed,
        trace_row=args.trace_row % args.clients,
        reports=args.reports,
        threshold=max(1, args.threshold),
        policy_accept=not args.policy_reject,
        output_dir=output_dir,
        host=args.host,
        sample_messages=max(0, args.sample_messages),
        messages_file=args.messages_file,
    )


def main(argv: list[str] | None = None) -> None:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    result = run_network(config_from_args(args))
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

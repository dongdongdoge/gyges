from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import subprocess
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
CORE = ROOT / "build" / "gyges_core"
MASK64 = (1 << 64) - 1


def ensure_core() -> None:
    if CORE.exists():
        return
    subprocess.run(["make"], cwd=ROOT, check=True)


class SplitMix64:
    def __init__(self, seed: int) -> None:
        self.state = seed & MASK64

    def next(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & MASK64
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
        return (z ^ (z >> 31)) & MASK64

    def uniform_u32(self, bound: int) -> int:
        if bound <= 0:
            raise ValueError("uniform bound must be positive")
        limit = MASK64 - (MASK64 % bound)
        x = self.next()
        while x >= limit:
            x = self.next()
        return x % bound


def mix_seed(seed: int, a: int, b: int = 0, c: int = 0) -> int:
    mixed = (
        seed
        ^ ((a * 0x9E3779B97F4A7C15) & MASK64)
        ^ ((b * 0xBF58476D1CE4E5B9) & MASK64)
        ^ ((c * 0x94D049BB133111EB) & MASK64)
    )
    return SplitMix64(mixed).next()


def chunks_for_bytes(message_bytes: int) -> int:
    return max(1, (message_bytes + 7) // 8)


def generate_message_chunks(client_id: int, chunks: int, seed: int) -> list[int]:
    return [mix_seed(seed, client_id, chunk, 0xA11CE) for chunk in range(chunks)]


def chunks_to_bytes(chunks: list[int], message_bytes: int | None = None) -> bytes:
    out = bytearray()
    for value in chunks:
        out.extend(value.to_bytes(8, "little"))
    raw = bytes(out)
    return raw if message_bytes is None else raw[:message_bytes]


def bytes_to_chunks(message: bytes, chunks: int) -> list[int]:
    padded = message + (b"\0" * ((chunks * 8) - len(message)))
    return [
        int.from_bytes(padded[index : index + 8], "little")
        for index in range(0, chunks * 8, 8)
    ]


def decode_message_text(message: bytes) -> str | None:
    stripped = message.rstrip(b"\0")
    try:
        text = stripped.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if any((ord(char) < 32 and char not in "\t\r\n") or ord(char) == 127 for char in text):
        return None
    return text


def generate_message(client_id: int, message_bytes: int, seed: int) -> bytes:
    chunks = generate_message_chunks(client_id, chunks_for_bytes(message_bytes), seed)
    return chunks_to_bytes(chunks, message_bytes)


def share_message_chunks(client_id: int, chunks: list[int], seed: int) -> list[list[int]]:
    share_seed = seed ^ 0x5155
    components = [[] for _ in range(4)]
    for chunk_index, value in enumerate(chunks):
        acc = value
        for component in range(3):
            share = mix_seed(share_seed, client_id, chunk_index, component + 1)
            components[component].append(share)
            acc ^= share
        components[3].append(acc & MASK64)
    return components


def reconstruct_shared_chunks(components: list[list[int]]) -> list[int]:
    chunks = len(components[0])
    out = []
    for chunk_index in range(chunks):
        value = 0
        for component in range(4):
            value ^= components[component][chunk_index]
        out.append(value & MASK64)
    return out


def make_rotated_permutation(n: int, seed: int) -> tuple[list[int], list[int]]:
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
    return row_for_column, column_for_row


def digest_bytes(parts: list[bytes]) -> str:
    h = hashlib.sha256()
    for part in parts:
        h.update(part)
    return h.hexdigest()


def digest_ints(values: list[int]) -> str:
    h = hashlib.sha256()
    for value in values:
        h.update(value.to_bytes(8, "little", signed=False))
    return h.hexdigest()


@dataclass(frozen=True)
class FlowConfig:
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
    sample_messages: int = 64
    client_event_limit: int = 64
    run_all_parties: bool = True
    verify_protocol_trace: bool = True
    messages_file: Path | None = None


@dataclass
class TransportEvent:
    round: int
    phase: str
    src: str
    dst: str
    kind: str
    bytes: int
    count: int = 1
    metadata: dict[str, Any] = field(default_factory=dict)


class LocalMailboxTransport:
    def __init__(self) -> None:
        self.events: list[TransportEvent] = []

    def send(
        self,
        *,
        round_id: int,
        phase: str,
        src: str,
        dst: str,
        kind: str,
        bytes_count: int,
        count: int = 1,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self.events.append(
            TransportEvent(
                round=round_id,
                phase=phase,
                src=src,
                dst=dst,
                kind=kind,
                bytes=int(bytes_count),
                count=int(count),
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


def run_core_for_party(config: FlowConfig, party: int) -> dict[str, Any]:
    cmd = [
        str(CORE),
        "run",
        "--n",
        str(config.clients),
        "--message-bytes",
        str(config.message_bytes),
        "--alpha",
        str(config.alpha),
        "--threads",
        str(config.threads),
        "--party",
        str(party),
        "--trace-row",
        str(config.trace_row),
        "--reports",
        str(config.reports),
        "--threshold",
        str(config.threshold),
    ]
    if config.verify_protocol_trace:
        cmd.append("--verify-protocol-trace")
    if not config.policy_accept:
        cmd.append("--policy-reject")
    completed = subprocess.run(cmd, cwd=ROOT, check=True, text=True, capture_output=True)
    return json.loads(completed.stdout)


def record_client_uploads(
    config: FlowConfig, transport: LocalMailboxTransport, messages: list[bytes]
) -> None:
    commitment_bytes = 32 * config.clients
    transport.send(
        round_id=1,
        phase="client-share",
        src=f"C[0..{config.clients - 1}]",
        dst="H",
        kind="helper-commitment",
        bytes_count=commitment_bytes,
        count=config.clients,
        metadata={"hash": "sha256", "bytes_per_client": 32},
    )

    limit = min(config.clients, config.client_event_limit)
    for client_id in range(limit):
        digest = hashlib.sha256(messages[client_id]).hexdigest()
        transport.send(
            round_id=1,
            phase="client-share",
            src=f"C{client_id}",
            dst="relay-mailbox",
            kind="pi-msg-residual-upload",
            bytes_count=3 * config.message_bytes,
            metadata={
                "client": client_id,
                "message_digest": digest,
                "rss_known_components": 3,
            },
        )
    if config.clients > limit:
        remaining = config.clients - limit
        transport.send(
            round_id=1,
            phase="client-share",
            src=f"C[{limit}..{config.clients - 1}]",
            dst="relay-mailbox",
            kind="pi-msg-residual-upload",
            bytes_count=remaining * 3 * config.message_bytes,
            count=remaining,
            metadata={"aggregated_clients": remaining, "rss_known_components": 3},
        )


def record_helper_preprocessing(
    config: FlowConfig,
    transport: LocalMailboxTransport,
    offline_comm_bytes: int,
    provider: str,
) -> None:
    total_bytes = int(offline_comm_bytes)
    base = total_bytes // 4
    remainder = total_bytes - base * 4
    for party in range(4):
        transport.send(
            round_id=0,
            phase="offline-bpc",
            src="H",
            dst=f"P{party}",
            kind="bpc-dpf-key-share",
            bytes_count=base + (1 if party < remainder else 0),
            metadata={
                "alpha": config.alpha,
                "provider": provider,
                "party": party,
            },
        )


def record_server_execution(config: FlowConfig, transport: LocalMailboxTransport) -> None:
    for party in range(4):
        known = [share for share in range(4) if share != party]
        transport.send(
            round_id=2,
            phase="shuffle",
            src=f"P{party}",
            dst=f"P{party}",
            kind="local-pi4ps-compute",
            bytes_count=0,
            metadata={
                "known_components": known,
                "terms": "3 diagonal + 3 cross",
                "online_server_comm_bytes": 0,
            },
        )


def record_delivery_and_trace(
    config: FlowConfig,
    transport: LocalMailboxTransport,
    trace_comm_bytes: int,
    threshold_met: bool,
    trace_aborted: bool,
) -> None:
    delivery_bytes = config.clients * config.message_bytes
    transport.send(
        round_id=3,
        phase="broadcast",
        src="relay-output",
        dst="bulletin-board",
        kind="published-batch",
        bytes_count=delivery_bytes,
        count=config.clients,
        metadata={"messages": config.clients, "not_server_to_server_shuffle_comm": True},
    )
    for report in range(config.reports):
        transport.send(
            round_id=4,
            phase="trace",
            src=f"reporter{report}",
            dst="D",
            kind="user-report",
            bytes_count=64,
            metadata={"row": config.trace_row},
        )
    if threshold_met and not trace_aborted:
        per_party = trace_comm_bytes // 4
        remainder = trace_comm_bytes - per_party * 4
        for party in range(4):
            transport.send(
                round_id=5,
                phase="trace",
                src=f"P{party}",
                dst="D",
                kind="trace-bpc-row-share",
                bytes_count=per_party + (1 if party < remainder else 0),
                metadata={"row": config.trace_row},
            )


def write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def write_transcript(path: Path, events: list[TransportEvent]) -> None:
    with path.open("w", encoding="utf-8") as f:
        for event in events:
            f.write(json.dumps(asdict(event), sort_keys=True) + "\n")


def write_communication_csv(path: Path, events: list[TransportEvent]) -> None:
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "round",
                "phase",
                "src",
                "dst",
                "kind",
                "bytes",
                "count",
                "metadata",
            ],
        )
        writer.writeheader()
        for event in events:
            row = asdict(event)
            row["metadata"] = json.dumps(row["metadata"], sort_keys=True)
            writer.writerow(row)


def write_input_messages(path: Path, *, config: FlowConfig, messages: list[bytes]) -> None:
    count = min(config.clients, config.sample_messages)
    with path.open("w", encoding="utf-8") as f:
        for client_id in range(count):
            message = messages[client_id]
            record = {
                "client": client_id,
                "message_hex": message.hex(),
                "message_sha256": hashlib.sha256(message).hexdigest(),
            }
            text = decode_message_text(message)
            if text is not None:
                record["message_text"] = text
            f.write(json.dumps(record, sort_keys=True) + "\n")


def write_message_shares(
    path: Path,
    *,
    config: FlowConfig,
    message_chunks: list[list[int]],
    messages: list[bytes],
) -> None:
    count = min(config.clients, config.sample_messages)
    with path.open("w", encoding="utf-8") as f:
        for client_id in range(count):
            components = share_message_chunks(client_id, message_chunks[client_id], config.seed)
            component_records = []
            for component_id, component_chunks in enumerate(components):
                component_bytes = chunks_to_bytes(component_chunks)
                component_records.append(
                    {
                        "component": component_id,
                        "bytes": len(component_bytes),
                        "sha256": hashlib.sha256(component_bytes).hexdigest(),
                    }
                )
            reconstructed = chunks_to_bytes(
                reconstruct_shared_chunks(components), config.message_bytes
            )
            party_views = []
            for party in range(4):
                known = [component for component in range(4) if component != party]
                party_views.append(
                    {
                        "party": party,
                        "known_components": known,
                        "missing_component": party,
                    }
                )
            record = {
                "client": client_id,
                "message_sha256": hashlib.sha256(messages[client_id]).hexdigest(),
                "components": component_records,
                "party_views": party_views,
                "xor_reconstructs_message": reconstructed == messages[client_id],
            }
            f.write(json.dumps(record, sort_keys=True) + "\n")


def write_shuffle_mapping(
    path: Path,
    *,
    config: FlowConfig,
    messages: list[bytes],
    column_for_row: list[int],
) -> None:
    count = min(config.clients, config.sample_messages)
    with path.open("w", encoding="utf-8") as f:
        for row in range(count):
            sender = column_for_row[row]
            message = messages[sender]
            record = {
                "output_row": row,
                "input_client": sender,
                "moved": sender != row,
                "message_sha256": hashlib.sha256(message).hexdigest(),
            }
            text = decode_message_text(message)
            if text is not None:
                record["message_text"] = text
            f.write(json.dumps(record, sort_keys=True) + "\n")


def write_reconstructed_output(
    path: Path,
    *,
    config: FlowConfig,
    messages: list[bytes],
    column_for_row: list[int],
) -> None:
    count = min(config.clients, config.sample_messages)
    with path.open("w", encoding="utf-8") as f:
        for row in range(count):
            sender = column_for_row[row]
            message = messages[sender]
            record = {
                "row": row,
                "reconstructed_from_client": sender,
                "message_hex": message.hex(),
                "message_sha256": hashlib.sha256(message).hexdigest(),
            }
            text = decode_message_text(message)
            if text is not None:
                record["message_text"] = text
            f.write(json.dumps(record, sort_keys=True) + "\n")


def write_reconstruction_check(
    path: Path,
    *,
    config: FlowConfig,
    messages: list[bytes],
    row_for_column: list[int],
    column_for_row: list[int],
    core_results: list[dict[str, Any]],
) -> dict[str, Any]:
    input_hashes = [hashlib.sha256(message).hexdigest() for message in messages]
    output_messages = [messages[column_for_row[row]] for row in range(config.clients)]
    output_hashes = [hashlib.sha256(message).hexdigest() for message in output_messages]
    fixed_points = sum(1 for client, row in enumerate(row_for_column) if client == row)
    sample_rows = []
    for row in range(min(config.clients, config.sample_messages)):
        sender = column_for_row[row]
        sample_rows.append(
            {
                "output_row": row,
                "input_client": sender,
                "moved": sender != row,
                "message_sha256": output_hashes[row],
            }
        )
    check = {
        "messages": config.clients,
        "input_order_sha256": digest_bytes(messages),
        "reconstructed_output_order_sha256": digest_bytes(output_messages),
        "multiset_equal": sorted(input_hashes) == sorted(output_hashes),
        "order_changed": any(column_for_row[row] != row for row in range(config.clients)),
        "fixed_points": fixed_points,
        "moved_messages": config.clients - fixed_points,
        "shuffle_valid": all(row["shuffle_valid"] for row in core_results),
        "party_projection_valid": all(row["party_projection_valid"] for row in core_results),
        "sample_rows": sample_rows,
    }
    write_json(path, check)
    return check


def write_published_messages(
    path: Path,
    *,
    config: FlowConfig,
    messages: list[bytes],
    column_for_row: list[int],
) -> None:
    count = min(config.clients, config.sample_messages)
    with path.open("w", encoding="utf-8") as f:
        for row in range(count):
            sender = column_for_row[row]
            record = {
                "row": row,
                "sender": sender,
                "message_hex": messages[sender].hex(),
                "message_sha256": hashlib.sha256(messages[sender]).hexdigest(),
            }
            text = decode_message_text(messages[sender])
            if text is not None:
                record["message_text"] = text
            f.write(json.dumps(record, sort_keys=True) + "\n")


def write_summary(
    path: Path,
    *,
    config: FlowConfig,
    core_results: list[dict[str, Any]],
    transport: LocalMailboxTransport,
    trace: dict[str, Any],
    reconstruction_check: dict[str, Any],
    message_digest: str,
    permutation_digest: str,
) -> None:
    concurrent_shuffle = max(row["shuffle_seconds"] for row in core_results)
    sequential_harness = sum(row["shuffle_seconds"] for row in core_results)
    representative = core_results[0]
    totals = transport.totals_by_phase()
    lines = [
        "# Gyges End-to-End Flow",
        "",
        "## Scenario",
        "",
        f"- Clients: `{config.clients}`",
        f"- Message bytes: `{config.message_bytes}`",
        f"- Relay parties: `P0..P3`",
        f"- Helper: `H`",
        f"- Director: `D`",
        f"- Trace row: `{config.trace_row}`",
        f"- Reports/threshold: `{config.reports}/{config.threshold}`",
        "",
        "## Flow",
        "",
        "1. Helper prepares BPC material and delivers one share view to each relay party.",
        "2. Clients upload PRSS residual message shares and commitments.",
        "3. The four relay parties execute local `Pi_4PS` with no online server-server shuffle communication.",
        "4. The bulletin board receives the shuffled batch.",
        "5. Reports trigger `Pi_4PT`; the director reconstructs only the reported BPC row.",
        "",
        "## Timings",
        "",
        f"- BPC provider: `{representative['bpc_provider']}`",
        f"- Actual offline BPC key bytes: `{representative['offline_comm_actual_bytes']}`",
        f"- Concurrent relay shuffle time: `{concurrent_shuffle:.6f}s`",
        f"- Sequential local harness time for four party kernels: `{sequential_harness:.6f}s`",
        f"- Representative party projection valid: `{representative['party_projection_valid']}`",
        f"- Shuffle valid: `{representative['shuffle_valid']}`",
        f"- Trace valid: `{representative['trace_valid']}`",
        f"- Output order changed: `{reconstruction_check['order_changed']}`",
        f"- Moved messages: `{reconstruction_check['moved_messages']}`",
        f"- Input/output multiset equal: `{reconstruction_check['multiset_equal']}`",
        "",
        "## Communication",
        "",
    ]
    for phase, bytes_count in sorted(totals.items()):
        lines.append(f"- `{phase}`: `{bytes_count}` bytes")
    lines.extend(
        [
            f"- `online-server-shuffle`: `{representative['online_server_comm_mb']}` MB",
            "",
            "## Trace",
            "",
            f"- Threshold met: `{trace['threshold_met']}`",
            f"- Policy accepted: `{trace['policy_accept']}`",
            f"- Trace aborted: `{trace['trace_aborted']}`",
            f"- Traced sender: `{trace['sender']}`",
            "",
            "## Digests",
            "",
            f"- Message batch digest: `{message_digest}`",
            f"- Permutation digest: `{permutation_digest}`",
            "",
        ]
    )
    path.write_text("\n".join(lines), encoding="utf-8")


def load_message_batch(config: Any) -> tuple[list[list[int]], list[bytes]]:
    chunks = chunks_for_bytes(config.message_bytes)
    messages_file = getattr(config, "messages_file", None)
    if messages_file is None:
        message_chunks = [
            generate_message_chunks(client_id, chunks, config.seed)
            for client_id in range(config.clients)
        ]
        messages = [
            chunks_to_bytes(parts, config.message_bytes)
            for parts in message_chunks
        ]
        return message_chunks, messages

    lines = Path(messages_file).read_text(encoding="utf-8").splitlines()
    if len(lines) != config.clients:
        raise SystemExit(
            f"--messages-file must contain exactly {config.clients} lines, found {len(lines)}"
        )

    messages = []
    message_chunks = []
    for client_id, line in enumerate(lines):
        raw = line.encode("utf-8")
        if len(raw) > config.message_bytes:
            raise SystemExit(
                f"message line {client_id + 1} is {len(raw)} bytes, "
                f"larger than --message-bytes={config.message_bytes}"
            )
        message = raw + (b"\0" * (config.message_bytes - len(raw)))
        messages.append(message)
        message_chunks.append(bytes_to_chunks(message, chunks))
    return message_chunks, messages


def run_flow(config: FlowConfig) -> dict[str, Any]:
    ensure_core()
    start = time.perf_counter()
    output_dir = config.output_dir
    output_dir.mkdir(parents=True, exist_ok=True)

    message_chunks, messages = load_message_batch(config)
    row_for_column, column_for_row = make_rotated_permutation(config.clients, config.seed)
    message_digest = digest_bytes(messages)
    permutation_digest = digest_ints(row_for_column)

    parties = range(4) if config.run_all_parties else [0]
    core_results = [run_core_for_party(config, party) for party in parties]
    representative = core_results[0]

    transport = LocalMailboxTransport()
    record_helper_preprocessing(
        config,
        transport,
        representative["offline_comm_actual_bytes"],
        representative["bpc_provider"],
    )
    record_client_uploads(config, transport, messages)
    record_server_execution(config, transport)
    trace_comm_bytes = int(representative["trace_comm_bytes"])
    trace_sender = column_for_row[config.trace_row % config.clients]
    threshold_met = config.reports >= config.threshold
    trace_aborted = not (threshold_met and config.policy_accept)
    record_delivery_and_trace(
        config,
        transport,
        trace_comm_bytes,
        threshold_met=threshold_met,
        trace_aborted=trace_aborted,
    )

    servers = []
    for party, result in zip(parties, core_results):
        servers.append(
            {
                "party": party,
                "known_components": [share for share in range(4) if share != party],
                "local_terms": {"diagonal": 3, "cross": 3},
                "shuffle_seconds": result["shuffle_seconds"],
                "party_projection_valid": result["party_projection_valid"],
                "party_checksum": result["party_checksum"],
            }
        )

    trace = {
        "row": config.trace_row % config.clients,
        "reports": config.reports,
        "threshold": config.threshold,
        "threshold_met": threshold_met,
        "policy_accept": config.policy_accept,
        "trace_aborted": trace_aborted,
        "sender": None if trace_aborted else trace_sender,
        "message_sha256": None
        if trace_aborted
        else hashlib.sha256(messages[trace_sender]).hexdigest(),
        "trace_comm_bytes": 0 if trace_aborted else trace_comm_bytes,
    }

    scenario = {
        "name": config.name,
        "clients": config.clients,
        "message_bytes": config.message_bytes,
        "alpha": config.alpha,
        "threads": config.threads,
        "seed": config.seed,
        "actors": {
            "clients": config.clients,
            "relay_parties": ["P0", "P1", "P2", "P3"],
            "helper": "H",
            "director": "D",
            "bulletin_board": "B",
        },
        "message_batch_sha256": message_digest,
        "permutation_sha256": permutation_digest,
        "bpc_provider": representative["bpc_provider"],
        "offline_comm_actual_bytes": representative["offline_comm_actual_bytes"],
        "offline_comm_actual_mb": representative["offline_comm_actual_mb"],
    }
    if config.messages_file is not None:
        scenario["messages_file"] = str(config.messages_file)

    write_json(output_dir / "scenario.json", scenario)
    write_json(output_dir / "core_results.json", core_results)
    write_json(output_dir / "servers.json", servers)
    write_json(output_dir / "trace.json", trace)
    write_json(
        output_dir / "communication-summary.json",
        {
            "by_phase": transport.totals_by_phase(),
            "by_kind": transport.totals_by_kind(),
            "online_server_shuffle_bytes": 0,
        },
    )
    write_transcript(output_dir / "transcript.jsonl", transport.events)
    write_communication_csv(output_dir / "communication.csv", transport.events)
    write_input_messages(output_dir / "input_messages.jsonl", config=config, messages=messages)
    write_message_shares(
        output_dir / "message_shares.jsonl",
        config=config,
        message_chunks=message_chunks,
        messages=messages,
    )
    write_shuffle_mapping(
        output_dir / "shuffle_mapping.jsonl",
        config=config,
        messages=messages,
        column_for_row=column_for_row,
    )
    write_reconstructed_output(
        output_dir / "reconstructed_output.jsonl",
        config=config,
        messages=messages,
        column_for_row=column_for_row,
    )
    write_published_messages(
        output_dir / "published_messages.jsonl",
        config=config,
        messages=messages,
        column_for_row=column_for_row,
    )
    reconstruction_check = write_reconstruction_check(
        output_dir / "reconstruction-check.json",
        config=config,
        messages=messages,
        row_for_column=row_for_column,
        column_for_row=column_for_row,
        core_results=core_results,
    )
    write_summary(
        output_dir / "summary.md",
        config=config,
        core_results=core_results,
        transport=transport,
        trace=trace,
        reconstruction_check=reconstruction_check,
        message_digest=message_digest,
        permutation_digest=permutation_digest,
    )

    elapsed = time.perf_counter() - start
    return {
        "output_dir": str(output_dir),
        "clients": config.clients,
        "message_bytes": config.message_bytes,
        "concurrent_shuffle_seconds": max(r["shuffle_seconds"] for r in core_results),
        "sequential_party_kernel_seconds": sum(r["shuffle_seconds"] for r in core_results),
        "online_server_shuffle_bytes": 0,
        "trace_sender": trace["sender"],
        "shuffle_valid": all(r["shuffle_valid"] for r in core_results),
        "trace_valid": all(r["trace_valid"] for r in core_results),
        "party_projection_valid": all(r["party_projection_valid"] for r in core_results),
        "order_changed": reconstruction_check["order_changed"],
        "moved_messages": reconstruction_check["moved_messages"],
        "input_output_multiset_equal": reconstruction_check["multiset_equal"],
        "elapsed_seconds": elapsed,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run the Gyges protocol flow")
    parser.add_argument("--name", default="quick-flow")
    parser.add_argument("--clients", type=int, default=4096)
    parser.add_argument("--message-bytes", type=int, default=32)
    parser.add_argument("--alpha", type=int, default=0)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--seed", type=lambda value: int(value, 0), default=0x4759474553)
    parser.add_argument("--trace-row", type=int, default=7)
    parser.add_argument("--reports", type=int, default=5)
    parser.add_argument("--threshold", type=int, default=3)
    parser.add_argument("--policy-reject", action="store_true")
    parser.add_argument("--sample-messages", type=int, default=64)
    parser.add_argument("--client-event-limit", type=int, default=64)
    parser.add_argument("--representative-party-only", action="store_true")
    parser.add_argument("--no-protocol-trace-check", action="store_true")
    parser.add_argument("--messages-file", type=Path)
    parser.add_argument("--output-dir", type=Path)
    return parser


def config_from_args(args: argparse.Namespace) -> FlowConfig:
    if args.clients <= 0:
        raise SystemExit("--clients must be positive")
    if args.message_bytes <= 0:
        raise SystemExit("--message-bytes must be positive")
    alpha = args.alpha or int(math.ceil(math.sqrt(args.clients)))
    output_dir = args.output_dir or (ROOT / "artifacts" / "flows" / args.name)
    return FlowConfig(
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
        sample_messages=max(0, args.sample_messages),
        client_event_limit=max(0, args.client_event_limit),
        run_all_parties=not args.representative_party_only,
        verify_protocol_trace=not args.no_protocol_trace_check,
        messages_file=args.messages_file,
    )


def main(argv: list[str] | None = None) -> None:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    result = run_flow(config_from_args(args))
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

from __future__ import annotations

import argparse
import asyncio
import csv
import hashlib
import json
import math
import os
import secrets
import ssl
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Awaitable

from gyges.bpc import derive_rotation, eval_key_rows, matrix_params, rotation_commit
from gyges.flow import (
    ROOT,
    chunks_for_bytes,
    chunks_to_bytes,
    decode_message_text,
    digest_bytes,
    load_message_batch,
    share_message_chunks,
    write_input_messages,
    write_json,
    write_message_shares,
)
from gyges.helper import HelperClientConfig, parse_endpoint, prepare_bpc
from gyges.primitives import MASK64
from gyges.wire import read_frame, request, write_frame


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
    relay_ca: Path | None = None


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


def term_id_diag(component: int) -> str:
    return f"d{component}"


def term_id_cross(left: int, right: int) -> str:
    first, second = sorted((left, right))
    return f"c{first}{second}"


def empty_terms(n: int, chunks: int, term_ids: list[str]) -> dict[str, list[list[int]]]:
    return {term: [[0] * chunks for _ in range(n)] for term in term_ids}


def xor_chunks_into(dst: list[int], src: list[int]) -> None:
    for index, value in enumerate(src):
        dst[index] = (dst[index] ^ value) & MASK64


class RelayServer:
    def __init__(self, party: int) -> None:
        self.party = party
        self.session_id: str | None = None
        self.rotation_contribution: bytes | None = None
        self.config: dict[str, Any] = {}
        self.rotation: list[int] = []
        self.params: dict[str, int] = {}
        self.message_components: dict[int, list[list[int]]] = {}
        self.bpc_components: dict[int, list[dict[str, list[int]]]] = {}
        self.shutdown_event: asyncio.Event | None = None

    def _check_session(self, request_value: dict[str, Any]) -> None:
        if request_value.get("session_id") != self.session_id:
            raise RuntimeError("relay session mismatch")

    async def handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        shutdown = False
        try:
            request_value, _ = await read_frame(reader)
            command = request_value.get("command")
            if command == "ROTATION_COMMIT":
                self.session_id = request_value["session_id"]
                self.rotation_contribution = secrets.token_bytes(32)
                response = {
                    "ok": True,
                    "party": self.party,
                    "commitment": rotation_commit(
                        self.session_id, self.party, self.rotation_contribution
                    ),
                }
            elif command == "ROTATION_REVEAL":
                self._check_session(request_value)
                if self.rotation_contribution is None:
                    raise RuntimeError("rotation contribution is not committed")
                response = {
                    "ok": True,
                    "party": self.party,
                    "contribution_hex": self.rotation_contribution.hex(),
                }
            elif command == "CONFIG":
                self._check_session(request_value)
                self.config = request_value["config"]
                self.rotation = request_value["rotation"]
                self.params = request_value["matrix_params"]
                response = {"ok": True, "party": self.party}
            elif command == "BPC_KEYS":
                self._check_session(request_value)
                self.bpc_components = {
                    int(component): keys
                    for component, keys in request_value["components"].items()
                }
                response = {
                    "ok": True,
                    "party": self.party,
                    "components": sorted(self.bpc_components),
                    "keys": sum(len(keys) for keys in self.bpc_components.values()),
                }
            elif command == "MESSAGE_SHARES":
                self._check_session(request_value)
                self.message_components = {
                    int(component): shares
                    for component, shares in request_value["components"].items()
                }
                response = {
                    "ok": True,
                    "party": self.party,
                    "components": sorted(self.message_components),
                }
            elif command == "RUN_SHUFFLE":
                self._check_session(request_value)
                response = await asyncio.to_thread(self.run_shuffle)
            elif command == "SHUTDOWN":
                shutdown = True
                response = {"ok": True, "party": self.party, "shutdown": True}
            else:
                response = {"ok": False, "error": f"unknown relay command {command}"}
        except Exception as exc:
            response = {"ok": False, "party": self.party, "error": str(exc)}

        await write_frame(writer, response)
        writer.close()
        await writer.wait_closed()
        if shutdown and self.shutdown_event is not None:
            self.shutdown_event.set()

    def run_shuffle(self) -> dict[str, Any]:
        if not self.config or not self.bpc_components or not self.message_components:
            raise RuntimeError("relay is missing config, BPC keys, or message shares")
        start = time.perf_counter()
        n = int(self.config["clients"])
        chunks = int(self.config["chunks"])
        known = [component for component in range(4) if component != self.party]
        term_ids = [term_id_diag(component) for component in known]
        term_ids.extend(
            term_id_cross(left, right)
            for index, left in enumerate(known)
            for right in known[index + 1 :]
        )
        terms = empty_terms(n, chunks, term_ids)

        for column in range(n):
            for bpc_component in known:
                rows = eval_key_rows(
                    self.bpc_components[bpc_component][column],
                    rotation=self.rotation,
                    matrix_cols=int(self.params["matrix_cols"]),
                )
                diagonal = self.message_components[bpc_component][column]
                for row in rows:
                    xor_chunks_into(terms[term_id_diag(bpc_component)][row], diagonal)
                for message_component in known:
                    if message_component == bpc_component:
                        continue
                    cross = self.message_components[message_component][column]
                    term = term_id_cross(bpc_component, message_component)
                    for row in rows:
                        xor_chunks_into(terms[term][row], cross)

        return {
            "ok": True,
            "party": self.party,
            "known_components": known,
            "seconds": time.perf_counter() - start,
            "term_digest": hashlib.sha256(
                json.dumps(terms, separators=(",", ":"), sort_keys=True).encode("utf-8")
            ).hexdigest(),
            "terms": terms,
        }


async def send_request(
    *,
    host: str,
    port: int,
    value: dict[str, Any],
    recorder: NetworkRecorder,
    round_id: int,
    phase: str,
    src: str,
    dst: str,
    kind: str,
    ssl_context: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    reply = await request(
        host,
        port,
        value,
        ssl_context=ssl_context,
        server_hostname=host if ssl_context is not None else None,
    )
    recorder.record(
        round_id=round_id,
        phase=phase,
        src=src,
        dst=dst,
        kind=kind,
        bytes_count=reply.sent_bytes,
        direction="send",
        metadata={"host": host, "port": port},
    )
    recorder.record(
        round_id=round_id,
        phase=phase,
        src=dst,
        dst=src,
        kind=f"{kind}-ack",
        bytes_count=reply.received_bytes,
        direction="recv",
        metadata={"host": host, "port": port},
    )
    if reply.value.get("ok") is not True:
        raise RuntimeError(f"{dst} rejected {kind}: {reply.value}")
    return reply.value


async def _parallel(calls: list[Awaitable[dict[str, Any]]]) -> list[dict[str, Any]]:
    return list(await asyncio.gather(*calls))


def select_global_terms(
    server_results: list[dict[str, Any]],
) -> tuple[dict[str, list[list[int]]], bool]:
    selected: dict[str, list[list[int]]] = {}
    duplicates_match = True
    for result in server_results:
        for term_id, rows in result["terms"].items():
            if term_id not in selected:
                selected[term_id] = rows
            elif selected[term_id] != rows:
                duplicates_match = False
    return selected, duplicates_match


def reconstruct_from_terms(
    config: NetworkConfig, terms: dict[str, list[list[int]]]
) -> list[bytes]:
    expected = ["d0", "d1", "d2", "d3", "c01", "c02", "c03", "c12", "c13", "c23"]
    missing = [term for term in expected if term not in terms]
    if missing:
        raise RuntimeError(f"missing computed output terms: {missing}")

    output = []
    chunks = chunks_for_bytes(config.message_bytes)
    for row in range(config.clients):
        value = [0] * chunks
        for term in expected:
            xor_chunks_into(value, terms[term][row])
        output.append(chunks_to_bytes(value, config.message_bytes))
    return output


def write_reconstructed_output(path: Path, output: list[bytes], limit: int) -> None:
    with path.open("w", encoding="utf-8") as stream:
        for row, message in enumerate(output[:limit]):
            record: dict[str, Any] = {
                "row": row,
                "message_hex": message.hex(),
                "message_sha256": hashlib.sha256(message).hexdigest(),
                "source": "computed-output-terms",
            }
            text = decode_message_text(message)
            if text is not None:
                record["message_text"] = text
            stream.write(json.dumps(record, sort_keys=True) + "\n")


def write_network_events(path: Path, events: list[NetworkEvent]) -> None:
    with path.open("w", encoding="utf-8") as stream:
        for event in events:
            stream.write(json.dumps(asdict(event), sort_keys=True) + "\n")


def write_network_csv(path: Path, events: list[NetworkEvent]) -> None:
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(
            stream,
            fieldnames=(
                "round",
                "phase",
                "src",
                "dst",
                "kind",
                "direction",
                "bytes",
                "metadata",
            ),
        )
        writer.writeheader()
        for event in events:
            row = asdict(event)
            row["metadata"] = json.dumps(row["metadata"], sort_keys=True)
            writer.writerow(row)


def write_summary(
    path: Path,
    *,
    config: NetworkConfig,
    nodes: list[tuple[str, int]],
    helper: dict[str, Any],
    recorder: NetworkRecorder,
    checks: dict[str, Any],
    server_results: list[dict[str, Any]],
) -> None:
    lines = [
        "# Gyges run",
        "",
        f"Batch: {config.clients} messages x {config.message_bytes} bytes",
        f"Helper: {helper['mode']} H at {helper['node']}",
        "Relays: "
        + ", ".join(f"P{i}={host}:{port}" for i, (host, port) in enumerate(nodes)),
        "",
        "The helper generated base BPC keys and delivered one RSS view to each relay. "
        "The relays committed independent rotation contributions, evaluated Pi_4PS locally, "
        "and returned replicated output terms for reconstruction.",
        "",
        f"Reconstruction from computed terms: {checks['valid']}",
        f"Duplicate terms agree: {checks['duplicate_terms_match']}",
        f"Input/output multiset agrees: {checks['multiset_equal']}",
        f"Slowest relay: {max(row['seconds'] for row in server_results):.6f}s",
        "Online relay-to-relay shuffle bytes: 0",
        "",
        "Communication by phase:",
    ]
    for phase, byte_count in sorted(recorder.totals_by_phase().items()):
        lines.append(f"- {phase}: {byte_count} bytes")
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


async def drive_nodes_async(
    config: NetworkConfig,
    nodes: list[tuple[str, int]],
    helper_client: HelperClientConfig,
    *,
    transport_name: str,
    start_time: float,
    shutdown_relays: bool = False,
    shutdown_helper: bool = False,
) -> dict[str, Any]:
    config.output_dir.mkdir(parents=True, exist_ok=True)
    private_mapping = config.output_dir / "shuffle_mapping.jsonl"
    if private_mapping.exists():
        private_mapping.unlink()
    recorder = NetworkRecorder()
    session_id = secrets.token_hex(16)
    relay_ssl_context = None
    if config.relay_ca is not None:
        relay_ssl_context = ssl.create_default_context(
            ssl.Purpose.SERVER_AUTH, cafile=str(config.relay_ca)
        )
        relay_ssl_context.minimum_version = ssl.TLSVersion.TLSv1_3

    async def relay_request(**kwargs: Any) -> dict[str, Any]:
        return await send_request(**kwargs, ssl_context=relay_ssl_context)

    commits = await _parallel(
        [
            relay_request(
                host=host,
                port=port,
                value={"command": "ROTATION_COMMIT", "session_id": session_id},
                recorder=recorder,
                round_id=0,
                phase="rotation",
                src="coordinator",
                dst=f"P{party}",
                kind="rotation-commit",
            )
            for party, (host, port) in enumerate(nodes)
        ]
    )
    reveals = await _parallel(
        [
            relay_request(
                host=host,
                port=port,
                value={"command": "ROTATION_REVEAL", "session_id": session_id},
                recorder=recorder,
                round_id=0,
                phase="rotation",
                src="coordinator",
                dst=f"P{party}",
                kind="rotation-reveal",
            )
            for party, (host, port) in enumerate(nodes)
        ]
    )
    contributions = [bytes.fromhex(row["contribution_hex"]) for row in reveals]
    for party, contribution in enumerate(contributions):
        expected = rotation_commit(session_id, party, contribution)
        if commits[party]["commitment"] != expected:
            raise RuntimeError(f"P{party} changed its rotation contribution")
    rotation = derive_rotation(config.clients, session_id, contributions)
    params = matrix_params(config.clients, config.alpha)

    chunks = chunks_for_bytes(config.message_bytes)
    config_payload = {
        "clients": config.clients,
        "message_bytes": config.message_bytes,
        "chunks": chunks,
        "alpha": config.alpha,
    }
    await _parallel(
        [
            relay_request(
                host=host,
                port=port,
                value={
                    "command": "CONFIG",
                    "session_id": session_id,
                    "config": config_payload,
                    "rotation": rotation,
                    "matrix_params": params,
                },
                recorder=recorder,
                round_id=0,
                phase="setup",
                src="coordinator",
                dst=f"P{party}",
                kind="relay-config",
            )
            for party, (host, port) in enumerate(nodes)
        ]
    )

    helper_result, helper_sent, helper_received = await prepare_bpc(
        helper_client,
        session_id=session_id,
        clients=config.clients,
        alpha=config.alpha,
        relay_nodes=nodes,
    )
    recorder.record(
        round_id=1,
        phase="offline-bpc",
        src="coordinator",
        dst="H",
        kind="prepare-bpc",
        bytes_count=helper_sent,
        direction="send",
        metadata={"mode": helper_client.mode},
    )
    recorder.record(
        round_id=1,
        phase="offline-bpc",
        src="H",
        dst="coordinator",
        kind="prepare-bpc-ack",
        bytes_count=helper_received,
        direction="recv",
        metadata={"base_commitment": helper_result["base_commitment"]},
    )
    for delivery in helper_result["deliveries"]:
        party = delivery["party"]
        recorder.record(
            round_id=1,
            phase="offline-bpc",
            src="H",
            dst=f"P{party}",
            kind="bpc-dpf-key-share",
            bytes_count=delivery["sent_bytes"],
            direction="send",
        )
        recorder.record(
            round_id=1,
            phase="offline-bpc",
            src=f"P{party}",
            dst="H",
            kind="bpc-dpf-key-share-ack",
            bytes_count=delivery["ack_bytes"],
            direction="recv",
        )

    message_chunks, messages = load_message_batch(config)
    shared = [
        share_message_chunks(client, message_chunks[client], config.seed)
        for client in range(config.clients)
    ]
    uploads = []
    for party, (host, port) in enumerate(nodes):
        components = {
            str(component): [
                shared[client][component] for client in range(config.clients)
            ]
            for component in range(4)
            if component != party
        }
        uploads.append(
            relay_request(
                host=host,
                port=port,
                value={
                    "command": "MESSAGE_SHARES",
                    "session_id": session_id,
                    "components": components,
                },
                recorder=recorder,
                round_id=2,
                phase="client-share",
                src="clients",
                dst=f"P{party}",
                kind="pi-msg-rss-components",
            )
        )
    await _parallel(uploads)

    server_results = await _parallel(
        [
            relay_request(
                host=host,
                port=port,
                value={"command": "RUN_SHUFFLE", "session_id": session_id},
                recorder=recorder,
                round_id=3,
                phase="relay-compute",
                src="coordinator",
                dst=f"P{party}",
                kind="run-pi4ps",
            )
            for party, (host, port) in enumerate(nodes)
        ]
    )

    selected_terms, duplicates_match = select_global_terms(server_results)
    output_messages = reconstruct_from_terms(config, selected_terms)
    input_hashes = sorted(hashlib.sha256(value).digest() for value in messages)
    output_hashes = sorted(hashlib.sha256(value).digest() for value in output_messages)
    multiset_equal = input_hashes == output_hashes
    changed_positions = sum(
        left != right for left, right in zip(messages, output_messages)
    )
    checks = {
        "reconstruction_source": "computed-output-terms",
        "valid": duplicates_match and multiset_equal,
        "duplicate_terms_match": duplicates_match,
        "multiset_equal": multiset_equal,
        "order_changed": changed_positions > 0,
        "changed_positions": changed_positions,
        "input_order_sha256": digest_bytes(messages),
        "output_order_sha256": digest_bytes(output_messages),
        "mapping_exported": False,
    }

    rotation_commitment = hashlib.sha256(
        (session_id + "".join(row["commitment"] for row in commits)).encode("ascii")
    ).hexdigest()
    helper_summary = {
        "node": f"{helper_client.host}:{helper_client.port}",
        "mode": helper_result["mode"],
        "provider": helper_result["provider"],
        "base_commitment": helper_result["base_commitment"],
        "attestation": helper_result["attestation"],
    }
    write_json(
        config.output_dir / "scenario.json",
        {
            "name": config.name,
            "transport": transport_name,
            "session_id": session_id,
            "clients": config.clients,
            "message_bytes": config.message_bytes,
            "alpha": config.alpha,
            "helper": helper_summary,
            "relay_rotation_commitment": rotation_commitment,
            "bpc_unique_key_bytes": helper_result["bpc_unique_key_bytes"],
            "offline_bpc_framed_tcp_bytes": recorder.totals_by_phase().get(
                "offline-bpc", 0
            ),
            "message_batch_sha256": digest_bytes(messages),
            "reconstruction_source": "computed-output-terms",
        },
    )
    write_json(
        config.output_dir / "network-servers.json",
        {
            "nodes": [
                {"party": party, "host": host, "port": port}
                for party, (host, port) in enumerate(nodes)
            ],
            "rotation_commitments": [row["commitment"] for row in commits],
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
    write_network_events(
        config.output_dir / "network-transcript.jsonl", recorder.events
    )
    write_network_csv(config.output_dir / "network-communication.csv", recorder.events)
    wire_bytes = sum(event.bytes for event in recorder.events)
    write_json(
        config.output_dir / "network-communication-summary.json",
        {
            "by_phase": recorder.totals_by_phase(),
            "by_kind": recorder.totals_by_kind(),
            "online_server_shuffle_bytes": 0,
            "actual_framed_tcp_bytes": wire_bytes,
        },
    )
    write_input_messages(
        config.output_dir / "input_messages.jsonl", config=config, messages=messages
    )
    write_message_shares(
        config.output_dir / "message_shares.jsonl",
        config=config,
        message_chunks=message_chunks,
        messages=messages,
    )
    write_reconstructed_output(
        config.output_dir / "reconstructed_output.jsonl",
        output_messages,
        min(config.clients, config.sample_messages),
    )
    write_json(config.output_dir / "reconstruction-check.json", checks)
    write_summary(
        config.output_dir / "summary.md",
        config=config,
        nodes=nodes,
        helper=helper_summary,
        recorder=recorder,
        checks=checks,
        server_results=server_results,
    )

    if shutdown_relays:
        await _parallel(
            [
                relay_request(
                    host=host,
                    port=port,
                    value={"command": "SHUTDOWN"},
                    recorder=recorder,
                    round_id=9,
                    phase="shutdown",
                    src="coordinator",
                    dst=f"P{party}",
                    kind="shutdown",
                )
                for party, (host, port) in enumerate(nodes)
            ]
        )
    if shutdown_helper:
        await request(helper_client.host, helper_client.port, {"command": "SHUTDOWN"})

    return {
        "output_dir": str(config.output_dir),
        "transport": transport_name,
        "helper_mode": helper_result["mode"],
        "server_nodes": [f"{host}:{port}" for host, port in nodes],
        "clients": config.clients,
        "message_bytes": config.message_bytes,
        "actual_framed_tcp_bytes": wire_bytes,
        "online_server_shuffle_bytes": 0,
        "bpc_unique_key_bytes": helper_result["bpc_unique_key_bytes"],
        "offline_bpc_framed_tcp_bytes": recorder.totals_by_phase().get(
            "offline-bpc", 0
        ),
        "input_output_multiset_equal": multiset_equal,
        "order_changed": changed_positions > 0,
        "changed_positions": changed_positions,
        "duplicate_terms_match": duplicates_match,
        "reconstruction_source": "computed-output-terms",
        "network_reconstruction_valid": checks["valid"],
        "elapsed_seconds": time.perf_counter() - start_time,
    }


def parse_nodes(nodes_text: str) -> list[tuple[str, int]]:
    nodes = [
        parse_endpoint(value.strip())
        for value in nodes_text.split(",")
        if value.strip()
    ]
    if len(nodes) != 4:
        raise SystemExit("--nodes must contain exactly four host:port entries")
    return nodes


async def run_distributed_async(
    config: NetworkConfig,
    nodes: list[tuple[str, int]],
    helper_client: HelperClientConfig,
) -> dict[str, Any]:
    return await drive_nodes_async(
        config,
        nodes,
        helper_client,
        transport_name="tcp-framed-external-nodes",
        start_time=time.perf_counter(),
    )


def run_distributed(
    config: NetworkConfig,
    nodes: list[tuple[str, int]],
    helper_client: HelperClientConfig,
) -> dict[str, Any]:
    return asyncio.run(run_distributed_async(config, nodes, helper_client))


async def serve_relay_async(
    *,
    party: int,
    host: str,
    port: int,
    ready_file: Path | None = None,
    tls_certificate: Path | None = None,
    tls_private_key: Path | None = None,
) -> None:
    relay = RelayServer(party)
    relay.shutdown_event = asyncio.Event()
    ssl_context = None
    if tls_certificate is not None or tls_private_key is not None:
        if tls_certificate is None or tls_private_key is None:
            raise SystemExit("relay TLS requires both --tls-cert and --tls-key")
        ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_context.minimum_version = ssl.TLSVersion.TLSv1_3
        ssl_context.load_cert_chain(tls_certificate, tls_private_key)
    server = await asyncio.start_server(
        relay.handle, host=host, port=port, ssl=ssl_context
    )
    actual_host, actual_port = server.sockets[0].getsockname()[:2]
    ready = {
        "party": party,
        "host": actual_host,
        "port": actual_port,
        "tls": ssl_context is not None,
    }
    if ready_file is not None:
        ready_file.parent.mkdir(parents=True, exist_ok=True)
        write_json(ready_file, ready)
    print(json.dumps(ready, sort_keys=True), flush=True)
    async with server:
        await relay.shutdown_event.wait()
    server.close()
    await server.wait_closed()


def serve_relay(
    *,
    party: int,
    host: str,
    port: int,
    ready_file: Path | None = None,
    tls_certificate: Path | None = None,
    tls_private_key: Path | None = None,
) -> None:
    asyncio.run(
        serve_relay_async(
            party=party,
            host=host,
            port=port,
            ready_file=ready_file,
            tls_certificate=tls_certificate,
            tls_private_key=tls_private_key,
        )
    )


async def wait_for_ready_files(
    files: list[Path], timeout: float = 15.0
) -> list[dict[str, Any]]:
    deadline = time.perf_counter() + timeout
    while time.perf_counter() < deadline:
        if all(path.exists() for path in files):
            return [json.loads(path.read_text(encoding="utf-8")) for path in files]
        await asyncio.sleep(0.05)
    missing = [str(path) for path in files if not path.exists()]
    raise TimeoutError(f"nodes did not become ready: {missing}")


async def _stop_processes(processes: list[asyncio.subprocess.Process]) -> None:
    for process in processes:
        if process.returncode is None:
            process.terminate()
    for process in processes:
        if process.returncode is None:
            try:
                await asyncio.wait_for(process.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                process.kill()
                await process.wait()


async def run_local_cluster_async(config: NetworkConfig) -> dict[str, Any]:
    start = time.perf_counter()
    ready_dir = config.output_dir / "run"
    ready_dir.mkdir(parents=True, exist_ok=True)
    relay_files = [ready_dir / f"relay-{party}.json" for party in range(4)]
    helper_file = ready_dir / "helper.json"
    for path in relay_files + [helper_file]:
        if path.exists():
            path.unlink()

    env = os.environ.copy()
    source = str(ROOT / "src")
    env["PYTHONPATH"] = (
        source if not env.get("PYTHONPATH") else source + os.pathsep + env["PYTHONPATH"]
    )
    processes: list[asyncio.subprocess.Process] = []
    try:
        for party, ready_file in enumerate(relay_files):
            processes.append(
                await asyncio.create_subprocess_exec(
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
            )
        processes.append(
            await asyncio.create_subprocess_exec(
                sys.executable,
                "-m",
                "gyges.cli",
                "helper",
                "--host",
                config.host,
                "--port",
                "0",
                "--mode",
                "native",
                "--ready-file",
                str(helper_file),
                cwd=ROOT,
                env=env,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )
        )
        ready = await wait_for_ready_files(relay_files + [helper_file])
        nodes = [(row["host"], int(row["port"])) for row in ready[:4]]
        helper_client = HelperClientConfig(
            host=ready[4]["host"], port=int(ready[4]["port"]), mode="native"
        )
        result = await drive_nodes_async(
            config,
            nodes,
            helper_client,
            transport_name="tcp-framed-subprocess-nodes",
            start_time=start,
            shutdown_relays=True,
            shutdown_helper=True,
        )
        await asyncio.gather(*(process.wait() for process in processes))
        return result
    finally:
        await _stop_processes(processes)


def run_local_cluster(config: NetworkConfig) -> dict[str, Any]:
    return asyncio.run(run_local_cluster_async(config))


def run_network(config: NetworkConfig) -> dict[str, Any]:
    return run_local_cluster(config)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run a local Gyges deployment")
    parser.add_argument("--name", default="quick-network")
    parser.add_argument("--clients", type=int, default=128)
    parser.add_argument("--message-bytes", type=int, default=32)
    parser.add_argument("--alpha", type=int, default=0)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument(
        "--seed", type=lambda value: int(value, 0), default=0x4759474553
    )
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
    parser.description = "Run Gyges against deployed helper and relay nodes"
    parser.add_argument(
        "--nodes", required=True, help="four comma-separated relay host:port values"
    )
    parser.add_argument("--helper", required=True, help="BPC helper host:port")
    parser.add_argument("--helper-mode", choices=("native", "tdx"), default="native")
    parser.add_argument(
        "--relay-ca", type=Path, help="CA used to authenticate relay TLS certificates"
    )
    parser.add_argument(
        "--tdx-verifier", help="command that verifies quote JSON from stdin"
    )
    parser.add_argument(
        "--tdx-claim",
        action="append",
        default=[],
        metavar="NAME=VALUE",
        help="required verifier claim; may be repeated",
    )
    return parser


def helper_client_from_args(args: argparse.Namespace) -> HelperClientConfig:
    host, port = parse_endpoint(args.helper)
    expected_claims: dict[str, str] = {}
    for item in args.tdx_claim:
        if "=" not in item:
            raise SystemExit("--tdx-claim must use NAME=VALUE")
        name, value = item.split("=", 1)
        expected_claims[name] = value
    if args.helper_mode == "tdx" and not args.tdx_verifier:
        raise SystemExit("--helper-mode tdx requires --tdx-verifier")
    return HelperClientConfig(
        host=host,
        port=port,
        mode=args.helper_mode,
        verifier_command=args.tdx_verifier,
        expected_claims=expected_claims,
    )


def build_relay_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run one Gyges relay party")
    parser.add_argument("--party", type=int, required=True, choices=range(4))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--ready-file", type=Path)
    parser.add_argument("--tls-cert", type=Path)
    parser.add_argument("--tls-key", type=Path)
    return parser


def config_from_args(args: argparse.Namespace) -> NetworkConfig:
    if args.clients <= 0 or args.message_bytes <= 0:
        raise SystemExit("--clients and --message-bytes must be positive")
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
        relay_ca=getattr(args, "relay_ca", None),
    )


def main(argv: list[str] | None = None) -> None:
    args = build_arg_parser().parse_args(argv)
    print(
        json.dumps(run_local_cluster(config_from_args(args)), indent=2, sort_keys=True)
    )


if __name__ == "__main__":
    main()

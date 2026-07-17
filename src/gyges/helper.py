from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import secrets
import ssl
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from gyges.bpc import (
    build_bpc_key_shares,
    make_base_permutation,
    matrix_params,
    permutation_commitment,
    logical_dpf_key_bytes,
)
from gyges.flow import write_json
from gyges.tdx import (
    ConfigfsTsmQuoteProvider,
    binding_report_data,
    validate_attestation_response,
)
from gyges.wire import read_frame, request, write_frame


def parse_endpoint(value: str) -> tuple[str, int]:
    host, port = value.rsplit(":", 1)
    return host, int(port)


def _certificate_der(path: Path) -> bytes:
    pem = path.read_text(encoding="ascii")
    end = "-----END CERTIFICATE-----"
    first = pem.split(end, 1)[0] + end
    return ssl.PEM_cert_to_DER_cert(first)


@dataclass(frozen=True)
class HelperClientConfig:
    host: str
    port: int
    mode: str = "native"
    verifier_command: str | None = None
    expected_claims: dict[str, str] | None = None


class HelperServer:
    def __init__(
        self,
        *,
        mode: str,
        certificate_der: bytes | None = None,
        quote_provider: ConfigfsTsmQuoteProvider | None = None,
        relay_ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.mode = mode
        self.certificate_der = certificate_der
        self.quote_provider = quote_provider
        self.relay_ssl_context = relay_ssl_context
        self.sessions: dict[str, float] = {}
        self.shutdown_event = asyncio.Event()

    async def handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        shutdown = False
        try:
            payload, _ = await read_frame(reader)
            command = payload.get("command")
            if command == "ATTEST":
                response = self.attest(payload)
            elif command == "PREPARE_BPC":
                response = await self.prepare_bpc(payload)
            elif command == "SHUTDOWN":
                if self.mode == "tdx":
                    raise RuntimeError("remote shutdown is disabled for the TDX helper")
                shutdown = True
                response = {"ok": True, "role": "H", "shutdown": True}
            else:
                response = {"ok": False, "error": f"unknown helper command {command}"}
        except Exception as exc:
            response = {"ok": False, "error": str(exc)}
        await write_frame(writer, response)
        writer.close()
        await writer.wait_closed()
        if shutdown:
            self.shutdown_event.set()

    def attest(self, payload: dict[str, Any]) -> dict[str, Any]:
        if (
            self.mode != "tdx"
            or self.certificate_der is None
            or self.quote_provider is None
        ):
            raise RuntimeError("helper is not running inside the TDX bridge")
        nonce = bytes.fromhex(payload["nonce_hex"])
        token = secrets.token_hex(32)
        report_data = binding_report_data(nonce, token, self.certificate_der)
        quote, provider = self.quote_provider.quote(report_data)
        self.sessions[token] = time.monotonic() + 300.0
        return {
            "ok": True,
            "tee": "tdx",
            "provider": provider,
            "session_token": token,
            "report_data_hex": report_data.hex(),
            "quote_b64": base64.b64encode(quote).decode("ascii"),
            "issued_at": int(time.time()),
        }

    def _authorize(self, token: str | None) -> None:
        if self.mode == "native":
            return
        if token is None or self.sessions.pop(token, 0.0) < time.monotonic():
            raise RuntimeError("missing or expired attested helper session")

    async def prepare_bpc(self, payload: dict[str, Any]) -> dict[str, Any]:
        self._authorize(payload.get("session_token"))
        session_id = payload["session_id"]
        clients = int(payload["clients"])
        alpha = int(payload["alpha"])
        nodes = [parse_endpoint(value) for value in payload["relay_nodes"]]
        if len(nodes) != 4:
            raise ValueError("BPC delivery requires four relay nodes")

        seed = secrets.randbits(64)
        base = make_base_permutation(clients, seed)
        params = matrix_params(clients, alpha)
        key_shares = build_bpc_key_shares(
            clients=clients, seed=seed, base=base, params=params
        )

        deliveries = []
        for party, (host, port) in enumerate(nodes):
            reply = await request(
                host,
                port,
                {"command": "BPC_KEYS", "session_id": session_id, **key_shares[party],},
                ssl_context=self.relay_ssl_context,
                server_hostname=host if self.relay_ssl_context is not None else None,
            )
            if reply.value.get("ok") is not True:
                raise RuntimeError(f"P{party} rejected BPC keys: {reply.value}")
            deliveries.append(
                {
                    "party": party,
                    "sent_bytes": reply.sent_bytes,
                    "ack_bytes": reply.received_bytes,
                    "key_count": reply.value["keys"],
                }
            )

        return {
            "ok": True,
            "role": "H",
            "mode": self.mode,
            "session_id": session_id,
            "provider": "matrix-dpf-sparse-v1",
            "base_commitment": permutation_commitment(base, session_id),
            "matrix_params": params,
            "bpc_unique_key_bytes": logical_dpf_key_bytes(clients, params),
            "deliveries": deliveries,
        }


def _server_ssl_context(certificate: Path, private_key: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(certificate, private_key)
    return context


def _client_ssl_context(ca_file: Path) -> ssl.SSLContext:
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_file))
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    return context


async def serve_helper_async(
    *,
    host: str,
    port: int,
    mode: str,
    ready_file: Path | None = None,
    tls_certificate: Path | None = None,
    tls_private_key: Path | None = None,
    relay_ca: Path | None = None,
) -> None:
    ssl_context = None
    certificate_der = None
    quote_provider = None
    relay_ssl_context = _client_ssl_context(relay_ca) if relay_ca is not None else None
    if mode == "tdx":
        if tls_certificate is None or tls_private_key is None:
            raise SystemExit("TDX helper requires --tls-cert and --tls-key")
        if relay_ca is None:
            raise SystemExit("TDX helper requires --relay-ca for BPC delivery")
        ssl_context = _server_ssl_context(tls_certificate, tls_private_key)
        certificate_der = _certificate_der(tls_certificate)
        quote_provider = ConfigfsTsmQuoteProvider()

    helper = HelperServer(
        mode=mode,
        certificate_der=certificate_der,
        quote_provider=quote_provider,
        relay_ssl_context=relay_ssl_context,
    )
    server = await asyncio.start_server(
        helper.handle, host=host, port=port, ssl=ssl_context
    )
    actual_host, actual_port = server.sockets[0].getsockname()[:2]
    ready = {
        "role": "H",
        "mode": mode,
        "host": actual_host,
        "port": actual_port,
        "relay_tls": relay_ssl_context is not None,
    }
    if ready_file is not None:
        ready_file.parent.mkdir(parents=True, exist_ok=True)
        write_json(ready_file, ready)
    print(json.dumps(ready, sort_keys=True), flush=True)
    async with server:
        await helper.shutdown_event.wait()
    server.close()
    await server.wait_closed()


def serve_helper(**kwargs: Any) -> None:
    asyncio.run(serve_helper_async(**kwargs))


def _tdx_client_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


async def prepare_bpc(
    client: HelperClientConfig,
    *,
    session_id: str,
    clients: int,
    alpha: int,
    relay_nodes: list[tuple[str, int]],
) -> tuple[dict[str, Any], int, int]:
    ssl_context = None
    token = None
    attestation: dict[str, Any] | None = None
    certificate_sha256 = None
    total_sent = 0
    total_received = 0

    if client.mode == "tdx":
        ssl_context = _tdx_client_context()
        nonce = secrets.token_bytes(32)
        attested = await request(
            client.host,
            client.port,
            {"command": "ATTEST", "nonce_hex": nonce.hex()},
            ssl_context=ssl_context,
            server_hostname=client.host,
        )
        total_sent += attested.sent_bytes
        total_received += attested.received_bytes
        if attested.value.get("ok") is not True or attested.peer_certificate is None:
            raise RuntimeError(f"TDX helper attestation failed: {attested.value}")
        verified = validate_attestation_response(
            nonce=nonce,
            certificate_der=attested.peer_certificate,
            response=attested.value,
            verifier_command=client.verifier_command or "",
            expected_claims=client.expected_claims,
        )
        token = verified.token
        certificate_sha256 = verified.certificate_sha256
        attestation = {
            "tee": "tdx",
            "certificate_sha256": verified.certificate_sha256,
            "report_data_hex": verified.report_data_hex,
            "claims": verified.verifier_claims,
        }
    elif client.mode != "native":
        raise ValueError(f"unknown helper mode: {client.mode}")

    prepared = await request(
        client.host,
        client.port,
        {
            "command": "PREPARE_BPC",
            "session_id": session_id,
            "session_token": token,
            "clients": clients,
            "alpha": alpha,
            "relay_nodes": [f"{host}:{port}" for host, port in relay_nodes],
        },
        ssl_context=ssl_context,
        server_hostname=client.host if ssl_context is not None else None,
    )
    total_sent += prepared.sent_bytes
    total_received += prepared.received_bytes
    if prepared.value.get("ok") is not True:
        raise RuntimeError(f"helper BPC preparation failed: {prepared.value}")
    if certificate_sha256 is not None:
        if prepared.peer_certificate is None:
            raise RuntimeError("TDX helper dropped TLS after attestation")
        current = hashlib.sha256(prepared.peer_certificate).hexdigest()
        if current != certificate_sha256:
            raise RuntimeError("TDX helper certificate changed after attestation")
    prepared.value["attestation"] = attestation
    return prepared.value, total_sent, total_received


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run the Gyges BPC helper H")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--mode", choices=("native", "tdx"), default="native")
    parser.add_argument("--ready-file", type=Path)
    parser.add_argument("--tls-cert", type=Path)
    parser.add_argument("--tls-key", type=Path)
    parser.add_argument("--relay-ca", type=Path)
    return parser

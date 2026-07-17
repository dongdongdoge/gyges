from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import shlex
import subprocess
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


TSM_REPORT_ROOT = Path("/sys/kernel/config/tsm/report")
ATTESTATION_DOMAIN = b"gyges/tdx-helper/v1\0"


@dataclass(frozen=True)
class TdxProbe:
    report_root: str
    configfs_available: bool
    provider: str | None
    quote_generation_available: bool


@dataclass(frozen=True)
class VerifiedSession:
    token: str
    certificate_sha256: str
    report_data_hex: str
    verifier_claims: dict[str, Any]


def binding_report_data(nonce: bytes, token: str, certificate_der: bytes) -> bytes:
    if len(nonce) != 32:
        raise ValueError("TDX attestation nonce must be 32 bytes")
    return hashlib.sha512(
        ATTESTATION_DOMAIN
        + nonce
        + bytes.fromhex(token)
        + hashlib.sha256(certificate_der).digest()
    ).digest()


class ConfigfsTsmQuoteProvider:
    def __init__(self, root: Path = TSM_REPORT_ROOT) -> None:
        self.root = root

    def quote(self, report_data: bytes) -> tuple[bytes, str]:
        if len(report_data) != 64:
            raise ValueError("TDX report_data must be exactly 64 bytes")
        if not self.root.is_dir():
            raise RuntimeError(f"TSM report interface is unavailable: {self.root}")

        report_dir = self.root / f"gyges-{secrets.token_hex(8)}"
        report_dir.mkdir()
        try:
            (report_dir / "inblob").write_bytes(report_data)
            provider = (report_dir / "provider").read_text(encoding="ascii").strip()
            if provider != "tdx_guest":
                raise RuntimeError(f"unexpected TSM provider: {provider}")
            quote = (report_dir / "outblob").read_bytes()
            if not quote:
                raise RuntimeError("TDX quote provider returned an empty quote")
            return quote, provider
        finally:
            report_dir.rmdir()


def probe_tdx(root: Path = TSM_REPORT_ROOT) -> TdxProbe:
    provider = None
    available = root.is_dir()
    if available:
        report_dir = root / f"gyges-probe-{secrets.token_hex(4)}"
        try:
            report_dir.mkdir()
            provider = (report_dir / "provider").read_text(encoding="ascii").strip()
        except OSError:
            provider = None
        finally:
            if report_dir.exists():
                report_dir.rmdir()
    return TdxProbe(
        report_root=str(root),
        configfs_available=available,
        provider=provider,
        quote_generation_available=provider == "tdx_guest",
    )


def verify_evidence(
    verifier_command: str,
    evidence: dict[str, Any],
    *,
    expected_claims: dict[str, str] | None = None,
) -> dict[str, Any]:
    if not verifier_command:
        raise RuntimeError("TDX mode requires a quote verifier command")
    completed = subprocess.run(
        shlex.split(verifier_command),
        input=json.dumps(evidence),
        text=True,
        capture_output=True,
        check=False,
    )
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip()
        raise RuntimeError(f"TDX quote verifier rejected evidence: {detail}")
    try:
        verdict = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError("TDX quote verifier did not return JSON") from exc
    if verdict.get("ok") is not True:
        raise RuntimeError(f"TDX quote verifier rejected evidence: {verdict}")

    claims = verdict.get("claims", {})
    for name, expected in (expected_claims or {}).items():
        actual = claims.get(name)
        if actual != expected:
            raise RuntimeError(
                f"TDX claim mismatch for {name}: expected {expected}, got {actual}"
            )
    return claims


def validate_attestation_response(
    *,
    nonce: bytes,
    certificate_der: bytes,
    response: dict[str, Any],
    verifier_command: str,
    expected_claims: dict[str, str] | None = None,
) -> VerifiedSession:
    token = response["session_token"]
    report_data = binding_report_data(nonce, token, certificate_der)
    if response.get("report_data_hex") != report_data.hex():
        raise RuntimeError("TDX quote is not bound to this TLS session")
    evidence = {
        "tee": "tdx",
        "quote_b64": response["quote_b64"],
        "report_data_hex": report_data.hex(),
        "provider": response.get("provider"),
        "certificate_sha256": hashlib.sha256(certificate_der).hexdigest(),
        "issued_at": response.get("issued_at"),
    }
    claims = verify_evidence(
        verifier_command, evidence, expected_claims=expected_claims
    )
    return VerifiedSession(
        token=token,
        certificate_sha256=evidence["certificate_sha256"],
        report_data_hex=report_data.hex(),
        verifier_claims=claims,
    )


def build_probe_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Inspect the Intel TDX quote interface"
    )
    parser.add_argument("--report-root", type=Path, default=TSM_REPORT_ROOT)
    return parser


def probe_from_args(args: argparse.Namespace) -> dict[str, Any]:
    result = asdict(probe_tdx(args.report_root))
    result["checked_at"] = int(time.time())
    return result

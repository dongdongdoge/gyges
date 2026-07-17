# Gyges

Artifact for *Ring of Gyges: Accountable Anonymous Broadcast via Secret-Shared Shuffle*.

The repository contains the optimized CPU kernel, a four-relay deployment, the BPC helper, malicious-transcript tests, and the Piranha GPU kernel.

## Build

```bash
make
make test
```

`make test` runs the C++ protocol checks, a complete local deployment, the TDX/Piranha probes, and the malicious-state cases.

## Local deployment

```bash
PYTHONPATH=src python3 -m gyges.cli cluster \
  --name demo \
  --clients 128 \
  --message-bytes 32 \
  --threads 4
```

This starts `H` and `P0..P3` as five processes. The relays commit a common rotation, `H` delivers their BPC key views, clients upload message shares, and the output is reconstructed from relay-computed terms.

For a readable batch:

```bash
PYTHONPATH=src python3 -m gyges.cli cluster \
  --name messages \
  --clients 8 \
  --message-bytes 32 \
  --messages-file tests/fixtures/plaintext-messages.txt
```

The reconstructed batch is in `artifacts/network/messages/reconstructed_output.jsonl`.

## Deployed nodes

Run one helper and four relays:

```bash
PYTHONPATH=src python3 -m gyges.cli helper --host 0.0.0.0 --port 9200 --mode native
PYTHONPATH=src python3 -m gyges.cli relay --party 0 --host 0.0.0.0 --port 9100
PYTHONPATH=src python3 -m gyges.cli relay --party 1 --host 0.0.0.0 --port 9101
PYTHONPATH=src python3 -m gyges.cli relay --party 2 --host 0.0.0.0 --port 9102
PYTHONPATH=src python3 -m gyges.cli relay --party 3 --host 0.0.0.0 --port 9103
```

Submit a batch from the coordinator:

```bash
PYTHONPATH=src python3 -m gyges.cli distributed \
  --name deployed \
  --helper helper.example:9200 \
  --nodes p0.example:9100,p1.example:9101,p2.example:9102,p3.example:9103 \
  --clients 10000 \
  --message-bytes 32
```

The TDX helper uses the same wire protocol and BPC implementation. See [TDX helper](docs/tdx.md) for quote and TLS binding.

## Experiments

```bash
make bench
python3 experiments/run_all.py --config experiments/configs/spotcheck.json
python3 experiments/validate_results.py
```

The online benchmark reports one relay party's matrix-vector XOR time. Offline LUT/BPC work and four-party validation are reported separately.

GPU setup and runs are documented in [docs/gpu-piranha.md](docs/gpu-piranha.md). Malicious cases are documented in [docs/malicious-framework.md](docs/malicious-framework.md).

## Run output

Each network run records:

- `scenario.json`: session, helper mode, and commitments
- `network-transcript.jsonl`: framed TCP events
- `network-communication.csv`: communication by actor and phase
- `reconstructed_output.jsonl`: messages recovered from computed terms
- `reconstruction-check.json`: term agreement and batch checks
- `network-servers.json`: relay timings and term digests

Generated runs live under `artifacts/` and are not committed.

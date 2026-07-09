# Artifact Workflow

## Build

```bash
make
```

The C++ binary is `build/gyges_core`.

## Smoke Test

```bash
make test
```

This runs the core self-test, a local flow, a four-process TCP cluster, a GPU probe, and the malicious-state scenarios.

## Local Flow

```bash
PYTHONPATH=src python3 -m gyges.cli flow \
  --name demo-flow \
  --clients 10000 \
  --message-bytes 8 \
  --threads 12 \
  --trace-row 7 \
  --reports 5 \
  --threshold 3
```

This is the fastest end-to-end path. It uses a local mailbox transport and calls the C++ kernel for each relay party.

## TCP Cluster

```bash
PYTHONPATH=src python3 -m gyges.cli cluster \
  --name demo-net \
  --clients 128 \
  --message-bytes 32
```

The cluster runner starts four localhost relay processes and talks to them over JSONL/TCP. Online relay-to-relay shuffle traffic remains zero; setup, client upload, and reconstruction replies are accounted for separately.

To inspect readable messages instead of hashes only:

```bash
PYTHONPATH=src python3 -m gyges.cli cluster \
  --name text-net \
  --clients 8 \
  --message-bytes 32 \
  --messages-file tests/fixtures/plaintext-messages.txt
```

## Manual Relay Run

Start four relays:

```bash
PYTHONPATH=src python3 -m gyges.cli relay --party 0 --host 127.0.0.1 --port 9100
PYTHONPATH=src python3 -m gyges.cli relay --party 1 --host 127.0.0.1 --port 9101
PYTHONPATH=src python3 -m gyges.cli relay --party 2 --host 127.0.0.1 --port 9102
PYTHONPATH=src python3 -m gyges.cli relay --party 3 --host 127.0.0.1 --port 9103
```

Then run the driver:

```bash
PYTHONPATH=src python3 -m gyges.cli distributed \
  --name manual-distributed \
  --nodes 127.0.0.1:9100,127.0.0.1:9101,127.0.0.1:9102,127.0.0.1:9103 \
  --clients 128 \
  --message-bytes 32
```

## Direct Core Run

```bash
./build/gyges_core run \
  --n 4096 \
  --message-bytes 32 \
  --threads 4 \
  --party 0 \
  --verify-protocol-trace
```

The reported `shuffle_seconds` is one party's local work. The all-party validation timing is reported separately. If `--alpha` is omitted, the core uses `ceil(sqrt(N))`.

## Online Benchmark

```bash
make bench
```

This target measures the online XOR matrix-vector path without writing artifact output files.

## Malicious State Machine

```bash
PYTHONPATH=src python3 -m gyges.cli malicious \
  --name demo-malicious \
  --clients 8 \
  --message-bytes 16
```

The default scenario covers Rule-1 through Rule-10 plus a finite localization case.

## Output Files

Runs write under `artifacts/`. The files most often worth checking are:

- `transcript.jsonl` or `network-transcript.jsonl`
- `communication.csv`
- `message_shares.jsonl`
- `shuffle_mapping.jsonl`
- `reconstructed_output.jsonl`
- `reconstruction-check.json`
- `trace.json`
- `summary.md`

These outputs are generated and ignored by git.

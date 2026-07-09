# Gyges Artifact

Artifact code for **Ring of Gyges: Accountable Anonymous Broadcast via Secret-Shared Shuffle**.

The repository contains a C++ CPU kernel, Python drivers for local and socket-based runs, a malicious-state transcript checker, and an optional Piranha GPU adapter.

## Build

```bash
make
```

This builds `build/gyges_core`.

## Quick Checks

```bash
make test
```

The test target runs:

- C++ protocol self-tests.
- A local end-to-end shuffle and trace flow.
- A four-process localhost TCP cluster.
- A structured GPU environment probe.
- The malicious-state scenarios for the protocol rules.

For the Python unit tests:

```bash
PYTHONPATH=src python3 -m unittest tests/test_artifact.py
```

## Running the Artifact

Local protocol flow:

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

Four localhost relay processes:

```bash
PYTHONPATH=src python3 -m gyges.cli cluster \
  --name demo-net \
  --clients 128 \
  --message-bytes 32 \
  --trace-row 7 \
  --reports 5 \
  --threshold 3
```

For a readable sanity check, pass a UTF-8 line-delimited file with one message per client:

```bash
PYTHONPATH=src python3 -m gyges.cli cluster \
  --name text-net \
  --clients 8 \
  --message-bytes 32 \
  --messages-file tests/fixtures/plaintext-messages.txt
```

Externally managed relays:

```bash
PYTHONPATH=src python3 -m gyges.cli relay --party 0 --host 127.0.0.1 --port 9100
PYTHONPATH=src python3 -m gyges.cli relay --party 1 --host 127.0.0.1 --port 9101
PYTHONPATH=src python3 -m gyges.cli relay --party 2 --host 127.0.0.1 --port 9102
PYTHONPATH=src python3 -m gyges.cli relay --party 3 --host 127.0.0.1 --port 9103
```

Then:

```bash
PYTHONPATH=src python3 -m gyges.cli distributed \
  --name deployed-demo \
  --nodes 127.0.0.1:9100,127.0.0.1:9101,127.0.0.1:9102,127.0.0.1:9103 \
  --clients 128 \
  --message-bytes 32
```

Malicious-state run:

```bash
PYTHONPATH=src python3 -m gyges.cli malicious \
  --name demo-malicious \
  --clients 8 \
  --message-bytes 16
```

CPU experiment sweep:

```bash
python3 experiments/run_all.py --config experiments/configs/spotcheck.json
python3 experiments/validate_results.py
```

Online XOR benchmark:

```bash
make bench
```

## Outputs

Generated runs go under `artifacts/` and are ignored by git. The main files are:

- `transcript.jsonl` or `network-transcript.jsonl`
- `communication.csv`
- `message_shares.jsonl`
- `shuffle_mapping.jsonl`
- `reconstructed_output.jsonl`
- `reconstruction-check.json`
- `summary.md`

## Scope

The CPU path implements the protocol flow: client sharing, helper BPC material, four relay-party local shuffle, reconstruction, and selective tracing. The localhost cluster uses real TCP sockets between the driver and four relay subprocesses.

The default BPC provider is a matrix-based four-party one-bit provider with actual serialized key-byte accounting. It is written to the same interface a Boyle/FSS-backed provider would use.

When `alpha` is omitted, CPU runs use `ceil(sqrt(N))` as the BPC share sparsity target. Experiment outputs record the derived value.

The malicious code is a separate state-machine transcript checker. It follows the one-malicious-relay threat model and checks that ambiguous cases keep the flow moving through repair, dummy output, or candidate reconstruction.

GPU support is optional. The Piranha adapter is included, but GPU numbers are produced only on a CUDA/Piranha host.

## Documentation

- [Artifact workflow](docs/artifact.md)
- [Protocol mapping](docs/protocol-mapping.md)
- [Malicious handling](docs/malicious-framework.md)
- [Malicious reduction proof](docs/malicious-reduction-proof.md)
- [Evaluation notes](docs/evaluation.md)
- [Piranha GPU notes](docs/gpu-piranha.md)

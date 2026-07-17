# Evaluation Notes

The scripts under `experiments/` run the CPU spot checks, thread sweeps, malicious-state checks, and optional GPU runs.

## Quick Run

```bash
python3 experiments/run_all.py --config experiments/configs/quick.json
python3 experiments/run_malicious.py --config experiments/configs/malicious-smoke.json
python3 experiments/validate_results.py
```

## CPU Runs

```bash
python3 experiments/run_all.py --config experiments/configs/spotcheck.json
python3 experiments/run_all.py --config experiments/configs/lan.json
python3 experiments/run_all.py --config experiments/configs/wan.json
python3 experiments/run_all.py --config experiments/configs/thread-sweep.json
python3 experiments/validate_results.py
```

Each run writes a CSV under `artifacts/results/` and a small Markdown table under `artifacts/tables/`.

`alpha` is the target number of nonzero entries per BPC-share column. If a run omits it, the core uses `ceil(sqrt(N))` and records the derived value in the output.

## Online Benchmark

```bash
make bench
```

This reports an online-only XOR matrix-vector benchmark from the C++ core.

## Metrics

The main fields are:

- `offline_comm_actual_bytes`: packed BPC key bytes reported by the C++ provider.
- `message_upload_comm_bytes`: client upload for `Pi_MSG`.
- `online_server_comm_mb`: online relay-to-relay shuffle communication. This should be zero.
- `shuffle_seconds`: one relay party's CPU shuffle time.
- `full_protocol_validation_seconds`: local all-party correctness pass.
- `trace_seconds`: selective tracing time.
- `shuffle_valid`, `trace_valid`, `party_projection_valid`: correctness checks.

For flow and network runs:

- `reconstruction-check.json` checks multiset equality and order change.
- `network-communication.csv` records actual framed TCP payload bytes.
- `network-communication-summary.json` records actual framed TCP bytes by phase. Network scenarios also report `bpc_unique_key_bytes` separately from replicated BPC wire traffic.

## Invariants

Accepted runs should satisfy:

- `online_server_comm_mb = 0`
- `shuffle_valid = true`
- `trace_valid = true`
- `party_projection_valid = true`
- `multiset_equal = true` in `reconstruction-check.json`
- `order_changed = true` for nontrivial batches
- malicious runs cover Rule-1 through Rule-10 without leaving the one-corrupt-relay model

## Hardware Notes

Local CPU timings depend on compiler, memory bandwidth, CPU, `alpha`, and whether BPC LUTs are precomputed.

GPU rows are reported only after a real Piranha run writes `artifacts/results/gpu-piranha.csv`.

# Artifact workflow

Build and run the local deployment:

```bash
make
PYTHONPATH=src python3 -m gyges.cli cluster \
  --name quick-network \
  --clients 128 \
  --message-bytes 32 \
  --threads 4
```

The cluster command launches one helper and four relay processes. The run has four phases:

1. `P0..P3` commit and reveal independent rotation contributions.
2. `H` generates base BPC keys and sends each relay its three RSS components.
3. Clients submit message shares; every relay computes its six local `Pi_4PS` terms.
4. Replicated terms are checked and XOR-reconstructed into the shuffled batch.

No relay-to-relay messages are sent during phase 3.

Use `tests/fixtures/plaintext-messages.txt` to inspect a readable batch:

```bash
PYTHONPATH=src python3 -m gyges.cli cluster \
  --name text-network \
  --clients 8 \
  --message-bytes 32 \
  --messages-file tests/fixtures/plaintext-messages.txt
```

The network run deliberately does not export the sender-to-row permutation. The local `flow` command retains an audit mapping for protocol regression tests.

Useful checks:

```bash
make test
make bench
PYTHONPATH=src python3 -m gyges.cli tdx-probe
PYTHONPATH=src python3 -m gyges.cli gpu-probe
PYTHONPATH=src python3 -m gyges.cli malicious --name malicious-check
```

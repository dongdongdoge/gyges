# Malicious Handling

The malicious path is a transcript/state-machine runner in `src/gyges/malicious.py`. It is separate from the fast shuffle kernel.

## Run

```bash
PYTHONPATH=src python3 -m gyges.cli malicious \
  --name demo-malicious \
  --clients 8 \
  --message-bytes 16
```

The run writes:

- `sessions.json`
- `malicious-transcript.jsonl`
- `summary.md`

The default scenario covers Fig. 15 Rule-1 through Rule-10 and a finite server-localization case.

## State

Each session starts with:

- `Pc = P`
- `Ph = empty`
- `Cc = empty`

The runner records every transition with the protocol, rule, trigger, before/after state, and evidence.

## Threat Model

The protocol path assumes four relay parties and at most one malicious relay.

Within that model:

- A single WCS complaint is repaired from a non-complaining server and kept as pending evidence.
- Two or three WCS complaints identify a malicious client and use a dummy.
- Party-party conflicts only shrink `Pc` by intersection.
- Once an accuser enters `Ph`, its pending client complaint moves the client to `Cc`.
- Once an accuser is isolated as the unique `Pc`, its pending client complaint is contained as known-cheater behavior.

Ambiguous cases do not block the flow. They are repaired, replaced with dummy-safe output, or carried as candidates until later evidence resolves them.

## Useful Scenarios

Amortized client resolution:

```bash
PYTHONPATH=src python3 -m gyges.cli malicious \
  --name audit-amortized \
  --scenario amortized-reduction \
  --clients 8 \
  --message-bytes 16
```

Finite server localization:

```bash
PYTHONPATH=src python3 -m gyges.cli malicious \
  --name audit-finite \
  --scenario finite-server-reduction \
  --clients 8 \
  --message-bytes 16
```

There are also negative sanity checks for invalid evidence outside the one-corrupt-relay model:

```bash
PYTHONPATH=src python3 -m gyges.cli malicious \
  --name audit-counterexample \
  --scenario counterexample-disjoint-pc \
  --clients 8 \
  --message-bytes 16
```

These checks are not protocol executions. They keep the implementation from silently turning invalid evidence into a blame conclusion.

See `docs/malicious-reduction-proof.md` for the reduction argument.

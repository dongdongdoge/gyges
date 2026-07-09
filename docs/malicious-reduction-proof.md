# Malicious Reduction Completeness

This note states the proof obligation implemented by `src/gyges/malicious.py`.

## Threat Model

The protocol model is the static honest-majority relay setting:

- There are four relay parties `P0..P3`.
- At most one relay party is malicious.
- Clients may be malicious.
- The helper is semi-honest for preprocessing.
- Honest relay parties do not falsely complain against honest clients.

The negative scenarios named `counterexample-*` and `post-violation-*` are implementation sanity checks for invalid evidence. They are not protocol executions under the threat model above.

## State

The malicious-state framework maintains:

- `Pc`: possible corrupted relay set.
- `Ph = P - Pc`: relay parties proven honest by the current `Pc`.
- `Cc`: clients proven corrupted.
- Pending client conflicts `{Ci, Pi}` caused by one WCS complaint.

Two invariants are maintained for every valid transcript under the threat model:

- If a malicious relay exists, it is always in `Pc`.
- Each pending `{Ci, Pi}` means `Ci in Cc` or `Pi` is the malicious relay.

## Rule Completeness

`Pi_WCS` has four exhaustive complaint counts over the three recipient copies:

- `flag_c = 0`: accept the share.
- `flag_c = 1`: one server-client ambiguity. The flow repairs from a non-complaining server and records `{Ci, Pi}`.
- `flag_c = 2`: at least one complaining server is honest, so `Ci in Cc`; use dummy output.
- `flag_c = 3`: at least two complaining servers are honest, so `Ci in Cc`; use dummy output.

For repeated singleton complaints about the same client from two distinct relays, an honest client would require two corrupted relay accusers, contradicting the one-corrupt-relay model. Therefore the client enters `Cc`.

If a pending accuser later enters `Ph`, the client enters `Cc`, because honest relays do not blame honest clients. If a pending accuser later becomes the unique member of `Pc`, the complaint is contained as known-cheater behavior and the client is not added to `Cc`.

`Pi_RMC` is exhaustive over output subterms:

- Three-copy terms are repaired by majority. An inconsistent minority copy identifies a relay and reduces `Pc` to a singleton.
- Two-copy cross terms produce two candidates and a conflict group `{Pi, Pj}`. The update is `Pc := Pc cap {Pi, Pj}`.

Because every valid server-server conflict group contains the unique malicious relay, `Pc` never loses the true relay. With four relays, the first two-copy conflict reduces `Pc` from size four to at most two. A second overlapping conflict involving a different honest counterparty reduces `Pc` to one. A majority-repair event reduces it to one immediately.

If the adversary produces only one ambiguous conflict and then stops, no rule can uniquely identify the malicious relay; the protocol still continues through repair, dummy-safe output, or two-candidate reconstruction. Completeness here means all possible evidence patterns are handled without blocking and all logically forced reductions are applied.

## Implementation Checks

The default malicious scenario covers every rule and the finite-localization case:

```bash
PYTHONPATH=src python3 -m gyges.cli malicious --name test-malicious --clients 8 --message-bytes 16
```

Useful focused checks:

```bash
PYTHONPATH=src python3 -m gyges.cli malicious --name audit-amortized --scenario amortized-reduction --clients 8 --message-bytes 16
PYTHONPATH=src python3 -m gyges.cli malicious --name audit-finite --scenario finite-server-reduction --clients 8 --message-bytes 16
```

The test suite fixes the core safety properties:

- Ambiguous WCS complaints keep the flow running.
- Pending honest accusers move clients to `Cc`.
- Known-corrupt accusers are contained without blaming clients.
- Disjoint `Pc` reductions are rejected as invalid evidence rather than used as protocol reductions.

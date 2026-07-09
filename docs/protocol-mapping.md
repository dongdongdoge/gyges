# Protocol Mapping

This is a quick map from protocol components to files.

| Protocol | Implementation |
| --- | --- |
| `Pi_BPC` | `SparseBpcProvider` in `cpp/gyges_core.cpp`; JSONL key delivery in `src/gyges/network.py` |
| `Pi_MSG` | RSS-style chunk sharing in `cpp/gyges_core.cpp` and `src/gyges/flow.py` |
| `Pi_WCS` | fast-path fault hook in C++; full state-machine cases in `src/gyges/malicious.py` |
| `Pi_4PS` | `silent_shuffle_one_party` for one relay party; `silent_shuffle` for validation |
| `Pi_RMC` | honest reconstruction in C++; malicious reconstruction cases in `src/gyges/malicious.py` |
| `Pi_Blame` | `MaliciousStateMachine` |
| `Pi_4PT` | `trace_message` in C++; flow/network trace output in `trace.json` |
| `Pi_Scale` | `--threads` in the C++ kernel; optional Piranha GPU adapter |

## Actors

- `C`: clients
- `P0..P3`: relay parties
- `H`: helper for BPC preprocessing and commitments
- `D`: policy/trace gate
- `B`: bulletin board

## Notes

The CPU performance number reported by the artifact is the selected party's `shuffle_seconds`, not the sum over four parties. The all-party path is still run for validation.

The localhost cluster is real TCP between the driver and four relay subprocesses. During `RUN_SHUFFLE`, the relays do not talk to each other; this is the zero online server-server communication path.

The default BPC provider is a matrix-based four-party one-bit provider. It reports actual serialized key bytes and can be replaced behind the same relay-side interface.

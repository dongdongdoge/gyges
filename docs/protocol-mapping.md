# Protocol map

| Component | Code |
| --- | --- |
| `Pi_BPC` | `gyges.bpc`, `gyges.helper`, relay rotation in `gyges.network` |
| `Pi_MSG` | RSS chunk sharing in `gyges.flow`; framed uploads in `gyges.network` |
| `Pi_4PS` | optimized C++ kernel and `RelayServer.run_shuffle` |
| `Pi_RMC` | computed-term reconstruction; malicious cases in `gyges.malicious` |
| `Pi_Blame` | `MaliciousStateMachine` |
| `Pi_4PT` | C++ trace path and flow trace records |
| `Pi_Scale` | C++ threads and Piranha adapter |

`H` creates the base BPC inside its own process. It sends each relay only the DPF/RSS view held by that party. `P0..P3` derive the non-linear rotation from a commit/reveal transcript; the helper never receives the rotation.

The deployed path uses length-prefixed TCP frames. During `Pi_4PS`, each relay reads only local BPC/message shares and sends no messages to another relay. Reconstruction consumes the ten diagonal/cross terms returned by the four relays.

The TDX bridge places `H` in a Trust Domain and binds its TLS certificate and one-time session token into `TDREPORT.report_data`. The four relay roles remain ordinary, mutually isolated MPC parties.

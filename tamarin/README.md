# OrbitTrust: Tamarin models

Symbolic models behind Sect. 5 of the paper (Tamarin 1.12.0, Maude 3.x).

```
./run.sh            # proves every lemma below; about 30 min on 2 cores, needs about 8 GB RAM
./run.sh 1800 6g    # per-lemma timeout in seconds, Haskell heap
```

`run.sh` writes one log per lemma to `logs/` and a summary to `logs/summary.txt`, and ends with
`ALL AS EXPECTED` if every lemma gives the expected result. `expected_results.txt` holds the summary of
our own run.

## Models of the protocol in the paper

| File | Paper | Lemmas |
|---|---|---|
| `orbit_handover_v05_unbounded.spthy` | Table 1: the handover, for any number of handovers, including the reactive path and the gateway re-bootstrap | 14; 13 verified, `executable_one_handover` does not finish (see below) |
| `orbit_phase1.spthy` | Outer handshake (KEMTLS-PDK and full mode; X25519 omitted): key secrecy with forward secrecy and resistance to key-compromise impersonation, mutual injective authentication, identity secrecy | 8, all verified |
| `orbit_phase3_auth.spthy` | Delegation: a delegation is applied only to the client's own context and bound to its inner session | 4, all verified |
| `orbit_composed_p1_p5.spthy` | Outer handshake composed with the handover model | 20, all verified |

Lemma names in Table 1 of the paper and in `orbit_handover_v05_unbounded.spthy`:

| Paper | Model |
|---|---|
| `epoch_key_secrecy` | `epoch_key_secrecy` |
| `terminal_auth` | `terminal_auth_at_new_node` |
| `node_auth` | `node_auth_at_terminal` |
| `caps_issued` | `caps_issued` |
| `no_misbinding` | `no_identity_misbinding` |

The other lemmas of the model are helper lemmas (`[sources]`, `[reuse]`) and executability checks.
`accept_auth_issued` is the in-model lemma that justifies modeling issuer-signature checks as
"this blob was issued".

`executable_one_handover` (an existence check that a plain handover can complete) does not finish
within 30 min with this heuristic, so `run.sh` skips it. `executable_caps_applied` and
`executable_boot_accept` verify, each with a trace in which a node accepts a handover; the terminal
side of a completed handover is shown executable in the composed model (`executable_one_handover`).

Limits of the composed model: it uses the handover rules from before the per-layer authorization
blobs of the final protocol, and proves authentication at the first handover only
(`terminal_auth_epoch0`, `node_auth_epoch0`). Authentication at later handovers is proven in
`orbit_handover_v05_unbounded.spthy`; in the composed model those proofs exhausted 32 GB.

## Attacks of Table 2

Each model lacks one mechanism of the final protocol, and Tamarin finds the attack (the lemma is
falsified). These models come from earlier versions of the protocol and are bounded to two
consecutive handovers; `gen.py` and `gen3.py` generated their first versions.

| Table 2 | Mechanism missing | File | Falsified lemma |
|---|---|---|---|
| A1 | terminal signature over the ciphertext | `attacks/orbit_handover_v1.spthy` | `terminal_auth_at_new_node` |
| A2 | authorization blob carried in the handoff and signed | `attacks/orbit_handover_v02.spthy` | `capability_integrity` |
| A4 | terminal identity in the key derivation | `attacks/orbit_handover_v03_withT.spthy` | `no_identity_misbinding` |
| A5 | context nonce taken from the proxy's reply on the client's own connection | `attacks/orbit_phase3_insecure.spthy` | `context_ownership` |

A3, A6 and A7 are shown by the reference implementation's adversary harness and by the computational
proof, not by these models.

## Heuristics

The handover model needs `--heuristic=s` (lowercase); the lemmas with an `[heuristic={...}]` annotation
use the tactic defined in the file. `run.sh` passes the heuristic that each lemma was proven with.

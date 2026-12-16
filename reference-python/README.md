# OrbitTrust reference implementation and adversary harness

Python reference implementation of every algorithm in the OrbitTrust spec (v0.5), on real
post-quantum primitives, plus an adversary harness that replays every attack found during the
design and runs a randomized attacker that checks the verified security properties at runtime.

This is step 1 of the plan: **Python reference → C on the host (checked against
`vectors/orbittrust_vectors.json` and the same tests) → Cortex-M4/M7 boards with pqm4**.

## Quick start

```bash
pip install cryptography==50.0.1 kyber-py==1.2.0 dilithium-py==1.5.1 pytest
python -m pytest -q tests          # 83 tests, ~20 s
python -m orbittrust.attacks       # attack replay table (exit code 0 = every attack behaves as expected)
python -m orbittrust.fuzz 150 20   # randomized adversary over all profiles, both modes (~1 h)
python -m orbittrust.sizes         # measured message sizes and PQ operation counts
python -m orbittrust.netsim        # end-to-end network run: every party separate, real bytes, handovers
                                   #   -> results/netsim_trace.txt (narrated) and .json
python -m orbittrust.vectors       # regenerate the test vectors (deterministic)
```

## Layout

| File | Contents | Spec |
|---|---|---|
| `orbittrust/crypto.py` | ML-KEM-768, ML-DSA-44/65 (OpenSSL backend, pure-Python backend for cross-checks), X25519, HKDF/HMAC-SHA-384, AES-256-GCM, hedged signing with verify-before-release, operation counters | §4, §5 |
| `orbittrust/identity.py` | Simulated SRAM PUF, code-offset fuzzy extractor, enrollment and boot with the helper-data check, DA certificates and revocation lists, node key store with TMR seeds and the dk integrity check, signed schedule, control plane | Phase 0, 0S, 6 |
| `orbittrust/phase1.py` | PDK-mode and full-mode outer handshakes, stateless Retry, identity encryption, Finished, export key | Phase 1 |
| `orbittrust/phase3.py` | Canonical token TLV, client delegation (with step 0, V13), proxy accept, context nonces, server binding check | Phase 2–3, 6.1 |
| `orbittrust/phase5.py` | PREPOS (retransmission), HANDOFF, accept (rate limit, verify before Decaps, token checks, clamp, idempotence, sibling entries), CONFIRM, reactive rekey, access-layer bootstrap, traffic keys | Phase 5 |
| `orbittrust/profile.py` | Switches for every fix, so earlier designs (v1 … v0.4.4) can be run; `CURRENT` is v0.5 | — |
| `orbittrust/sim.py` | `World` (anchor and onboard modes), `Adversary` (knowledge plus closure under the key schedule), runtime invariants | §7.9 |
| `orbittrust/attacks.py` | I1, V1, V2, V13, P1, P9, R5, T1 as executable attacks | §7.3, §7.9, §7.10 |
| `orbittrust/fuzz.py` | Randomized adversary | §7.9 |
| `orbittrust/netsim.py` | Discrete-event network: client, P_T, satellites, P_G, server as separate actors over LAN/radio/ISL/feeder/internet links; layered AEAD on real bytes; per-hop decryption attempts by the receiver and an eavesdropper; five access-layer epochs with a lost PREPOS, a lost data packet and a schedule deviation | §6.0, Phases 1, 3, 5 |
| `orbittrust/vectors.py`, `sizes.py` | Test vectors, size and cost report | §6.1, §8.1 |
| `tests/` | pytest suite, named after the spec's test IDs (T-S-n, T-P-n) | §8 |
| `results/` | Output of the size report and the fuzz campaign | — |

## Runtime invariants (the Tamarin lemmas, checked on real executions)

| Invariant | Lemma |
|---|---|
| INV-AUTH-T | `terminal_auth_at_new_node` |
| INV-AUTH-S | `node_auth` |
| INV-CAPS | `capability_integrity` |
| INV-MISB | `no_identity_misbinding` |
| INV-SEC | `epoch_key_secrecy` (attacker knowledge closed under the key schedule) |

A mutation test (`tests/test_adversary.py`) breaks the key schedule on purpose and checks that
INV-SEC fires, so a clean result means something.

## v0.5 design decisions (spec Section 7.10)

| # | Decision | Where in the code |
|---|---|---|
| N1 | sigma_T binds the layer's authorization blob A: the operator-signed `ServiceDescriptor` (SD_T) on acc, the client `TokSet` on tun; the next node checks the issuer's signature itself | `identity.ServiceDescriptor`, `phase3.TokSet`, `phase5.auth_digest`, `Node._check_auth` |
| N2 | Renewal on the same context replaces the token; the current node learns the new set (`update_auth`) | `TokSet.add`, `World.add_delegation` |
| N3 | Client revocation on the ground; terminal revocation to nodes, DA-signed and monotonic, with a freshness bound Delta_RL | `Node.update_rl`, `Node.max_rl_age` |
| N4 | Fallback ladder: proactive, reactive via S_e, re-bootstrap via P_G with counter r, full Phase 1 | `TerminalLayer.reactive(boot=...)`, `Node._prepare_boot` |
| N5 | Top-2 only for CP-marked tentative schedule entries | `ScheduleEntry.alt_node_id`, `TerminalLayer.select` |
| N6 | Alg. 5.6 deprecated; 5.7a QUIC-style key update | `phase5.key_update` |

New attack in the table: **T1**, a corrupted terminal granting itself capabilities nobody issued. It works on
v0.4.4 (whose capability lemma excused a corrupted terminal) and fails on v0.5. INV-CAPS is now checked
without that excuse.

## Findings from implementing the spec (folded into spec v0.4.4)

| # | Kind | Issue | Fix |
|---|---|---|---|
| R1 | inconsistency | λ missing from σ_T in §5 and Alg. 5.3 step 2 | λ signed everywhere |
| R2 | inconsistency | hash fields given as 32 B, SHA-384 is 48 B | 48 B; encoding of ‖ pinned down |
| R3 | gap | S* cannot verify σ*_T without H(Tok) | REACTIVE carries H(Tok) |
| R4 | gap | Alg. 5.3 step 1 dropped reactive HANDOFFs to off-schedule nodes | accept a HANDOFF matching a forwarded REACT_REQ |
| **R5** | **DoS attack** | replayed HANDOFF with a wrong c_e pre-empts the pending slot; the genuine one is ignored as a retransmission | sibling pending entries |
| **R6** | **robustness** | the FIPS 203 dk check misses flips in dk_PKE, so a node silently gets wrong keys until rotation | full-dk tag before each Decaps |
| R7 | estimate | Cert_G flight is ≈ 7.1 KB, not 5 KB | corrected |
| O1 | cost | reactive path verified and decapsulated twice at S* | reuse the REACTIVE result |

## What is not implemented

- The inner QUIC session and MASQUE framing (the exporter value `b` is a shared random string;
  messages are Python objects whose wire sizes follow §6.2).
- Algorithm 5.6 (deprecated) and 5.7b (KEM update). The Merkle-batched service descriptors suggested in §7.10.
- Timing: RTO, T_keep, grace periods and authenticated time are explicit method calls, not clocks.
- Constant-time behaviour, side channels and faults: these need the boards (T-S-5, 7, 8, 13–15).
- The PUF is simulated; real characterization is T-P-1 … T-P-9 on ≥ 5 boards.

## Notes for the C port

- Each length-prefixed `cat(...)` field is a 4-byte big-endian length followed by the bytes; every
  HKDF uses SHA-384 with an empty salt; MACs are HMAC-SHA-384 truncated to 16 bytes; the AEAD key is
  the first 32 bytes of a 48-byte HKDF output.
- ML-KEM vectors use `Encaps_internal` with a fixed `m`; ML-DSA vectors use deterministic signing.
  The protocol itself uses hedged signing (randomized), so only verification is checked for real
  signatures.
- Nodes decapsulate with the expanded 2,400-byte dk, as an MCU would; keep the dk tag (R6).

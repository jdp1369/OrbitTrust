# OrbitTrust artifacts

| Folder | Contents |
|---|---|
| `tamarin/` | Tamarin 1.12 models of the handover (Table 1), outer handshake, delegation and their composition, plus the attack models of Table 2; `run.sh` proves everything |
| `reference-python/` | Reference implementation, adversary harness (attack replay, randomized adversary), end-to-end simulation, test vectors |
| `firmware-c/` | Portable C implementation, self-test against the Python vectors, benchmark, STM32H755 dual-core firmware, QEMU targets; `board-runs/` holds the raw board logs |
| `network-experiments/` | Path emulator, QUIC endpoints and scripts for E1/E2, raw results |

Each folder has its own README with build and run instructions.

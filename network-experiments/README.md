# OrbitTrust network experiments (E1, E2)

A real QUIC stack (aioquic 1.9.3, CUBIC) runs between a client and a server over `emu.py`, which emulates the LEO
path and the OrbitTrust outer tunnel (real AES-256-GCM on the access and tunnel layers).

| Segment | One-way delay | Rate | Loss |
|---|---|---|---|
| LAN (client - P_T) | 0.5 ms | - | - |
| radio (P_T - satellite) | 3 ms | 20 Mbit/s down, 5 Mbit/s up, 150 KB drop-tail queue | Bernoulli `--loss`, handovers |
| feeder (satellite - P_G) | 5 ms | - | - |
| Internet (P_G - server) | 10 ms | - | - |

Modes (`--mode`): `e2e` plain QUIC; `ot` OrbitTrust tunnel, forwarding only; `ot_rtx` with the delegated `rtx`
capability (selective-repeat ARQ with in-order release between satellite and P_T; packets that do not fit the radio
transmit queue are dropped before they get a sequence number, so congestion still reaches QUIC); `qpep` QUIC endpoints
at P_T and P_G (LAN and Internet legs removed), an optimistic model of a QPEP-style split.

Handovers (`--ho-period`, `--ho-blackout`, `--ho-stall`): every period the radio drops everything for `blackout` ms,
then holds packets for `stall` ms until the new access-layer key is usable. E2 uses stalls derived from the STM32H755
measurements (see `experiments.py`): pre-positioned 0.4 ms, KEM handshake at the boundary 37 ms, reactive 56 ms.

```
pip install aioquic==1.9.3 cryptography
python3 experiments.py e2 e1     # results/e1.jsonl, results/e2.jsonl (about 1.5 h on 2 cores)
python3 analyze.py               # results/summary.json + printed tables
python3 make_fig_e1.py           # ../paper/fig_e1.tex
```

The emulator is soft real time in Python: keep the machine otherwise idle while it runs. Absolute rates are scaled
down (20 Mbit/s radio) so that the Python QUIC stack is not CPU-bound.

## E2 correction (15 Dec 2026)
The first E2 run (results/e2.jsonl) used a 56 ms wait for the reactive fallback, which left out the 5.9 ms needed to
send the 3.7 KB REACTIVE message at 5 Mbit/s. results/e2_fix.jsonl reruns the reactive case with 62 ms (5 reps, both
modes, plus the 16 MB download) and adds a 16 MB download without handover. The paper uses e2_fix.jsonl for the
reactive row and e2.jsonl for the other two.

#!/usr/bin/env python3
"""E1 and E2. Writes results/e1.jsonl and results/e2.jsonl (one JSON object per run).

E1 (delegated retransmission vs. alternatives): bulk 4 MB download and 10 x 200 KB objects on one connection,
   modes e2e / ot / ot_rtx / qpep, radio loss 0 .. 3 %, CUBIC, no handovers.
E2 (rekey at a handover), no random loss, one handover per run: --ho-first 3 puts it 3 s after the emulator
   starts (about 2.5 s into the client's run); --ho-period 15 is the LEO epoch, so the next one (t = 18 s) falls
   after every run ends. Each handover is a 20 ms physical blackout followed by a key-readiness stall.
   E2a: 1-byte request every 5 ms for 5 s, modes ot_rtx and ot.  E2b: 16 MB bulk download, mode ot_rtx.
   Stalls per strategy, computed from the
   STM32H755 measurements (terminal on the Cortex-M4 at 200 MHz, node on the Cortex-M7 at 400 MHz):
     proactive  0.4 ms   CONFIRM check at both ends (0.33 + 0.08 ms); the new key is pre-positioned
     full_hs    37 ms    (lower bound: no X25519, certificates or handshake key schedule) KEM-only PQ handshake with the new satellite at the boundary (ephemeral KeyGen + Enc at
                         the terminal 9.6 ms, 2.4 KB up at 5 Mbit/s 3.8 ms, radio 3 ms, 2 Enc + Dec at the node
                         3.7 ms, 2.3 KB down 1 ms, radio 3 ms, 2 Dec at the terminal 10 ms, Finished 3 ms)
     reactive   62 ms    fallback: terminal Enc + Sign 31.5 ms, 3.7 KB REACTIVE up at 5 Mbit/s 5.9 ms, radio 3 ms, ISL round trip to the old node 10 ms,
                         verify there 2.9 ms, node accept 5.4 ms, CONFIRM back 3 ms
"""
import json
import os
import sys

from run import run_point

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "results")
os.makedirs(OUT, exist_ok=True)

STALLS = {"proactive": 0.4, "full_hs": 37.0, "reactive": 62.0}  # reactive was 56 in the first run (results/e2.jsonl); see e2_fix.jsonl


def e1(reps=3, losses=(0.0, 0.005, 0.01, 0.02, 0.03), modes=("e2e", "ot", "ot_rtx", "qpep")):
    with open(os.path.join(OUT, "e1.jsonl"), "a") as f:
        for rep in range(reps):
            for loss in losses:
                for mode in modes:
                    for wl, cargs in (("bulk", ["--mode", "bulk", "--bytes", "4000000"]),
                                      ("objects", ["--mode", "objects", "--bytes", "200000", "--count", "10"])):
                        r = run_point(["--mode", mode, "--loss", str(loss), "--seed", str(100 + rep)], cargs)
                        r.update(exp="e1", mode=mode, loss=loss, rep=rep, workload=wl)
                        f.write(json.dumps(r) + "\n")
                        f.flush()
                        print("e1", rep, loss, mode, wl, r.get("goodput_mbps") or r.get("fcts", r.get("error")),
                              file=sys.stderr, flush=True)


def e2(reps=5, loss=0.0):
    """E2a: interactive flow (1-byte request every 5 ms, 5 s) across one handover, modes ot_rtx and ot.
       E2b: bulk 16 MB across one handover (goodput), mode ot_rtx."""
    with open(os.path.join(OUT, "e2.jsonl"), "a") as f:
        for rep in range(reps):
            for mode in ("ot_rtx", "ot"):
                for strat, stall in STALLS.items():
                    r = run_point(["--mode", mode, "--loss", str(loss), "--seed", str(200 + rep), "--ho-period", "15",
                                   "--ho-first", "3.0", "--ho-blackout", "20", "--ho-stall", str(stall)],
                                  ["--mode", "probe", "--duration", "5", "--probe-ms", "5"])
                    r.update(exp="e2a", mode=mode, strategy=strat, stall_ms=stall, loss=loss, rep=rep)
                    f.write(json.dumps(r) + "\n")
                    f.flush()
                    print("e2a", rep, mode, strat, "ok" if "probes" in r else r.get("error"), file=sys.stderr, flush=True)
            for strat, stall in STALLS.items():
                r = run_point(["--mode", "ot_rtx", "--loss", str(loss), "--seed", str(300 + rep), "--ho-period", "15",
                               "--ho-first", "3.0", "--ho-blackout", "20", "--ho-stall", str(stall)],
                              ["--mode", "bulk", "--bytes", "16000000"])
                r.update(exp="e2b", mode="ot_rtx", strategy=strat, stall_ms=stall, loss=loss, rep=rep)
                f.write(json.dumps(r) + "\n")
                f.flush()
                print("e2b", rep, strat, r.get("goodput_mbps", r.get("error")), file=sys.stderr, flush=True)


if __name__ == "__main__":
    which = sys.argv[1:] or ["e1", "e2"]
    if "e2" in which:
        e2()
    if "e1" in which:
        e1()

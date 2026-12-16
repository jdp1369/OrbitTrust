#!/usr/bin/env python3
"""Summarise results/e1.jsonl and results/e2.jsonl into tables + plot data (results/summary.json)."""
import json
import os
import statistics as st
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
R = os.path.join(HERE, "results")


def load(name):
    p = os.path.join(R, name)
    return [json.loads(l) for l in open(p)] if os.path.exists(p) else []


def e2():
    rows = load("e2.jsonl")
    out = {}
    for r in rows:
        if "error" in r:
            continue
        key = (r["exp"], r["mode"], r["strategy"])
        d = out.setdefault(key, {"stall_ms": r["stall_ms"], "runs": []})
        if r["exp"] == "e2a":
            p = r["probes"]
            ho = r["emu"]["t0_wall"] + r["emu"]["ho_first"] - r["t_wall_start"]
            base = st.median(x[1] for x in p if x[0] < ho - 0.2) * 1000
            win = [x[1] * 1000 for x in p if ho - 0.1 <= x[0] <= ho + 0.5]
            d["runs"].append({"base": base, "max": max(win), "extra_max": max(win) - base,
                              "n_late": sum(1 for v in win if v > base + 10),
                              "sum_extra": sum(max(0, v - base) for v in win) * 0.005})
        else:
            d["runs"].append({"goodput": r["goodput_mbps"]})
    table = {}
    for k, d in sorted(out.items()):
        runs = d["runs"]
        agg = {f: st.median(x[f] for x in runs) for f in runs[0]}
        agg.update({f + "_max": max(x[f] for x in runs) for f in runs[0]})
        agg["n"] = len(runs)
        agg["stall_ms"] = d["stall_ms"]
        table["|".join(k)] = agg
    return table


def e1():
    rows = load("e1.jsonl")
    out = {}
    for r in rows:
        if "error" in r:
            continue
        key = (r["workload"], r["mode"], r["loss"])
        v = r["goodput_mbps"] if r["workload"] == "bulk" else st.median(r["fcts"]) * 1000
        out.setdefault(key, []).append(v)
    return {"|".join(map(str, k)): {"median": st.median(v), "min": min(v), "max": max(v), "n": len(v)}
            for k, v in sorted(out.items())}


if __name__ == "__main__":
    s = {"e1": e1(), "e2": e2()}
    json.dump(s, open(os.path.join(R, "summary.json"), "w"), indent=1)
    for part in ("e2", "e1"):
        print("==", part)
        for k, v in s[part].items():
            print(f"{k:32s}", {a: round(b, 2) if isinstance(b, float) else b for a, b in v.items()})

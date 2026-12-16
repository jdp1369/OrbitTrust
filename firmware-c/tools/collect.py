#!/usr/bin/env python3
"""Collect and summarise the OrbitTrust board-test output (NUCLEO-H755ZI-Q, both cores).

  live:   python3 collect.py --port /dev/ttyACM0          (Windows: --port COM5)   needs: pip install pyserial
  offline python3 collect.py --log putty_log.txt          (any terminal capture of the run)

Writes <out>.log (raw), <out>.json (parsed) and prints a summary table plus a LaTeX snippet for the paper.
"""
import argparse
import json
import re
import sys
import time

BENCH = re.compile(r"BENCH (\S+)\s+n=(\d+) min=(\d+) med=(\d+) max=(\d+)(?: mean=(\d+))? stack=(-?\d+)")
PASS = re.compile(r"PASS (\S+) cm7_hz=(\d+) cm4_hz=(\d+)")
KAT = re.compile(r"KAT (.+?)\s+(PASS|FAIL)\s*$")
HO = re.compile(r"HO round=(\d+) e1=(\d+) node_accept=(\d+) term_prepos_cm4=(\d+) round_cm4=(\d+) K_match=(\d) conf_T=(\d)")
HOS = re.compile(r"HO_SUMMARY rounds=(\d+) ok=(\d+) node_accept_cm7_med=(\d+) term_prepos_cm4_med=(\d+) "
                 r"round_cm4_med=(\d+) cm7_hz=(\d+) cm4_hz=(\d+)")
CLK = re.compile(r"# bench on (.+?), core clock (\d+) Hz")

# what each benchmark is, in the paper's words
LABEL = {
    "mlkem768_keygen": "ML-KEM-768 KeyGen", "mlkem768_encaps": "ML-KEM-768 Encaps",
    "mlkem768_decaps": "ML-KEM-768 Decaps", "mlkem768_decaps_rej": "ML-KEM-768 Decaps (invalid ct)",
    "mldsa44_keygen": "ML-DSA-44 KeyGen", "mldsa44_sign_1300B": "ML-DSA-44 Sign (PREPOS m)",
    "mldsa44_verify": "ML-DSA-44 Verify", "mldsa65_sign": "ML-DSA-65 Sign", "mldsa65_verify": "ML-DSA-65 Verify",
    "term_prepos": "Terminal PREPOS (Encaps+Sign+KDF)", "node_accept": "Node accept (Verify+Decaps+KDF)",
    "node_ks_decaps": "Node Decaps incl. R6 dk tag", "sd_verify": "SD_T verify (ML-DSA-65)",
    "device_keys_boot": "Boot: PUF seed -> key pairs", "fe_rep_n31": "Fuzzy extractor Rep (n=31)",
    "p1_sym_schedule": "Phase 1 symmetric schedule", "p5_sym_schedule": "Phase 5 symmetric schedule",
    "confirm_check": "CONFIRM check", "tokset_digest_3": "TokSet digest (3 tokens)",
    "sha3_256_dk_tag": "SHA3-256 dk tag (2400 B)", "x25519": "X25519 (portable C)",
    "gcm_seal_1200B": "AES-256-GCM seal 1200 B", "gcm_open_1200B": "AES-256-GCM open 1200 B",
    "sha384_1KiB": "SHA-384 1 KiB", "hkdf_sha384_48": "HKDF-SHA-384 48 B",
}


def read_serial(port, baud, timeout_s):
    import serial  # pyserial
    lines = []
    with serial.Serial(port, baud, timeout=1) as s:
        print(f"listening on {port} @ {baud}; press the black RESET button on the board now", file=sys.stderr)
        t_end = time.time() + timeout_s
        buf = b""
        while time.time() < t_end:
            buf += s.read(4096)
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                text = line.decode("ascii", "replace").rstrip("\r")
                lines.append(text)
                print(text, file=sys.stderr)
                if "ALL_DONE" in text:
                    return lines
    print("timeout before ALL_DONE", file=sys.stderr)
    return lines


def parse(lines):
    """Result: {"boot", "passes": {tag: {"cores": {...}, "handover": {...}}}, "errors", "done"}."""
    res = {"boot": None, "passes": {}, "errors": [], "done": None}
    tag = "64MHz"  # firmware 1.0 had a single unnamed pass

    def P():
        return res["passes"].setdefault(tag, {"cores": {}, "handover": {"rounds": [], "summary": None}})

    for raw in lines:
        core, _, line = raw.partition("|") if "|" in raw[:5] else ("CM7", "", raw)
        if m := PASS.search(line):
            tag = m.group(1)
            P()["clocks"] = {"cm7_hz": int(m.group(2)), "cm4_hz": int(m.group(3))}
            continue
        if line.startswith("BOOT"):
            res["boot"] = line
        if "ERROR" in line or "HARDFAULT" in line or "FAIL" in line.split()[-1:]:
            res["errors"].append(raw)
        if line.startswith("ALL_DONE"):
            res["done"] = line
        if not (CLK.search(line) or KAT.search(line) or line.startswith("SELFTEST") or BENCH.search(line)
                or HO.search(line) or HOS.search(line)):
            continue
        c = P()["cores"].setdefault(core, {"kat": {}, "bench": {}, "clock_hz": None, "platform": None,
                                           "selftest": None})
        if m := CLK.search(line):
            c["platform"], c["clock_hz"] = m.group(1), int(m.group(2))
        if m := KAT.search(line):
            c["kat"][m.group(1).strip()] = m.group(2)
        if line.startswith("SELFTEST"):
            c["selftest"] = line
        if m := BENCH.search(line):
            n, lo, med, hi = map(int, m.groups()[1:5])
            mean = int(m.group(6)) if m.group(6) else None
            c["bench"][m.group(1)] = {"n": n, "min": lo, "med": med, "max": hi, "mean": mean,
                                      "stack": int(m.group(7))}
        if m := HO.search(line):
            r = list(map(int, m.groups()))
            P()["handover"]["rounds"].append(dict(zip(
                ["round", "e1", "node_accept_cm7", "term_prepos_cm4", "round_cm4", "k_match", "conf_t"], r)))
        if m := HOS.search(line):
            P()["handover"]["summary"] = dict(zip(
                ["rounds", "ok", "node_accept_cm7_med", "term_prepos_cm4_med", "round_cm4_med", "cm7_hz", "cm4_hz"],
                map(int, m.groups())))
    return res


def ms(cycles, hz):
    return cycles / hz * 1e3


SIGN_OPS = {"mldsa44_sign_1300B", "mldsa65_sign", "term_prepos"}


def report(res):
    out = []
    p = out.append
    p(res["boot"] or "(no BOOT line)")
    for tag, ps in res["passes"].items():
        p("")
        p(f"===== pass {tag} =====")
        for core, c in sorted(ps["cores"].items()):
            p(f"{core}: {c['platform']}  {c['selftest']}")
            bad = [k for k, v in c["kat"].items() if v != "PASS"]
            if bad:
                p(f"  FAILED KATs: {bad}")
        cm7, cm4 = ps["cores"].get("CM7", {}).get("bench", {}), ps["cores"].get("CM4", {}).get("bench", {})
        f7 = ps["cores"].get("CM7", {}).get("clock_hz") or 64e6
        f4 = ps["cores"].get("CM4", {}).get("clock_hz") or 64e6
        p(f"{'operation':40s} {'CM7 cyc':>10s} {'ms':>8s} {'stack':>7s} | {'CM4 cyc':>10s} {'ms':>8s} {'stack':>7s}"
          f"   (signing rows: mean cycles)")
        for k in LABEL:
            a, b = cm7.get(k), cm4.get(k)
            if not a and not b:
                continue
            key = "mean" if k in SIGN_OPS else "med"
            v = lambda x: x[key] if x and x.get(key) is not None else (x["med"] if x else None)
            s7 = f"{v(a):10d} {ms(v(a), f7):8.2f} {a['stack']:7d}" if a else " " * 27
            s4 = f"{v(b):10d} {ms(v(b), f4):8.2f} {b['stack']:7d}" if b else ""
            p(f"{LABEL[k]:40s} {s7} | {s4}")
        hs = ps["handover"]["summary"]
        if hs:
            p(f"cross-core handover: {hs['ok']}/{hs['rounds']} rounds OK (K_e+1 equal, both CONFIRMs verified)")
            p(f"  CM4 terminal PREPOS  med {hs['term_prepos_cm4_med']} cyc = {ms(hs['term_prepos_cm4_med'], hs['cm4_hz']):.2f} ms")
            p(f"  CM7 node accept      med {hs['node_accept_cm7_med']} cyc = {ms(hs['node_accept_cm7_med'], hs['cm7_hz']):.2f} ms")
            p(f"  CM4 full round       med {hs['round_cm4_med']} cyc = {ms(hs['round_cm4_med'], hs['cm4_hz']):.2f} ms")
    if res["errors"]:
        p("")
        p("ERRORS / FAILURES:")
        out.extend("  " + e for e in res["errors"])
    p("")
    p(res["done"] or "NOTE: run did not reach ALL_DONE")
    return "\n".join(out)


def latex(res):
    out = []
    for tag, ps in res["passes"].items():
        cm7, cm4 = ps["cores"].get("CM7", {}).get("bench", {}), ps["cores"].get("CM4", {}).get("bench", {})
        rows = []
        for k in ["mlkem768_keygen", "mlkem768_encaps", "mlkem768_decaps", "mldsa44_sign_1300B", "mldsa44_verify",
                  "mldsa65_verify", "term_prepos", "node_accept", "node_ks_decaps", "sd_verify", "device_keys_boot"]:
            a, b = cm7.get(k), cm4.get(k)
            key = "mean" if k in SIGN_OPS else "med"
            fmt = lambda x: f"{(x.get(key) or x['med']) / 1e3:,.0f}k" if x else "--"
            if a or b:
                rows.append(f"{LABEL[k]} & {fmt(b)} & {fmt(a)} \\\\")
        out.append(f"% pass {tag}: cycles (median; mean for signing); columns: H755 CM4, H755 CM7\n" + "\n".join(rows))
    return "\n\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--log", help="parse a saved terminal log instead of a serial port")
    ap.add_argument("--out", default="orbittrust_h755_run")
    ap.add_argument("--timeout", type=int, default=900)
    a = ap.parse_args()
    if a.log:
        lines = open(a.log, encoding="utf-8", errors="replace").read().splitlines()
    elif a.port:
        lines = read_serial(a.port, a.baud, a.timeout)
        with open(a.out + ".log", "w") as f:
            f.write("\n".join(lines) + "\n")
    else:
        ap.error("give --port or --log")
    res = parse(lines)
    with open(a.out + ".json", "w") as f:
        json.dump(res, f, indent=1)
    print(report(res))
    print("\n" + latex(res))
    print(f"\nwrote {a.out}.json" + ("" if a.log else f" and {a.out}.log"))


if __name__ == "__main__":
    main()

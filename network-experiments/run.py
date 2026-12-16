#!/usr/bin/env python3
"""Run one experiment point: server + emulator + client, return client JSON + emulator counters."""
import json
import os
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable


def run_point(emu_args, client_args, base_port=40000, timeout=150):
    sport, lport = base_port, base_port + 1
    srv = subprocess.Popen([PY, os.path.join(HERE, "quicapp.py"), "server", "--port", str(sport)] +
                           [x for x in client_args if x in ()], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    emu = subprocess.Popen([PY, os.path.join(HERE, "emu.py"), "--listen", str(lport), "--server", str(sport)] + emu_args,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert emu.stdout.readline().strip() == "READY"
        time.sleep(0.3)
        cl = subprocess.run([PY, os.path.join(HERE, "quicapp.py"), "client", "--port", str(lport)] + client_args,
                            capture_output=True, text=True, timeout=timeout)
        res = json.loads(cl.stdout.strip().splitlines()[-1]) if cl.returncode == 0 and cl.stdout.strip() else \
            {"error": (cl.stderr or "")[-400:]}
    except subprocess.TimeoutExpired:
        res = {"error": "timeout"}
    finally:
        emu.send_signal(signal.SIGTERM)
        try:
            out, err = emu.communicate(timeout=5)
            res["emu"] = json.loads(out.strip().splitlines()[-1]) if out.strip() else {"err": err[-300:]}
        except Exception as e:  # noqa
            emu.kill()
            res["emu"] = {"err": str(e)}
        srv.kill()
        srv.wait()
    return res


if __name__ == "__main__":
    # quick smoke test
    for mode in ["e2e", "ot", "ot_rtx", "qpep"]:
        r = run_point(["--mode", mode, "--loss", "0.01"], ["--mode", "bulk", "--bytes", "4000000"])
        print(mode, json.dumps(r))

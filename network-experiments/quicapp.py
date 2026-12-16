#!/usr/bin/env python3
"""Real QUIC (aioquic) endpoints for the experiments.

server:  quicapp.py server --port P
client:  quicapp.py client --host 127.0.0.1 --port P --mode bulk  --bytes N            -> JSON {fct, bytes}
         quicapp.py client ... --mode objects --bytes N --count K                     -> JSON {fcts: [...]}
         quicapp.py client ... --mode bulkprobe --bytes N --probe-ms 20               -> JSON {fct, probes: [[t, rtt],...]}
Protocol on a stream: client sends b"<n>\n", server answers n bytes and FIN. 'probe' streams ask for 1 byte.
"""
import argparse
import asyncio
import json
import os
import ssl
import sys
import time

from aioquic.asyncio import QuicConnectionProtocol, connect, serve
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import StreamDataReceived

HERE = os.path.dirname(os.path.abspath(__file__))
CERT, KEY = os.path.join(HERE, "cert.pem"), os.path.join(HERE, "key.pem")
CHUNK = b"\xa5" * 65536


def make_cert():
    if os.path.exists(CERT):
        return
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    import datetime
    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "srv")])
    now = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
         .serial_number(1).not_valid_before(now - datetime.timedelta(days=1))
         .not_valid_after(now + datetime.timedelta(days=30)).sign(k, hashes.SHA256()))
    open(CERT, "wb").write(c.public_bytes(serialization.Encoding.PEM))
    open(KEY, "wb").write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))


def config(is_client, cc):
    c = QuicConfiguration(is_client=is_client, alpn_protocols=["ot-exp"], congestion_control_algorithm=cc,
                          max_data=16 * 1048576, max_stream_data=16 * 1048576, idle_timeout=30.0)
    if is_client:
        c.verify_mode = ssl.CERT_NONE
    else:
        c.load_cert_chain(CERT, KEY)
    return c


class Server(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.req = {}

    def quic_event_received(self, ev):
        if isinstance(ev, StreamDataReceived):
            buf = self.req.get(ev.stream_id, b"") + ev.data
            if b"\n" in buf:
                n = int(buf.split(b"\n")[0])
                self.req.pop(ev.stream_id, None)
                asyncio.ensure_future(self.respond(ev.stream_id, n))
            else:
                self.req[ev.stream_id] = buf

    async def respond(self, sid, n):
        while n > 0:
            k = min(n, len(CHUNK))
            n -= k
            self._quic.send_stream_data(sid, CHUNK[:k], end_stream=(n == 0))
            self.transmit()
            await asyncio.sleep(0)


async def run_server(port, cc):
    await serve("127.0.0.1", port, configuration=config(False, cc), create_protocol=Server)
    await asyncio.Future()


async def fetch(proto, n):
    reader, writer = await proto.create_stream()
    t0 = time.monotonic()
    writer.write(b"%d\n" % n)
    got = 0
    while True:
        d = await reader.read(1 << 20)
        if not d:
            break
        got += len(d)
    return time.monotonic() - t0, got


async def run_client(a):
    out = {}
    t_conn = time.monotonic()
    async with connect(a.host, a.port, configuration=config(True, a.cc)) as proto:
        out["handshake"] = time.monotonic() - t_conn
        if a.mode == "bulk":
            fct, got = await fetch(proto, a.bytes)
            out.update(fct=fct, bytes=got, goodput_mbps=got * 8 / fct / 1e6)
        elif a.mode == "objects":
            fcts = []
            for _ in range(a.count):
                fct, got = await fetch(proto, a.bytes)
                fcts.append(fct)
            out.update(fcts=fcts)
        elif a.mode == "probe":
            # independent 1-byte request/response every probe_ms (not waiting for the previous one), so the
            # latency seen by an interactive flow is sampled at every instant, including during a handover
            probes = []
            t_start = time.monotonic()

            async def one(t):
                rtt, _ = await fetch(proto, 1)
                probes.append([t, rtt])

            tasks = []
            k = 0
            while time.monotonic() - t_start < a.duration:
                k += 1
                tasks.append(asyncio.ensure_future(one(time.monotonic() - t_start)))
                await asyncio.sleep(max(0, t_start + k * a.probe_ms / 1000 - time.monotonic()))
            await asyncio.gather(*tasks)
            out.update(probes=sorted(probes), t_wall_start=time.time() - (time.monotonic() - t_start))
        elif a.mode == "bulkprobe":
            probes = []
            t_start = time.monotonic()
            done = asyncio.Event()

            async def prober():
                while not done.is_set():
                    t = time.monotonic()
                    rtt, _ = await fetch(proto, 1)
                    probes.append([t - t_start, rtt])
                    await asyncio.sleep(max(0, a.probe_ms / 1000 - (time.monotonic() - t)))

            pt = asyncio.ensure_future(prober())
            fct, got = await fetch(proto, a.bytes)
            done.set()
            await pt
            out.update(fct=fct, bytes=got, goodput_mbps=got * 8 / fct / 1e6, probes=probes,
                       t_wall_start=time.time() - (time.monotonic() - t_start))
        try:
            out["srtt"] = proto._quic._loss._rtt_smoothed
        except AttributeError:
            pass
    print(json.dumps(out))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("role", choices=["server", "client"])
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--cc", default="cubic")
    ap.add_argument("--mode", default="bulk")
    ap.add_argument("--bytes", type=int, default=8_000_000)
    ap.add_argument("--count", type=int, default=10)
    ap.add_argument("--probe-ms", type=float, default=20)
    ap.add_argument("--duration", type=float, default=6.0)
    a = ap.parse_args()
    make_cert()
    if a.role == "server":
        asyncio.run(run_server(a.port, a.cc))
    else:
        asyncio.run(asyncio.wait_for(run_client(a), 120))


if __name__ == "__main__":
    main()

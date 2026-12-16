#!/usr/bin/env python3
"""LEO path emulator with the OrbitTrust outer tunnel, between a real QUIC client and server.

  client --LAN-- P_T ==radio== SAT --feeder-- P_G --Internet-- server

Every packet crosses four segments, each with propagation delay, a rate limit with a drop-tail queue,
and (radio only) random loss and handover events. Modes:
  e2e     plain forwarding: end-to-end QUIC, no tunnel, no assistance
  ot      OrbitTrust outer tunnel (real AES-256-GCM, tunnel layer P_T<->P_G and access layer P_T<->SAT),
          proxies forward only
  ot_rtx  as ot, plus the delegated 'rtx' capability on the radio hop: SAT and P_T run a local selective-repeat
          ARQ with in-order release over the access layer. The inner QUIC session is untouched.
  qpep    QPEP-style split: the QUIC endpoints sit at P_T and P_G (LAN and Internet segments removed); the
          proxies see plaintext. An optimistic model of QPEP.
Handovers: every --ho-period s, the radio drops everything for --ho-blackout ms (physical interruption), then
holds packets for --ho-stall ms (time until the new access-layer key is usable; 0 for pre-positioned keys).

usage: emu.py --listen PORT --server PORT --mode ot_rtx --loss 0.01 [--ho-period 15 --ho-blackout 20 --ho-stall 0]
Prints a JSON line of counters on SIGTERM.
"""
import argparse
import asyncio
import json
import os
import random
import signal
import struct
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

UP, DOWN = 0, 1


class Segment:
    """One link, both directions: delay, rate, queue limit, loss (radio), pause/blackout windows."""

    def __init__(self, loop, name, delay_ms, rate_up_mbps, rate_down_mbps, qlimit_bytes, loss=0.0, rng=None):
        self.loop, self.name = loop, name
        self.delay = delay_ms / 1000
        self.rate = [rate_up_mbps * 1e6 if rate_up_mbps else None, rate_down_mbps * 1e6 if rate_down_mbps else None]
        self.qlimit = qlimit_bytes
        self.loss = loss
        self.rng = rng or random.Random(1)
        self.next_free = [0.0, 0.0]
        self.queued = [0, 0]
        self.blackouts = []  # (t0, t1): every packet whose transmission starts inside is lost
        self.pauses = []  # (t0, t1): transmission held (new access-layer key not usable yet)
        self.stats = {"sent": 0, "lost_random": 0, "lost_blackout": 0, "lost_queue": 0}

    def in_blackout(self, t):
        return any(a <= t < b for a, b in self.blackouts)

    def can_accept(self, d, nbytes):
        return self.queued[d] + nbytes + 28 <= self.qlimit

    def send(self, d, data, deliver):
        now = self.loop.time()
        size = len(data) + 28  # IP + UDP headers
        if self.queued[d] + size > self.qlimit:
            self.stats["lost_queue"] += 1
            return
        start = max(now, self.next_free[d])
        for a, b in self.pauses:
            if a <= start < b:
                start = b
        tx = size * 8 / self.rate[d] if self.rate[d] else 0.0
        self.next_free[d] = start + tx
        self.queued[d] += size
        self.stats["sent"] += 1

        def depart():
            self.queued[d] -= size

        self.loop.call_at(start + tx, depart)
        if self.in_blackout(start):
            self.stats["lost_blackout"] += 1
            return start + tx
        if self.loss and self.rng.random() < self.loss:
            self.stats["lost_random"] += 1
            return start + tx
        self.loop.call_at(start + tx + self.delay, deliver, data)
        return start + tx  # when the frame leaves the transmitter (ARQ timers start here, not at enqueue)


class Layer:
    """One AEAD layer (AES-256-GCM, 64-bit counter nonce): adds 8 + 16 bytes like the OrbitTrust framing."""

    def __init__(self, key):
        self.aead = AESGCM(key)
        self.ctr = [0, 0]

    def seal(self, d, data):
        self.ctr[d] += 1
        n = struct.pack(">IQ", d, self.ctr[d])
        return n[4:] + self.aead.encrypt(n, data, None)

    def open(self, d, data):
        n = struct.pack(">I", d) + data[:8]
        return self.aead.decrypt(n, data[8:], None)


class ARQ:
    """Selective-repeat ARQ on the radio hop, one instance per direction (sender at one end, receiver at the
    other). In-order release with a hold timeout; ACK = cumulative + up to 8 missing seqs (NACK)."""

    def __init__(self, loop, seg, d, release, rto_ms, hold_ms, max_tx, stats):
        self.loop, self.seg, self.d, self.release = loop, seg, d, release
        self.min_rto, self.hold, self.max_tx = rto_ms / 1000, hold_ms / 1000, max_tx
        self.srtt, self.rttvar = None, None  # adaptive, Karn's rule (samples from frames sent once)
        self.seq = 0
        self.unacked = {}  # seq -> [frame, last_tx_time, n_tx]
        self.expected = 1
        self.buf = {}
        self.gap_since = None
        self.stats = stats
        self.tick()

    # ---- sender side
    def send(self, payload):
        # the ARQ sender owns the radio transmit queue: a packet that does not fit is dropped *before* it gets a
        # sequence number, so congestion drops still reach the inner QUIC sender (only radio losses are repaired)
        if not self.seg.can_accept(self.d, len(payload) + 5):
            self.seg.stats["lost_queue"] += 1
            return
        self.seq += 1
        frame = b"D" + struct.pack(">I", self.seq) + payload
        self.unacked[self.seq] = [frame, 0.0, 1, False]  # frame, last departure, n tx, NACK-repaired
        self.unacked[self.seq][1] = self.seg.send(self.d, frame, self.on_frame)

    def retransmit(self, s):
        e = self.unacked.get(s)
        if not e:
            return
        if e[2] >= self.max_tx:
            del self.unacked[s]
            self.stats["arq_gave_up"] += 1
            return
        if not self.seg.can_accept(self.d, len(e[0])):
            return  # queue full: try again on a later tick
        e[2] += 1
        self.stats["arq_rtx"] += 1
        e[1] = self.seg.send(self.d, e[0], self.on_frame)

    @property
    def rto(self):
        if self.srtt is None:
            return max(self.min_rto, 0.05)
        return max(self.min_rto, self.srtt + 4 * self.rttvar)

    def on_ack(self, data):
        cum, n = struct.unpack(">IB", data[1:6])
        now = self.loop.time()
        for s in [s for s in self.unacked if s < cum]:
            e = self.unacked.pop(s)
            if e[2] == 1 and s == cum - 1:
                r = now - e[1]
                if self.srtt is None:
                    self.srtt, self.rttvar = r, r / 2
                else:
                    self.rttvar = 0.75 * self.rttvar + 0.25 * abs(self.srtt - r)
                    self.srtt = 0.875 * self.srtt + 0.125 * r
        for i in range(n):
            (s,) = struct.unpack(">I", data[6 + 4 * i:10 + 4 * i])
            e = self.unacked.get(s)
            if e and not e[3]:  # repair each gap once on NACK; later attempts are left to the timer
                e[3] = True
                self.retransmit(s)

    def tick(self):
        now = self.loop.time()
        for s, e in list(self.unacked.items()):
            if now - e[1] > self.rto * (2 ** (e[2] - 1)):
                self.retransmit(s)
        # receiver hold timeout: skip a gap that has stayed open too long
        if self.gap_since is not None and now - self.gap_since > self.hold and self.buf:
            self.stats["arq_skipped"] += 1
            self.expected = min(self.buf)
            self.flush()
        self.loop.call_later(0.002, self.tick)

    # ---- receiver side
    def on_frame(self, frame):
        (s,) = struct.unpack(">I", frame[1:5])
        if s >= self.expected and s not in self.buf:
            self.buf[s] = frame[5:]
            self.flush()
        self.send_ack()

    def flush(self):
        while self.expected in self.buf:
            self.release(self.buf.pop(self.expected))
            self.expected += 1
        self.gap_since = (self.gap_since or self.loop.time()) if self.buf else None

    def send_ack(self):
        missing = [s for s in range(self.expected, max(self.buf) if self.buf else self.expected) if s not in self.buf][:8]
        ack = b"A" + struct.pack(">IB", self.expected, len(missing)) + b"".join(struct.pack(">I", s) for s in missing)
        self.seg.send(1 - self.d, ack, self.peer_ack)

    def peer_ack(self, data):
        self.on_ack(data)


class Emulator(asyncio.DatagramProtocol):
    def __init__(self, a):
        self.a = a
        self.loop = asyncio.get_event_loop()
        rng = random.Random(a.seed)
        qpep = a.mode == "qpep"
        lan = 0.0 if qpep else a.lan_ms
        inet = 0.0 if qpep else a.inet_ms
        L = self.loop
        self.lan = Segment(L, "lan", lan, None, None, 10 ** 9)
        self.radio = Segment(L, "radio", a.radio_ms, a.up_mbps, a.down_mbps, a.queue_kb * 1000, a.loss, rng)
        self.feeder = Segment(L, "feeder", a.feeder_ms, None, None, 10 ** 9)
        self.inet = Segment(L, "inet", inet, None, None, 10 ** 9)
        self.tunnel = a.mode in ("ot", "ot_rtx")
        if self.tunnel:
            self.tun, self.acc = Layer(os.urandom(32)), Layer(os.urandom(32))
        self.stats = {"arq_rtx": 0, "arq_gave_up": 0, "arq_skipped": 0, "handovers": 0}
        if a.mode == "ot_rtx":
            rto = 2 * a.radio_ms + a.rto_extra_ms
            # DOWN: sender SAT, receiver P_T ; UP: sender P_T, receiver SAT
            self.arq = {DOWN: ARQ(L, self.radio, DOWN, self.pt_from_radio, rto, a.hold_ms, a.max_tx, self.stats),
                        UP: ARQ(L, self.radio, UP, self.sat_from_radio, rto, a.hold_ms, a.max_tx, self.stats)}
        self.client_addr = None
        self.t0 = self.loop.time()
        import time as _t
        self.t0_wall = _t.time()
        if a.ho_period > 0:
            self.loop.call_at(self.t0 + a.ho_first, self.handover)

    # ---------------------------------------------------------------- handovers
    def handover(self):
        now = self.loop.time()
        b, s = self.a.ho_blackout / 1000, self.a.ho_stall / 1000
        self.radio.blackouts.append((now, now + b))
        if s > 0:
            self.radio.pauses.append((now + b, now + b + s))
        self.stats["handovers"] += 1
        self.loop.call_at(now + self.a.ho_period, self.handover)

    # ---------------------------------------------------------------- client side socket
    def connection_made(self, transport):
        self.ct = transport

    def datagram_received(self, data, addr):
        self.client_addr = addr
        self.lan.send(UP, data, self.pt_from_client)

    # UP path: P_T -> radio -> SAT -> feeder -> P_G -> inet -> server
    def pt_from_client(self, data):
        if self.tunnel:
            data = self.acc.seal(UP, self.tun.seal(UP, data))
        if self.a.mode == "ot_rtx":
            self.arq[UP].send(data)
        else:
            self.radio.send(UP, data, self.sat_from_radio)

    def sat_from_radio(self, data):
        if self.tunnel:
            data = self.acc.open(UP, data)
        self.feeder.send(UP, data, self.pg_from_feeder)

    def pg_from_feeder(self, data):
        if self.tunnel:
            data = self.tun.open(UP, data)
        self.inet.send(UP, data, self.to_server)

    def to_server(self, data):
        self.st.sendto(data)

    # DOWN path: server -> inet -> P_G -> feeder -> SAT -> radio -> P_T -> lan -> client
    def from_server(self, data):
        self.inet.send(DOWN, data, self.pg_from_inet)

    def pg_from_inet(self, data):
        if self.tunnel:
            data = self.tun.seal(DOWN, data)
        self.feeder.send(DOWN, data, self.sat_from_feeder)

    def sat_from_feeder(self, data):
        if self.tunnel:
            data = self.acc.seal(DOWN, data)
        if self.a.mode == "ot_rtx":
            self.arq[DOWN].send(data)
        else:
            self.radio.send(DOWN, data, self.pt_from_radio)

    def pt_from_radio(self, data):
        if self.tunnel:
            data = self.tun.open(DOWN, self.acc.open(DOWN, data))
        self.lan.send(DOWN, data, self.to_client)

    def to_client(self, data):
        if self.client_addr:
            self.ct.sendto(data, self.client_addr)

    def report(self):
        out = dict(self.stats)
        out["t0_wall"] = self.t0_wall
        out["ho_first"] = self.a.ho_first if self.a.ho_period > 0 else None
        for seg in (self.radio,):
            out.update({f"radio_{k}": v for k, v in seg.stats.items()})
        print(json.dumps(out), flush=True)


class ServerSide(asyncio.DatagramProtocol):
    def __init__(self, emu):
        self.emu = emu

    def connection_made(self, transport):
        self.emu.st = transport

    def datagram_received(self, data, addr):
        self.emu.from_server(data)


async def main(a):
    loop = asyncio.get_event_loop()
    emu = Emulator(a)
    await loop.create_datagram_endpoint(lambda: emu, local_addr=("127.0.0.1", a.listen))
    await loop.create_datagram_endpoint(lambda: ServerSide(emu), remote_addr=("127.0.0.1", a.server))
    stop = asyncio.Event()
    loop.add_signal_handler(signal.SIGTERM, stop.set)
    loop.add_signal_handler(signal.SIGINT, stop.set)
    print("READY", flush=True)
    await stop.wait()
    emu.report()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", type=int, required=True)
    ap.add_argument("--server", type=int, required=True)
    ap.add_argument("--mode", default="ot", choices=["e2e", "ot", "ot_rtx", "qpep"])
    ap.add_argument("--loss", type=float, default=0.0)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--lan-ms", type=float, default=0.5)
    ap.add_argument("--radio-ms", type=float, default=3.0)
    ap.add_argument("--feeder-ms", type=float, default=5.0)
    ap.add_argument("--inet-ms", type=float, default=10.0)
    ap.add_argument("--down-mbps", type=float, default=20.0)
    ap.add_argument("--up-mbps", type=float, default=5.0)
    ap.add_argument("--queue-kb", type=float, default=150.0)
    ap.add_argument("--rto-extra-ms", type=float, default=19.0)  # min RTO 25 ms: margin for emulator scheduling jitter
    ap.add_argument("--hold-ms", type=float, default=60.0)
    ap.add_argument("--max-tx", type=int, default=6)
    ap.add_argument("--ho-period", type=float, default=0.0)
    ap.add_argument("--ho-first", type=float, default=5.0)
    ap.add_argument("--ho-blackout", type=float, default=20.0)
    ap.add_argument("--ho-stall", type=float, default=0.0)
    asyncio.run(main(ap.parse_args()))

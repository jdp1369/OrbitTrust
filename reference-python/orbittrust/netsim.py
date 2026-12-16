"""End-to-end network simulation of OrbitTrust in onboard mode.

Every party runs as its own actor and only talks to the others through byte strings sent over
links with delay:

    Client C --LAN-- P_T --radio-- satellite --ISL/feeder-- P_G --internet-- Server

  * Client and Server run an inner session (a 1-RTT ML-KEM exchange standing in for QUIC) and
    encrypt application data end to end. Nobody in between holds those keys.
  * P_T and P_G run Phase 1 over the satellite path, then carry inner packets in the tunnel layer
    (tun), keyed by K_tun0 from Phase 1.
  * P_T and the serving satellite add the access layer (acc), whose key changes at every satellite
    handover (Phase 5): proactive PREPOS / HANDOFF / CONFIRM, the reactive path for a schedule
    deviation, and the access-layer bootstrap through P_G.
  * The client delegates capabilities to the proxies with a signed token (Phase 3); P_T uses the
    "rtx" capability to retransmit a lost packet locally without being able to read it.

For every delivered packet the trace records, by actually trying AEAD decryption with the keys each
party really holds: which layers the receiver could open and what it read, which layers an
eavesdropper on that link could open, and which sensitive values appear in the clear on the wire.
After each handover the previous satellite (which keeps its old key, i.e. a curious satellite that
ignores zeroization) tries to read the next uplink packet.

Usage: python -m orbittrust.netsim [trace.json]
"""
from __future__ import annotations

import dataclasses
import heapq
import json
import struct
import sys
from dataclasses import dataclass, field

from . import crypto as c
from .identity import (Authority, Certificate, ControlPlane, NodeKeyStore, PufDevice, ScheduleEntry,
                       new_id)
from .phase1 import (Finished, GatewayHandshakeServer, PdkFlight1, PdkFlight2, Retry,
                     TerminalHandshake)
from .phase3 import Client, Context, Delegate, ProxyContextTable, Server, Token, TokSet
from .phase5 import (ACC, TUN, ConfirmS, ConfirmT, Handoff, HandoffAck, Node, Prepos, PreposAck,
                     Reactive, ReactReq, TerminalLayer, acc_boot_chain, psid_of, traffic_keys)
from .profile import CURRENT

# ============================================================================ codec (objects <-> bytes)
_REG = {cls.__name__: cls for cls in (Certificate, Delegate, PdkFlight1, PdkFlight2, Retry, Finished,
                                      Prepos, PreposAck, Handoff, HandoffAck, ConfirmT, ConfirmS,
                                      Reactive, ReactReq)}


def enc(o) -> bytes:
    if o is None:
        return b"N"
    if isinstance(o, bool):
        return b"B" + bytes([o])
    if isinstance(o, int):
        return b"I" + c.cat(str(o).encode())
    if isinstance(o, float):
        return b"F" + struct.pack(">d", o)
    if isinstance(o, (bytes, bytearray)):
        return b"Y" + c.cat(bytes(o))
    if isinstance(o, str):
        return b"S" + c.cat(o.encode())
    if isinstance(o, (list, tuple)):
        return b"L" + c.u32(len(o)) + b"".join(enc(x) for x in o)
    if isinstance(o, (set, frozenset)):
        items = sorted(enc(x) for x in o)
        return b"Z" + c.u32(len(items)) + b"".join(items)
    if isinstance(o, dict):
        return b"D" + c.u32(len(o)) + b"".join(enc(k) + enc(v) for k, v in o.items())
    if dataclasses.is_dataclass(o):
        fs = dataclasses.fields(o)
        return b"O" + c.cat(type(o).__name__.encode()) + c.u32(len(fs)) + b"".join(enc(getattr(o, f.name)) for f in fs)
    raise TypeError(type(o))


def dec(b: bytes):
    v, i = _dec(b, 0)
    if i != len(b):
        raise ValueError("trailing bytes")
    return v


def _lp(b, i):
    n = int.from_bytes(b[i:i + 4], "big")
    return b[i + 4:i + 4 + n], i + 4 + n


def _dec(b, i):
    t = b[i:i + 1]; i += 1
    if t == b"N":
        return None, i
    if t == b"B":
        return bool(b[i]), i + 1
    if t == b"I":
        s, i = _lp(b, i); return int(s), i
    if t == b"F":
        return struct.unpack(">d", b[i:i + 8])[0], i + 8
    if t == b"Y":
        return _lp(b, i)
    if t == b"S":
        s, i = _lp(b, i); return s.decode(), i
    if t in (b"L", b"Z", b"D", b"O"):
        if t == b"O":
            name, i = _lp(b, i)
        n = int.from_bytes(b[i:i + 4], "big"); i += 4
        if t == b"D":
            d = {}
            for _ in range(n):
                k, i = _dec(b, i); v, i = _dec(b, i); d[k] = v
            return d, i
        items = []
        for _ in range(n):
            v, i = _dec(b, i); items.append(v)
        if t == b"L":
            return tuple(items), i
        if t == b"Z":
            return frozenset(items), i
        return _REG[name.decode()](*items), i
    raise ValueError(f"bad tag {t!r}")


# ============================================================================ frames
RAW, ACCF, TUNF, INNERF, ISLF = 1, 2, 3, 4, 5
UP, DOWN = 0, 1
LAYER_OF = {ACCF: "acc", TUNF: "tun", INNERF: "inner", ISLF: "isl"}


def _nonce(iv: bytes, pn: int) -> bytes:
    return bytes(a ^ b for a, b in zip(iv, pn.to_bytes(12, "big")))


def seal(kind: int, key_id: bytes, direction: int, pn: int, key: bytes, iv: bytes, obj) -> bytes:
    hdr = bytes([kind]) + key_id + bytes([direction]) + pn.to_bytes(8, "big")
    return hdr + c.aead_seal(key, _nonce(iv, pn), hdr, enc(obj))


def parse(frame: bytes):
    kind = frame[0]
    if kind == RAW:
        return kind, None, None, None, frame[1:]
    return kind, frame[1:9], frame[9], int.from_bytes(frame[10:18], "big"), frame[18:]


def open_frame(frame: bytes, key: bytes, iv: bytes):
    kind, kid, d, pn, ct = parse(frame)
    return dec(c.aead_open(key, _nonce(iv, pn), frame[:18], ct))


def raw(obj) -> bytes:
    return bytes([RAW]) + enc(obj)


# ============================================================================ key rings and visibility
@dataclass
class RingKey:
    layer: str
    key_id: bytes
    up: tuple
    down: tuple
    label: str


class Ring:
    def __init__(self):
        self.keys: list[RingKey] = []

    def add(self, layer, key_id, up, down, label):
        self.keys.append(RingKey(layer, key_id, up, down, label))

    def find(self, layer, key_id):
        return [k for k in self.keys if k.layer == layer and k.key_id == key_id]


def summarize(obj) -> str:
    if isinstance(obj, tuple) and obj and isinstance(obj[0], str):
        tag = obj[0]
        if tag == "data":
            return f"tunnel data for context {obj[1]} (carries an inner packet)"
        if tag == "app":
            return f'application data: "{obj[2].decode(errors="replace")}"'
        if tag == "tunframe":
            return "a tunnel packet (opaque here)"
        if tag == "inner":
            return "an inner-session packet"
        if tag == "hello":
            return "inner ClientHello (public KEM ciphertext)"
        if tag == "fin_t":
            return "Phase 1 Finished (MAC only)"
        if tag == "hello-done":
            return "inner handshake reply"
        if tag == "ot_delegation":
            return "OT_DELEGATION frame with the client's token"
        if tag == "tun_ack":
            return f"tunnel ACK for packet {obj[1]}"
        if tag in ("prepos", "prepos_ack", "delegate", "ctx_open", "handoff", "handoff_ack", "react_req", "route"):
            inner = obj[1] if len(obj) > 1 else None
            extra = ""
            if isinstance(inner, Prepos):
                extra = f" for epoch {inner.e1} (ct + sigma_T)"
            if isinstance(inner, Handoff):
                extra = f" for terminal {inner.id_t.hex()[:8]}, epoch {inner.e1}, token caps {_caps(inner)}"
            return tag.upper().replace("_", "-") + extra
        return tag
    return type(obj).__name__


def _caps(h: Handoff):
    try:
        return sorted(Token.decode(h.tok_bytes).caps)
    except Exception:
        return []


def peel(frame: bytes, ring: Ring) -> tuple[list[str], str]:
    """Try to open each layer with the keys in `ring`. Returns (steps, what was read)."""
    steps, read = [], ""
    for _ in range(5):
        kind, kid, d, pn, body = parse(frame)
        if kind == RAW:
            obj = dec(body)
            read = "clear: " + summarize(obj)
            nxt = _nested(obj)
            if nxt is None:
                break
            frame = nxt
            continue
        layer = LAYER_OF[kind]
        cands = ring.find(layer, kid)
        if not cands:
            steps.append(f"{layer}: no key")
            break
        obj = None
        for k in cands:
            key, iv = k.up if d == UP else k.down
            try:
                obj = open_frame(frame, key, iv)
                steps.append(f"{layer}: opened ({k.label})")
                break
            except c.CryptoError:
                continue
        if obj is None:
            steps.append(f"{layer}: decryption failed")
            break
        read = summarize(obj)
        nxt = _nested(obj)
        if nxt is None:
            break
        frame = nxt
    return steps, read


def _nested(obj):
    if isinstance(obj, tuple) and obj and obj[0] in ("data", "tunframe") and isinstance(obj[-1], bytes) \
            and obj[-1][:1] in (bytes([ACCF]), bytes([TUNF]), bytes([INNERF]), bytes([RAW])):
        return obj[-1]
    if isinstance(obj, tuple) and obj and obj[0] == "inner" and isinstance(obj[1], bytes):
        return obj[1]
    return None


# ============================================================================ network
LINKS = {"lan": 0.001, "radio": 0.004, "isl": 0.006, "feeder": 0.008, "internet": 0.020}


@dataclass(order=True)
class _Ev:
    t: float
    seq: int
    fn: object = field(compare=False)


class Net:
    def __init__(self):
        self.t = 0.0
        self.q: list[_Ev] = []
        self.seq = 0
        self.actors: dict[str, "Actor"] = {}
        self.trace: list[dict] = []
        self.events: list[dict] = []          # handovers, key changes, notes
        self.drop_plan: list = []             # predicates: (frame, src, dst) -> bool, used once
        self.outages: list = []               # persistent predicates (net, src, dst, link) -> bool
        self.markers: dict[str, bytes] = {}
        self.eve = Ring()                     # the eavesdropper holds no keys
        self.phase = "setup"

    def at(self, dt: float, fn):
        self.seq += 1
        heapq.heappush(self.q, _Ev(self.t + dt, self.seq, fn))

    def run(self, until: float):
        while self.q and self.q[0].t <= until:
            ev = heapq.heappop(self.q)
            self.t = ev.t
            ev.fn()

    def note(self, kind: str, text: str, **kw):
        self.events.append({"t": round(self.t, 4), "kind": kind, "text": text, **kw})

    def send(self, src: str, dst: str, link: str, frame: bytes, label: str, phase: str | None = None):
        rec = {"id": len(self.trace), "t0": round(self.t, 4), "t1": round(self.t + LINKS[link], 4),
               "src": src, "dst": dst, "link": link, "label": label, "bytes": len(frame),
               "phase": phase or self.phase, "status": "delivered"}
        rec["exposed"] = [k for k, v in self.markers.items() if v and v in frame]
        if link != "lan":
            steps, read = peel(frame, self.eve)
            rec["eve"] = {"steps": steps, "read": read}
        if any(o(self, src, dst, link) for o in self.outages):
            rec["status"] = "lost"
            rec["outage"] = True
        for i, pred in enumerate(self.drop_plan if rec["status"] != "lost" else []):
            if pred(frame, src, dst, label):
                rec["status"] = "lost"
                del self.drop_plan[i]
                break
        self.trace.append(rec)
        if rec["status"] == "lost":
            return
        receiver = self.actors[dst]

        def deliver():
            steps, read = peel(frame, receiver.ring)
            rec["receiver"] = {"steps": steps, "read": read}
            receiver.receive(src, link, frame, rec)
        self.at(LINKS[link], deliver)


class Actor:
    role = "actor"

    def __init__(self, net: Net, name: str):
        self.net, self.name = net, name
        self.ring = Ring()
        net.actors[name] = self

    def send(self, dst, link, frame, label, phase=None):
        self.net.send(self.name, dst, link, frame, label, phase)

    def add_key(self, layer, key_id, up, down, label):
        self.ring.add(layer, key_id, up, down, label)
        self.net.note("key", f"{self.name} now holds {label}", actor=self.name, layer=layer)

    def receive(self, src, link, frame, rec):
        raise NotImplementedError


def _tk_pairs(k: bytes):
    tk = traffic_keys(k)
    return (tk.k_up, tk.iv_up), (tk.k_down, tk.iv_down)


# ============================================================================ actors
class ClientActor(Actor):
    role = "client"

    def __init__(self, net, name, client: Client, server_ek: bytes):
        super().__init__(net, name)
        self.client, self.server_ek = client, server_ek
        self.conn_id = c.random_bytes(8)
        self.pn = 0
        self.k = None
        self.b = None
        self.sent = 0
        self.received: list[str] = []

    def start_inner(self):
        self.net.phase = "inner session"
        ct, ss = c.kem_encaps(self.server_ek)
        self._ss = ss
        self.send("P_T", "lan", raw(("inner", raw(("hello", self.conn_id, ct)))), "inner handshake: ClientHello (KEM ct)")

    def _inner_frame(self, obj):
        self.pn += 1
        (ku, iu), _ = self.k
        return seal(INNERF, self.conn_id, UP, self.pn, ku, iu, obj)

    def receive(self, src, link, frame, rec):
        obj = dec(frame[1:])
        if obj[0] == "inner":
            f = obj[1]
            if f[0] == INNERF:
                _, (kd, idn) = self.k
                o = open_frame(f, kd, idn)
                if o[0] == "hello-done":
                    self.net.note("info", "Client: inner session established; exporter value b derived")
                    self.request_context()
                elif o[0] == "app":
                    self.received.append(o[2].decode())
        elif obj[0] == "ctx":
            _, ctx, nu, sid, id_t, id_g = obj
            self.net.phase = "delegation"
            tok = Token(id_t, id_g, sid, ctx, nu, frozenset({"cc", "rtx", "fec"}), 0, 20, c.H(self.b),
                        c.random_bytes(16))
            tb = tok.encode()
            self.tok_bytes = tb
            self.net.markers["token"] = tb
            self.ctx = ctx
            d = Delegate(tb, c.sign(self.client.key, tb), self.client.cert)
            self.send("P_T", "lan", raw(("delegate", d)), "OT_DELEGATE capsule (token + client signature)")
            self.send("P_T", "lan", raw(("inner", self._inner_frame(("ot_delegation", tb)))),
                      "OT_DELEGATION frame to server (inside inner session)")

    def on_hello_keys(self):
        k = c.hkdf(self._ss, b"inner-keys", 88)
        self.k = ((k[0:32], k[32:44]), (k[44:76], k[76:88]))
        self.b = c.hkdf(self._ss, b"inner-exporter", 32)
        self.add_key("inner", self.conn_id, *self.k, "inner session keys (client<->server)")

    def request_context(self):
        self.send("P_T", "lan", raw(("ctx_req",)), "request a CONNECT-UDP context (authenticated connection)")

    def send_app(self):
        self.sent += 1
        msg = f"telemetry #{self.sent}: lat 12.97 lon 77.59 batt 81%".encode()
        self.net.markers.setdefault("app plaintext", b"telemetry #")
        self.send("P_T", "lan", raw(("inner", self._inner_frame(("app", self.sent, msg)))),
                  f"app data #{self.sent} (inner-encrypted)", phase="data")


class ServerActor(Actor):
    role = "server"

    def __init__(self, net, name):
        super().__init__(net, name)
        self.kem = c.kem_keygen()
        self.k = None
        self.binding = None
        self.pn = 0
        self.got: list[str] = []
        self.seen: set[int] = set()

    def receive(self, src, link, frame, rec):
        obj = dec(frame[1:])
        f = obj[1]
        if f[0] == RAW:
            hello = dec(f[1:])
            ss = c.kem_decaps(self.kem, hello[2])
            k = c.hkdf(ss, b"inner-keys", 88)
            self.k = ((k[0:32], k[32:44]), (k[44:76], k[76:88]))
            self.conn_id = hello[1]
            self.add_key("inner", self.conn_id, *self.k, "inner session keys (client<->server)")
            self.binding = Server(c.hkdf(ss, b"inner-exporter", 32))
            self.net.actors["C"].on_hello_keys()          # client derives the same keys from its ss
            self._reply(("hello-done",), "inner handshake: server reply")
            return
        (ku, iu), _ = self.k
        o = open_frame(f, ku, iu)
        if o[0] == "ot_delegation":
            ok = self.binding.on_ot_delegation(o[1])
            self.net.note("info", f"Server: token bound to this inner session: {'accepted' if ok else 'OT_REJECT'}")
        elif o[0] == "app":
            if o[1] in self.seen:                          # inner QUIC drops a duplicate packet
                self.net.note("info", f"Server: duplicate of app data #{o[1]} (a local retransmission raced the "
                                      f"original) discarded by the inner session")
                return
            self.seen.add(o[1])
            self.got.append(o[2].decode())
            self._reply(("app", o[1], f"ack #{o[1]}".encode()), f"app reply #{o[1]} (inner-encrypted)")

    def _reply(self, obj, label):
        self.pn += 1
        _, (kd, idn) = self.k
        f = seal(INNERF, self.conn_id, DOWN, self.pn, kd, idn, obj)
        self.send("P_G", "internet", raw(("inner", f)), label, phase="data" if obj[0] == "app" else None)


class SatActor(Actor):
    role = "satellite"

    def __init__(self, net, name, node: Node, sc: "Scenario"):
        super().__init__(net, name)
        self.node, self.sc = node, sc
        self.ring.add("isl", sc.isl_id, (sc.isl_key, sc.isl_iv), (sc.isl_key, sc.isl_iv), "ISL/feeder link key (SDLS)")
        self.pn = 0
        self.sessions: dict[bytes, bytes] = {}       # psid -> K (active access-layer keys)
        self.down_queue: list[bytes] = []

    def _isl(self, dst, obj, label):
        self.pn += 1
        sc = self.sc
        link = "feeder" if dst == "P_G" else "isl"
        self.send(dst, link, seal(ISLF, sc.isl_id, UP, self.pn, sc.isl_key, sc.isl_iv, obj), label)

    def _acc_key(self):
        s = self.node.sessions.get((self.sc.T.subject, self.sc.sid, ACC))
        return s.k if s and s.k is not None else None

    def _down(self, obj, label, phase=None):
        k = self._acc_key()
        self.pn += 1
        _, (kd, idn) = _tk_pairs(k)
        self.send("P_T", "radio", seal(ACCF, psid_of(k), DOWN, self.pn, kd, idn, obj), label, phase)

    def receive(self, src, link, frame, rec):
        kind, kid, d, pn, body = parse(frame)
        T = self.sc.T.subject
        if kind == RAW:
            obj = dec(body)
            if isinstance(obj, Reactive):
                out = self.node.on_reactive("P_T-addr", obj)
                if out:
                    se, rr = out
                    dst = self.sc.name_of[se]
                    self._isl(dst, ("react_req", rr), f"REACT-REQ to {dst} (previous node)")
                return
            if isinstance(obj, ConfirmT):
                cs = self.node.on_confirm(obj)
                if cs is None:
                    return
                k = self._acc_key()
                self.add_key("acc", psid_of(k), *_tk_pairs(k), f"access key, epoch {self.node.sessions[(T, self.sc.sid, ACC)].epoch}")
                self.send("P_T", "radio", raw(cs), "CONFIRM_S (key confirmed)")
                self._isl("P_G", ("route", self.name), "route update: terminal now served here")
                for f in self.down_queue:
                    self._down(("tunframe", f), "downlink tunnel packet (was queued)", "data")
                self.down_queue.clear()
                return
            # anything else is relayed bent-pipe (Phase 1 flights, tunnel frames before acc exists)
            if src == "P_T":
                self.send("P_G", "feeder", frame, "bent-pipe relay: " + rec["label"], rec["phase"])
            else:
                self.send("P_T", "radio", frame, "bent-pipe relay: " + rec["label"], rec["phase"])
            return
        if kind == ACCF:
            k = next((k for p, k in self.sessions.items() if p == kid), None)
            if k is None:
                return
            (ku, iu), _ = _tk_pairs(k)
            obj = open_frame(frame, ku, iu)
            if obj[0] == "tunframe":
                self.send("P_G", "feeder", obj[1], "uplink tunnel packet (acc layer removed)", rec["phase"])
            elif obj[0] == "prepos":
                h = self.node.on_prepos(T, self.sc.sid, obj[1])
                nxt = self.sc.name_of[self.sc.sched.lookup(ACC, obj[1].e1).node_id]
                self._isl(nxt, ("handoff", h), f"HANDOFF to {nxt}")
            return
        if kind == ISLF:
            obj = open_frame(frame, self.sc.isl_key, self.sc.isl_iv)
            if obj[0] == "handoff":
                ack = self.node.on_handoff(self.sc.id_of[src], obj[1])
                if ack:
                    self._isl(src, ("handoff_ack", ack), "HANDOFF-ACK")
            elif obj[0] == "handoff_ack":
                pa = self.node.on_handoff_ack(obj[1])
                if self._acc_key() is not None:
                    self._down(("prepos_ack", pa), "PREPOS-ACK")
            elif obj[0] == "react_req":
                h = self.node.handoff_for_reactive(obj[1], self.sc.id_of[src])
                if h:
                    self._isl(src, ("handoff", h), f"HANDOFF to {src} (reactive)")
            return
        if kind == TUNF and src == "P_T":                      # before the access layer exists
            self.send("P_G", "feeder", frame, "bent-pipe relay: " + rec["label"], rec["phase"])
            return
        if kind == TUNF:                                       # downlink from P_G
            if self._acc_key() is None and (self.sc.pt.acc is None or self.sc.pt.acc.k is None):
                self.send("P_T", "radio", frame, "bent-pipe relay: " + rec["label"], rec["phase"])
                return
            if self._acc_key() is None:
                self.down_queue.append(frame)
            else:
                self._down(("tunframe", frame), "downlink tunnel packet", rec["phase"])

    def on_activate(self):
        k = self._acc_key()
        self.sessions[psid_of(k)] = k


class GatewayActor(Actor):
    """P_G: Phase 1 responder, tunnel endpoint, previous node for the access-layer bootstrap."""
    role = "gateway proxy"

    def __init__(self, net, name, sc: "Scenario"):
        super().__init__(net, name)
        self.sc = sc
        self.ring.add("isl", sc.isl_id, (sc.isl_key, sc.isl_iv), (sc.isl_key, sc.isl_iv), "ISL/feeder link key (SDLS)")
        self.hs = GatewayHandshakeServer(sc.G0, sc.da, sc.directory)
        self.table = None
        self.route = None
        self.pn = 0
        self.k_tun = None
        self.caps_logged = set()

    def receive(self, src, link, frame, rec):
        kind, kid, d, pn, body = parse(frame)
        sc = self.sc
        if src == "Server":
            self._tun_down(dec(body), rec["phase"])
            return
        if kind == RAW:
            obj = dec(body)
            if isinstance(obj, PdkFlight1):
                r = self.hs.on_pdk1("P_T-addr", obj)
                lbl = "Retry (address validation, no KEM work yet)" if isinstance(r, Retry) else "Phase 1 PDK flight 2 (ct_eph, encrypted ct_T)"
                self.send(src, "feeder", raw(r), lbl)
            elif isinstance(obj, tuple) and obj[0] == "fin_t":
                fin_g, res = self.hs.on_fin_t(obj[1], obj[2])
                self.k_tun = res.k_tun0
                sc.sid = res.sid
                self.add_key("tun", psid_of(res.k_tun0), *_tk_pairs(res.k_tun0), "tunnel key K_tun0")
                self.table = ProxyContextTable(sc.G0.subject, res.peer, sc.G0.subject, res.sid, sc.da.pk)
                g = sc.g0_node                       # v0.5: tun session with an empty TokSet; SD_T on file
                g.is_gateway = True
                g.install_session(res.peer, res.sid, TUN, 0, res.k_tun0, TokSet([]).encode(), frozenset())
                g.acc_auth = {res.peer: sc.sd.encode()}
                self.net.note("info", f"P_G: Phase 1 complete; authenticated terminal {res.peer.hex()[:8]}")
                self.send(src, "feeder", raw(fin_g), "Phase 1 Finished (gateway)")
            return
        if kind == ISLF:
            obj = open_frame(frame, sc.isl_key, sc.isl_iv)
            if obj[0] == "react_req":
                h = sc.g0_node.handoff_for_reactive(obj[1], sc.id_of[src])
                if h:
                    self.pn += 1
                    lbl = "initial bootstrap, r = 0" if h.boot_r == 0 else f"RE-BOOTSTRAP, r = {h.boot_r}"
                    self.send(src, "feeder", seal(ISLF, sc.isl_id, UP, self.pn, sc.isl_key, sc.isl_iv, ("handoff", h)),
                              f"HANDOFF to {src} (access layer, {lbl})")
            elif obj[0] == "route":
                self.route = obj[1]
            return
        if kind == TUNF:
            (ku, iu), _ = _tk_pairs(self.k_tun)
            obj = open_frame(frame, ku, iu)
            if obj[0] == "ctx_open":
                self.table.contexts[obj[1]] = Context(obj[1], obj[2], b"")
            elif obj[0] == "delegate":
                tok = self.table.accept(obj[1], 0)
                sc.tok = tok
                self.net.note("info", f"P_G: delegation accepted for context {tok.ctx}, caps {sorted(tok.caps)}; "
                                      f"cannot read the inner session")
            elif obj[0] == "auth_update":
                sc.g0_node.update_auth(sc.T.subject, sc.sid, TUN, obj[1])
                self.net.note("info", f"P_G: delegation set of this tunnel updated ({len(TokSet.decode(obj[1]))} "
                                      f"client(s)); the next tunnel HANDOFF would carry it")
            elif obj[0] == "data":
                ctx = obj[1]
                co = self.table.contexts.get(ctx) if self.table else None
                if co and co.caps and ctx not in self.caps_logged:
                    self.caps_logged.add(ctx)
                    self.net.note("info", f"P_G: applying delegated caps {sorted(co.caps)} to context {ctx}")
                self._tun_down(("tun_ack", pn), None, ack=True)
                self.send("Server", "internet", raw(("inner", obj[2])), "inner packet forwarded to server", rec["phase"])

    def _tun_down(self, obj, phase, ack=False):
        if not ack:
            obj = ("data", self.sc.ctx_of_client, obj[1])
        self.pn += 1
        _, (kd, idn) = _tk_pairs(self.k_tun)
        f = seal(TUNF, psid_of(self.k_tun), DOWN, self.pn, kd, idn, obj)
        sat = self.route or self.sc.radio_sat
        self.send(sat, "feeder", f, "tunnel ACK" if ack else "downlink tunnel packet", phase)


class TerminalProxyActor(Actor):
    """P_T: Phase 1 initiator, tunnel and access-layer endpoint, runs every handover."""
    role = "terminal proxy"

    def __init__(self, net, name, sc: "Scenario"):
        super().__init__(net, name)
        self.sc = sc
        self.pn = 0
        self.acc: TerminalLayer | None = None
        self.k_tun = None
        self.queue: list = []
        self.unacked: dict[int, tuple] = {}
        self.retx = 0
        self.awaiting_confirm = False

    # -------------------------------------------------- Phase 1
    def start_phase1(self):
        self.net.phase = "phase 1"
        self.th = TerminalHandshake(self.sc.T, self.sc.da.pk)
        self.send(self.sc.radio_sat, "radio", raw(self.th.start_pdk(self.sc.G0.cert)),
                  "Phase 1 PDK flight 1 (ek_eph, ct_G, encrypted id_T)")

    # -------------------------------------------------- sending helpers
    def _tun(self, obj):
        self.pn += 1
        (ku, iu), _ = _tk_pairs(self.k_tun)
        return self.pn, seal(TUNF, psid_of(self.k_tun), UP, self.pn, ku, iu, obj)

    def _uplink(self, tun_frame, label, phase=None):
        if self.acc is None or self.acc.k is None:
            self.send(self.sc.radio_sat, "radio", tun_frame, label + " (no access layer yet)", phase)
            return
        if self.awaiting_confirm:
            self.queue.append((tun_frame, label, phase))
            return
        self.pn += 1
        (ku, iu), _ = _tk_pairs(self.acc.k)
        self.send(self.sc.radio_sat, "radio", seal(ACCF, psid_of(self.acc.k), UP, self.pn, ku, iu, ("tunframe", tun_frame)),
                  label, phase)

    def _acc_ctrl(self, obj, label):
        self.pn += 1
        (ku, iu), _ = _tk_pairs(self.acc.k)
        self.send(self.sc.radio_sat, "radio", seal(ACCF, psid_of(self.acc.k), UP, self.pn, ku, iu, obj), label, "handover")

    # -------------------------------------------------- receive
    def receive(self, src, link, frame, rec):
        kind, kid, d, pn, body = parse(frame)
        sc = self.sc
        if src == "C":
            obj = dec(body)
            if obj[0] == "inner":
                ctx = getattr(sc, "ctx_of_client", 0)
                n, f = self._tun(("data", ctx, obj[1]))
                co = self.table.contexts.get(ctx) if hasattr(self, "table") else None
                if co and "rtx" in co.caps:
                    self.unacked[n] = (ctx, obj[1], 0)
                    self.net.at(0.25, lambda n=n: self._check_retx(n))
                self._uplink(f, rec["label"].replace("(inner-encrypted)", "").strip() + " in tunnel", rec["phase"])
            elif obj[0] == "ctx_req":
                ctx, nu = self.table.open_context(sc.client.connect(self.table))
                sc.ctx_of_client = ctx
                self.send("C", "lan", raw(("ctx", ctx, nu, sc.sid, sc.T.subject, sc.G0.subject)),
                          f"context {ctx} opened (ctx, nonce, sid, id_T, id_G)")
                _, f = self._tun(("ctx_open", ctx, nu))
                self._uplink(f, "CONTEXT-OPEN to P_G (in tunnel)")
            elif obj[0] == "delegate":
                tok = self.table.accept(obj[1], 0)
                sc.tok = tok
                self.net.note("info", f"P_T: delegation accepted, caps {sorted(tok.caps)} on context {tok.ctx}; "
                                      f"P_T holds no inner keys")
                _, f = self._tun(("delegate", obj[1]))
                self._uplink(f, "OT_DELEGATE forwarded to P_G (in tunnel)")
                sc.tokset.add(obj[1])
                _, f = self._tun(("auth_update", sc.tokset.encode()))
                self._uplink(f, "AUTH_UPDATE: new delegation set to the current tunnel node")
            return
        if kind == RAW:
            obj = dec(body)
            if isinstance(obj, Retry):
                self.send(sc.radio_sat, "radio", raw(self.th.start_pdk(sc.G0.cert, obj.token)),
                          "Phase 1 PDK flight 1 again, with Retry token")
            elif isinstance(obj, PdkFlight2):
                fin = self.th.on_pdk2(obj)
                self.send(sc.radio_sat, "radio", raw(("fin_t", self.th.m1.n_t, fin)), "Phase 1 Finished (terminal)")
            elif isinstance(obj, Finished):
                res = self.th.on_fin_g(obj)
                self.k_tun = res.k_tun0
                sc.sid = res.sid
                self.add_key("tun", psid_of(res.k_tun0), *_tk_pairs(res.k_tun0), "tunnel key K_tun0")
                self.table = ProxyContextTable(sc.T.subject, sc.T.subject, sc.G0.subject, res.sid, sc.da.pk)
                self.net.note("info", f"P_T: Phase 1 complete; gateway {res.peer.hex()[:8]} authenticated; "
                                      f"K_tun0 and sid agreed")
                self.net.at(0.005, self.bootstrap_acc)          # v0.5: no client needed (binds SD_T)
                self.net.at(0.15, sc.client_actor.start_inner)
            elif isinstance(obj, ConfirmS):
                lam_t = self.acc
                if lam_t.on_confirm_s(obj):
                    self.awaiting_confirm = False
                    e = lam_t.epoch
                    self.add_key("acc", psid_of(lam_t.k), *_tk_pairs(lam_t.k), f"access key, epoch {e}")
                    self.net.note("handover", f"P_T: access-layer epoch {e} active with {self.sc.radio_sat}",
                                  epoch=e, sat=self.sc.radio_sat)
                    sc.sat_actors[self.sc.radio_sat].on_activate()
                    for f, label, ph in self.queue:
                        self._uplink(f, label + " (was queued during handover)", ph)
                    self.queue.clear()
                    self.net.at(0.05, lambda: self.end_grace())
                    sc.curious_check_pending = True
            return
        if kind == ACCF:
            k = next((k for k in [self.acc.k] + self.acc.old_keys if k and psid_of(k) == kid), None)
            _, (kd, idn) = _tk_pairs(k)
            obj = open_frame(frame, kd, idn)
            if obj[0] == "prepos_ack":
                self.acc.on_prepos_ack(obj[1])
                pend = self.acc.pending.get(obj[1].e1)
                what = "reactive HANDOFF" if pend and pend.reactive else "PREPOS"
                self.net.note("info", f"P_T: {what} for epoch {obj[1].e1} acknowledged by the next node (relayed by the current one)")
                return
            frame = obj[1]
        # tunnel frame from P_G
        _, (kd, idn) = _tk_pairs(self.k_tun)
        obj = open_frame(frame, kd, idn)
        if obj[0] == "tun_ack":
            self.unacked.pop(obj[1], None)
        elif obj[0] == "data":
            self.send("C", "lan", raw(("inner", obj[2])), "inner packet delivered to client", "data")

    def _check_retx(self, n):
        if n in self.unacked:
            ctx, inner, tries = self.unacked.pop(n)
            self.retx += 1
            m, f = self._tun(("data", ctx, inner))
            self.unacked[m] = (ctx, inner, tries + 1)
            self.net.note("info", f"P_T: no tunnel ACK for packet {n}; retransmitting locally (delegated cap 'rtx'). "
                                  f"The inner bytes are resent unchanged; P_T cannot read them")
            self._uplink(f, "local retransmission (cap rtx) in tunnel", "data")

    def end_grace(self):
        self.acc.end_grace()

    # -------------------------------------------------- access layer
    def bootstrap_acc(self):
        """v0.5: right after Phase 1, before any client. sigma*_T binds SD_T; P_G is the previous
        node; chain value HKDF(K_tun, "ot-acc-boot" || r) with r = 0."""
        sc = self.sc
        self.net.phase = "acc bootstrap"
        self.boot_r = 0
        self.acc = TerminalLayer(sc.T.subject, sc.T.sig, sc.sid, ACC, -1, None, sc.sd, sc.sched, sc.cp.pk)
        s0 = sc.sats["S0"]
        r = self.acc.reactive(s0.node_id, s0.current_ek, sc.G0.subject, boot=(self.k_tun, 0))
        self.awaiting_confirm = True
        self.net.note("handover", "P_T: bringing up the access layer with S0 right after Phase 1 (no client yet: "
                                  "it binds the operator's service descriptor; P_G is the previous node, r = 0)",
                      epoch=0, sat="S0")
        self.send("S0", "radio", raw(r), "REACTIVE to S0 (bootstrap, r = 0)", "acc bootstrap")
        self.net.at(0.06, lambda: self._confirm_loop(5))

    def _confirm_loop(self, tries):
        if not self.awaiting_confirm or tries == 0:
            return
        try:
            conf = self.acc.confirm()
        except Exception:                                   # pending key unusable: the ladder takes over
            return
        self.send(self.sc.radio_sat, "radio", raw(conf), "CONFIRM_T (psid + MAC)", "handover")
        self.net.at(0.05, lambda: self._confirm_loop(tries - 1))

    def _ladder(self, e1, step, old):
        """Fallback ladder (Alg. 5.5 step 7, v0.5): 2 = reactive via S_e, 3 = re-bootstrap via P_G."""
        sc = self.sc
        if not self.awaiting_confirm or self.acc.epoch >= e1:
            return
        s = sc.sats[sc.radio_sat]
        if step == 2:
            self.net.note("handover", f"Fallback step 2: reactive rekey with {sc.radio_sat} through the previous "
                                      f"satellite {old}", epoch=e1, sat=sc.radio_sat)
            r = self.acc.reactive(s.node_id, s.current_ek, sc.sats[old].node_id)
            self.send(sc.radio_sat, "radio", raw(r), f"REACTIVE to {sc.radio_sat} (via {old})", "handover")
            self.net.at(0.06, lambda: self._confirm_loop(3))
            self.net.at(0.35, lambda: self._ladder(e1, 3, old))
        elif step == 3:
            self.boot_r += 1
            self.net.note("handover", f"Fallback step 3: {old} cannot be reached; re-bootstrap the access layer "
                                      f"with {sc.radio_sat} through P_G (r = {self.boot_r})", epoch=e1, sat=sc.radio_sat)
            r = self.acc.reactive(s.node_id, s.current_ek, sc.G0.subject, boot=(self.k_tun, self.boot_r))
            self.send(sc.radio_sat, "radio", raw(r), f"REACTIVE to {sc.radio_sat} (re-bootstrap, r = {self.boot_r})",
                      "handover")
            self.net.at(0.06, lambda: self._confirm_loop(5))

    def prepos(self, e):
        self.net.phase = "handover"
        p = self.acc.prepos(auth_epoch=e)
        self.net.note("handover", f"P_T: pre-positioning key for epoch {e + 1} "
                                  f"(next satellite {self.sc.name_of[self.sc.sched.lookup(ACC, e + 1).node_id]} from the schedule)",
                      epoch=e + 1)
        self._acc_ctrl(("prepos", p), f"PREPOS for epoch {e + 1} (seq {p.seq})")
        self.net.at(0.15, lambda: self._prepos_rto(e + 1))

    def _prepos_rto(self, e1):
        p = self.acc.pending.get(e1)
        if p and not p.acked and self.acc.epoch == e1 - 1:
            if p.sends > 3:
                self.net.note("info", f"P_T: PREPOS for epoch {e1} still unacknowledged after 3 retransmissions; "
                                      f"the key will be unusable at the boundary")
                return
            q = self.acc.retransmit(e1)
            self.net.note("info", f"P_T: no PREPOS-ACK; retransmitting identical PREPOS (seq {q.seq})")
            self._acc_ctrl(("prepos", q), f"PREPOS for epoch {e1} (retransmission, seq {q.seq})")
            self.net.at(0.15, lambda: self._prepos_rto(e1))

    def switch(self, e1, sat_name, deviation=False):
        sc = self.sc
        old = sc.radio_sat
        sc.radio_sat = sat_name
        self.awaiting_confirm = True
        if deviation:
            s = sc.sats[sat_name]
            self.net.note("handover", f"Schedule deviation: {sat_name} is overhead instead of "
                                      f"{sc.name_of[sc.sched.lookup(ACC, e1).node_id]}; P_T falls back to the reactive path",
                          epoch=e1, sat=sat_name)
            r = self.acc.reactive(s.node_id, s.current_ek, sc.sats[old].node_id)
            self.send(sat_name, "radio", raw(r), f"REACTIVE to {sat_name}", "handover")
            self.net.at(0.06, lambda: self._confirm_loop(5))
            self.net.at(0.35, lambda: self._ladder(e1, 3, old))
        else:
            self.acc.late_deadline()
            p = self.acc.pending.get(e1)
            if p is not None and not p.unusable:
                self.net.note("handover", f"Handover {old} -> {sat_name} (epoch {e1})", epoch=e1, sat=sat_name)
                self._confirm_loop(5)
                self.net.at(0.3, lambda: self._ladder(e1, 2, old))
            else:
                self.net.note("handover", f"Handover {old} -> {sat_name}: the pre-positioned key was never "
                                          f"acknowledged, so it is unusable", epoch=e1, sat=sat_name)
                self._ladder(e1, 2, old)


# ============================================================================ scenario
class Scenario:
    def __init__(self, epoch_len: float = 2.0, n_epochs: int = 6, deviation_epoch: int | None = 3,
                 lose_prepos_for: int | None = 2, lose_data: int | None = 6, data_every: float = 0.4,
                 isl_outage: tuple | None = ("S4", 10.0)):
        net = self.net = Net()
        self.da, self.ca = Authority("DA"), Authority("space-CA")
        self.cp = ControlPlane(self.ca)
        self.T = PufDevice(new_id("T")); self.T.enroll(self.da, "terminal"); self.T.boot()
        self.G0 = PufDevice(new_id("G")); self.G0.enroll(self.da, "gateway"); self.G0.boot()
        self.client = Client(self.da, new_id("C"))
        self.directory = {self.T.subject: self.T.cert}
        self.tokset = TokSet([])
        self.isl_key, self.isl_iv, self.isl_id = c.random_bytes(32), c.random_bytes(12), b"ISL-SDLS"
        self.sid = None
        self.tok = None
        self.ctx_of_client = 0
        self.curious_check_pending = False
        self.epoch_len = epoch_len
        self.t_acc0 = 1.0                                    # access-layer epoch 0 starts here
        # nodes: P_G's node (previous node for the bootstrap) and the satellites
        self.g0_node = Node(self.G0.subject, self.da.pk, None, self.cp.pk, self.directory, CURRENT, NodeKeyStore.generate())
        names = [f"S{i}" for i in range(n_epochs)] + ["S*"]
        self.sats = {n: Node(new_id("S"), self.da.pk, None, self.cp.pk, self.directory, CURRENT, NodeKeyStore.generate())
                     for n in names}
        entries = [ScheduleEntry(TUN, 0, self.g0_node.node_id, self.g0_node.current_ek, 0, 10**6)]
        for e in range(n_epochs):
            t0 = int((self.t_acc0 + e * epoch_len) * 1000)
            entries.append(ScheduleEntry(ACC, e, self.sats[f"S{e}"].node_id, self.sats[f"S{e}"].current_ek,
                                         t0, t0 + int(epoch_len * 1000) - 1))
        self.sched = self.cp.sign_schedule(entries)
        self.sd = self.cp.issue_sd(self.T.subject)          # v0.5: operator's service descriptor
        for nd in list(self.sats.values()) + [self.g0_node]:
            nd.load_schedule(self.sched)
        self.name_of = {nd.node_id: n for n, nd in self.sats.items()}
        self.name_of[self.G0.subject] = "P_G"
        self.id_of = {v: k for k, v in self.name_of.items()}
        # actors
        self.server = ServerActor(net, "Server")
        self.client_actor = ClientActor(net, "C", self.client, self.server.kem.ek)
        self.pt = TerminalProxyActor(net, "P_T", self)
        self.pg = GatewayActor(net, "P_G", self)
        self.sat_actors = {n: SatActor(net, n, nd, self) for n, nd in self.sats.items()}
        self.radio_sat = "S0"
        net.markers.update({"id_T": self.T.subject, "id_C": self.client.subject})
        # fault plan
        if lose_prepos_for is not None:
            net.drop_plan.append(lambda f, s, d, l, e=lose_prepos_for: l.startswith(f"PREPOS for epoch {e} (seq 0)"))
        if lose_data is not None:
            net.drop_plan.append(lambda f, s, d, l, n=lose_data: s == "P_T" and l.startswith(f"app data #{n} "))
        self.isl_outage = isl_outage
        if isl_outage is not None:                          # a satellite loses its inter-satellite links
            sat, t_from = isl_outage
            net.outages.append(lambda n, s, d, link, sat=sat, t0=t_from:
                               link == "isl" and n.t >= t0 and sat in (s, d))
            net.at(t_from, lambda: net.note("check", f"{sat} loses its inter-satellite links (outage starts)",
                                            ok=True, actor=sat))
        # timeline
        net.at(0.0, self.pt.start_phase1)
        self.n_epochs, self.deviation_epoch = n_epochs, deviation_epoch
        for e in range(n_epochs - 1):
            boundary = self.t_acc0 + (e + 1) * epoch_len
            net.at(boundary - 0.8, lambda e=e: self.pt.prepos(e))
            if e + 1 == deviation_epoch:
                net.at(boundary, lambda e=e: self.pt.switch(e + 1, "S*", deviation=True))
            else:
                net.at(boundary, lambda e=e: self.pt.switch(e + 1, f"S{e + 1}"))
            net.at(boundary + 0.12, lambda e=e: self._curious(e + 1))
        t = 0.7
        while t < self.t_acc0 + n_epochs * epoch_len - 0.2:
            net.at(t, self._data)
            t += data_every

    def _data(self):
        if self.client_actor.b is not None and self.pt.acc is not None:
            self.net.phase = "data"
            self.client_actor.send_app()

    def _curious(self, e1):
        """The previous satellite kept its old key and overhears the next uplink packet."""
        sc = self
        prev = [r for r in self.net.trace if r["src"] == "P_T" and r["link"] == "radio" and r["t0"] >= self.net.t - 0.12]
        old_name = {v: k for k, v in self.name_of.items()}
        pt = self.pt
        if pt.acc.k is None:
            return
        if pt.acc.epoch < e1:                              # handover still in progress: probe later
            self.net.at(0.2, lambda: self._curious(e1))
            return
        self.pt.pn += 1
        (ku, iu), _ = _tk_pairs(pt.acc.k)
        probe = seal(ACCF, psid_of(pt.acc.k), UP, 10**6 + e1, ku, iu, ("tunframe", b"\x03" + b"\0" * 40))
        for name, actor in self.sat_actors.items():
            if name == sc.radio_sat:
                continue
            cands = [(k.up[0], k.up[1], k.label) for k in actor.ring.keys if k.layer == "acc"]
            for p in actor.node.pending.values():           # keys prepared for an epoch it never served
                (ku2, iu2), _ = _tk_pairs(p.k)
                cands.append((ku2, iu2, f"prepared key for epoch {p.e1}"))
            if not cands:
                continue
            opened = []
            for key, iv, label in cands:                   # ignore the key id: try every key it has
                try:
                    open_frame(probe, key, iv)
                    opened.append(label)
                except c.CryptoError:
                    pass
            self.net.note("check", f"{name} keeps {len(cands)} key(s) it once held ({', '.join(l for _, _, l in cands)}) "
                                   f"and tries all of them on an overheard epoch-{e1} uplink packet: "
                                   + (f"OPENED with {opened}" if opened else "all fail"),
                          actor=name, ok=not opened)

    def run(self) -> dict:
        end = self.t_acc0 + self.n_epochs * self.epoch_len + 0.3
        self.net.run(end)
        return self.report()

    def report(self) -> dict:
        net = self.net
        lost = [r for r in net.trace if r["status"] == "lost"]
        exposed_radio = [r for r in net.trace if r["link"] != "lan" and r["exposed"]]
        eve_read = [r for r in net.trace if r.get("eve", {}).get("read") and not r["eve"]["read"].startswith("clear")]
        ca = self.client_actor
        return {
            "entities": [{"name": n, "role": a.role} for n, a in net.actors.items()],
            "trace": net.trace, "events": net.events,
            "summary": {
                "packets": len(net.trace), "lost": len(lost),
                "app_sent": ca.sent, "app_delivered_to_server": len(self.server.got),
                "replies_delivered_to_client": len(ca.received),
                "local_retransmissions": self.pt.retx,
                "acc_epochs_activated": self.pt.acc.epoch + 1 if self.pt.acc else 0,
                "sensitive_values_in_clear_off_lan": sorted({x for r in exposed_radio for x in r["exposed"]}),
                "eavesdropper_opened_any_layer": bool(eve_read),
            },
            "schedule": [{"epoch": e, "sat": f"S{e}", "t0": self.t_acc0 + e * self.epoch_len,
                          "t1": self.t_acc0 + (e + 1) * self.epoch_len} for e in range(self.n_epochs)],
            "deviation_epoch": self.deviation_epoch,
            "isl_outage": list(self.isl_outage) if self.isl_outage else None,
            "boot_r": self.pt.boot_r,
        }


def narrate(rep: dict) -> str:
    lines = []
    evs = sorted([("E", e["t"], e) for e in rep["events"] if e["kind"] != "key"] +
                 [("P", r["t0"], r) for r in rep["trace"]], key=lambda x: (x[1], x[0]))
    for kind, t, x in evs:
        if kind == "E":
            lines.append(f"{t:7.3f}  ** {x['text']}")
        else:
            rv = x.get("receiver", {})
            who = f"{x['src']:>6} -> {x['dst']:<6}"
            st = " LOST" if x["status"] == "lost" else ""
            lines.append(f"{t:7.3f}  {who} [{x['link']:8}] {x['bytes']:5d} B  {x['label']}{st}")
            if rv:
                lines.append(f"{'':9}{'':16} receiver: {', '.join(rv['steps']) or '-'}; reads: {rv['read'] or 'nothing'}")
            if "eve" in x:
                lines.append(f"{'':9}{'':16} eavesdropper: {', '.join(x['eve']['steps']) or '-'}"
                             f"{'; sees ' + x['eve']['read'] if x['eve']['read'] else ''}"
                             f"{'; IN CLEAR: ' + ', '.join(x['exposed']) if x['exposed'] else ''}")
    s = rep["summary"]
    lines.append("\nSUMMARY " + json.dumps(s))
    return "\n".join(lines)


if __name__ == "__main__":
    rep = Scenario().run()
    out = sys.argv[1] if len(sys.argv) > 1 else "results/netsim_trace.json"
    with open(out, "w") as f:
        json.dump(rep, f, indent=1)
    txt = narrate(rep)
    with open(out.replace(".json", ".txt"), "w") as f:
        f.write(txt)
    print(txt[-6000:])

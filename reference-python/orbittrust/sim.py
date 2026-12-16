"""A small world for end-to-end runs and the adversary harness.

`World` sets up the DA, operator CA and control plane, a terminal T, a second enrolled terminal A
(only used when the adversary corrupts it), gateway G0, a chain of nodes with a signed schedule,
an honest client C, then runs Phase 0-3 and installs epoch 0. `handover()` and `reactive_handover()`
drive Phase 5 on a layer, with optional message loss.

`Adversary` holds what the attacker knows. `check_invariants()` evaluates, on the event logs of
every party, the runtime counterparts of the verified lemmas:

  INV-AUTH-T  terminal_auth_at_new_node   NodeAccepts(S,T,K) => TermKey(T,S,K)  unless S or T corrupt
  INV-AUTH-S  node_auth                   TermAccepts(T,S,K) => NodeAccepts(S,T,K) unless S corrupt
  INV-CAPS    capability_integrity        caps at an honest node come from a token an honest client
                                          signed for (T, sid), unless T is corrupt
  INV-MISB    no_identity_misbinding      a key T computed is never accepted by an honest node for A != T
  INV-SEC     epoch_key_secrecy           the attacker cannot derive any K that an honest T computed
                                          for an honest node
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field, replace

from . import crypto as c
from .identity import (Authority, ControlPlane, NodeKeyStore, PufDevice, ScheduleEntry, new_id)
from .phase1 import GatewayHandshakeServer, run_handshake
from .phase3 import Client, Delegate, ProxyContextTable, Server, Token, TokSet, make_gateway_mirror
from .phase5 import (ACC, TUN, Node, Prepos, PreposAck, TerminalLayer, acc_boot_chain, chain_value,
                     next_key, RekeyError)
from .profile import Profile, CURRENT as V043

DEFAULT_CAPS = {"cc", "rtx", "fec"}


@dataclass
class LayerCtx:
    lam: bytes
    nodes: list            # nodes[e] serves epoch e (index -1 handled by `boot_node`)
    term: TerminalLayer
    boot_node: Node | None = None


class World:
    def __init__(self, profile: Profile = V043, mode: str = "anchor", n_epochs: int = 4,
                 seed: int | None = None, caps: set | None = None, e_end: int | None = None,
                 tentative_epochs: tuple = ()):
        self.profile, self.mode, self.n = profile, mode, n_epochs
        self.rng = random.Random(seed)
        self.da = Authority("DA")
        self.ca = Authority("space-CA")
        self.cp = ControlPlane(self.ca)
        # ground devices (Phase 0)
        self.T = PufDevice(new_id("T")); self.T.enroll(self.da, "terminal"); self.T.boot()
        self.A = PufDevice(new_id("A")); self.A.enroll(self.da, "terminal"); self.A.boot()
        self.G0 = PufDevice(new_id("G")); self.G0.enroll(self.da, "gateway"); self.G0.boot()
        self.directory = {self.T.subject: self.T.cert, self.A.subject: self.A.cert}
        # Phase 1
        self.gw_server = GatewayHandshakeServer(self.G0, self.da, self.directory, profile)
        t_res, g_res = run_handshake(self.T, self.gw_server, self.da.pk, "pdk", profile=profile)
        assert t_res.k_tun0 == g_res.k_tun0
        self.p1 = t_res
        self.sid = t_res.sid
        # Phase 2 + 3
        self.b = c.random_bytes(32)
        self.server = Server(self.b)
        self.client = Client(self.da, new_id("C"))
        self.pt = ProxyContextTable(self.T.subject, self.T.subject, self.G0.subject, self.sid, self.da.pk)
        self.pg = make_gateway_mirror(self.pt)
        self.conn = self.client.connect(self.pt)
        self.issued_tokens: dict[bytes, Token] = {}
        ctx, d = self.client.delegate(self.conn, self.b, caps or DEFAULT_CAPS, 0,
                                      e_end if e_end is not None else n_epochs + 2, profile)
        self.tok = self.pt.accept(d, 0)
        self.pg.accept(d, 0)
        self.issued_tokens[d.tok_bytes] = self.tok
        assert self.server.on_ot_delegation(d.tok_bytes)
        self.ctx = ctx
        # v0.5 authorization blobs: SD_T for acc (operator-signed), TokSet for tun (client-signed)
        self.sd = self.cp.issue_sd(self.T.subject)
        self.sd_A = self.cp.issue_sd(self.A.subject)
        self.issued_sds = {self.sd.encode(): self.sd, self.sd_A.encode(): self.sd_A}
        self.tokset = TokSet([d])
        self.delegates = {d.tok_bytes: d}
        self.boot_r = -1
        # Phase 0S: nodes and schedule. P8: Phase 5 keys are separate from G0's Phase 1 key.
        self.layers: dict[bytes, LayerCtx] = {}
        entries: list[ScheduleEntry] = []
        self.all_nodes: dict[bytes, Node] = {}
        self.g0_node = self._make_node(self.G0.subject)
        if mode == "anchor":
            nodes = [self.g0_node] + [self._make_node(new_id("G")) for _ in range(n_epochs)]
            entries += [ScheduleEntry(TUN, e, nd.node_id, nd.current_ek, 100 * e, 100 * e + 99)
                        for e, nd in enumerate(nodes)]
            self.layer_plan = {TUN: nodes}
        else:
            sats = [self._make_node(new_id("S")) for _ in range(n_epochs + 1)]
            entries.append(ScheduleEntry(TUN, 0, self.g0_node.node_id, self.g0_node.current_ek, 0, 10**6))
            entries += [ScheduleEntry(ACC, e, nd.node_id, nd.current_ek, 15 * e, 15 * e + 14)
                        for e, nd in enumerate(sats)]
            self.layer_plan = {TUN: [self.g0_node], ACC: sats}
        # spare nodes for schedule deviation (reactive path)
        self.spares = [self._make_node(new_id("X")) for _ in range(2)]
        lam_main = TUN if mode == "anchor" else ACC
        for i, en in enumerate(entries):        # tentative entries name spares[0] as the alternate
            if en.layer == lam_main and en.epoch in tentative_epochs:
                entries[i] = replace(en, alt_node_id=self.spares[0].node_id, alt_ek=self.spares[0].current_ek)
        self.sched = self.cp.sign_schedule(entries)
        for nd in self.all_nodes.values():
            nd.load_schedule(self.sched)
        # epoch 0 of tun: P_G holds K_tun0
        g0 = self.g0_node
        g0.is_gateway = True
        g0.install_session(self.T.subject, self.sid, TUN, 0, t_res.k_tun0, self.auth_for(TUN).encode(),
                           self.caps_for(TUN))
        g0.acc_auth = {self.T.subject: self.auth_for(ACC).encode()}
        self.layers[TUN] = LayerCtx(TUN, self.layer_plan[TUN],
                                    TerminalLayer(self.T.subject, self.T.sig, self.sid, TUN, 0,
                                                  t_res.k_tun0, self.auth_for(TUN), self.sched, self.cp.pk, profile))
        if mode == "onboard":
            # no access session is pre-installed: the terminal bootstraps it through P_G (r = 0)
            self.layers[ACC] = LayerCtx(ACC, self.layer_plan[ACC],
                                        TerminalLayer(self.T.subject, self.T.sig, self.sid, ACC, -1, None,
                                                      self.auth_for(ACC), self.sched, self.cp.pk, profile),
                                        boot_node=g0)
        self.corrupt_nodes: set[bytes] = set()
        self.corrupt_terms: set[bytes] = set()
        self.log: list[str] = []
        self.isl_log: list = []          # every HANDOFF sent (read by the adversary under a leaky ISL)
        self.air_log: list = []          # every REACTIVE datagram (always visible over the air)
        self.tamper = None               # adversary hook: a corrupted S_e rewrites its outgoing HANDOFF

    def auth_for(self, lam: bytes):
        """A_lambda the terminal binds on layer lam (legacy profiles: the single client token)."""
        if not self.profile.layer_auth:
            return self.tok
        return self.sd if lam == ACC else self.tokset

    def caps_for(self, lam: bytes) -> frozenset:
        if not self.profile.layer_auth:
            return self.tok.caps
        if lam == ACC:
            return self.sd.link_caps
        return frozenset((Token.decode(d.tok_bytes).ctx, Token.decode(d.tok_bytes).caps)
                         for d in self.tokset.delegates())

    def escalated_auth(self, lam: bytes) -> bytes:
        """A_lambda with every capability switched on, without the issuer's signature: what a
        corrupted node or terminal would like a node to apply."""
        from .identity import LINK_CAPS
        allc = frozenset({"cc", "rtx", "fec", "ackpace", "reorder"})
        if not self.profile.layer_auth:
            return replace(self.tok, caps=allc, e_end=10**6).encode()
        if lam == ACC:
            return replace(self.sd, link_caps=frozenset(LINK_CAPS), rate_max_bps=2**31).encode()
        d = next(iter(self.tokset.delegates()))
        big = replace(Token.decode(d.tok_bytes), caps=allc, e_end=10**6)
        return TokSet([Delegate(big.encode(), d.sigma_c, d.cert_c)]).encode()

    def add_delegation(self, caps: set, e_end: int, client: Client | None = None) -> Delegate:
        """A client joins (or renews on its context): P_T accepts, the TokSet changes, the current
        tun node is told, and the next tun HANDOFF carries the new set."""
        client = client or Client(self.da, new_id("C"))
        conn = client.connect(self.pt)
        t = self.layers[TUN].term
        ctx, d = client.delegate(conn, self.b, caps, t.epoch, e_end, self.profile)
        tok = self.pt.accept(d, t.epoch)
        self.issued_tokens[d.tok_bytes] = tok
        self.delegates[d.tok_bytes] = d
        if self.profile.layer_auth:
            self.tokset.add(d)
            self.current_node(TUN).update_auth(self.T.subject, self.sid, TUN, self.tokset.encode())
        return d

    def _make_node(self, node_id: bytes) -> Node:
        nd = Node(node_id, self.da.pk, None, self.cp.pk, self.directory, self.profile, NodeKeyStore.generate())
        self.all_nodes[node_id] = nd
        return nd

    # ---------------------------------------------------------------- helpers
    def node_for(self, lam: bytes, e: int) -> Node:
        L = self.layers[lam]
        if e == -1:
            return L.boot_node
        return self.all_nodes[self.sched.lookup(lam, e).node_id]

    def current_node(self, lam: bytes) -> Node:
        t = self.layers[lam].term
        if t.serving is not None:
            return self.all_nodes[t.serving]
        return self.node_for(lam, t.epoch)

    # ---------------------------------------------------------------- Phase 5 drivers
    def handover(self, lam: bytes = TUN, loss: float = 0.0, ack_loss: float = 0.0,
                 actual: Node | None = None, now: float | None = None) -> str:
        """One proactive handover e -> e+1 with PREPOS / PREPOS-ACK loss. Returns
        "proactive", "reactive" (fell back after losses) or "failed". `actual` is the node really
        overhead at the boundary (default: the scheduled one)."""
        L = self.layers[lam]
        t = L.term
        e, e1 = t.epoch, t.epoch + 1
        s_e = self.current_node(lam)
        s_n = self.node_for(lam, e1)
        self._now = now
        for _attempt in range(4):
            p = t.prepos(e)
            if self.rng.random() < loss:
                continue
            h = s_e.on_prepos(self.T.subject, self.sid, p)
            self.isl_log.append(h)
            if s_e.corrupted and self.tamper is not None:
                h = self.tamper(h, s_n)
                if h is None:
                    continue
            ack = s_n.on_handoff(s_e.node_id, h, now)
            if ack is None:
                return "failed"
            pa = s_e.on_handoff_ack(ack)
            if self.rng.random() < ack_loss:
                continue
            t.on_prepos_ack(pa)
            break
        if t.alt_prepos is not None:                      # tentative entry: also pre-position at the alternate
            alt = self.all_nodes[t.alt_prepos.id_s]
            ha = s_e.on_prepos(self.T.subject, self.sid, t.alt_prepos)
            self.isl_log.append(ha)
            ack = alt.on_handoff(s_e.node_id, ha, now)
            if ack is not None:
                t.on_prepos_ack(s_e.on_handoff_ack(ack))
        if actual is not None and actual is not s_n:
            t.select(actual.node_id)
            if t.pending.get(e1) is not None and t.pending[e1].id_s == actual.node_id:
                s_n = actual
            else:                                         # not pre-positioned there: reactive path
                return "reactive" if self.reactive_handover(lam, actual, s_e) else "failed"
        t.late_deadline()
        if not t.pending[e1].unusable:
            cs = s_n.on_confirm(t.confirm())
            if cs is not None and t.on_confirm_s(cs):
                s_e.retire(self.T.subject, self.sid, lam)
                return "proactive"
        # PREPOS never acknowledged, or CONFIRM failed: the reactive path toward the scheduled node
        if self.reactive_handover(lam, s_n, s_e):
            return "reactive"
        return "failed"

    def reactive_handover(self, lam: bytes, s_star: Node, s_e: Node | None = None,
                          addr: str = "198.51.100.7", boot: tuple | None = None) -> bool:
        t = self.layers[lam].term
        s_e = s_e or self.current_node(lam)
        r = t.reactive(s_star.node_id, s_star.current_ek, s_e.node_id, boot=boot)
        self.air_log.append(r)
        out = s_star.on_reactive(addr, r)
        if out is None:
            return False
        se_id, rr = out
        h = self.all_nodes[se_id].handoff_for_reactive(rr, s_star.node_id)
        if h is None:
            return False
        self.isl_log.append(h)
        if self.all_nodes[se_id].corrupted and self.tamper is not None:
            h = self.tamper(h, s_star)
            if h is None:
                return False
        if s_star.on_handoff(se_id, h) is None:
            return False
        cs = s_star.on_confirm(t.confirm())
        if cs is None or not t.on_confirm_s(cs):
            return False
        self.all_nodes[se_id].retire(self.T.subject, self.sid, lam)
        return True

    def bootstrap_acc(self, s_star: Node | None = None) -> bool:
        """Onboard mode: P_G is the previous node; the terminal runs the reactive path with the
        chain value acc_boot_chain(K_tun, r). The first call is the initial bootstrap (r = 0); a
        later call is fallback step 3, a re-bootstrap when S_e cannot be reached (r + 1)."""
        self.boot_r += 1
        k_tun = self.layers[TUN].term.k
        return self.reactive_handover(ACC, s_star or self.node_for(ACC, self.layers[ACC].term.epoch + 1),
                                      self.g0_node, boot=(k_tun, self.boot_r))

    def real_keys(self) -> dict[bytes, tuple]:
        out = {}
        for e in self.term_events():
            out[e[6] if e[0] == "TermKey" else e[6]] = (e[3], e[4])
        for e in self.node_events():
            out[e[6]] = (e[4], e[5])
        for nd in self.all_nodes.values():
            for p in nd.pending.values():
                out[p.k] = (p.lam, p.e1)
            for ss in nd.sessions.values():
                if ss.k is not None:
                    out[ss.k] = (ss.lam, ss.epoch)
        for L in self.layers.values():
            if L.term.k is not None:
                out[L.term.k] = (L.lam, L.term.epoch)
        return out

    # ---------------------------------------------------------------- events
    def node_events(self):
        for nd in self.all_nodes.values():
            yield from nd.events

    def term_events(self):
        for L in self.layers.values():
            yield from L.term.events


class RawAuth:
    """An arbitrary A_lambda (e.g. forged by a corrupted terminal) with the encode/digest interface."""

    def __init__(self, lam: bytes, raw: bytes, profile: Profile):
        from .phase5 import auth_digest
        self.raw, self._d = raw, auth_digest(lam, raw, profile)

    def encode(self) -> bytes:
        return self.raw

    def digest(self) -> bytes:
        return self._d


def auth_of_A(w: "World", lam: bytes) -> bytes:
    """A legitimate A_lambda for the second terminal A (used when A is corrupted)."""
    if not w.profile.layer_auth:
        tok_a = Token(w.A.subject, w.G0.subject, c.random_bytes(16), 2, c.random_bytes(16), frozenset({"cc"}), 0,
                      10**6, c.random_bytes(c.HASH_LEN), c.random_bytes(16))
        w.issued_tokens[tok_a.encode()] = tok_a
        return tok_a.encode()
    return w.sd_A.encode() if lam == ACC else TokSet([]).encode()


# ============================================================================ adversary
class Adversary:
    """Knowledge: corrupted node key stores and session state, corrupted terminal keys, chain
    values, every shared secret it can obtain, and every message it has observed on links it can
    read. `derive_all` closes the knowledge under the key schedule, which is how INV-SEC is
    checked: it is a computational analogue of Tamarin's deduction."""

    def __init__(self, world: World):
        self.w = world
        self.keystores: list[NodeKeyStore] = []
        self.term_keys: dict[bytes, c.SigKeyPair] = {}
        self.chains: set[tuple] = set()          # (c_e, lam, e+1) the attacker knows
        self.keys: set[bytes] = set()            # epoch keys known outright
        self.ss: dict[bytes, bytes] = {}         # H(ct) -> ss for ciphertexts it can open
        self.cts: dict[bytes, bytes] = {}        # every ciphertext seen
        self.ids: set[bytes] = set(world.all_nodes) | {world.T.subject, world.A.subject}

    # ---------------------------------------------------------------- corruption
    def corrupt_node(self, nd: Node) -> None:
        nd.corrupted = True
        self.w.corrupt_nodes.add(nd.node_id)
        self.keystores += list(nd.keys.values())
        for s in nd.sessions.values():
            if s.k is not None:
                self.keys.add(s.k)
                self.chains.add((chain_value(s.k, s.lam), s.lam, s.epoch + 1))
            if s.c_keep is not None:
                self.chains.add((s.c_keep, s.lam, s.epoch + 1))
            if s.c_boot is not None:
                self.chains.add((s.c_boot, s.lam, s.epoch + 1))
        for p in nd.pending.values():
            self.keys.add(p.k)

    def corrupt_terminal(self, dev: PufDevice) -> None:
        self.w.corrupt_terms.add(dev.subject)
        self.term_keys[dev.subject] = dev.sig

    def observe_ct(self, ct: bytes) -> None:
        self.cts[c.H(ct)] = ct

    def own_encaps(self, ek: bytes) -> tuple[bytes, bytes]:
        ct, ss = c.kem_encaps(ek)
        self.ss[c.H(ct)] = ss
        self.cts[c.H(ct)] = ct
        return ct, ss

    def learn_chain(self, c_e: bytes, lam: bytes, e1: int) -> None:
        self.chains.add((c_e, lam, e1))

    # ---------------------------------------------------------------- closure
    def derive_all(self) -> set[bytes]:
        """Close knowledge under the key schedule until nothing new appears."""
        real = self.w.real_keys()                      # K -> (lam, epoch) for every key in existence
        while True:
            pairs = []                                  # (ct, ss) the attacker can compute
            for h, ct in self.cts.items():
                if h in self.ss:
                    pairs.append((ct, self.ss[h]))
                for ks in self.keystores:               # decaps under every stolen key; a wrong key
                    pairs.append((ct, c.kem_decaps(c.KemKeyPair(ks.ek, ks.seeds[0]), ct)))  # gives garbage
            new = set()
            for ct, ss in pairs:
                for (ce, lam, e1) in self.chains:
                    for id_s in self.ids:
                        for id_t in (self.w.T.subject, self.w.A.subject):
                            k = next_key(ss, ce, lam, e1, id_s, id_t, ct, self.w.profile)
                            if k not in self.keys:
                                new.add(k)
            new_real = {k for k in new if k in real}
            self.keys |= new
            grew = False
            for k in list(self.keys):
                if k in real:
                    lam, e = real[k]
                    ch = (chain_value(k, lam), lam, e + 1)
                    if ch not in self.chains:
                        self.chains.add(ch)
                        grew = True
            if not grew and not new_real:
                return self.keys


# ============================================================================ invariants
def _caps_ok_v05(w: World, lam: bytes, id_t: bytes, sid: bytes, caps, auth: bytes) -> bool:
    if lam == ACC:
        sd = w.issued_sds.get(auth)
        return sd is not None and sd.id_t == id_t and sd.link_caps == caps
    for item in caps:
        ctx, cp = item
        if not any(t.id_t == id_t and t.sid == sid and t.ctx == ctx and t.caps == cp
                   for t in w.issued_tokens.values()):
            return False
    return True



@dataclass
class Violation:
    name: str
    detail: str


def check_invariants(w: World, adv: Adversary | None = None, strict_caps: bool | None = None) -> list[Violation]:
    """strict_caps: do not excuse a corrupted terminal for INV-CAPS. Default: on for v0.5 (nodes
    check the issuers' signatures themselves), off for legacy profiles (nodes trusted sigma_T)."""
    if strict_caps is None:
        strict_caps = w.profile.layer_auth
    v: list[Violation] = []
    termkeys = [e for e in w.term_events() if e[0] == "TermKey"]
    taccepts = [e for e in w.term_events() if e[0] == "TermAccepts"]
    naccepts = [e for e in w.node_events() if e[0] == "NodeAccepts"]
    T = w.T.subject
    for (_, S, id_t, sid, lam, e1, K, caps, tok_bytes) in naccepts:
        if S in w.corrupt_nodes:
            continue
        # INV-AUTH-T
        if id_t not in w.corrupt_terms and not any(
                tk[1] == id_t and tk[2] == sid and tk[3] == lam and tk[4] == e1 and tk[5] == S and tk[6] == K
                for tk in termkeys):
            v.append(Violation("INV-AUTH-T", f"node {S.hex()[:8]} accepted a key for {id_t.hex()[:8]} "
                                             f"in epoch {e1} that the terminal never computed"))
        # INV-CAPS
        if w.profile.layer_auth:
            ok = _caps_ok_v05(w, lam, id_t, sid, caps, tok_bytes)
            if not ok and (strict_caps or id_t not in w.corrupt_terms):
                v.append(Violation("INV-CAPS", f"node applied {lam.decode()} caps {sorted(map(str, caps))} "
                                               f"not granted by the operator / a client"))
        elif strict_caps or id_t not in w.corrupt_terms:
            if tok_bytes:
                tok = w.issued_tokens.get(tok_bytes)
            else:                               # legacy profiles: caps travel outside the token
                tok = next((x for x in w.issued_tokens.values() if x.id_t == id_t and x.sid == sid), None)
            if tok is None or tok.caps != caps or tok.id_t != id_t or tok.sid != sid:
                good = next(iter(w.issued_tokens.values()))
                v.append(Violation("INV-CAPS", f"node applied caps {sorted(caps)} / token not issued "
                                               f"for this session (client signed {sorted(good.caps)})"))
        # INV-MISB
        for tk in termkeys:
            if tk[6] == K and tk[1] != id_t:
                v.append(Violation("INV-MISB", f"key computed by {tk[1].hex()[:8]} accepted for {id_t.hex()[:8]}"))
    # INV-AUTH-S
    for (_, id_t, sid, lam, e1, S, K) in taccepts:
        if S in w.corrupt_nodes:
            continue
        if not any(n[1] == S and n[2] == id_t and n[3] == sid and n[4] == lam and n[5] == e1 and n[6] == K
                   for n in naccepts):
            v.append(Violation("INV-AUTH-S", f"terminal activated epoch {e1} with no matching node accept"))
    # INV-SEC
    if adv is not None:
        known = adv.derive_all()
        for tk in termkeys:
            if tk[1] in w.corrupt_terms or tk[5] in w.corrupt_nodes:
                continue
            if tk[6] in known:
                v.append(Violation("INV-SEC", f"attacker derived the key of epoch {tk[4]} for honest "
                                              f"node {tk[5].hex()[:8]}"))
    return v

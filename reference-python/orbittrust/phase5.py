"""Phase 5: handover rekey on layer lambda in {tun, acc} (spec v0.4.3, Section 5, Algorithms
5.1-5.5, fixes I1, I2, I6, V1, V2, V6-V9, D2-D4, P1).

`TerminalLayer` is P_T's state for one layer of one outer session. `Node` is anything that serves
a terminal for an epoch: a gateway proxy in anchor mode, a satellite (or P_G for the access-layer
bootstrap) in onboard mode. Every node action that a Tamarin lemma talks about is logged in
`Node.events` / `TerminalLayer.events` so the adversary harness can check the same properties at
runtime.

v0.5: what sigma_T binds is the layer's authorization blob A_lambda (Section 5):
  acc  A = SD_T, the operator-signed service descriptor (link capabilities); exists from enrollment,
       so the access layer can come up right after Phase 1.
  tun  A = TokSet, the full DELEGATE capsules of all current client delegations (possibly none);
       the next gateway verifies every client signature itself.
Legacy profiles (layer_auth=False) bind one client token on both layers, as v0.4.4 did.
Also v0.5: access-layer re-bootstrap through P_G with a restart counter r (fallback ladder step 3),
tentative schedule entries with an alternate node (top-2 pre-positioning), terminal revocation
lists with a freshness bound, and the QUIC-style key update of Alg. 5.7.

Implementation findings (reported in the README and to be folded back into the spec):
  R1  sigma_T includes lambda (Alg. 5.1) although Section 5 and Alg. 5.3 step 2 omit it.
  R3  REACTIVE carries H(Tok) inside the AEAD: without it S* cannot verify sigma*_T (Alg. 5.5 step 3).
  R4  Alg. 5.3 step 1 would drop every reactive HANDOFF to an off-schedule S*; S* also accepts a
      HANDOFF whose H(ct) matches a REACT_REQ it forwarded itself.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field

from . import crypto as c
from .identity import (Certificate, NodeKeyStore, RevocationList, ServiceDescriptor, SignedSchedule,
                       check_cert)
from .phase3 import Delegate, DelegationError, Token, TokSet, tokset_digest
from .profile import Profile, CURRENT as V043

TUN, ACC = b"tun", b"acc"
R_MAX = 4            # HANDOFFs per (source, id_T, e+1): original + 3 retransmissions
F_MAX = 3            # reactive requests per source per window
MAX_RETX = 3


class RekeyError(Exception):
    pass


# ============================================================================ key schedule (Section 5)
def chain_value(k_e: bytes, lam: bytes) -> bytes:
    return c.hkdf(k_e, c.cat(b"ot-chain", lam))


def acc_boot_chain(k_tun: bytes, r: int = 0) -> bytes:
    """c^acc for an access-layer (re-)bootstrap through P_G: HKDF(K_tun, "ot-acc-boot" || r)."""
    return c.hkdf(k_tun, c.cat(b"ot-acc-boot", c.u32(r)))


def key_update(k: bytes) -> bytes:
    """Alg. 5.7 (v0.5): QUIC-style key update inside an epoch, K^(n+1) = HKDF(K^(n), "ot-ku").
    No PQ operation; traffic keys of generation n+1 are traffic_keys(K^(n+1))."""
    return c.hkdf(k, b"ot-ku")


def auth_digest(lam: bytes, auth: bytes, profile: Profile = V043) -> bytes:
    """H(A_lambda): what sigma_T binds."""
    if not profile.layer_auth:
        return Token.decode(auth).digest()
    if lam == ACC:
        return ServiceDescriptor.decode(auth).digest()
    return tokset_digest([d.tok_bytes for d in TokSet.decode(auth)])


def next_key(ss: bytes, c_e: bytes, lam: bytes, e1: int, id_s: bytes, id_t: bytes, ct: bytes,
             profile: Profile = V043) -> bytes:
    """K_{e+1} = HKDF(ss, c_e || lam || e+1 || id_S || id_T || H(ct)). Legacy profiles drop id_T
    (pre-V2) and H(ct) (pre-D3)."""
    parts = [c_e, lam, c.u32(e1), id_s]
    if profile.idT_in_kdf:
        parts.append(id_t)
    if profile.ct_in_kdf:
        parts.append(c.H(ct))
    return c.hkdf(ss, c.cat(*parts))


def psid_of(k: bytes) -> bytes:
    return c.hkdf(k, b"ot-psid", 8)


def confirm_keys(k: bytes, profile: Profile = V043) -> tuple[bytes, bytes]:
    if not profile.conf_key_sep:              # v0.4 and earlier: MAC keyed by K itself (P1)
        return k, k
    return c.hkdf(k, b"ot-conf-T"), c.hkdf(k, b"ot-conf-S")


def confirm_transcript(lam: bytes, sid: bytes, e1: int, id_s: bytes, id_t: bytes, ct: bytes,
                       profile: Profile = V043) -> bytes:
    if not profile.idT_in_kdf:                # pre-V2 designs: no identity in the transcript
        return c.cat(lam, c.u32(e1), id_s, c.H(ct))
    return c.cat(lam, sid, c.u32(e1), id_s, id_t, c.H(ct))


@dataclass(frozen=True)
class TrafficKeys:
    k_up: bytes
    iv_up: bytes
    k_down: bytes
    iv_down: bytes


def traffic_keys(k: bytes) -> TrafficKeys:
    b = c.hkdf(k, b"ot-traffic", 2 * (32 + 12))
    return TrafficKeys(b[0:32], b[32:44], b[44:76], b[76:88])


def prepos_signed_part(lam: bytes, sid: bytes, e1: int, id_s: bytes, ct: bytes, id_t: bytes,
                       h_auth: bytes, boot_r: int | None = None) -> bytes:
    """m = "prepos" || lam || sid || e+1 || id_S || ct || id_T || H(A_lambda) [|| "boot" || r]
    (R1: lam included; v0.5: A_lambda per layer; r only on a bootstrap through P_G)."""
    parts = [b"prepos", lam, sid, c.u32(e1), id_s, ct, id_t, h_auth]
    if boot_r is not None:
        parts += [b"boot", c.u32(boot_r)]
    return c.cat(*parts)


# ============================================================================ messages
@dataclass(frozen=True)
class Prepos:
    lam: bytes
    e1: int
    id_s: bytes
    seq: int
    ct: bytes
    sigma: bytes                       # b"" in v1

    def wire_len(self) -> int:         # Section 6.2 OT_PREPOS (+ 4 B capsule header)
        return 4 + 1 + 1 + 4 + 16 + 1 + len(self.ct) + len(self.sigma)


@dataclass(frozen=True)
class PreposAck:
    lam: bytes
    e1: int
    h_ct: bytes
    status: int = 0

    def wire_len(self) -> int:
        return 4 + 1 + 1 + 4 + c.HASH_LEN + 1


@dataclass(frozen=True)
class Handoff:
    id_t: bytes
    sid: bytes
    lam: bytes
    e1: int
    ct: bytes
    sigma: bytes
    c_e: bytes
    tok_bytes: bytes
    cc_state: dict
    # legacy (v1 / v0.2) fields: caps and token hash carried separately from the token
    legacy_caps: frozenset | None = None
    legacy_h_tok: bytes = b""
    boot_r: int | None = None          # v0.5: set when the previous node is P_G (bootstrap counter)

    def wire_len(self) -> int:
        cc = 3 * 9
        return 1 + 1 + 16 + 16 + 1 + 4 + len(self.ct) + len(self.sigma) + len(self.c_e) + 2 + len(self.tok_bytes) + cc


@dataclass(frozen=True)
class HandoffAck:
    id_t: bytes
    lam: bytes
    e1: int
    h_ct: bytes
    status: int = 0


@dataclass(frozen=True)
class ConfirmT:
    psid: bytes
    conf: bytes


@dataclass(frozen=True)
class ConfirmS:
    psid: bytes
    conf: bytes


@dataclass(frozen=True)
class Reactive:
    ct: bytes
    nonce: bytes
    body: bytes

    def wire_len(self) -> int:
        return 1 + 1 + len(self.ct) + len(self.nonce) + len(self.body)


@dataclass(frozen=True)
class ReactReq:
    id_t: bytes
    sid: bytes
    lam: bytes
    e1: int
    id_sstar: bytes
    ct: bytes
    sigma: bytes
    h_tok: bytes
    boot_r: int | None = None


# ============================================================================ congestion-state clamp (V8)
CC_DEFAULT = {"cwnd": 64_000.0, "pacing": 10e6, "rtt": 0.04}
CC_BOUNDS = {"cwnd": (1_200.0, 8e6), "pacing": (1e4, 1e9), "rtt": (0.004, 0.8)}


def clamp_cc(state) -> dict:
    out = dict(CC_DEFAULT)
    if not isinstance(state, dict):
        return out
    for k, (lo, hi) in CC_BOUNDS.items():
        v = state.get(k)
        if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v):
            out[k] = min(max(float(v), lo), hi)
    return out


# ============================================================================ terminal
@dataclass
class PendingKey:
    lam: bytes
    e1: int
    id_s: bytes
    ct: bytes
    sigma: bytes
    k: bytes
    acked: bool = False
    sends: int = 0
    unusable: bool = False
    reactive: bool = False
    reactive_msg: "Reactive | None" = None
    boot_r: int | None = None


class TerminalLayer:
    def __init__(self, id_t: bytes, sig_key: c.SigKeyPair | None, sid: bytes, lam: bytes,
                 epoch: int, k_e: bytes | None, auth, sched: SignedSchedule, cp_pk: bytes,
                 profile: Profile = V043, c_boot: bytes | None = None):
        """`auth` is A_lambda: a ServiceDescriptor (acc) or TokSet (tun) in v0.5, a Token in legacy
        profiles. It only needs encode() and digest(); a TokSet may change between handovers."""
        if not sched.valid(cp_pk):
            raise RekeyError("schedule signature invalid")
        self.id_t, self.sig_key, self.sid, self.lam = id_t, sig_key, sid, lam
        self.epoch, self.k, self.auth, self.sched, self.cp_pk = epoch, k_e, auth, sched, cp_pk
        self.alt_pending: dict[int, PendingKey] = {}
        self.alt_prepos: Prepos | None = None
        self.profile = profile
        self.c_boot = c_boot                   # access bootstrap: c_{-1} supplied by P_G (Section 6.0)
        self.pending: dict[int, PendingKey] = {}
        self.events: list[tuple] = []
        self.serving: bytes | None = None
        self.old_keys: list[bytes] = []

    def _chain(self) -> bytes:
        if self.k is None:
            if self.c_boot is None:
                raise RekeyError("no current key")
            return self.c_boot
        return chain_value(self.k, self.lam)

    @property
    def tok(self):                          # legacy name
        return self.auth

    def _sign(self, id_s: bytes, ct: bytes, boot_r: int | None = None) -> bytes:
        if not self.profile.sign_prepos:
            return b""
        return c.sign(self.sig_key, prepos_signed_part(self.lam, self.sid, self.epoch + 1, id_s, ct,
                                                       self.id_t, self.auth.digest(), boot_r))

    # ---------------------------------------------------------------- Algorithm 5.1
    def prepos(self, auth_epoch: int) -> Prepos:
        """`auth_epoch` is the current epoch from authenticated time (A-T7, V9)."""
        if auth_epoch != self.epoch:
            raise RekeyError("local epoch disagrees with authenticated time (V9)")
        e1 = self.epoch + 1
        if e1 in self.pending and not self.pending[e1].reactive:
            return self.retransmit(e1)
        entry = self.sched.lookup(self.lam, e1)
        if entry is None:
            raise RekeyError("no schedule entry for next epoch")
        self.alt_prepos = None
        out = []
        targets = [(entry.node_id, entry.node_ek)]
        if entry.alt_node_id:                       # tentative entry: pre-position to both (v0.5)
            targets.append((entry.alt_node_id, entry.alt_ek))
        for i, (nid, ek) in enumerate(targets):
            ct, ss = c.kem_encaps(ek)
            sigma = self._sign(nid, ct)
            k1 = next_key(ss, self._chain(), self.lam, e1, nid, self.id_t, ct, self.profile)
            pk = PendingKey(self.lam, e1, nid, ct, sigma, k1, sends=1)
            (self.pending if i == 0 else self.alt_pending)[e1] = pk
            self.events.append(("TermKey", self.id_t, self.sid, self.lam, e1, nid, k1))
            out.append(Prepos(self.lam, e1, nid, 0, ct, sigma))
        if len(out) > 1:
            self.alt_prepos = out[1]
        return out[0]

    def select(self, node_id: bytes) -> None:
        """At the boundary: use the pre-positioned key of the node actually overhead (top-2)."""
        e1 = self.epoch + 1
        alt = self.alt_pending.get(e1)
        if alt is not None and alt.id_s == node_id:
            self.pending[e1], self.alt_pending[e1] = alt, self.pending.get(e1)

    def retransmit(self, e1: int) -> Prepos:
        p = self.pending[e1]
        if p.sends > MAX_RETX:
            raise RekeyError("retransmissions exhausted")
        p.sends += 1
        return Prepos(p.lam, e1, p.id_s, p.sends - 1, p.ct, p.sigma)   # identical ct and sigma (D4)

    def on_prepos_ack(self, ack: PreposAck) -> None:
        for p in (self.pending.get(ack.e1), self.alt_pending.get(ack.e1)):
            if p and ack.lam == self.lam and c.ct_eq(ack.h_ct, c.H(p.ct)) and ack.status == 0:
                p.acked = True

    def late_deadline(self) -> None:
        """At t_end - delta_late: an unacknowledged pending key is unusable (D4)."""
        p = self.pending.get(self.epoch + 1)
        if p and not p.acked:
            p.unusable = True

    # ---------------------------------------------------------------- Algorithm 5.4
    def confirm(self, e1: int | None = None) -> ConfirmT:
        e1 = self.epoch + 1 if e1 is None else e1
        p = self.pending.get(e1)
        if p is None or p.unusable:
            raise RekeyError("no usable pending key")
        fk_t, _ = confirm_keys(p.k, self.profile)
        tr = confirm_transcript(self.lam, self.sid, e1, p.id_s, self.id_t, p.ct, self.profile)
        return ConfirmT(psid_of(p.k), c.mac(fk_t, c.H(tr)))

    def on_confirm_s(self, cs: ConfirmS) -> bool:
        e1 = self.epoch + 1
        p = self.pending.get(e1)
        if p is None or not c.ct_eq(cs.psid, psid_of(p.k)):
            return False
        _, fk_s = confirm_keys(p.k, self.profile)
        tr = confirm_transcript(self.lam, self.sid, e1, p.id_s, self.id_t, p.ct, self.profile)
        if not c.mac_verify(fk_s, c.H(tr), cs.conf):
            return False
        if self.k is not None:
            self.old_keys.append(self.k)       # zeroized after grace g (end_grace)
        self.k, self.epoch, self.serving = p.k, e1, p.id_s
        self.c_boot = None
        del self.pending[e1]
        self.alt_pending.pop(e1, None)
        self.events.append(("TermAccepts", self.id_t, self.sid, self.lam, e1, p.id_s, p.k))
        return True

    def end_grace(self) -> None:
        self.old_keys.clear()

    # ---------------------------------------------------------------- Algorithm 5.5
    def reactive(self, id_sstar: bytes, ek_sstar: bytes, id_se: bytes,
                 boot: tuple[bytes, int] | None = None) -> Reactive:
        """Alg. 5.5. With `boot` = (K_tun, r) the previous node is P_G and the chain value is
        acc_boot_chain(K_tun, r): the initial access-layer bootstrap (r = 0) or fallback step 3,
        a re-bootstrap when S_e cannot be reached (r = previous r + 1)."""
        e1 = self.epoch + 1
        old = self.pending.get(e1)
        r = boot[1] if boot else None
        if old is not None and old.reactive and old.id_s == id_sstar and old.boot_r == r:
            return old.reactive_msg                                       # identical retransmission
        ct, ss = c.kem_encaps(ek_sstar)
        sigma = self._sign(id_sstar, ct, r)
        chain = acc_boot_chain(boot[0], r) if boot else self._chain()
        k1 = next_key(ss, chain, self.lam, e1, id_sstar, self.id_t, ct, self.profile)
        kr = c.hkdf(ss, b"ot-react", 32)
        nonce = c.random_bytes(12)
        body = c.aead_seal(kr, nonce, c.cat(b"ot-reactive", ct),
                           c.cat(self.id_t, self.sid, self.lam, c.u32(e1), id_se, sigma, self.auth.digest(),
                                 c.u32(r) if boot else b""))
        msg = Reactive(ct, nonce, body)
        self.pending[e1] = PendingKey(self.lam, e1, id_sstar, ct, sigma, k1, reactive=True, reactive_msg=msg,
                                      boot_r=r)
        self.events.append(("TermKey", self.id_t, self.sid, self.lam, e1, id_sstar, k1))
        return msg

    def current_traffic_keys(self) -> TrafficKeys:
        if self.k is None:
            raise RekeyError("no current key")
        return traffic_keys(self.k)


# ============================================================================ node
@dataclass
class NodeSession:
    id_t: bytes
    sid: bytes
    lam: bytes
    epoch: int
    k: bytes | None
    tok_bytes: bytes
    caps: frozenset
    cc_state: dict
    c_keep: bytes | None = None          # c_e kept for T_keep to serve reactive requests (D2)
    c_boot: bytes | None = None
    h_tok: bytes = b""


@dataclass
class NodePending:
    id_t: bytes
    sid: bytes
    lam: bytes
    e1: int
    k: bytes
    psid: bytes
    tok_bytes: bytes
    caps: frozenset
    cc_state: dict
    h_ct: bytes
    h_tok: bytes = b""


class Node:
    def __init__(self, node_id: bytes, da_pk: bytes, sched: SignedSchedule | None, cp_pk: bytes,
                 directory: dict[bytes, Certificate], profile: Profile = V043,
                 keystore: NodeKeyStore | None = None):
        self.node_id, self.da_pk, self.cp_pk, self.profile = node_id, da_pk, cp_pk, profile
        self.directory = directory
        self.keys: dict[bytes, NodeKeyStore] = {}
        self.current_ek: bytes | None = None
        if keystore is not None:
            self.add_key(keystore)
        self.sched: SignedSchedule | None = None
        if sched is not None:
            self.load_schedule(sched)
        self.rl: RevocationList | None = None
        self.sessions: dict[tuple, NodeSession] = {}
        self.pending: dict[bytes, NodePending] = {}           # by H(ct) || H(c_e)[:8]
        self.verified: dict[bytes, tuple] = {}                # H(ct) -> (binding, ss) after sigma + Decaps
        self.by_psid: dict[bytes, bytes] = {}                 # psid -> H(ct)
        self.handoff_count: dict[tuple, int] = {}
        self.reactive_count: dict[bytes, int] = {}
        self.reactive_expected: dict[bytes, tuple] = {}       # H(ct*) -> (ek, ss*, binding) (R4, O1)
        self._cert_cache: dict[bytes, bytes] = {}             # id_T -> pk_T of a verified Cert_T
        self.events: list[tuple] = []
        self.stats = {"verify": 0, "decaps": 0, "dropped": 0, "rejected": 0, "stale_rl": 0}
        self.corrupted = False
        # v0.5
        self.client_rl: RevocationList | None = None          # gateways: client revocations (TokSet)
        self.rl_time: float | None = None
        self.max_rl_age: float | None = None                  # Delta_RL; None = not enforced
        self.is_gateway = False
        self.acc_auth: dict[bytes, bytes] = {}                # gateways: A_acc (SD_T) per terminal
        self.boot_r_last: dict[tuple, int] = {}               # gateways: last bootstrap counter r
        self._auth_cache: dict[bytes, tuple] = {}             # H(A) -> (caps) after full check

    # ---------------------------------------------------------------- setup
    def add_key(self, ks: NodeKeyStore) -> None:
        self.keys[ks.ek] = ks
        self.current_ek = ks.ek

    def load_schedule(self, sched: SignedSchedule) -> None:
        if not sched.valid(self.cp_pk):
            raise RekeyError("schedule signature invalid")
        self.sched = sched

    def install_session(self, id_t: bytes, sid: bytes, lam: bytes, epoch: int, k: bytes | None,
                        tok_bytes: bytes, caps: frozenset, c_boot: bytes | None = None) -> None:
        """Epoch-0 node: P_G after Phase 1 (tun). `tok_bytes` is A_lambda."""
        self.sessions[(id_t, sid, lam)] = NodeSession(id_t, sid, lam, epoch, k, tok_bytes, caps,
                                                      dict(CC_DEFAULT), c_boot=c_boot,
                                                      h_tok=auth_digest(lam, tok_bytes, self.profile))

    def update_auth(self, id_t: bytes, sid: bytes, lam: bytes, auth: bytes) -> None:
        """The current node learns a changed A_lambda (a client joined, renewed or left) from P_T
        over the current epoch's channel; it takes effect from the next HANDOFF."""
        s = self.sessions.get((id_t, sid, lam))
        if s is not None:
            s.tok_bytes, s.h_tok = auth, auth_digest(lam, auth, self.profile)

    def update_rl(self, rl: RevocationList, now: float | None = None, clients: bool = False) -> bool:
        """Signed, sequence-numbered revocation list from the DA (terminal or client list)."""
        cur = self.client_rl if clients else self.rl
        if not rl.valid(self.da_pk) or (cur is not None and rl.seq < cur.seq):
            return False
        if clients:
            self.client_rl = rl
        else:
            self.rl, self.rl_time = rl, now
        return True

    def _check_auth(self, lam: bytes, auth: bytes, id_t: bytes, sid: bytes, e1: int,
                    now: float | None) -> tuple[bytes, frozenset]:
        """Alg. 5.3 step 3 (v0.5). Returns (H(A), caps to apply). Raises on a bad A."""
        if not self.profile.layer_auth:
            tok = Token.decode(auth)
            if tok.id_t != id_t or tok.sid != sid or not tok.e_start <= e1 <= tok.e_end:
                raise RekeyError("token does not match HANDOFF")
            return tok.digest(), tok.caps
        if lam == ACC:
            sd = ServiceDescriptor.decode(auth)
            h = sd.digest()
            if h not in self._auth_cache:
                self.stats["verify"] += 1
                if not sd.valid(self.cp_pk):
                    raise RekeyError("service descriptor not signed by the control plane")
                self._auth_cache[h] = (sd.link_caps,)
            if sd.id_t != id_t or (now is not None and now > sd.not_after):
                raise RekeyError("service descriptor for another terminal or expired")
            return h, sd.link_caps
        # tun: every client delegation is checked here; invalid ones are dropped, not fatal
        dels = TokSet.decode(auth)
        caps = set()
        for d in dels:
            if self.client_rl is not None and d.cert_c.subject in self.client_rl.revoked:
                continue                                   # revocation checked every time
            hc = c.H(d.cert_c.tbs() + d.cert_c.signature)
            if hc not in self._auth_cache:                 # certificate signature only once
                if not check_cert(d.cert_c, self.da_pk, "client"):
                    continue
                self._auth_cache[hc] = (True,)
            ht = c.H(d.tok_bytes + d.sigma_c)
            if ht not in self._auth_cache:
                self.stats["verify"] += 1
                if not c.verify(65, d.cert_c.sig_pk, d.tok_bytes, d.sigma_c):
                    continue
                self._auth_cache[ht] = (True,)
            tok = Token.decode(d.tok_bytes)
            if tok.id_t != id_t or tok.sid != sid or not tok.e_start <= e1 <= tok.e_end:
                continue
            caps.add((tok.ctx, tok.caps))
        return tokset_digest([d.tok_bytes for d in dels]), frozenset(caps)

    def _chain(self, s: NodeSession) -> bytes:
        return s.c_boot if s.k is None else chain_value(s.k, s.lam)

    def _term_pk(self, id_t: bytes) -> bytes:
        """pk_T from the cached, verified Cert_T (Alg. 5.3 step 2); revocation is checked every time."""
        if self.rl is not None and id_t in self.rl.revoked:
            raise RekeyError("terminal revoked")
        pk = self._cert_cache.get(id_t)
        if pk is None:
            cert = self.directory.get(id_t)
            if cert is None or not check_cert(cert, self.da_pk, "terminal", rl=self.rl):
                raise RekeyError("terminal unknown, invalid or revoked")
            pk = self._cert_cache[id_t] = cert.sig_pk
        return pk

    # ---------------------------------------------------------------- Algorithm 5.2
    def on_prepos(self, id_t: bytes, sid: bytes, p: Prepos) -> Handoff:
        """PREPOS arrives under k_e, so (id_t, sid) come from the authenticated channel."""
        s = self.sessions.get((id_t, sid, p.lam))
        if s is None or p.e1 != s.epoch + 1:
            raise RekeyError("PREPOS for unknown session or wrong epoch")
        c_e = self._chain(s)
        s.c_keep = c_e
        if self.profile.carry_token:
            return Handoff(id_t, sid, p.lam, p.e1, p.ct, p.sigma, c_e, s.tok_bytes, dict(s.cc_state))
        return Handoff(id_t, sid, p.lam, p.e1, p.ct, p.sigma, c_e, b"", dict(s.cc_state),
                       legacy_caps=s.caps, legacy_h_tok=s.h_tok)

    def on_handoff_ack(self, ack: HandoffAck) -> PreposAck:
        return PreposAck(ack.lam, ack.e1, ack.h_ct, ack.status)

    def handoff_for_reactive(self, rr: ReactReq, src: bytes) -> Handoff | None:
        """Algorithm 5.5 step 4 at S_e, or at P_G for a (re-)bootstrap of the access layer."""
        if rr.boot_r is not None and not self._prepare_boot(rr):
            self.stats["rejected"] += 1
            return None
        s = self.sessions.get((rr.id_t, rr.sid, rr.lam))
        if s is None or (s.c_keep is None and s.k is None and s.c_boot is None):
            self.stats["rejected"] += 1           # step 4: S_e no longer holds c_e (beyond T_keep)
            return None
        n = self.reactive_count.get(src, 0) + 1
        self.reactive_count[src] = n
        if n > F_MAX:
            self.stats["dropped"] += 1
            return None
        if rr.id_sstar != src or rr.e1 != s.epoch + 1:
            self.stats["rejected"] += 1
            return None
        if self.profile.sign_prepos:
            self.stats["verify"] += 1
            m = prepos_signed_part(rr.lam, rr.sid, rr.e1, rr.id_sstar, rr.ct, rr.id_t, s.h_tok, rr.boot_r)
            try:
                ok = c.verify(44, self._term_pk(rr.id_t), m, rr.sigma)
            except RekeyError:
                ok = False
            if not ok:
                self.stats["rejected"] += 1
                return None
        c_e = s.c_keep if s.c_keep is not None else self._chain(s)
        s.c_keep = c_e
        if self.profile.carry_token:
            return Handoff(rr.id_t, rr.sid, rr.lam, rr.e1, rr.ct, rr.sigma, c_e, s.tok_bytes, dict(s.cc_state),
                           boot_r=rr.boot_r)
        return Handoff(rr.id_t, rr.sid, rr.lam, rr.e1, rr.ct, rr.sigma, c_e, b"", dict(s.cc_state),
                       legacy_caps=s.caps, legacy_h_tok=s.h_tok, boot_r=rr.boot_r)

    def _prepare_boot(self, rr: ReactReq) -> bool:
        """Fallback ladder step 3 / initial bootstrap: only a gateway with a live tun session for
        this terminal, only on the acc layer, and only with a fresh counter r (replay protection)."""
        if not self.is_gateway or rr.lam != ACC:
            return False
        tun = self.sessions.get((rr.id_t, rr.sid, TUN))
        auth = self.acc_auth.get(rr.id_t)
        if tun is None or tun.k is None or auth is None:
            return False
        if rr.boot_r <= self.boot_r_last.get((rr.id_t, rr.sid), -1):
            return False
        if not c.ct_eq(auth_digest(ACC, auth, self.profile), rr.h_tok):
            return False
        caps = (ServiceDescriptor.decode(auth).link_caps if self.profile.layer_auth
                else Token.decode(auth).caps)
        self.sessions[(rr.id_t, rr.sid, ACC)] = NodeSession(
            rr.id_t, rr.sid, ACC, rr.e1 - 1, None, auth, caps, dict(CC_DEFAULT),
            c_boot=acc_boot_chain(tun.k, rr.boot_r), h_tok=rr.h_tok)
        self.boot_r_last[(rr.id_t, rr.sid)] = rr.boot_r
        return True

    # ---------------------------------------------------------------- Algorithm 5.3
    def on_handoff(self, src: bytes, h: Handoff, now: float | None = None) -> HandoffAck | None:
        if (self.max_rl_age is not None and now is not None
                and (self.rl_time is None or now - self.rl_time > self.max_rl_age)):
            self.stats["stale_rl"] += 1                                    # v0.5: revocation freshness
            return None
        key = (src, h.id_t, h.lam, h.e1)
        n = self.handoff_count.get(key, 0) + 1
        self.handoff_count[key] = n
        if n > R_MAX:                                                       # I6
            self.stats["dropped"] += 1
            return None
        h_ct = c.H(h.ct)
        slot = h_ct + c.H(h.c_e)[:8]
        if not self.profile.sibling_pending:
            if any(k.startswith(h_ct) for k in self.pending):               # D4 as in v0.4.3 (R5)
                return HandoffAck(h.id_t, h.lam, h.e1, h_ct)
        else:
            if slot in self.pending:                                        # exact retransmission
                return HandoffAck(h.id_t, h.lam, h.e1, h_ct)
            if h_ct in self.verified:                                       # same ct, other c_e (R5 fix)
                binding, ss = self.verified[h_ct]
                try:
                    h_tok = auth_digest(h.lam, h.tok_bytes, self.profile) if h.tok_bytes else b""
                except (ValueError, DelegationError, IndexError):
                    self.stats["rejected"] += 1
                    return None
                if binding != (h.id_t, h.sid, h.lam, h.e1, h_tok, h.sigma):
                    self.stats["rejected"] += 1
                    return None
                first = next(p for k, p in self.pending.items() if k.startswith(h_ct))
                self._store(slot, h, ss, first.caps, first.tok_bytes, h_ct, first.h_tok)
                return HandoffAck(h.id_t, h.lam, h.e1, h_ct)
        # step 1: schedule check, or a reactive HANDOFF this node asked for (R4)
        entry = self.sched.lookup(h.lam, h.e1) if self.sched else None
        cached = None
        my_ek = entry.serves(self.node_id) if entry is not None else None
        if h_ct in self.reactive_expected:
            ek, ss_cached, binding = self.reactive_expected[h_ct]
            ks = self.keys[ek]
            cached = (ss_cached, binding)
        elif my_ek is not None and my_ek in self.keys:
            ks = self.keys[my_ek]
        else:
            self.stats["dropped"] += 1
            return None
        try:
            # step 2: verify sigma_T before decapsulating
            if self.profile.carry_token:
                h_tok = auth_digest(h.lam, h.tok_bytes, self.profile)
            else:
                h_tok = h.legacy_h_tok
            reuse = cached is not None and cached[1] == (h.id_t, h.sid, h.lam, h.e1, h_tok, h.sigma)
            if self.profile.sign_prepos and not reuse:       # O1: identical to what REACTIVE carried
                self.stats["verify"] += 1
                m = prepos_signed_part(h.lam, h.sid, h.e1, self.node_id, h.ct, h.id_t, h_tok, h.boot_r)
                if not c.verify(44, self._term_pk(h.id_t), m, h.sigma):
                    raise RekeyError("sigma_T invalid")
            # step 3: authorization checks; caps only from A_lambda (V1; v0.5 per layer)
            if self.profile.carry_token:
                _, caps = self._check_auth(h.lam, h.tok_bytes, h.id_t, h.sid, h.e1, now)
            else:
                caps = h.legacy_caps or frozenset()
        except (RekeyError, DelegationError, ValueError, IndexError):
            self.stats["rejected"] += 1
            return None
        # step 4: decapsulate (implicit rejection), after the 0S.3 integrity check
        if reuse:
            ss = cached[0]
        else:
            self.stats["decaps"] += 1
            try:
                ss = ks.decaps(h.ct)
            except c.CryptoError:
                self.stats["rejected"] += 1
                return None
        # step 5-7
        self.verified[h_ct] = ((h.id_t, h.sid, h.lam, h.e1, h_tok, h.sigma), ss)
        self._store(slot, h, ss, caps, h.tok_bytes, h_ct, h_tok)
        return HandoffAck(h.id_t, h.lam, h.e1, h_ct)

    def _store(self, slot: bytes, h: Handoff, ss: bytes, caps: frozenset, tok_bytes: bytes, h_ct: bytes,
               h_tok: bytes) -> None:
        k1 = next_key(ss, h.c_e, h.lam, h.e1, self.node_id, h.id_t, h.ct, self.profile)
        ps = psid_of(k1)
        self.pending[slot] = NodePending(h.id_t, h.sid, h.lam, h.e1, k1, ps, tok_bytes, caps,
                                         clamp_cc(h.cc_state), h_ct, h_tok)
        self.by_psid[ps] = slot

    # ---------------------------------------------------------------- Algorithm 5.4
    def on_confirm(self, ct_msg: ConfirmT) -> ConfirmS | None:
        slot = self.by_psid.get(ct_msg.psid)
        if slot is None:
            return None
        p = self.pending[slot]
        fk_t, fk_s = confirm_keys(p.k, self.profile)
        # transcript needs ct only through H(ct), which the pending entry kept
        tr = self._transcript(p)
        if not c.mac_verify(fk_t, c.H(tr), ct_msg.conf):
            return None
        self.sessions[(p.id_t, p.sid, p.lam)] = NodeSession(p.id_t, p.sid, p.lam, p.e1, p.k,
                                                            p.tok_bytes, p.caps, p.cc_state, h_tok=p.h_tok)
        for k in [k for k in self.pending if k.startswith(p.h_ct)]:      # drop siblings too
            self.by_psid.pop(self.pending.pop(k).psid, None)
        self.verified.pop(p.h_ct, None)
        self.events.append(("NodeAccepts", self.node_id, p.id_t, p.sid, p.lam, p.e1, p.k, p.caps,
                            p.tok_bytes))
        return ConfirmS(p.psid, c.mac(fk_s, c.H(tr)))

    def _transcript(self, p: NodePending) -> bytes:
        if not self.profile.idT_in_kdf:
            return c.cat(p.lam, c.u32(p.e1), self.node_id, p.h_ct)
        return c.cat(p.lam, p.sid, c.u32(p.e1), self.node_id, p.id_t, p.h_ct)

    # ---------------------------------------------------------------- Algorithm 5.5 at S*
    def on_reactive(self, src_addr: str, r: Reactive) -> tuple[bytes, ReactReq] | None:
        """Returns (id of S_e to forward to, REACT_REQ) or None."""
        n = self.reactive_count.get(src_addr.encode(), 0) + 1
        self.reactive_count[src_addr.encode()] = n
        if n > F_MAX:
            self.stats["dropped"] += 1
            return None
        ks = self.keys[self.current_ek]
        self.stats["decaps"] += 1
        try:
            ss = ks.decaps(r.ct)
        except c.CryptoError:
            self.stats["rejected"] += 1
            return None
        try:
            body = c.aead_open(c.hkdf(ss, b"ot-react", 32), r.nonce, c.cat(b"ot-reactive", r.ct), r.body)
        except c.CryptoError:
            self.stats["rejected"] += 1
            return None
        id_t, sid, lam, e1b, id_se, sigma, h_tok, rb = _split(body, 8)
        e1 = int.from_bytes(e1b, "big")
        boot_r = int.from_bytes(rb, "big") if rb else None
        if self.profile.sign_prepos:
            self.stats["verify"] += 1
            try:
                ok = c.verify(44, self._term_pk(id_t),
                              prepos_signed_part(lam, sid, e1, self.node_id, r.ct, id_t, h_tok, boot_r), sigma)
            except RekeyError:
                ok = False
            if not ok:
                self.stats["rejected"] += 1
                return None
        self.reactive_expected[c.H(r.ct)] = (ks.ek, ss, (id_t, sid, lam, e1, h_tok, sigma))
        return id_se, ReactReq(id_t, sid, lam, e1, self.node_id, r.ct, sigma, h_tok, boot_r)

    # ---------------------------------------------------------------- housekeeping
    def retire(self, id_t: bytes, sid: bytes, lam: bytes) -> None:
        """After grace g: the epoch is over for this node. Zeroize K_e; keep only c_e until T_keep."""
        s = self.sessions.get((id_t, sid, lam))
        if s is not None:
            if s.c_keep is None:
                s.c_keep = self._chain(s)
            s.k, s.c_boot = None, None

    def end_keep(self) -> None:
        """T_keep elapsed: drop retired sessions entirely."""
        for key in [k for k, s in self.sessions.items() if s.k is None and s.c_boot is None]:
            del self.sessions[key]

    def caps_for(self, id_t: bytes, sid: bytes, lam: bytes) -> frozenset:
        s = self.sessions.get((id_t, sid, lam))
        return s.caps if s else frozenset()


def _split(b: bytes, n: int) -> list[bytes]:
    out, i = [], 0
    for _ in range(n):
        ln = int.from_bytes(b[i:i + 4], "big")
        out.append(b[i + 4:i + 4 + ln])
        i += 4 + ln
    return out

"""Phase 1: KEM-authenticated outer handshake between terminal proxy P_T and gateway proxy P_G
(spec v0.4.3, Algorithms 1.1 PDK mode and 1.2 full mode, Section 5, fixes V3, P5, P8, P9).

Messages are plain dataclasses; `encode()` gives their canonical byte string, which is what goes
into transcripts (H(tr)) and what the size report measures.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from . import crypto as c
from .identity import Authority, Certificate, PufDevice, RevocationList, check_cert
from .profile import Profile, CURRENT as V043

NONCE = 12


class HandshakeError(Exception):
    pass


# ============================================================================ messages
@dataclass
class Retry:
    token: bytes

    def encode(self) -> bytes:
        return c.cat(b"retry", self.token)


@dataclass
class PdkFlight1:
    ek_eph: bytes
    x_pub: bytes
    ct_g: bytes
    id_nonce: bytes
    enc_id: bytes
    n_t: bytes
    retry_token: bytes = b""

    def core(self) -> bytes:              # what the identity AEAD authenticates
        return c.cat(b"pdk1", self.ek_eph, self.x_pub, self.ct_g, self.n_t)

    def encode(self) -> bytes:
        return c.cat(self.core(), self.id_nonce, self.enc_id)


@dataclass
class PdkFlight2:
    ct_eph: bytes           # in the clear (fix P5)
    x_pub: bytes            # in the clear
    nonce: bytes
    enc_body: bytes         # AEAD_hk(ct_T || n_G)

    def encode(self) -> bytes:
        return c.cat(b"pdk2", self.ct_eph, self.x_pub, self.nonce, self.enc_body)


@dataclass
class FullFlight1:
    ek_eph: bytes
    x_pub: bytes
    n_t: bytes
    retry_token: bytes = b""

    def encode(self) -> bytes:
        return c.cat(b"full1", self.ek_eph, self.x_pub, self.n_t)


@dataclass
class FullFlight2:
    ct_eph: bytes
    x_pub: bytes
    n_g: bytes
    nonce: bytes
    enc_cert: bytes          # AEAD_hs1(Cert_G)

    def encode(self) -> bytes:
        return c.cat(b"full2", self.ct_eph, self.x_pub, self.n_g, self.nonce, self.enc_cert)


@dataclass
class FullFlight3:
    ct_g: bytes
    nonce: bytes
    enc_id: bytes            # AEAD_hs2(id_T)

    def encode(self) -> bytes:
        return c.cat(b"full3", self.ct_g, self.nonce, self.enc_id)


@dataclass
class FullFlight4:
    nonce: bytes
    enc_ct_t: bytes          # AEAD_hs2(ct_T)

    def encode(self) -> bytes:
        return c.cat(b"full4", self.nonce, self.enc_ct_t)


@dataclass
class Finished:
    tag: bytes

    def encode(self) -> bytes:
        return c.cat(b"fin", self.tag)


# ============================================================================ key schedule helpers
def _k0(ss_e: bytes, dh: bytes, ss_t: bytes, ss_g: bytes, tr1: bytes) -> bytes:
    """K0 = HKDF(ss_eph || g^ab || ss_T || ss_G, "ot-k0" || H(tr1))."""
    return c.hkdf(c.cat(ss_e, dh, ss_t, ss_g), c.cat(b"ot-k0", c.H(tr1)))


def _finish_keys(k0: bytes) -> tuple[bytes, bytes]:
    return c.hkdf(k0, b"ot-fin-T"), c.hkdf(k0, b"ot-fin-G")


def export_key(k0: bytes, tr1: bytes, fin_t: bytes, fin_g: bytes, profile: Profile) -> bytes:
    """P9: K_tun0 = HKDF(K0, "ot-export" || H(tr1 || Fin_T || Fin_G)). Legacy profiles export K0."""
    if not profile.export_sep:
        return k0
    return c.hkdf(k0, c.cat(b"ot-export", c.H(c.cat(tr1, fin_t, fin_g))))


def session_id(tr1: bytes, fin_t: bytes, fin_g: bytes) -> bytes:
    return c.H(c.cat(b"ot-sid", tr1, fin_t, fin_g))[:16]


@dataclass
class HandshakeResult:
    peer: bytes              # gateway id (at terminal) or terminal id (at gateway)
    sid: bytes
    k_tun0: bytes
    k0: bytes                # kept only so tests can demonstrate P9; erased in real code
    fin_t: bytes
    fin_g: bytes
    tr1: bytes
    mode: str


# ============================================================================ terminal side
class TerminalHandshake:
    """One Phase 1 handshake at P_T. Usage (PDK): flight1 = start_pdk(...); fin_t = on_pdk2(m2);
    result = on_fin_g(fin). Full mode: start_full, on_full2, on_full4, on_fin_g."""

    def __init__(self, device: PufDevice, da_pk: bytes, profile: Profile = V043):
        if device.sig is None or device.kem is None:
            raise HandshakeError("device not booted")
        self.dev, self.da_pk, self.profile = device, da_pk, profile
        self._result: HandshakeResult | None = None

    # ---------------------------------------------------------------- PDK (Algorithm 1.1)
    def start_pdk(self, gw_cert: Certificate, retry_token: bytes = b"") -> PdkFlight1:
        if not check_cert(gw_cert, self.da_pk, "gateway"):
            raise HandshakeError("cached gateway certificate invalid")
        self.mode, self.gw = "pdk", gw_cert
        self.eph = c.kem_keygen()
        self.x_sk, x_pub = c.x25519_keygen()
        ct_g, self.ss_g = c.kem_encaps(gw_cert.kem_ek)
        n_t = c.random_bytes(16)
        k_id = c.hkdf(self.ss_g, b"ot-id", 32)
        nonce = c.random_bytes(NONCE)
        m1 = PdkFlight1(self.eph.ek, x_pub, ct_g, nonce, b"", n_t, retry_token)
        m1.enc_id = c.aead_seal(k_id, nonce, m1.core(), c.cat(self.dev.subject))
        self.m1 = m1
        return m1

    def on_pdk2(self, m2: PdkFlight2) -> Finished:
        ss_e = c.kem_decaps(self.eph, m2.ct_eph)
        dh = c.x25519_shared(self.x_sk, m2.x_pub)
        hk = c.hkdf(c.cat(ss_e, dh, self.ss_g), b"ot-hs", 32)
        body = c.aead_open(hk, m2.nonce, c.cat(b"pdk2-ad", m2.ct_eph, m2.x_pub), m2.enc_body)
        ct_t, _n_g = _split2(body)
        ss_t = c.kem_decaps(self.dev.kem, ct_t)
        self.tr1 = c.cat(self.m1.encode(), m2.encode())
        self.k0 = _k0(ss_e, dh, ss_t, self.ss_g, self.tr1)
        fk_t, self.fk_g = _finish_keys(self.k0)
        self.fin_t = c.mac(fk_t, c.H(self.tr1))
        return Finished(self.fin_t)

    # ---------------------------------------------------------------- full (Algorithm 1.2, V3)
    def start_full(self, retry_token: bytes = b"") -> FullFlight1:
        self.mode = "full"
        self.eph = c.kem_keygen()
        self.x_sk, x_pub = c.x25519_keygen()
        self.m1 = FullFlight1(self.eph.ek, x_pub, c.random_bytes(16), retry_token)
        return self.m1

    def on_full2(self, m2: FullFlight2) -> FullFlight3:
        self.ss_e = c.kem_decaps(self.eph, m2.ct_eph)
        self.dh = c.x25519_shared(self.x_sk, m2.x_pub)
        hs1 = c.hkdf(c.cat(self.ss_e, self.dh), c.cat(b"ot-hs1", c.H(c.cat(self.m1.encode(), m2.ct_eph, m2.x_pub, m2.n_g))), 32)
        cert_bytes = c.aead_open(hs1, m2.nonce, b"full2-ad", m2.enc_cert)
        gw = decode_cert(cert_bytes)
        if not check_cert(gw, self.da_pk, "gateway"):          # identity only after this check
            raise HandshakeError("gateway certificate invalid")
        self.gw, self.m2 = gw, m2
        ct_g, self.ss_g = c.kem_encaps(gw.kem_ek)
        self.hs2 = c.hkdf(c.cat(self.ss_e, self.dh, self.ss_g),
                          c.cat(b"ot-hs2", c.H(c.cat(self.m1.encode(), m2.encode(), ct_g))), 32)
        nonce = c.random_bytes(NONCE)
        self.m3 = FullFlight3(ct_g, nonce, c.aead_seal(self.hs2, nonce, b"full3-ad", c.cat(self.dev.subject)))
        return self.m3

    def on_full4(self, m4: FullFlight4) -> Finished:
        ct_t = c.aead_open(self.hs2, m4.nonce, b"full4-ad", m4.enc_ct_t)
        ss_t = c.kem_decaps(self.dev.kem, ct_t)
        self.tr1 = c.cat(self.m1.encode(), self.m2.encode(), self.m3.encode(), m4.encode())
        self.k0 = _k0(self.ss_e, self.dh, ss_t, self.ss_g, self.tr1)
        fk_t, self.fk_g = _finish_keys(self.k0)
        self.fin_t = c.mac(fk_t, c.H(self.tr1))
        return Finished(self.fin_t)

    # ---------------------------------------------------------------- both modes
    def on_fin_g(self, fin: Finished) -> HandshakeResult:
        if not c.mac_verify(self.fk_g, c.H(self.tr1), fin.tag):
            raise HandshakeError("gateway Finished invalid")
        self._result = HandshakeResult(self.gw.subject, session_id(self.tr1, self.fin_t, fin.tag),
                                       export_key(self.k0, self.tr1, self.fin_t, fin.tag, self.profile),
                                       self.k0, self.fin_t, fin.tag, self.tr1, self.mode)
        return self._result


# ============================================================================ gateway side
class GatewayHandshakeServer:
    """P_G's Phase 1 endpoint. Stateless Retry before any KEM work (fix I8); per-handshake state
    kept in `self.pending` keyed by the client nonce."""

    def __init__(self, device: PufDevice, da: Authority, directory: dict[bytes, Certificate],
                 profile: Profile = V043):
        self.dev, self.da_pk, self.directory, self.profile = device, da.pk, directory, profile
        self.retry_key = c.random_bytes(32)
        self.rl: RevocationList | None = None
        self.pending: dict[bytes, dict] = {}
        self.bytes_sent_unvalidated = 0
        self.bytes_received_unvalidated = 0

    def _token_ok(self, addr: str, token: bytes) -> bool:
        return bool(token) and c.mac_verify(self.retry_key, addr.encode(), token)

    def _retry(self, addr: str, received: int) -> Retry:
        r = Retry(c.mac(self.retry_key, addr.encode()))
        self.bytes_received_unvalidated += received
        self.bytes_sent_unvalidated += len(r.encode())
        return r

    def _terminal_cert(self, tid: bytes) -> Certificate:
        cert = self.directory.get(tid)
        if cert is None or not check_cert(cert, self.da_pk, "terminal", rl=self.rl):
            raise HandshakeError("unknown, invalid or revoked terminal")
        return cert

    # ---------------------------------------------------------------- PDK
    def on_pdk1(self, addr: str, m1: PdkFlight1):
        if not self._token_ok(addr, m1.retry_token):
            return self._retry(addr, len(m1.encode()))
        ss_g = c.kem_decaps(self.dev.kem, m1.ct_g)
        k_id = c.hkdf(ss_g, b"ot-id", 32)
        tid = _split1(c.aead_open(k_id, m1.id_nonce, m1.core(), m1.enc_id))
        t_cert = self._terminal_cert(tid)
        ct_e, ss_e = c.kem_encaps(m1.ek_eph)
        ct_t, ss_t = c.kem_encaps(t_cert.kem_ek)
        x_sk, x_pub = c.x25519_keygen()
        dh = c.x25519_shared(x_sk, m1.x_pub)
        hk = c.hkdf(c.cat(ss_e, dh, ss_g), b"ot-hs", 32)
        nonce = c.random_bytes(NONCE)
        m2 = PdkFlight2(ct_e, x_pub, nonce, c.aead_seal(hk, nonce, c.cat(b"pdk2-ad", ct_e, x_pub),
                                                        c.cat(ct_t, c.random_bytes(16))))
        tr1 = c.cat(m1.encode(), m2.encode())
        self.pending[m1.n_t] = dict(tid=tid, k0=_k0(ss_e, dh, ss_t, ss_g, tr1), tr1=tr1, mode="pdk")
        return m2

    # ---------------------------------------------------------------- full
    def on_full1(self, addr: str, m1: FullFlight1):
        if not self._token_ok(addr, m1.retry_token):
            return self._retry(addr, len(m1.encode()))
        ct_e, ss_e = c.kem_encaps(m1.ek_eph)
        x_sk, x_pub = c.x25519_keygen()
        dh = c.x25519_shared(x_sk, m1.x_pub)
        n_g = c.random_bytes(16)
        hs1 = c.hkdf(c.cat(ss_e, dh), c.cat(b"ot-hs1", c.H(c.cat(m1.encode(), ct_e, x_pub, n_g))), 32)
        nonce = c.random_bytes(NONCE)
        m2 = FullFlight2(ct_e, x_pub, n_g, nonce, c.aead_seal(hs1, nonce, b"full2-ad", encode_cert(self.dev.cert)))
        self.pending[m1.n_t] = dict(m1=m1, m2=m2, ss_e=ss_e, dh=dh, mode="full")
        return m2

    def on_full3(self, n_t: bytes, m3: FullFlight3) -> FullFlight4:
        st = self.pending[n_t]
        ss_g = c.kem_decaps(self.dev.kem, m3.ct_g)
        hs2 = c.hkdf(c.cat(st["ss_e"], st["dh"], ss_g),
                     c.cat(b"ot-hs2", c.H(c.cat(st["m1"].encode(), st["m2"].encode(), m3.ct_g))), 32)
        tid = _split1(c.aead_open(hs2, m3.nonce, b"full3-ad", m3.enc_id))
        t_cert = self._terminal_cert(tid)
        ct_t, ss_t = c.kem_encaps(t_cert.kem_ek)
        nonce = c.random_bytes(NONCE)
        m4 = FullFlight4(nonce, c.aead_seal(hs2, nonce, b"full4-ad", ct_t))
        tr1 = c.cat(st["m1"].encode(), st["m2"].encode(), m3.encode(), m4.encode())
        st.update(tid=tid, k0=_k0(st["ss_e"], st["dh"], ss_t, ss_g, tr1), tr1=tr1)
        return m4

    # ---------------------------------------------------------------- Finished
    def on_fin_t(self, n_t: bytes, fin: Finished) -> tuple[Finished, HandshakeResult]:
        st = self.pending.pop(n_t, None)
        if st is None or "k0" not in st:
            raise HandshakeError("no handshake in progress")
        fk_t, fk_g = _finish_keys(st["k0"])
        if not c.mac_verify(fk_t, c.H(st["tr1"]), fin.tag):
            raise HandshakeError("terminal Finished invalid")
        fin_g = c.mac(fk_g, c.H(st["tr1"]))
        res = HandshakeResult(st["tid"], session_id(st["tr1"], fin.tag, fin_g),
                              export_key(st["k0"], st["tr1"], fin.tag, fin_g, self.profile),
                              st["k0"], fin.tag, fin_g, st["tr1"], st["mode"])
        return Finished(fin_g), res


# ============================================================================ small codecs
def _split1(b: bytes) -> bytes:
    n = int.from_bytes(b[:4], "big")
    return b[4:4 + n]


def _split2(b: bytes) -> tuple[bytes, bytes]:
    n = int.from_bytes(b[:4], "big")
    first = b[4:4 + n]
    rest = b[4 + n:]
    m = int.from_bytes(rest[:4], "big")
    return first, rest[4:4 + m]


def encode_cert(cert: Certificate) -> bytes:
    return c.cat(cert.kind.encode(), cert.subject, cert.sig_pk, cert.kem_ek, cert.helper_hash,
                 c.u32(cert.not_after), cert.signature)


def decode_cert(b: bytes) -> Certificate:
    fields, i = [], 0
    while i < len(b):
        n = int.from_bytes(b[i:i + 4], "big")
        fields.append(b[i + 4:i + 4 + n])
        i += 4 + n
    kind, subject, sig_pk, kem_ek, hh, na, sig = fields
    return Certificate(kind.decode(), subject, sig_pk, kem_ek, hh, int.from_bytes(na, "big"), sig)


def run_handshake(term_dev: PufDevice, gw_server: GatewayHandshakeServer, da_pk: bytes,
                  mode: str = "pdk", addr: str = "10.0.0.2", profile: Profile = V043):
    """Convenience driver for an honest handshake, including the Retry round trip."""
    th = TerminalHandshake(term_dev, da_pk, profile)
    if mode == "pdk":
        r = gw_server.on_pdk1(addr, th.start_pdk(gw_server.dev.cert))
        assert isinstance(r, Retry)
        m2 = gw_server.on_pdk1(addr, th.start_pdk(gw_server.dev.cert, r.token))
        fin_t = th.on_pdk2(m2)
    else:
        r = gw_server.on_full1(addr, th.start_full())
        assert isinstance(r, Retry)
        m1 = th.start_full(r.token)
        m2 = gw_server.on_full1(addr, m1)
        m4 = gw_server.on_full3(m1.n_t, th.on_full2(m2))
        fin_t = th.on_full4(m4)
    fin_g, g_res = gw_server.on_fin_t(th.m1.n_t, fin_t)
    t_res = th.on_fin_g(fin_g)
    return t_res, g_res

"""Phase 2 binding value and Phase 3 delegation (spec v0.4.3, Algorithms 2.1, 3.1-3.3, 6.1 step 1,
fixes I3, I4, V9, V11, V13, P6). The token uses the canonical TLV of Section 6.2.

The inner QUIC session itself is not implemented: the reference code models the exporter value b
it produces as 32 random bytes shared by client and server.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from . import crypto as c
from .identity import Authority, Certificate, RevocationList, check_cert
from .profile import Profile, CURRENT as V043

CAPS = ("cc", "rtx", "fec", "ackpace", "reorder")
TOKEN_VERSION = 2


class DelegationError(Exception):
    pass


# ============================================================================ varint (QUIC, RFC 9000 16)
def varint(n: int) -> bytes:
    if n < 1 << 6:
        return n.to_bytes(1, "big")
    if n < 1 << 14:
        return (n | 0x4000).to_bytes(2, "big")
    if n < 1 << 30:
        return (n | 0x80000000).to_bytes(4, "big")
    return (n | 0xC000000000000000).to_bytes(8, "big")


def read_varint(b: bytes, i: int) -> tuple[int, int]:
    ln = 1 << (b[i] >> 6)
    v = int.from_bytes(b[i:i + ln], "big") & ((1 << (8 * ln - 2)) - 1)
    return v, i + ln


# ============================================================================ token
def caps_bitmap(caps: frozenset) -> int:
    unknown = set(caps) - set(CAPS)
    if unknown:
        raise DelegationError(f"unknown capability {unknown}")
    return sum(1 << i for i, name in enumerate(CAPS) if name in caps)


def caps_from_bitmap(bm: int) -> frozenset:
    if bm >> len(CAPS):
        raise DelegationError("reserved capability bits set")
    return frozenset(name for i, name in enumerate(CAPS) if bm >> i & 1)


@dataclass(frozen=True)
class Token:
    id_t: bytes
    id_g: bytes
    sid: bytes
    ctx: int
    nu: bytes
    caps: frozenset
    e_start: int
    e_end: int
    h_b: bytes
    n_c: bytes
    v: int = TOKEN_VERSION

    def encode(self) -> bytes:
        """Canonical TLV, Section 6.2. Fixed-width fields except ctx (varint)."""
        for f, n in ((self.id_t, 16), (self.id_g, 16), (self.sid, 16), (self.nu, 16),
                     (self.h_b, c.HASH_LEN), (self.n_c, 16)):
            if len(f) != n:
                raise DelegationError("token field has wrong length")
        return (bytes([self.v]) + self.id_t + self.id_g + self.sid + varint(self.ctx) + self.nu
                + caps_bitmap(self.caps).to_bytes(2, "big") + self.e_start.to_bytes(4, "big")
                + self.e_end.to_bytes(4, "big") + self.h_b + self.n_c)

    @classmethod
    def decode(cls, b: bytes) -> "Token":
        try:
            if b[0] != TOKEN_VERSION:
                raise DelegationError("unsupported token version")
            i = 1
            id_t, id_g, sid = b[i:i + 16], b[i + 16:i + 32], b[i + 32:i + 48]
            ctx, i = read_varint(b, i + 48)
            nu = b[i:i + 16]; i += 16
            caps = caps_from_bitmap(int.from_bytes(b[i:i + 2], "big")); i += 2
            e_start = int.from_bytes(b[i:i + 4], "big"); i += 4
            e_end = int.from_bytes(b[i:i + 4], "big"); i += 4
            h_b = b[i:i + c.HASH_LEN]; i += c.HASH_LEN
            n_c = b[i:i + 16]; i += 16
        except IndexError as exc:
            raise DelegationError("truncated token") from exc
        tok = cls(id_t, id_g, sid, ctx, nu, caps, e_start, e_end, h_b, n_c)
        if i != len(b) or tok.encode() != b:          # canonical: re-encoding must be identical
            raise DelegationError("non-canonical token encoding")
        return tok

    def digest(self) -> bytes:
        return c.H(self.encode())


@dataclass(frozen=True)
class Delegate:
    """OT_DELEGATE capsule."""
    tok_bytes: bytes
    sigma_c: bytes
    cert_c: Certificate

    def encode_len(self) -> int:
        return 1 + len(self.tok_bytes) + 4 + len(self.sigma_c) + 32     # cert by reference

    def encode(self) -> bytes:
        from .phase1 import encode_cert
        return c.cat(self.tok_bytes, self.sigma_c, encode_cert(self.cert_c))

    @classmethod
    def decode(cls, b: bytes) -> "Delegate":
        from .phase1 import decode_cert
        from .identity import _fields
        f = _fields(b)
        if len(f) != 3:
            raise DelegationError("bad DELEGATE encoding")
        return cls(f[0], f[1], decode_cert(f[2]))


class TokSet:
    """v0.5: the set of currently valid client delegations of one terminal session, which is what
    sigma_T binds on the tun layer: H(TokSet) = H("ot-tokset" || sorted H(Tok_i)). The empty set is
    allowed. A tun-layer HANDOFF carries the full DELEGATE capsules so the next gateway can check
    every client signature itself (Alg. 5.3 step 3)."""

    def __init__(self, delegates=()):
        self.by_ctx: dict[int, Delegate] = {}
        for d in delegates:
            self.add(d)

    def add(self, d: Delegate) -> None:
        """Add or renew (same ctx: the new token replaces the old one)."""
        self.by_ctx[Token.decode(d.tok_bytes).ctx] = d

    def remove(self, ctx: int) -> None:
        self.by_ctx.pop(ctx, None)

    def prune(self, epoch: int) -> None:
        """Drop tokens no longer valid at `epoch` (expiry, Alg. 6.1)."""
        for ctx, d in list(self.by_ctx.items()):
            if Token.decode(d.tok_bytes).e_end < epoch:
                del self.by_ctx[ctx]

    def delegates(self) -> list[Delegate]:
        return sorted(self.by_ctx.values(), key=lambda d: c.H(d.tok_bytes))

    def encode(self) -> bytes:
        return c.cat(b"ot-tokset", *[d.encode() for d in self.delegates()])

    def digest(self) -> bytes:
        return tokset_digest([d.tok_bytes for d in self.delegates()])

    @classmethod
    def decode(cls, b: bytes) -> list[Delegate]:
        from .identity import _fields
        f = _fields(b)
        if not f or f[0] != b"ot-tokset":
            raise DelegationError("bad token set")
        dels = [Delegate.decode(x) for x in f[1:]]
        if [c.H(d.tok_bytes) for d in dels] != sorted(c.H(d.tok_bytes) for d in dels):
            raise DelegationError("token set not in canonical order")
        return dels


def tokset_digest(tok_bytes_list) -> bytes:
    return c.H(c.cat(b"ot-tokset", *sorted(c.H(t) for t in tok_bytes_list)))


# ============================================================================ client and its connection to P_T
@dataclass
class ClientConnection:
    """A client's connection to P_T. `authenticated` is A-T8: the client verified P_T's identity
    (e.g. a TLS certificate chaining to the DA) when it opened the connection."""
    client_id: bytes
    authenticated: bool
    proxy: "ProxyContextTable"


class Client:
    def __init__(self, da: Authority, subject: bytes):
        self.subject = subject
        self.key = c.sig_keygen(65)
        self.cert = da.issue("client", subject, self.key.pk)

    def connect(self, proxy: "ProxyContextTable", authenticated: bool = True) -> ClientConnection:
        return ClientConnection(self.subject, authenticated, proxy)

    def delegate(self, conn: ClientConnection, b: bytes, caps: set, e_start: int, e_end: int,
                 profile: Profile = V043, offered_ctx: tuple[int, bytes] | None = None) -> tuple[int, Delegate]:
        """Algorithm 3.1. `offered_ctx` is context data that reached the client from anywhere other
        than P_T's reply on this connection (e.g. a LAN broadcast). Step 0 (V13) ignores it."""
        if profile.client_auths_proxy:
            if not conn.authenticated:
                raise DelegationError("A-T8: refuse to delegate over an unauthenticated proxy connection")
            ctx, nu = conn.proxy.open_context(conn)
        else:
            ctx, nu = offered_ctx if offered_ctx is not None else conn.proxy.open_context(conn)
        p = conn.proxy
        tok = Token(p.id_t, p.id_g, p.sid, ctx, nu, frozenset(caps), e_start, e_end, c.H(b),
                    c.random_bytes(16))
        tb = tok.encode()
        return ctx, Delegate(tb, c.sign(self.key, tb), self.cert)


# ============================================================================ proxy side (P_T and P_G)
@dataclass
class Context:
    ctx: int
    nu: bytes
    owner: bytes                 # client id of the connection that opened it
    caps: frozenset = frozenset()
    token_hash: bytes = b""
    e_end: int = -1
    caps_owner: bytes = b""      # client whose signed token enabled the caps


class ProxyContextTable:
    """CONNECT-UDP contexts of one outer tunnel (sid), as seen by P_T. P_G keeps a mirror via
    `register_mirror`. Algorithm 3.2 runs at both."""

    def __init__(self, own_id: bytes, id_t: bytes, id_g: bytes, sid: bytes, da_pk: bytes):
        self.own_id, self.id_t, self.id_g, self.sid, self.da_pk = own_id, id_t, id_g, sid, da_pk
        self.contexts: dict[int, Context] = {}
        self.next_ctx = 2
        self.rl: RevocationList | None = None
        self.mirrors: list["ProxyContextTable"] = []

    def open_context(self, conn: ClientConnection) -> tuple[int, bytes]:
        ctx, self.next_ctx = self.next_ctx, self.next_ctx + 2
        ctxo = Context(ctx, c.random_bytes(16), conn.client_id)
        self.contexts[ctx] = ctxo
        for m in self.mirrors:
            m.contexts[ctx] = Context(ctx, ctxo.nu, ctxo.owner)
        return ctx, ctxo.nu

    def close_context(self, ctx: int) -> None:
        self.contexts.pop(ctx, None)
        for m in self.mirrors:
            m.contexts.pop(ctx, None)

    def reopen_same_id(self, ctx: int, conn: ClientConnection) -> bytes:
        """Test helper for V11: a later context reusing an old ID gets a fresh nonce."""
        ctxo = Context(ctx, c.random_bytes(16), conn.client_id)
        self.contexts[ctx] = ctxo
        for m in self.mirrors:
            m.contexts[ctx] = Context(ctx, ctxo.nu, ctxo.owner)
        return ctxo.nu

    def accept(self, d: Delegate, current_epoch: int) -> Token:
        """Algorithm 3.2. `current_epoch` must come from the signed schedule and authenticated time
        (A-T7), which the caller supplies."""
        if not check_cert(d.cert_c, self.da_pk, "client", rl=self.rl):
            raise DelegationError("client certificate invalid or revoked")
        if not c.verify(65, d.cert_c.sig_pk, d.tok_bytes, d.sigma_c):
            raise DelegationError("sigma_C invalid")
        tok = Token.decode(d.tok_bytes)
        if self.own_id not in (tok.id_t, tok.id_g) or tok.sid != self.sid:
            raise DelegationError("token names another proxy or tunnel")
        ctxo = self.contexts.get(tok.ctx)
        if ctxo is None or not c.ct_eq(ctxo.nu, tok.nu):
            raise DelegationError("context unknown or nonce mismatch (V11)")
        if not tok.e_start <= current_epoch <= tok.e_end:
            raise DelegationError("token not valid in this epoch (V9)")
        ctxo.caps, ctxo.token_hash, ctxo.e_end = tok.caps, tok.digest(), tok.e_end
        ctxo.caps_owner = d.cert_c.subject
        return tok

    def expire(self, current_epoch: int) -> None:
        """Algorithm 6.1 step 1: drop caps for expired tokens."""
        for ctxo in self.contexts.values():
            if ctxo.e_end < current_epoch:
                ctxo.caps, ctxo.token_hash = frozenset(), b""


def make_gateway_mirror(pt: ProxyContextTable) -> ProxyContextTable:
    pg = ProxyContextTable(pt.id_g, pt.id_t, pt.id_g, pt.sid, pt.da_pk)
    pt.mirrors.append(pg)
    return pg


# ============================================================================ server binding (Algorithm 3.3)
class Server:
    def __init__(self, b: bytes, supports_binding: bool = True):
        self.b, self.supports_binding = b, supports_binding
        self.recorded: list[Token] = []

    def on_ot_delegation(self, tok_bytes: bytes) -> bool:
        """Frame carries the token itself (P6). Returns False for OT_REJECT."""
        if not self.supports_binding:
            return True
        tok = Token.decode(tok_bytes)
        if not c.ct_eq(tok.h_b, c.H(self.b)):
            return False
        self.recorded.append(tok)
        return True

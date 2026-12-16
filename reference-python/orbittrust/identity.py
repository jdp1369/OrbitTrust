"""Phase 0 / 0S: PUF-rooted ground-device identity, DA certificates, node keys and the signed
schedule (spec v0.4.3, Section 5 and Algorithms 0.1, 0.2, 0S.1-0S.3, 6.1).

The PUF is simulated: a device has a fixed random SRAM start-up pattern, and every power-up read
flips each bit independently with probability `ber`. The fuzzy extractor is a code-offset
construction with a repetition code: simple, with a well-understood failure rate, and enough for a
reference implementation. Real devices would use a BCH or polar code (test T-P-6 tunes this).
"""
from __future__ import annotations

import hashlib
import os
import random
from dataclasses import dataclass, field

from . import crypto as c

ID_LEN = 16


# ============================================================================ PUF + fuzzy extractor
class SimulatedSramPuf:
    """Device-unique start-up pattern with per-read bit noise."""

    def __init__(self, nbits: int = 256 * 31, ber: float = 0.05, rng: random.Random | None = None):
        self._rng = rng or random.Random(os.urandom(16))
        self.nbits = nbits
        self.ber = ber
        self._reference = [self._rng.getrandbits(1) for _ in range(nbits)]

    def read(self) -> list[int]:
        return [b ^ (1 if self._rng.random() < self.ber else 0) for b in self._reference]


class FuzzyExtractor:
    """Code-offset fuzzy extractor with an n-fold repetition code.

    Gen(w):  pick a random k of `kbits` bits; helper h = w XOR Rep_n(k); output s = HKDF(k).
    Rep(w', h): decode Rep_n(w' XOR h) by majority, then s = HKDF(k).
    With n = 31 and BER 5%, the per-bit decoding failure is ~1e-15, ~3e-13 for a 256-bit key.
    """

    def __init__(self, kbits: int = 256, n: int = 31):
        self.kbits, self.n = kbits, n

    def _to_bytes(self, bits: list[int]) -> bytes:
        return bytes(int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8))

    def gen(self, w: list[int]) -> tuple[bytes, bytes]:
        k = [int(b) for b in format(int.from_bytes(os.urandom(self.kbits // 8), "big"), f"0{self.kbits}b")]
        code = [bit for bit in k for _ in range(self.n)]
        helper = [wi ^ ci for wi, ci in zip(w, code)]
        return self._seed(k), self._to_bytes(helper)

    def rep(self, w_noisy: list[int], helper: bytes) -> bytes:
        hbits = [int(b) for byte in helper for b in format(byte, "08b")][: self.kbits * self.n]
        noisy_code = [wi ^ hi for wi, hi in zip(w_noisy, hbits)]
        k = [1 if sum(noisy_code[i * self.n:(i + 1) * self.n]) * 2 > self.n else 0
             for i in range(self.kbits)]
        return self._seed(k)

    def _seed(self, kbits: list[int]) -> bytes:
        return c.hkdf(self._to_bytes(kbits), b"ot-puf", 32)


def derive_device_keys(s: bytes) -> tuple[c.SigKeyPair, c.KemKeyPair]:
    """Section 5: xi = HKDF(s, "ot-sig", 32); (d||z) = HKDF(s, "ot-kem", 64)."""
    xi = c.hkdf(s, b"ot-sig", 32)
    dz = c.hkdf(s, b"ot-kem", 64)
    return c.sig_keygen(44, xi), c.kem_keygen(dz)


# ============================================================================ DA and certificates
@dataclass(frozen=True)
class Certificate:
    kind: str                 # "terminal" | "gateway" | "client" | "node"
    subject: bytes            # 16-byte identifier
    sig_pk: bytes = b""       # ML-DSA public key (terminal: 44, client: 65, node: 44)
    kem_ek: bytes = b""       # ML-KEM-768 key (terminal identity, gateway Phase 1 identity)
    helper_hash: bytes = b""  # H(h) for PUF devices (fix V4)
    not_after: int = 2**31
    signature: bytes = b""

    def tbs(self) -> bytes:
        return c.cat(b"ot-cert", self.kind.encode(), self.subject, self.sig_pk, self.kem_ek,
                     self.helper_hash, c.u32(self.not_after))


class Authority:
    """A signing authority: the customer's Delegation Authority, the operator's space CA, or the
    control plane. ML-DSA-65."""

    def __init__(self, name: str):
        self.name = name
        self.key = c.sig_keygen(65)
        self.revoked: set[bytes] = set()
        self.rl_seq = 0

    @property
    def pk(self) -> bytes:
        return self.key.pk

    def issue(self, kind: str, subject: bytes, sig_pk: bytes = b"", kem_ek: bytes = b"",
              helper_hash: bytes = b"", not_after: int = 2**31) -> Certificate:
        cert = Certificate(kind, subject, sig_pk, kem_ek, helper_hash, not_after)
        return Certificate(kind, subject, sig_pk, kem_ek, helper_hash, not_after,
                           c.sign(self.key, cert.tbs()))

    def revoke(self, subject: bytes) -> "RevocationList":
        """Algorithm 6.1 step 2: signed, sequence-numbered revocation list."""
        self.revoked.add(subject)
        self.rl_seq += 1
        body = c.cat(b"ot-rl", c.u32(self.rl_seq), *sorted(self.revoked))
        return RevocationList(self.rl_seq, frozenset(self.revoked), c.sign(self.key, body))


@dataclass(frozen=True)
class RevocationList:
    seq: int
    revoked: frozenset
    signature: bytes

    def valid(self, authority_pk: bytes) -> bool:
        body = c.cat(b"ot-rl", c.u32(self.seq), *sorted(self.revoked))
        return c.verify(65, authority_pk, body, self.signature)


def check_cert(cert: Certificate, authority_pk: bytes, kind: str, now: int = 0,
               rl: RevocationList | None = None) -> bool:
    if cert.kind != kind or now > cert.not_after:
        return False
    if not c.verify(65, authority_pk, cert.tbs(), cert.signature):
        return False
    if rl is not None and cert.subject in rl.revoked:
        return False
    return True


# ============================================================================ PUF ground device
class BootError(Exception):
    pass


class PufDevice:
    """A terminal proxy P_T or gateway proxy P_G whose long-term keys are rebuilt from its PUF at
    every boot (Algorithms 0.1, 0.2)."""

    def __init__(self, subject: bytes, puf: SimulatedSramPuf | None = None, fe: FuzzyExtractor | None = None):
        self.subject = subject
        self.puf = puf or SimulatedSramPuf()
        self.fe = fe or FuzzyExtractor()
        self.helper: bytes = b""       # stored in flash (public)
        self.cert: Certificate | None = None
        self.sig: c.SigKeyPair | None = None
        self.kem: c.KemKeyPair | None = None
        self.safe_mode = False
        self.boot_attempts = 0

    # ---------------------------------------------------------------- Algorithm 0.1
    def enroll(self, da: Authority, kind: str = "terminal") -> Certificate:
        w = self.puf.read()
        s, h = self.fe.gen(w)
        sig, kem = derive_device_keys(s)
        self.helper = h
        self.cert = da.issue(kind, self.subject, sig.pk, kem.ek, helper_hash=c.H(h))
        del s, sig, kem                       # zeroise: nothing secret is stored
        return self.cert

    # ---------------------------------------------------------------- Algorithm 0.2
    def boot(self, max_tries: int = 3) -> None:
        assert self.cert is not None, "enroll first"
        self.safe_mode = False
        # Step 1 (fix V4): check helper data against the certificate BEFORE running FE.Rep, so a
        # manipulated helper never turns the decoder into a key-bit oracle.
        if c.H(self.helper) != self.cert.helper_hash:
            self.safe_mode = True
            raise BootError("helper data does not match certificate; SAFE mode")
        for _ in range(max_tries):
            self.boot_attempts += 1
            s = self.fe.rep(self.puf.read(), self.helper)
            sig, kem = derive_device_keys(s)
            if sig.pk == self.cert.sig_pk and kem.ek == self.cert.kem_ek:   # step 4 self-test
                self.sig, self.kem = sig, kem
                return
        self.safe_mode = True
        raise BootError("PUF key reconstruction failed; SAFE mode")


# ============================================================================ nodes and schedule
@dataclass
class NodeKeyStore:
    """Algorithm 0S.2/0S.3: rotating ML-KEM node key. The 64-byte seed is kept in three copies (TMR);
    the expanded dk (2,400 B) is what decapsulation uses.

    R6 (implementation finding): the FIPS 203 check (H(ek) embedded in dk) covers only the ek part of
    dk. A flip in dk_PKE (bytes 0..1151) passes it and silently gives wrong shared secrets on every
    handover until rotation. We therefore also keep dk_tag = SHA3-256(dk) next to each seed copy and
    check the whole dk before each Decaps. `fips_check_only=True` reproduces the v0.4.3 behaviour.
    """
    seeds: list[bytes]
    dk_expanded: bytes
    ek: bytes
    dk_tags: list[bytes] = field(default_factory=list)
    failed: bool = False
    fips_check_only: bool = False
    repairs: int = 0

    @classmethod
    def generate(cls, fips_check_only: bool = False) -> "NodeKeyStore":
        seed = os.urandom(64)
        kp = c.kem_keygen(seed)
        dk = c.expanded_dk(seed)
        tag = hashlib.sha3_256(dk).digest()
        return cls([seed, seed, seed], dk, kp.ek, [tag, tag, tag], fips_check_only=fips_check_only)

    def _dk_ok(self) -> bool:
        if not c.dk_integrity_ok(self.dk_expanded):
            return False
        if self.fips_check_only:
            return True
        tag = _majority(self.dk_tags)
        return tag is not None and hashlib.sha3_256(self.dk_expanded).digest() == tag

    def decaps(self, ct: bytes) -> bytes:
        """Algorithm 0S.3, then Decaps with the expanded key."""
        if self.failed:
            raise c.CryptoError("node KEM key marked failed")
        seed = _majority(self.seeds)
        if seed is not None and self.seeds.count(seed) < 3:          # scrub a single bad copy
            self.seeds = [seed, seed, seed]
            self.repairs += 1
        if not self._dk_ok():
            if seed is None:
                self.failed = True
                raise c.CryptoError("seed copies disagree with no majority; key failed")
            dk = c.expanded_dk(seed)
            if c.kem_keygen(seed).ek != self.ek:
                self.failed = True
                raise c.CryptoError("regenerated key does not match published ek; key failed")
            self.dk_expanded = dk
            self.dk_tags = [hashlib.sha3_256(dk).digest()] * 3
            self.repairs += 1
        elif seed is None:
            self.failed = True
            raise c.CryptoError("seed copies disagree with no majority; key failed")
        return c.kem_decaps_expanded(self.dk_expanded, ct)

    def keypair_for_decaps(self) -> c.KemKeyPair:
        """Seed-based key pair (used by tests and the adversary, which holds a stolen seed)."""
        seed = _majority(self.seeds)
        if seed is None:
            self.failed = True
            raise c.CryptoError("seed copies disagree with no majority; key failed")
        return c.KemKeyPair(self.ek, seed)


def _majority(copies: list[bytes]) -> bytes | None:
    for s in copies:
        if sum(1 for t in copies if t == s) >= 2:
            return s
    return None


@dataclass(frozen=True)
class ScheduleEntry:
    layer: bytes          # b"tun" | b"acc"
    epoch: int
    node_id: bytes
    node_ek: bytes
    t_start: int
    t_end: int
    alt_node_id: bytes = b""   # v0.5: a tentative entry names an alternate node (pre-position to both)
    alt_ek: bytes = b""

    def encode(self) -> bytes:
        return c.cat(self.layer, c.u32(self.epoch), self.node_id, self.node_ek,
                     c.u32(self.t_start), c.u32(self.t_end), self.alt_node_id, self.alt_ek)

    def serves(self, node_id: bytes) -> bytes | None:
        """The ek this entry assigns to `node_id` (primary or alternate), or None."""
        if node_id == self.node_id:
            return self.node_ek
        if self.alt_node_id and node_id == self.alt_node_id:
            return self.alt_ek
        return None


@dataclass(frozen=True)
class SignedSchedule:
    entries: tuple
    signature: bytes

    def body(self) -> bytes:
        return c.cat(b"ot-sched", *[e.encode() for e in self.entries])

    def valid(self, cp_pk: bytes) -> bool:
        return c.verify(65, cp_pk, self.body(), self.signature)

    def lookup(self, layer: bytes, epoch: int) -> ScheduleEntry | None:
        for e in self.entries:
            if e.layer == layer and e.epoch == epoch:
                return e
        return None


LINK_CAPS = ("cc", "rtx", "fec", "ackpace", "prio")


@dataclass(frozen=True)
class ServiceDescriptor:
    """SD_T (v0.5): the operator's statement of which terminal may be served on the access layer
    and with which link-level capabilities. Signed by the control plane at enrollment; it is what
    sigma_T binds on the acc layer (instead of a client token)."""
    id_t: bytes
    service_class: str
    link_caps: frozenset
    rate_max_bps: int
    not_after: int
    signature: bytes = b""

    def tbs(self) -> bytes:
        bad = set(self.link_caps) - set(LINK_CAPS)
        if bad:
            raise ValueError(f"unknown link capability {bad}")
        return c.cat(b"ot-sd", self.id_t, self.service_class.encode(), *sorted(x.encode() for x in self.link_caps),
                     b"|", c.u32(self.rate_max_bps & 0xFFFFFFFF), c.u32(self.not_after))

    def encode(self) -> bytes:
        return c.cat(self.id_t, self.service_class.encode(), c.cat(*sorted(x.encode() for x in self.link_caps)),
                     c.u32(self.rate_max_bps & 0xFFFFFFFF), c.u32(self.not_after), self.signature)

    @classmethod
    def decode(cls, b: bytes) -> "ServiceDescriptor":
        f = _fields(b)
        if len(f) != 6:
            raise ValueError("bad service descriptor")
        sd = cls(f[0], f[1].decode(), frozenset(x.decode() for x in _fields(f[2])),
                 int.from_bytes(f[3], "big"), int.from_bytes(f[4], "big"), f[5])
        if sd.encode() != b:
            raise ValueError("non-canonical service descriptor")
        return sd

    def digest(self) -> bytes:
        return c.H(self.encode())

    def valid(self, cp_pk: bytes, now: int | None = None) -> bool:
        if now is not None and now > self.not_after:
            return False
        try:
            return c.verify(65, cp_pk, self.tbs(), self.signature)
        except ValueError:
            return False


def _fields(b: bytes) -> list[bytes]:
    out, i = [], 0
    while i < len(b):
        if i + 4 > len(b):
            raise ValueError("truncated")
        n = int.from_bytes(b[i:i + 4], "big")
        if i + 4 + n > len(b):
            raise ValueError("truncated")
        out.append(b[i + 4:i + 4 + n])
        i += 4 + n
    return out


class ControlPlane(Authority):
    """Publishes the signed handover schedule; accepts a node key only with a valid rotation
    signature under the node's certificate (Algorithm 0S.2 steps 3-4, test T-S-25)."""

    def __init__(self, space_ca: Authority):
        super().__init__("control-plane")
        self.space_ca = space_ca

    def accept_rotation(self, node_cert: Certificate, ek: bytes, t_from: int, t_to: int,
                        sigma_rot: bytes, now: int) -> bool:
        if not check_cert(node_cert, self.space_ca.pk, "node", now):
            return False
        if t_from < now:
            return False
        msg = c.cat(b"ot-ekrot", node_cert.subject, ek, c.u32(t_from), c.u32(t_to))
        return c.verify(44, node_cert.sig_pk, msg, sigma_rot)

    def issue_sd(self, id_t: bytes, service_class: str = "standard",
                 link_caps=frozenset({"cc", "ackpace"}), rate_max_bps: int = 50_000_000,
                 not_after: int = 2**31) -> ServiceDescriptor:
        sd = ServiceDescriptor(id_t, service_class, frozenset(link_caps), rate_max_bps, not_after)
        return ServiceDescriptor(id_t, service_class, frozenset(link_caps), rate_max_bps, not_after,
                                 c.sign(self.key, sd.tbs()))

    def sign_schedule(self, entries: list[ScheduleEntry]) -> SignedSchedule:
        body = c.cat(b"ot-sched", *[e.encode() for e in entries])
        return SignedSchedule(tuple(entries), c.sign(self.key, body))


def new_id(prefix: str) -> bytes:
    return (prefix.encode() + os.urandom(ID_LEN))[:ID_LEN]

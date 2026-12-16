"""Cryptographic primitives for the OrbitTrust reference implementation (spec v0.4.3, Section 4).

Two interchangeable backends for the post-quantum primitives:
  * "openssl" (default): pyca/cryptography on OpenSSL. Fast and constant-time.
  * "purepy": kyber-py / dilithium-py, straightforward Python transcriptions of FIPS 203/204.
The test suite checks that both produce byte-identical keys from the same seeds and that their
ciphertexts and signatures interoperate, so either can serve as the reference.

Notation follows the spec:
  HKDF(ikm, info, L)  HKDF-SHA-384 extract-then-expand, salt = HashLen zero bytes (RFC 5869 default)
  MAC_k(m)            HMAC-SHA-384 truncated to 16 bytes
  AEAD                AES-256-GCM
  H                   SHA-384
"""
from __future__ import annotations

import hashlib
import hmac
import os
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF as _HKDF
from cryptography.exceptions import InvalidSignature, InvalidTag

# ----------------------------------------------------------------------------- sizes (FIPS 203/204)
KEM_EK_LEN, KEM_DK_LEN, KEM_CT_LEN, KEM_SS_LEN = 1184, 2400, 1088, 32
SIG44_PK_LEN, SIG44_SIG_LEN = 1312, 2420
SIG65_PK_LEN, SIG65_SIG_LEN = 1952, 3309
HASH_LEN = 48          # SHA-384
MAC_LEN = 16           # truncated HMAC-SHA-384
KEY_LEN = 48           # default HKDF output (epoch keys, chain values)


class CryptoError(Exception):
    """Raised when a cryptographic check fails (bad signature, bad tag, bad key)."""


# ----------------------------------------------------------------------------- encoding helper
def lp(x: bytes) -> bytes:
    """Length-prefix a field (4-byte big-endian length). All '||' in the spec use this framing,
    so concatenations are unambiguous (no field can run into the next)."""
    if not isinstance(x, (bytes, bytearray)):
        raise TypeError(f"lp() expects bytes, got {type(x).__name__}")
    return struct.pack(">I", len(x)) + bytes(x)


def cat(*fields: bytes) -> bytes:
    """Unambiguous concatenation: lp(f1) || lp(f2) || ..."""
    return b"".join(lp(f) for f in fields)


def u32(n: int) -> bytes:
    return struct.pack(">I", n)


# ----------------------------------------------------------------------------- symmetric primitives
def H(data: bytes) -> bytes:
    return hashlib.sha384(data).digest()


def hkdf(ikm: bytes, info: bytes, length: int = KEY_LEN) -> bytes:
    """HKDF-SHA-384(ikm, info, L) with the default all-zero salt."""
    return _HKDF(algorithm=hashes.SHA384(), length=length, salt=None, info=info).derive(ikm)


def mac(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha384).digest()[:MAC_LEN]


def mac_verify(key: bytes, msg: bytes, tag: bytes) -> bool:
    return hmac.compare_digest(mac(key, msg), tag)


def aead_seal(key: bytes, nonce: bytes, ad: bytes, pt: bytes) -> bytes:
    return AESGCM(key[:32]).encrypt(nonce, pt, ad)


def aead_open(key: bytes, nonce: bytes, ad: bytes, ct: bytes) -> bytes:
    try:
        return AESGCM(key[:32]).decrypt(nonce, ct, ad)
    except InvalidTag as exc:
        raise CryptoError("AEAD authentication failed") from exc


def ct_eq(a: bytes, b: bytes) -> bool:
    """Constant-time equality."""
    return hmac.compare_digest(a, b)


def random_bytes(n: int) -> bytes:
    return os.urandom(n)


# ----------------------------------------------------------------------------- X25519 (hybrid share)
def x25519_keygen() -> tuple[bytes, bytes]:
    sk = x25519.X25519PrivateKey.generate()
    from cryptography.hazmat.primitives import serialization as ser
    pk = sk.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    skb = sk.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
    return skb, pk


def x25519_shared(sk: bytes, peer_pk: bytes) -> bytes:
    return x25519.X25519PrivateKey.from_private_bytes(sk).exchange(
        x25519.X25519PublicKey.from_public_bytes(peer_pk))


# ----------------------------------------------------------------------------- PQ backends
@dataclass
class _Counters:
    """Operation counters, used by tests that check e.g. 'verify before decapsulate' (Alg. 5.3)
    and 'duplicate HANDOFF costs no PQ work' (D4)."""
    kem_keygen: int = 0
    encaps: int = 0
    decaps: int = 0
    sign: int = 0
    verify: int = 0

    def reset(self) -> None:
        self.kem_keygen = self.encaps = self.decaps = self.sign = self.verify = 0


COUNTERS = _Counters()


class _OpenSSLBackend:
    name = "openssl"

    # ML-KEM-768. dk is the FIPS 203 64-byte seed (d||z) in OpenSSL's API; we keep the expanded
    # FIPS 203 decapsulation key as well, for the Algorithm 0S.3 integrity check.
    @staticmethod
    def kem_keygen_from_seed(seed64: bytes) -> tuple[bytes, bytes]:
        sk = mlkem.MLKEM768PrivateKey.from_seed_bytes(seed64)
        return sk.public_key().public_bytes_raw(), seed64

    @staticmethod
    def kem_encaps(ek: bytes) -> tuple[bytes, bytes]:
        pk = mlkem.MLKEM768PublicKey.from_public_bytes(ek)
        ss, ct = pk.encapsulate()
        return ss, ct

    @staticmethod
    def kem_decaps(seed64: bytes, ct: bytes) -> bytes:
        return mlkem.MLKEM768PrivateKey.from_seed_bytes(seed64).decapsulate(ct)

    # ML-DSA. sk is the 32-byte seed xi.
    @staticmethod
    def sig_keygen_from_seed(level: int, seed32: bytes) -> tuple[bytes, bytes]:
        cls = mldsa.MLDSA44PrivateKey if level == 44 else mldsa.MLDSA65PrivateKey
        sk = cls.from_seed_bytes(seed32)
        return sk.public_key().public_bytes_raw(), seed32

    @staticmethod
    def sign(level: int, seed32: bytes, msg: bytes) -> bytes:
        cls = mldsa.MLDSA44PrivateKey if level == 44 else mldsa.MLDSA65PrivateKey
        return cls.from_seed_bytes(seed32).sign(msg)          # hedged (randomised) signing

    @staticmethod
    def verify(level: int, pk: bytes, msg: bytes, sig: bytes) -> bool:
        cls = mldsa.MLDSA44PublicKey if level == 44 else mldsa.MLDSA65PublicKey
        try:
            cls.from_public_bytes(pk).verify(sig, msg)
            return True
        except (InvalidSignature, ValueError):
            return False


class _PurePyBackend:
    name = "purepy"

    @staticmethod
    def _kem():
        from kyber_py.ml_kem import ML_KEM_768
        return ML_KEM_768

    @staticmethod
    def _dsa(level):
        from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65
        return ML_DSA_44 if level == 44 else ML_DSA_65

    @classmethod
    def kem_keygen_from_seed(cls, seed64):
        ek, _dk = cls._kem().key_derive(seed64)
        return ek, seed64

    @classmethod
    def kem_encaps(cls, ek):
        ss, ct = cls._kem().encaps(ek)
        return ss, ct

    @classmethod
    def kem_decaps(cls, seed64, ct):
        _ek, dk = cls._kem().key_derive(seed64)
        return cls._kem().decaps(dk, ct)

    @classmethod
    def sig_keygen_from_seed(cls, level, seed32):
        pk, _sk = cls._dsa(level).key_derive(seed32)
        return pk, seed32

    @classmethod
    def sign(cls, level, seed32, msg):
        _pk, sk = cls._dsa(level).key_derive(seed32)
        return cls._dsa(level).sign(sk, msg)                   # hedged by default

    @classmethod
    def verify(cls, level, pk, msg, sig):
        try:
            return bool(cls._dsa(level).verify(pk, msg, sig))
        except Exception:
            return False


_BACKENDS = {"openssl": _OpenSSLBackend, "purepy": _PurePyBackend}
_backend = _OpenSSLBackend


def set_backend(name: str) -> None:
    global _backend
    _backend = _BACKENDS[name]


def backend_name() -> str:
    return _backend.name


# ----------------------------------------------------------------------------- public PQ API
@dataclass(frozen=True)
class KemKeyPair:
    ek: bytes
    seed: bytes     # 64-byte FIPS 203 seed d||z; stands in for dk (the expanded key is derived from it)


@dataclass(frozen=True)
class SigKeyPair:
    level: int      # 44 or 65
    pk: bytes
    seed: bytes     # 32-byte FIPS 204 seed xi


def kem_keygen(seed64: bytes | None = None) -> KemKeyPair:
    seed64 = seed64 if seed64 is not None else random_bytes(64)
    if len(seed64) != 64:
        raise ValueError("ML-KEM seed must be 64 bytes (d||z)")
    COUNTERS.kem_keygen += 1
    ek, s = _backend.kem_keygen_from_seed(seed64)
    return KemKeyPair(ek, s)


def kem_encaps(ek: bytes) -> tuple[bytes, bytes]:
    """Returns (ct, ss), matching the spec's (ct, ss) <- Encaps(ek)."""
    if len(ek) != KEM_EK_LEN:
        raise CryptoError("bad ML-KEM-768 encapsulation key length")
    COUNTERS.encaps += 1
    ss, ct = _backend.kem_encaps(ek)
    return ct, ss


def kem_decaps(kp: KemKeyPair, ct: bytes) -> bytes:
    """FIPS 203 decapsulation with implicit rejection: a malformed or foreign ciphertext yields a
    pseudorandom key, never an exception, so a bad ct shows up later as a failed CONFIRM."""
    if len(ct) != KEM_CT_LEN:
        raise CryptoError("bad ML-KEM-768 ciphertext length")
    COUNTERS.decaps += 1
    return _backend.kem_decaps(kp.seed, ct)


def sig_keygen(level: int, seed32: bytes | None = None) -> SigKeyPair:
    seed32 = seed32 if seed32 is not None else random_bytes(32)
    if len(seed32) != 32:
        raise ValueError("ML-DSA seed must be 32 bytes")
    pk, s = _backend.sig_keygen_from_seed(level, seed32)
    return SigKeyPair(level, pk, s)


def sign(kp: SigKeyPair, msg: bytes) -> bytes:
    """Hedged ML-DSA signing followed by verify-before-release (v0.3 fix V6): a signature
    corrupted by a fault never leaves the device."""
    COUNTERS.sign += 1
    sig = _backend.sign(kp.level, kp.seed, msg)
    if not _backend.verify(kp.level, kp.pk, msg, sig):
        raise CryptoError("signature failed self-check (possible fault); not released")
    return sig


def verify(level: int, pk: bytes, msg: bytes, sig: bytes) -> bool:
    COUNTERS.verify += 1
    return _backend.verify(level, pk, msg, sig)


# ----------------------------------------------------------------------------- FIPS 203 dk layout
def expanded_dk(seed64: bytes) -> bytes:
    """Expanded FIPS 203 decapsulation key: dk_PKE || ek || H(ek) || z (2400 bytes).
    Used by the Algorithm 0S.3 radiation-integrity check."""
    from kyber_py.ml_kem import ML_KEM_768
    _ek, dk = ML_KEM_768.key_derive(seed64)
    return dk


def kem_decaps_expanded(dk: bytes, ct: bytes) -> bytes:
    """Decapsulate with the expanded 2400-byte dk, as an MCU does (no re-expansion per call).
    Unlike `kem_decaps`, a corrupted dk here really produces a wrong shared secret."""
    from kyber_py.ml_kem import ML_KEM_768
    if len(ct) != KEM_CT_LEN or len(dk) != KEM_DK_LEN:
        raise CryptoError("bad ML-KEM-768 ciphertext or key length")
    COUNTERS.decaps += 1
    try:
        return ML_KEM_768.decaps(dk, ct)
    except ValueError as exc:                       # kyber-py raises on a failed hash check
        raise CryptoError(str(exc)) from exc


def dk_integrity_ok(dk: bytes) -> bool:
    """Algorithm 0S.3 step 1: the embedded H(ek) must equal SHA3-256 of the embedded ek."""
    if len(dk) != KEM_DK_LEN:
        return False
    ek = dk[1152:1152 + KEM_EK_LEN]
    h_ek = dk[1152 + KEM_EK_LEN:1152 + KEM_EK_LEN + 32]
    return hashlib.sha3_256(ek).digest() == h_ek

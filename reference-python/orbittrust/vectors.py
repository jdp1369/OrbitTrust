"""Deterministic test vectors for the C (host) and Cortex-M4/M7 ports.

Every value is derived from fixed inputs, so a C implementation must reproduce each output byte
for byte. Post-quantum vectors use the FIPS 203/204 *internal* deterministic entry points
(ML-KEM.Encaps_internal with a fixed m, ML-DSA deterministic signing with rnd = 0^32) from the
pure-Python libraries, and are cross-checked against OpenSSL before being written.

Usage: python -m orbittrust.vectors [out.json]
"""
from __future__ import annotations

import hashlib
import json
import sys

from . import crypto as c
from .identity import FuzzyExtractor, derive_device_keys
from .phase1 import _finish_keys, _k0, export_key, session_id
from .phase3 import Token
from .phase5 import (ACC, TUN, acc_boot_chain, chain_value, confirm_keys, confirm_transcript,
                     key_update, next_key, prepos_signed_part, psid_of, traffic_keys)
from .identity import ServiceDescriptor
from .phase3 import tokset_digest
from .profile import CURRENT


def fixed(label: str, n: int) -> bytes:
    """Reproducible 'random' bytes: SHAKE-256("ot-vector" || label)."""
    return hashlib.shake_256(b"ot-vector" + label.encode()).digest(n)


def hx(b: bytes) -> str:
    return b.hex()


def kem_vectors() -> dict:
    from kyber_py.ml_kem import ML_KEM_768 as K
    seed = fixed("kem-seed", 64)
    ek, dk = K.key_derive(seed)
    m = fixed("kem-m", 32)
    ss, ct = K._encaps_internal(ek, m)
    assert K.decaps(dk, ct) == ss
    bad = bytearray(ct); bad[0] ^= 1
    ss_rej = K.decaps(dk, bytes(bad))
    # cross-check with OpenSSL: same ek from the seed, and OpenSSL decaps gives the same ss
    kp = c.kem_keygen(seed)
    assert kp.ek == ek and c.kem_decaps(kp, ct) == ss and c.kem_decaps(kp, bytes(bad)) == ss_rej
    assert c.expanded_dk(seed) == dk
    return {"seed_d_z": hx(seed), "ek": hx(ek), "dk_sha256": hashlib.sha256(dk).hexdigest(),
            "m": hx(m), "ct": hx(ct), "ss": hx(ss), "ct_bitflip0": hx(bytes(bad)),
            "ss_implicit_reject": hx(ss_rej)}


def dsa_vectors(level: int) -> dict:
    from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65
    D = ML_DSA_44 if level == 44 else ML_DSA_65
    xi = fixed(f"dsa{level}-xi", 32)
    pk, sk = D.key_derive(xi)
    msg = fixed(f"dsa{level}-msg", 100)
    sig = D.sign(sk, msg, deterministic=True)
    kp = c.sig_keygen(level, xi)
    assert kp.pk == pk and c.verify(level, pk, msg, sig)
    return {"xi": hx(xi), "pk": hx(pk), "sk_sha256": hashlib.sha256(sk).hexdigest(), "msg": hx(msg),
            "ctx": "", "sig_deterministic": hx(sig)}


def primitive_vectors() -> dict:
    ikm, info = fixed("hkdf-ikm", 80), b"ot-test"
    key, nonce, ad, pt = fixed("aead-key", 48), fixed("aead-nonce", 12), b"ad", b"payload"
    return {
        "H_sha384": {"in": hx(b"abc"), "out": hx(c.H(b"abc"))},
        "lp_cat": {"fields": [hx(b"a"), hx(b""), hx(b"xyz")], "out": hx(c.cat(b"a", b"", b"xyz"))},
        "hkdf_sha384": {"ikm": hx(ikm), "salt": "", "info": hx(info), "L48": hx(c.hkdf(ikm, info)),
                        "L88": hx(c.hkdf(ikm, info, 88)), "L8": hx(c.hkdf(ikm, info, 8))},
        "hmac_sha384_trunc16": {"key": hx(key), "msg": hx(b"msg"), "tag": hx(c.mac(key, b"msg"))},
        "aes256gcm": {"key48_first32_used": hx(key), "nonce": hx(nonce), "ad": hx(ad), "pt": hx(pt),
                      "ct_tag": hx(c.aead_seal(key, nonce, ad, pt))},
    }


def device_vectors() -> dict:
    s = fixed("puf-s", 32)
    sig, kem = derive_device_keys(s)
    return {"s": hx(s), "xi": hx(c.hkdf(s, b"ot-sig", 32)), "d_z": hx(c.hkdf(s, b"ot-kem", 64)),
            "pk_T_mldsa44": hx(sig.pk), "ek_T_mlkem768": hx(kem.ek)}


def fe_vectors() -> dict:
    """Repetition-code fuzzy extractor with fixed k and w (the reference construction only)."""
    import random
    fe = FuzzyExtractor(kbits=256, n=31)
    rng = random.Random(1)
    w = [rng.getrandbits(1) for _ in range(256 * 31)]
    kbits = [rng.getrandbits(1) for _ in range(256)]
    code = [b for b in kbits for _ in range(31)]
    helper = fe._to_bytes([a ^ b for a, b in zip(w, code)])
    noisy = [b ^ (1 if rng.random() < 0.05 else 0) for b in w]
    s = fe.rep(noisy, helper)
    assert s == fe._seed(kbits)
    return {"n": 31, "kbits": 256, "w": hx(fe._to_bytes(w)), "helper": hx(helper),
            "w_noisy": hx(fe._to_bytes(noisy)), "s": hx(s), "H_helper": hx(c.H(helper))}


def phase1_vectors() -> dict:
    ss_e, dh, ss_t, ss_g = fixed("ss_eph", 32), fixed("g_ab", 32), fixed("ss_T", 32), fixed("ss_G", 32)
    tr1 = fixed("tr1", 5000)
    k0 = _k0(ss_e, dh, ss_t, ss_g, tr1)
    fk_t, fk_g = _finish_keys(k0)
    fin_t, fin_g = c.mac(fk_t, c.H(tr1)), c.mac(fk_g, c.H(tr1))
    return {"ss_eph": hx(ss_e), "g_ab": hx(dh), "ss_T": hx(ss_t), "ss_G": hx(ss_g), "tr1": hx(tr1),
            "K0": hx(k0), "fk_T": hx(fk_t), "fk_G": hx(fk_g), "Fin_T": hx(fin_t), "Fin_G": hx(fin_g),
            "K_tun0": hx(export_key(k0, tr1, fin_t, fin_g, CURRENT)), "sid": hx(session_id(tr1, fin_t, fin_g)),
            "k_id": hx(c.hkdf(ss_g, b"ot-id", 32)), "hk": hx(c.hkdf(c.cat(ss_e, dh, ss_g), b"ot-hs", 32))}


def token_vector() -> dict:
    tok = Token(fixed("idT", 16), fixed("idG", 16), fixed("sid", 16), 4, fixed("nu", 16),
                frozenset({"cc", "rtx", "fec"}), 3, 40, c.H(fixed("b", 32)), fixed("nC", 16))
    enc = tok.encode()
    assert Token.decode(enc) == tok
    return {"fields": {"v": 2, "id_T": hx(tok.id_t), "id_G": hx(tok.id_g), "sid": hx(tok.sid), "ctx": 4,
                       "nu": hx(tok.nu), "caps": ["cc", "rtx", "fec"], "caps_bitmap": "0007",
                       "e_start": 3, "e_end": 40, "H_b": hx(tok.h_b), "n_C": hx(tok.n_c)},
            "encoding": hx(enc), "len": len(enc), "H_Tok": hx(tok.digest())}


def phase5_vectors() -> list[dict]:
    out = []
    for lam in (TUN, ACC):
        k_e, ss, ct = fixed(f"K_e-{lam}", 48), fixed(f"ss-{lam}", 32), fixed(f"ct-{lam}", 1088)
        id_s, id_t, sid, e1 = fixed("idS", 16), fixed("idT", 16), fixed("sid", 16), 7
        c_e = chain_value(k_e, lam)
        k1 = next_key(ss, c_e, lam, e1, id_s, id_t, ct, CURRENT)
        fk_t, fk_s = confirm_keys(k1, CURRENT)
        tr = confirm_transcript(lam, sid, e1, id_s, id_t, ct, CURRENT)
        tk = traffic_keys(k1)
        h_tok = fixed("htok", 48)
        out.append({
            "lambda": lam.decode(), "K_e": hx(k_e), "ss": hx(ss), "ct": hx(ct), "id_S": hx(id_s),
            "id_T": hx(id_t), "sid": hx(sid), "e_plus_1": e1, "c_e": hx(c_e), "K_next": hx(k1),
            "psid": hx(psid_of(k1)), "fk_T": hx(fk_t), "fk_S": hx(fk_s), "tr": hx(tr),
            "CONF_T": hx(c.mac(fk_t, c.H(tr))), "CONF_S": hx(c.mac(fk_s, c.H(tr))),
            "traffic": {"k_up": hx(tk.k_up), "iv_up": hx(tk.iv_up), "k_down": hx(tk.k_down), "iv_down": hx(tk.iv_down)},
            "H_Tok": hx(h_tok), "prepos_signed_part": hx(prepos_signed_part(lam, sid, e1, id_s, ct, id_t, h_tok)),
            "k_r": hx(c.hkdf(ss, b"ot-react", 32)),
            "acc_boot_chain_r0_from_K_e_as_Ktun": hx(acc_boot_chain(k_e, 0)),
            "acc_boot_chain_r1_from_K_e_as_Ktun": hx(acc_boot_chain(k_e, 1)),
            "prepos_signed_part_boot_r1": hx(prepos_signed_part(lam, sid, e1, id_s, ct, id_t, h_tok, 1)),
            "key_update_K_next": hx(key_update(k1)),
        })
    return out


def v05_vectors() -> dict:
    """Service descriptor (deterministic ML-DSA-65 signature) and token-set digest."""
    from dilithium_py.ml_dsa import ML_DSA_65
    xi = fixed("cp-xi", 32)
    pk, sk = ML_DSA_65.key_derive(xi)
    sd = ServiceDescriptor(fixed("idT", 16), "standard", frozenset({"cc", "ackpace"}), 50_000_000, 2**31)
    sig = ML_DSA_65.sign(sk, sd.tbs(), deterministic=True)
    sd = ServiceDescriptor(sd.id_t, sd.service_class, sd.link_caps, sd.rate_max_bps, sd.not_after, sig)
    assert sd.valid(pk) and ServiceDescriptor.decode(sd.encode()) == sd
    toks = [fixed(f"tok{i}", 140) for i in range(3)]
    return {"cp_xi": hx(xi), "cp_pk": hx(pk),
            "service_descriptor": {"tbs": hx(sd.tbs()), "encoding": hx(sd.encode()), "H_SD": hx(sd.digest())},
            "tokset_digest": {"tokens": [hx(t) for t in toks], "H_TokSet": hx(tokset_digest(toks)),
                              "H_empty_set": hx(tokset_digest([]))}}


def build() -> dict:
    return {
        "spec": "OrbitTrust v0.5",
        "encoding_notes": {
            "cat": "every field is length-prefixed with a 4-byte big-endian length (lp), then concatenated",
            "u32": "4-byte big-endian",
            "hkdf": "HKDF-SHA-384, empty salt; info strings as given; default L = 48",
            "mac": "HMAC-SHA-384 truncated to 16 bytes",
            "aead": "AES-256-GCM, key = first 32 bytes, 16-byte tag appended",
            "labels": "ot-chain||lambda is cat(b'ot-chain', lambda)",
        },
        "primitives": primitive_vectors(),
        "mlkem768": kem_vectors(),
        "mldsa44": dsa_vectors(44),
        "mldsa65": dsa_vectors(65),
        "device_keys": device_vectors(),
        "fuzzy_extractor_rep31": fe_vectors(),
        "phase1": phase1_vectors(),
        "token": token_vector(),
        "phase5": phase5_vectors(),
        "v05": v05_vectors(),
    }


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "vectors/orbittrust_vectors.json"
    import os
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    v = build()
    with open(out, "w") as f:
        json.dump(v, f, indent=1)
    print(f"wrote {out}: {sum(1 for _ in json.dumps(v))} bytes, sections {list(v)}")

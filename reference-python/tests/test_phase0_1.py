"""Phase 0 / 0S / 1 tests. IDs refer to spec Section 8."""
import pytest

from orbittrust import crypto as c
from orbittrust.identity import (Authority, BootError, ControlPlane, FuzzyExtractor, NodeKeyStore,
                                 PufDevice, ScheduleEntry, SimulatedSramPuf, check_cert, new_id)
from orbittrust.phase1 import (GatewayHandshakeServer, HandshakeError, PdkFlight1, Retry,
                               TerminalHandshake, run_handshake)
from orbittrust.profile import CURRENT, V041


# ------------------------------------------------------------------ crypto / KAT
def test_backends_interoperate():
    pytest.importorskip("kyber_py")
    seed = bytes(range(64))
    ek_o = c.kem_keygen(seed).ek
    c.set_backend("purepy")
    try:
        assert c.kem_keygen(seed).ek == ek_o
        kp = c.sig_keygen(44, bytes(32))
        sig = c.sign(kp, b"m")
    finally:
        c.set_backend("openssl")
    assert c.verify(44, kp.pk, b"m", sig)


def test_implicit_rejection_and_dk_integrity():
    kp = c.kem_keygen()
    ct, ss = c.kem_encaps(kp.ek)
    bad = bytes([ct[0] ^ 1]) + ct[1:]
    assert c.kem_decaps(kp, bad) != ss and len(c.kem_decaps(kp, bad)) == 32
    dk = c.expanded_dk(kp.seed)
    assert c.dk_integrity_ok(dk)
    assert not c.dk_integrity_ok(dk[:1200] + bytes([dk[1200] ^ 1]) + dk[1201:])


# ------------------------------------------------------------------ Phase 0 (PUF)
def test_enroll_boot_and_keys_match_cert(booted):
    d = booted()
    assert d.sig.pk == d.cert.sig_pk and d.kem.ek == d.cert.kem_ek and not d.safe_mode


def test_V4_helper_tamper_safe_mode_before_fe_rep(da, monkeypatch):
    d = PufDevice(new_id("T"))
    d.enroll(da)
    d.helper = bytes([d.helper[0] ^ 1]) + d.helper[1:]
    calls = []
    monkeypatch.setattr(d.fe, "rep", lambda *a: calls.append(1))
    with pytest.raises(BootError):
        d.boot()
    assert d.safe_mode and calls == []          # decoder never ran on manipulated helper data


def test_puf_too_noisy_retries_then_safe_mode(da):
    d = PufDevice(new_id("T"))
    d.enroll(da)
    d.puf.ber = 0.45
    with pytest.raises(BootError):
        d.boot()
    assert d.safe_mode and d.boot_attempts == 3


def test_T_P_fuzzy_extractor_reliability():
    """T-P-6 (reference code only): 200 boots at BER 8% all reproduce the key."""
    puf, fe = SimulatedSramPuf(ber=0.08), FuzzyExtractor()
    s, h = fe.gen(puf.read())
    assert all(fe.rep(puf.read(), h) == s for _ in range(200))


# ------------------------------------------------------------------ Phase 0S
def test_T_S_22_node_key_seu():
    ks = NodeKeyStore.generate()
    ct, ss = c.kem_encaps(ks.ek)
    ks.seeds[1] = bytes(64)                                    # one seed copy flipped: scrubbed
    assert ks.decaps(ct) == ss and ks.seeds.count(ks.seeds[0]) == 3
    dk = bytearray(ks.dk_expanded); dk[1200] ^= 1             # flip inside the embedded ek
    ks.dk_expanded = bytes(dk)
    assert ks.decaps(ct) == ss and ks.repairs == 2             # FIPS check catches, regenerated
    ks.seeds = [bytes(64), b"\1" * 64, ks.seeds[2]]          # two copies flipped, no majority
    ks.dk_expanded = bytes(2400)
    with pytest.raises(c.CryptoError):
        ks.decaps(ct)
    assert ks.failed


def test_R6_dk_pke_flip_needs_full_dk_tag():
    """A flip in dk_PKE passes the FIPS 203 hash check and silently gives a wrong ss (v0.4.3);
    the full-dk tag (R6) detects and repairs it."""
    for fips_only, expect_ok in ((True, False), (False, True)):
        ks = NodeKeyStore.generate(fips_check_only=fips_only)
        ct, ss = c.kem_encaps(ks.ek)
        dk = bytearray(ks.dk_expanded); dk[10] ^= 0x10
        ks.dk_expanded = bytes(dk)
        assert c.dk_integrity_ok(ks.dk_expanded)               # the FIPS check alone sees nothing
        assert (ks.decaps(ct) == ss) == expect_ok


def test_T_S_25_rotation_acceptance():
    ca = Authority("ca")
    cp = ControlPlane(ca)
    nk = c.sig_keygen(44)
    cert = ca.issue("node", new_id("S"), nk.pk)
    ks = NodeKeyStore.generate()
    good = c.sign(nk, c.cat(b"ot-ekrot", cert.subject, ks.ek, c.u32(100), c.u32(200)))
    assert cp.accept_rotation(cert, ks.ek, 100, 200, good, now=50)
    assert not cp.accept_rotation(cert, ks.ek, 100, 200, c.random_bytes(2420), now=50)   # bad sigma
    assert not cp.accept_rotation(cert, ks.ek, 100, 200, good, now=150)                  # t_from past
    rogue = Authority("rogue").issue("node", cert.subject, nk.pk)
    assert not cp.accept_rotation(rogue, ks.ek, 100, 200, good, now=50)                  # uncertified


def test_schedule_signature():
    ca = Authority("ca"); cp = ControlPlane(ca)
    s = cp.sign_schedule([ScheduleEntry(b"tun", 1, new_id("S"), b"x" * 1184, 0, 9)])
    assert s.valid(cp.pk) and not s.valid(Authority("x").pk)


# ------------------------------------------------------------------ Phase 1
@pytest.fixture
def p1(da, booted):
    t, g = booted("terminal"), booted("gateway")
    return da, t, g, GatewayHandshakeServer(g, da, {t.subject: t.cert})


@pytest.mark.parametrize("mode", ["pdk", "full"])
def test_phase1_agreement(p1, mode):
    da, t, g, srv = p1
    a, b = run_handshake(t, srv, da.pk, mode)
    assert a.k_tun0 == b.k_tun0 and a.sid == b.sid and a.peer == g.subject and b.peer == t.subject


def test_I8_retry_before_any_kem_work(p1):
    da, t, g, srv = p1
    th = TerminalHandshake(t, da.pk)
    m1 = th.start_pdk(g.cert)
    before = dict(c.COUNTERS.__dict__)
    r = srv.on_pdk1("10.9.9.9", m1)
    assert isinstance(r, Retry)
    assert c.COUNTERS.decaps == before["decaps"] and c.COUNTERS.encaps == before["encaps"]
    assert srv.bytes_sent_unvalidated <= 3 * srv.bytes_received_unvalidated


def test_T_S_12_identity_hiding(p1):
    da, t, g, srv = p1
    for mode in ("pdk", "full"):
        a, _ = run_handshake(t, srv, da.pk, mode)
        assert t.subject not in a.tr1                       # id_T never on the wire in clear
    # a fake P_G without dk_G cannot open the identity AEAD
    th = TerminalHandshake(t, da.pk)
    m1: PdkFlight1 = th.start_pdk(g.cert)
    fake = c.kem_keygen()
    with pytest.raises(c.CryptoError):
        c.aead_open(c.hkdf(c.kem_decaps(fake, m1.ct_g), b"ot-id", 32), m1.id_nonce, m1.core(), m1.enc_id)


def test_T_S_9_revoked_terminal_rejected(p1):
    da, t, g, srv = p1
    srv.rl = da.revoke(t.subject)
    with pytest.raises(HandshakeError):
        run_handshake(t, srv, da.pk, "pdk")


def test_finished_tamper_rejected(p1):
    da, t, g, srv = p1
    th = TerminalHandshake(t, da.pk)
    r = srv.on_pdk1("a", th.start_pdk(g.cert))
    m2 = srv.on_pdk1("a", th.start_pdk(g.cert, r.token))
    fin = th.on_pdk2(m2)
    fin.tag = bytes(16)
    with pytest.raises(HandshakeError):
        srv.on_fin_t(th.m1.n_t, fin)


def test_P9_export_separation(p1):
    da, t, g, srv = p1
    a, _ = run_handshake(t, srv, da.pk, "pdk", profile=CURRENT)
    assert a.k_tun0 != a.k0
    a, _ = run_handshake(t, srv, da.pk, "pdk", profile=V041)
    assert a.k_tun0 == a.k0


def test_P8_phase5_key_differs_from_phase1_key(world):
    assert world.g0_node.current_ek != world.G0.cert.kem_ek

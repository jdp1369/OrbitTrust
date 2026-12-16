"""Phase 5 handover tests (T-S-1 ... T-S-24, D2-D4, R1-R5)."""
from dataclasses import replace

import pytest

from orbittrust import crypto as c
from orbittrust.phase3 import Token
from orbittrust.phase5 import (ACC, F_MAX, R_MAX, TUN, ConfirmT, Reactive, clamp_cc, next_key,
                               prepos_signed_part, traffic_keys)
from orbittrust.profile import CURRENT, V043
from orbittrust.sim import World, check_invariants


def _prepos_and_handoff(w, lam=TUN):
    t = w.layers[lam].term
    s0, s1 = w.current_node(lam), w.node_for(lam, t.epoch + 1)
    p = t.prepos(t.epoch)
    return t, s0, s1, p, s0.on_prepos(w.T.subject, w.sid, p)


def test_proactive_handovers_and_traffic_keys(world):
    keys = []
    for _ in range(4):
        assert world.handover() == "proactive"
        keys.append(world.layers[TUN].term.k)
    assert len(set(keys)) == 4 and not check_invariants(world)
    tk = world.layers[TUN].term.current_traffic_keys()
    assert tk.k_up != tk.k_down and tk.iv_up != tk.iv_down


def test_T_S_1_forged_wrong_epoch_wrong_node_replay(world):
    t, s0, s1, p, h = _prepos_and_handoff(world)
    dec = s1.stats["decaps"]
    assert s1.on_handoff(s0.node_id, replace(h, sigma=c.random_bytes(2420))) is None    # forged
    assert s1.on_handoff(s0.node_id, replace(h, e1=2)) is None                          # wrong epoch
    s2 = world.node_for(TUN, 2)
    assert s2.on_handoff(s0.node_id, h) is None                                         # wrong id_S
    assert s1.stats["decaps"] == dec                                                    # verify before Decaps
    assert s1.on_handoff(s0.node_id, h) is not None
    world2 = World(n_epochs=4, seed=5)
    assert world2.handover() == "proactive"
    old = world2.isl_log[-1]
    s2b = world2.node_for(TUN, 2)
    assert s2b.on_handoff(world2.node_for(TUN, 1).node_id, replace(old, e1=2)) is None   # replayed old sigma


def test_T_S_2_flood_rate_limited(world):
    t, s0, s1, p, h = _prepos_and_handoff(world)
    flooder = world.spares[0].node_id                               # a corrupted node (ISL is authenticated)
    for _ in range(10 * R_MAX):
        s1.on_handoff(flooder, replace(h, sigma=c.random_bytes(2420)))
    assert s1.stats["verify"] <= R_MAX and s1.stats["dropped"] >= 9 * R_MAX
    assert world.handover() == "proactive"                          # the genuine HANDOFF is unaffected


def test_T_S_3_bad_confirms(world):
    t, s0, s1, p, h = _prepos_and_handoff(world)
    s1.on_handoff(s0.node_id, h)
    good = t.confirm()
    assert s1.on_confirm(ConfirmT(good.psid, bytes(16))) is None
    assert s1.on_confirm(ConfirmT(c.random_bytes(8), good.conf)) is None
    cs = s1.on_confirm(good)
    assert cs is not None and t.on_confirm_s(cs)
    assert s1.on_confirm(good) is None                              # replay after activation


def test_T_S_4_schedule_deviation_reactive(world):
    s_star = world.spares[0]
    assert world.reactive_handover(TUN, s_star)
    assert world.layers[TUN].term.serving == s_star.node_id
    assert world.handover() == "proactive"                          # next handover from S*
    assert not check_invariants(world)


def test_T_S_21_D4_prepos_loss_identical_retransmissions(world):
    t, s0, s1, p, h = _prepos_and_handoff(world)
    p2 = t.prepos(t.epoch)
    assert (p2.ct, p2.sigma) == (p.ct, p.sigma) and p2.seq == 1
    s1.on_handoff(s0.node_id, h)
    v, d = s1.stats["verify"], s1.stats["decaps"]
    for _ in range(3):
        s1.on_handoff(s0.node_id, s0.on_prepos(world.T.subject, world.sid, p2))
    assert (s1.stats["verify"], s1.stats["decaps"]) == (v, d) and len(s1.pending) == 1
    w = World(n_epochs=3, seed=9)
    assert w.handover(loss=1.0) == "reactive"                       # 4 losses: reactive path


def test_T_S_6_ct_bitflip_rejected_before_decaps(world):
    t, s0, s1, p, h = _prepos_and_handoff(world)
    d = s1.stats["decaps"]
    bad = bytearray(h.ct); bad[100] ^= 4
    assert s1.on_handoff(s0.node_id, replace(h, ct=bytes(bad))) is None and s1.stats["decaps"] == d


def test_T_S_6_dk_seu_corrected(world):
    t, s0, s1, p, h = _prepos_and_handoff(world)
    ks = s1.keys[s1.current_ek]
    ks.dk_expanded = bytes([ks.dk_expanded[5] ^ 1]) + ks.dk_expanded[1:]
    s1.on_handoff(s0.node_id, h)
    t.on_prepos_ack(s0.on_handoff_ack(s1.on_handoff(s0.node_id, h)))
    assert t.on_confirm_s(s1.on_confirm(t.confirm()))


def test_T_S_10_caps_escalation(world):
    t, s0, s1, p, h = _prepos_and_handoff(world)
    for tok in (replace(world.tok, caps=frozenset({"cc", "rtx", "fec", "ackpace", "reorder"})),
                replace(world.tok, e_end=10**6), replace(world.tok, sid=c.random_bytes(16))):
        assert s1.on_handoff(s0.node_id, replace(h, tok_bytes=tok.encode())) is None
    assert s1.on_handoff(s0.node_id, h) is not None


def test_T_S_11_misbinding_keys_differ(world):
    ss, ce, ct = c.random_bytes(32), c.random_bytes(48), c.random_bytes(1088)
    s = c.random_bytes(16)
    assert next_key(ss, ce, TUN, 1, s, world.T.subject, ct) != next_key(ss, ce, TUN, 1, s, world.A.subject, ct)


def test_T_S_16_V8_clamp():
    out = clamp_cc({"cwnd": 2**32, "rtt": 0, "pacing": float("nan")})
    assert out["cwnd"] == 8e6 and out["rtt"] == 0.004 and out["pacing"] == 10e6
    assert clamp_cc("garbage")["cwnd"] == 64_000.0
    assert clamp_cc({"cwnd": True})["cwnd"] == 64_000.0


def test_T_S_17_V9_prepos_needs_authenticated_epoch(world):
    from orbittrust.phase5 import RekeyError
    with pytest.raises(RekeyError):
        world.layers[TUN].term.prepos(auth_epoch=3)


def test_T_S_20_reactive_storm(world):
    s = world.node_for(TUN, 1)
    for _ in range(10 * F_MAX):
        s.on_reactive("203.0.113.9", Reactive(c.random_bytes(1088), c.random_bytes(12), c.random_bytes(2600)))
    assert s.stats["decaps"] <= F_MAX and s.stats["dropped"] >= 9 * F_MAX
    assert world.handover() == "proactive"


def test_T_S_23_onboard_layering(onboard):
    for _ in range(2):
        assert onboard.handover(ACC) == "proactive"
    sat = onboard.current_node(ACC)
    held = {s.lam for s in sat.sessions.values() if s.k is not None}
    assert held == {ACC}
    tun_k = onboard.layers[TUN].term.k
    assert all(s.k != tun_k for s in sat.sessions.values())
    assert not check_invariants(onboard)


def test_T_S_24_D3_ct_binding():
    ss, ce, s, t = c.random_bytes(32), c.random_bytes(48), c.random_bytes(16), c.random_bytes(16)
    assert next_key(ss, ce, TUN, 1, s, t, b"a" * 1088) != next_key(ss, ce, TUN, 1, s, t, b"b" * 1088)


def test_R1_layer_in_signature(onboard):
    """A tun-layer signature cannot authorize an acc-layer handover (lambda is signed)."""
    m_tun = prepos_signed_part(TUN, onboard.sid, 1, b"S" * 16, b"c" * 1088, onboard.T.subject, b"h" * 48)
    m_acc = prepos_signed_part(ACC, onboard.sid, 1, b"S" * 16, b"c" * 1088, onboard.T.subject, b"h" * 48)
    sig = c.sign(onboard.T.sig, m_tun)
    assert not c.verify(44, onboard.T.sig.pk, m_acc, sig)


def test_R3_R4_reactive_to_off_schedule_node(world):
    s_star = world.spares[1]
    assert world.sched.lookup(TUN, 1).node_id != s_star.node_id
    assert world.reactive_handover(TUN, s_star)


def test_R5_preemption_v043_vs_v044():
    for prof, expect in ((V043, False), (CURRENT, True)):
        w = World(prof, n_epochs=2, seed=3)
        t, s0, s1, p, h = _prepos_and_handoff(w)
        s1.on_handoff(w.spares[0].node_id, replace(h, c_e=c.random_bytes(48)))
        t.on_prepos_ack(s0.on_handoff_ack(s1.on_handoff(s0.node_id, h)))
        cs = s1.on_confirm(t.confirm())
        assert (cs is not None and t.on_confirm_s(cs)) == expect


def test_R5_sibling_bound_and_binding(world):
    t, s0, s1, p, h = _prepos_and_handoff(world)
    s1.on_handoff(s0.node_id, h)
    other_tok = replace(world.tok, n_c=c.random_bytes(16))
    assert s1.on_handoff(world.spares[0].node_id, replace(h, c_e=c.random_bytes(48), tok_bytes=other_tok.encode())) is None
    for _ in range(3 * R_MAX):
        s1.on_handoff(world.spares[0].node_id, replace(h, c_e=c.random_bytes(48)))
    assert len(s1.pending) <= 1 + R_MAX


def test_zeroization_after_grace(world):
    world.handover()
    t = world.layers[TUN].term
    assert t.old_keys
    t.end_grace()
    assert not t.old_keys
    g0 = world.g0_node
    assert all(s.k is None for s in g0.sessions.values())
    g0.end_keep()
    assert not g0.sessions

"""v0.5 design decisions: per-layer authorization, multiple clients, renewal and revocation,
fallback ladder with re-bootstrap, tentative schedule entries (top-2), key update (Alg. 5.7)."""
from dataclasses import replace

import pytest

from orbittrust import crypto as c
from orbittrust.identity import Authority, LINK_CAPS, ServiceDescriptor
from orbittrust.phase3 import Client, Delegate, Token, TokSet
from orbittrust.phase5 import (ACC, TUN, ReactReq, acc_boot_chain, auth_digest, key_update,
                               traffic_keys)
from orbittrust.profile import CURRENT, V044
from orbittrust.sim import Adversary, RawAuth, World, check_invariants


# ------------------------------------------------------------------ 1. per-layer authorization
def test_sd_roundtrip_and_signature():
    w = World(n_epochs=1, seed=30)
    b = w.sd.encode()
    assert ServiceDescriptor.decode(b) == w.sd and w.sd.valid(w.cp.pk)
    assert not replace(w.sd, link_caps=frozenset(LINK_CAPS)).valid(w.cp.pk)          # escalated
    assert not w.sd.valid(Authority("rogue").pk)                                      # wrong issuer
    assert not w.sd.valid(w.cp.pk, now=2**31 + 1)                                     # expired
    with pytest.raises(ValueError):
        ServiceDescriptor.decode(b + b"\0")


def test_acc_layer_comes_up_without_any_client():
    """The access layer binds SD_T, which exists from enrollment: no delegation is needed."""
    w = World(mode="onboard", n_epochs=3, seed=31)
    w.layers[ACC].term.auth = w.sd                   # (the TokSet is irrelevant on acc)
    assert w.bootstrap_acc()
    assert w.handover(ACC) == "proactive"
    sat = w.current_node(ACC)
    assert sat.caps_for(w.T.subject, w.sid, ACC) == w.sd.link_caps
    s = sat.sessions[(w.T.subject, w.sid, ACC)]
    assert s.tok_bytes == w.sd.encode()              # satellites hold SD_T, never a client token
    assert not check_invariants(w)


def test_acc_forged_sd_rejected_even_with_corrupt_terminal():
    w = World(mode="onboard", n_epochs=3, seed=32)
    assert w.bootstrap_acc()
    Adversary(w).corrupt_terminal(w.T)
    forged = w.escalated_auth(ACC)
    w.current_node(ACC).update_auth(w.T.subject, w.sid, ACC, forged)
    w.layers[ACC].term.auth = RawAuth(ACC, forged, CURRENT)
    assert w.handover(ACC) == "failed"               # sigma_T is fine, the SD signature is not
    assert not [v for v in check_invariants(w, strict_caps=True) if v.name == "INV-CAPS"]


def test_tun_empty_tokset_allowed():
    w = World(n_epochs=2, seed=33)
    w.tokset = TokSet([])
    w.current_node(TUN).update_auth(w.T.subject, w.sid, TUN, w.tokset.encode())
    w.layers[TUN].term.auth = w.tokset
    assert w.handover(TUN) == "proactive"
    assert w.current_node(TUN).caps_for(w.T.subject, w.sid, TUN) == frozenset()


# ------------------------------------------------------------------ 2. several clients
def test_two_clients_both_contexts_reach_next_gateway():
    w = World(n_epochs=3, seed=34)
    d2 = w.add_delegation({"cc", "ackpace"}, e_end=5)
    assert w.handover(TUN) == "proactive"
    caps = dict(w.current_node(TUN).caps_for(w.T.subject, w.sid, TUN))
    t2 = Token.decode(d2.tok_bytes)
    assert caps[t2.ctx] == frozenset({"cc", "ackpace"}) and caps[w.tok.ctx] == w.tok.caps
    assert not check_invariants(w)


def test_gateway_reverifies_each_client_signature():
    w = World(n_epochs=2, seed=35)
    nxt = w.node_for(TUN, 1)
    w.handover(TUN)
    assert nxt.stats["verify"] >= 2                  # sigma_T + sigma_C of the one client


def test_renewal_replaces_token_on_same_context():
    w = World(n_epochs=4, seed=36, e_end=1)
    old = next(iter(w.tokset.delegates()))
    tok = Token.decode(old.tok_bytes)
    new_tok = replace(tok, e_end=9, n_c=c.random_bytes(16))
    nd = Delegate(new_tok.encode(), c.sign(w.client.key, new_tok.encode()), w.client.cert)
    w.issued_tokens[nd.tok_bytes] = new_tok
    w.tokset.add(nd)
    assert len(w.tokset.delegates()) == 1
    w.current_node(TUN).update_auth(w.T.subject, w.sid, TUN, w.tokset.encode())
    assert w.handover(TUN) == "proactive" and w.handover(TUN) == "proactive"
    caps = dict(w.current_node(TUN).caps_for(w.T.subject, w.sid, TUN))
    assert caps[tok.ctx] == tok.caps                 # still valid at epoch 2 thanks to renewal


def test_expired_token_dropped_not_fatal():
    w = World(n_epochs=4, seed=37, e_end=1)
    assert w.handover(TUN) == "proactive"            # epoch 1: token valid
    assert w.handover(TUN) == "proactive"            # epoch 2: token expired, handover still works
    assert w.current_node(TUN).caps_for(w.T.subject, w.sid, TUN) == frozenset()


# ------------------------------------------------------------------ 3. revocation
def test_revoked_client_caps_dropped_handover_continues():
    w = World(n_epochs=2, seed=38)
    nxt = w.node_for(TUN, 1)
    assert nxt.update_rl(w.da.revoke(w.client.subject), clients=True)
    assert w.handover(TUN) == "proactive"
    assert nxt.caps_for(w.T.subject, w.sid, TUN) == frozenset()


def test_revoked_terminal_refused_at_next_handover():
    w = World(n_epochs=2, seed=39)
    nxt = w.node_for(TUN, 1)
    assert nxt.update_rl(w.da.revoke(w.T.subject), now=0)
    assert w.handover(TUN, now=1) == "failed"


def test_revocation_freshness_bound():
    w = World(n_epochs=3, seed=40)
    for nd in w.all_nodes.values():
        nd.max_rl_age = 5700                         # Delta_RL: about one orbit
        nd.update_rl(w.da.revoke(b"\0" * 16), now=0)
    assert w.handover(TUN, now=100) == "proactive"
    assert w.handover(TUN, now=6000) == "failed"      # node refuses: its list is too old
    assert w.node_for(TUN, 2).stats["stale_rl"] >= 1


def test_rl_must_be_signed_and_monotonic():
    w = World(n_epochs=1, seed=41)
    nd = w.node_for(TUN, 1)
    rl2 = w.da.revoke(b"x" * 16); rl1 = replace(rl2, seq=rl2.seq - 1)
    assert nd.update_rl(rl2) and not nd.update_rl(rl1)
    assert not nd.update_rl(Authority("rogue").revoke(b"y" * 16))


# ------------------------------------------------------------------ 4. fallback ladder
def test_rebootstrap_when_previous_satellite_unreachable():
    w = World(mode="onboard", n_epochs=4, seed=42)
    assert w.bootstrap_acc()
    assert w.handover(ACC) == "proactive"            # epoch 1 with S1
    s1 = w.current_node(ACC)
    s1.sessions.clear()                               # S1 unreachable / lost its state
    assert not w.reactive_handover(ACC, w.node_for(ACC, 2))     # step 2 (via S_e) fails
    w.layers[ACC].term.pending.clear()
    assert w.bootstrap_acc(w.node_for(ACC, 2))        # step 3: re-bootstrap through P_G, r = 1
    assert w.layers[ACC].term.epoch == 2 and w.boot_r == 1
    assert w.handover(ACC) == "proactive"            # and normal handovers resume
    assert not check_invariants(w, Adversary(w))


def test_bootstrap_counter_replay_rejected():
    w = World(mode="onboard", n_epochs=3, seed=43)
    assert w.bootstrap_acc()
    s0 = w.node_for(ACC, 0)
    old = w.air_log[-1]                               # the r = 0 bootstrap REACTIVE
    s0.reactive_count.clear()
    out = s0.on_reactive("198.51.100.9", old)
    assert out is not None
    _, rr = out
    assert w.g0_node.handoff_for_reactive(rr, s0.node_id) is None     # r = 0 already used


def test_only_gateway_may_bootstrap():
    w = World(mode="onboard", n_epochs=2, seed=44)
    rr = ReactReq(w.T.subject, w.sid, ACC, 0, w.node_for(ACC, 0).node_id, b"c" * 1088, b"s", b"h" * 48, boot_r=5)
    assert w.node_for(ACC, 1).handoff_for_reactive(rr, w.node_for(ACC, 0).node_id) is None


def test_boot_chain_depends_on_r_and_ktun():
    k = c.random_bytes(48)
    assert acc_boot_chain(k, 0) != acc_boot_chain(k, 1) != acc_boot_chain(c.random_bytes(48), 1)


# ------------------------------------------------------------------ top-2 (tentative entries)
def test_tentative_entry_alternate_overhead_is_proactive():
    w = World(n_epochs=3, seed=45, tentative_epochs=(1,))
    alt = w.spares[0]
    assert w.handover(TUN, actual=alt) == "proactive"
    assert w.layers[TUN].term.serving == alt.node_id
    assert not check_invariants(w)


def test_tentative_entry_primary_overhead_still_works():
    w = World(n_epochs=3, seed=46, tentative_epochs=(1,))
    assert w.handover(TUN) == "proactive"
    assert w.layers[TUN].term.serving == w.node_for(TUN, 1).node_id


def test_without_tentative_entry_deviation_needs_reactive():
    w = World(n_epochs=3, seed=47)
    assert w.handover(TUN, actual=w.spares[0]) == "reactive"


# ------------------------------------------------------------------ 5.7 key update
def test_key_update_ratchet():
    k = c.random_bytes(48)
    k1, k2 = key_update(k), key_update(key_update(k))
    assert len({k, k1, k2}) == 3
    assert traffic_keys(k1).k_up != traffic_keys(k).k_up
    assert key_update(k) == k1                       # both sides derive the same generation


# ------------------------------------------------------------------ v0.4.4 comparison
def test_v044_node_trusts_terminal_for_caps():
    w = World(V044, n_epochs=2, seed=48)
    Adversary(w).corrupt_terminal(w.T)
    forged = w.escalated_auth(TUN)
    w.current_node(TUN).update_auth(w.T.subject, w.sid, TUN, forged)
    w.layers[TUN].term.auth = RawAuth(TUN, forged, V044)
    assert w.handover(TUN) == "proactive"
    assert [v for v in check_invariants(w, strict_caps=True) if v.name == "INV-CAPS"]

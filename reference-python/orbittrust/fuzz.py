"""Randomized adversary. Each run builds a World and interleaves honest handovers (with loss and
schedule deviation) with adversary moves, checking every invariant after each step.

Adversary powers (a superset of the Tamarin threat model, with a leaky ISL added):
  - reads every HANDOFF on the ISL (learns ct, sigma_T, Tok and the chain value c_e)
  - reads every REACTIVE datagram on the air
  - corrupts nodes (key store and session state) and the second terminal A
  - injects HANDOFFs from corrupted nodes: own ciphertext, forged or replayed signatures, replayed
    genuine messages with a wrong chain value, escalated tokens, A re-signing T's ciphertext,
    old-epoch replays, bit flips
  - injects CONFIRMs: random, replayed, and forged under every key it can derive
  - injects REACTIVE datagrams: random, replayed to other nodes
  - closes its knowledge under the key schedule (Adversary.derive_all) for the secrecy check

Usage: python -m orbittrust.fuzz [runs] [steps] [profile]
"""
from __future__ import annotations

import random
import sys
from dataclasses import replace

from . import crypto as c
from .phase3 import Token
from .phase5 import (TUN, ACC, ConfirmT, Handoff, Reactive, RekeyError, confirm_keys, next_key,
                     prepos_signed_part, psid_of)
from .profile import CURRENT, Profile, V1, V02, V03_PRE_V2FIX, V04, V041, V043, V044
from . import profile as profiles
from .sim import Adversary, World, check_invariants


def _forge_confirm_for(nd, adv: Adversary, profile: Profile) -> int:
    """Send a valid-looking CONFIRM for every pending entry whose key the attacker knows."""
    sent = 0
    for slot, p in list(nd.pending.items()):
        if p.k in adv.keys:
            fk_t, _ = confirm_keys(p.k, profile)
            tr = nd._transcript(p)
            nd.on_confirm(ConfirmT(p.psid, c.mac(fk_t, c.H(tr))))
            sent += 1
    return sent


def run_one(seed: int, steps: int, profile: Profile, mode: str = "anchor") -> list:
    rng = random.Random(seed)
    w = World(profile, mode=mode, n_epochs=steps + 2, seed=seed)
    adv = Adversary(w)
    lam = TUN if mode == "anchor" else ACC
    if mode == "onboard":
        w.bootstrap_acc()
    honest_steps = 0
    trace = []
    w.tamper = lambda h, nxt: _tamper(rng, w, adv, h, nxt, profile, trace)
    for step in range(steps):
        t = w.layers[lam].term
        op = rng.choice(["honest", "honest", "honest", "deviate", "corrupt", "corruptA",
                         "inject", "inject", "inject", "confirm", "reactive", "corruptT", "t_escalate"])
        trace.append(op)
        try:
            if op == "honest" and t.epoch + 1 <= w.n:
                w.handover(lam, loss=rng.choice([0, 0, 0.3, 1.0]), ack_loss=rng.choice([0, 0.3]))
                honest_steps += 1
            elif op == "deviate" and w.spares:
                s_star = rng.choice(w.spares)
                if s_star.node_id != t.serving:
                    w.reactive_handover(lam, s_star)
            elif op == "corrupt" and len(w.corrupt_nodes) < 3:
                adv.corrupt_node(rng.choice(list(w.all_nodes.values())))
            elif op == "corruptA":
                adv.corrupt_terminal(w.A)
            elif op == "corruptT" and rng.random() < 0.3:
                adv.corrupt_terminal(w.T)                   # excuses authentication, not INV-CAPS in v0.5
            elif op == "t_escalate" and w.T.subject in w.corrupt_terms:
                from .sim import RawAuth
                forged = w.escalated_auth(lam)
                w.current_node(lam).update_auth(w.T.subject, w.sid, lam, forged)
                t.auth = RawAuth(lam, forged, profile)
            elif op == "inject":
                _inject_handoff(rng, w, adv, lam, profile)
            elif op == "confirm":
                nd = rng.choice(list(w.all_nodes.values()))
                if nd.by_psid and rng.random() < 0.5:
                    psid = rng.choice(list(nd.by_psid))
                    nd.on_confirm(ConfirmT(psid, c.random_bytes(16)))
                else:
                    nd.on_confirm(ConfirmT(c.random_bytes(8), c.random_bytes(16)))
            elif op == "reactive":
                nd = rng.choice(list(w.all_nodes.values()))
                if w.air_log and rng.random() < 0.6:
                    r = rng.choice(w.air_log)                   # replay to a (possibly different) node
                else:
                    r = Reactive(c.random_bytes(1088), c.random_bytes(12), c.random_bytes(2600))
                out = nd.on_reactive(f"203.0.113.{rng.randrange(4)}", r)
                if out is not None:
                    se_id, rr = out
                    se = w.all_nodes.get(se_id)
                    if se is not None:
                        h = se.handoff_for_reactive(rr, nd.node_id)
                        if h is not None:
                            w.isl_log.append(h)
                            nd.on_handoff(se_id, h)
        except RekeyError:
            pass
        # leaky ISL: the attacker learns everything carried on it
        for h in w.isl_log:
            adv.observe_ct(h.ct)
            adv.learn_chain(h.c_e, h.lam, h.e1)
        for r in w.air_log:
            adv.observe_ct(r.ct)
        adv.derive_all()
        for nd in w.all_nodes.values():
            if not nd.corrupted:
                _forge_confirm_for(nd, adv, profile)
        viol = check_invariants(w, adv)
        if viol:
            return [(seed, step, trace, v) for v in viol]
    return []


def _inject_handoff(rng, w: World, adv: Adversary, lam: bytes, profile: Profile) -> None:
    bad = [w.all_nodes[i] for i in w.corrupt_nodes]
    if not bad:
        return
    X = rng.choice(bad)
    t = w.layers[lam].term
    e1 = t.epoch + 1
    sched_next = w.sched.lookup(lam, e1)
    if sched_next is not None and rng.random() < 0.7 and sched_next.node_id != X.node_id:
        target = w.all_nodes[sched_next.node_id]
    else:
        target = rng.choice([n for n in w.all_nodes.values() if n is not X])
    kind = rng.choice(["own_ct", "replay_wrong_c", "escalate", "resign_A", "old_epoch", "bitflip"])
    tok_b = w.auth_for(lam).encode()
    if kind == "own_ct":
        ct, ss = adv.own_encaps(target.current_ek)
        c_fake = c.random_bytes(48)
        adv.learn_chain(c_fake, lam, e1)
        sig = c.random_bytes(2420) if profile.sign_prepos else b""
        if rng.random() < 0.5 and w.isl_log:                     # replay some genuine sigma
            sig = rng.choice(w.isl_log).sigma
        h = Handoff(w.T.subject, w.sid, lam, e1, ct, sig, c_fake, tok_b if profile.carry_token else b"",
                    {}, legacy_caps=w.tok.caps, legacy_h_tok=w.tok.digest())
    elif not w.isl_log:
        return
    else:
        g = rng.choice(w.isl_log)
        if kind == "replay_wrong_c":
            c_fake = c.random_bytes(48)
            adv.learn_chain(c_fake, g.lam, g.e1)
            h = replace(g, c_e=c_fake)
        elif kind == "escalate":
            h = replace(g, tok_bytes=w.escalated_auth(g.lam) if profile.carry_token else b"",
                        legacy_caps=frozenset({"cc", "rtx", "fec", "ackpace", "reorder"}))
        elif kind == "resign_A":
            if w.A.subject not in w.corrupt_terms:
                return
            h = _resign_A(w, adv, profile, g.lam, g.e1, target.node_id, g.ct, g.c_e)
        elif kind == "old_epoch":
            h = g
        else:
            ct = bytearray(g.ct)
            ct[rng.randrange(len(ct))] ^= 1 << rng.randrange(8)
            h = replace(g, ct=bytes(ct))
    target.on_handoff(X.node_id, h)
    w.isl_log.append(h)


def _tamper(rng, w: World, adv: Adversary, h: Handoff, nxt, profile: Profile, trace: list):
    """What a corrupted S_e does with T's HANDOFF before sending it on."""
    kind = rng.choice(["pass", "escalate", "resign_A", "wrong_c", "own_ct", "drop"])
    trace.append("tamper:" + kind)
    if kind == "pass":
        return h
    if kind == "drop":
        return None
    if kind == "escalate":
        return replace(h, tok_bytes=w.escalated_auth(h.lam) if profile.carry_token else b"",
                       legacy_caps=frozenset({"cc", "rtx", "fec", "ackpace", "reorder"}))
    if kind == "wrong_c":
        c_fake = c.random_bytes(48)
        adv.learn_chain(c_fake, h.lam, h.e1)
        return replace(h, c_e=c_fake)
    if kind == "own_ct":
        ct, _ = adv.own_encaps(nxt.current_ek)
        return replace(h, ct=ct)
    adv.corrupt_terminal(w.A)                       # resign_A needs a corrupted second terminal
    return _resign_A(w, adv, profile, h.lam, h.e1, nxt.node_id, h.ct, h.c_e)


def _resign_A(w: World, adv: Adversary, profile: Profile, lam, e1, node_id, ct, c_e) -> Handoff:
    """Corrupted terminal A signs T's ciphertext under its own legitimate authorization (V2 shape)."""
    from .phase5 import auth_digest
    from .sim import auth_of_A
    auth_a = auth_of_A(w, lam)
    sid_a = Token.decode(auth_a).sid if not profile.layer_auth else c.random_bytes(16)
    h_auth = auth_digest(lam, auth_a, profile)
    sig = c.sign(adv.term_keys[w.A.subject],
                 prepos_signed_part(lam, sid_a, e1, node_id, ct, w.A.subject, h_auth))
    return Handoff(w.A.subject, sid_a, lam, e1, ct, sig, c_e, auth_a, {},
                   legacy_caps=frozenset({"cc"}), legacy_h_tok=h_auth)


PROFILES = {p.name: p for p in [V1, V02, V03_PRE_V2FIX, V04, V041, V043, V044, CURRENT]}


def campaign(profile: Profile, runs: int, steps: int, mode: str = "anchor", seed0: int = 0) -> dict:
    found: dict[str, int] = {}
    first = {}
    for r in range(runs):
        for (seed, step, trace, v) in run_one(seed0 + r, steps, profile, mode):
            found[v.name] = found.get(v.name, 0) + 1
            first.setdefault(v.name, (seed, step, trace[-6:], v.detail))
    return {"profile": profile.name, "mode": mode, "runs": runs, "steps": steps, "violations": found,
            "examples": first}


if __name__ == "__main__":
    runs = int(sys.argv[1]) if len(sys.argv) > 1 else 30
    steps = int(sys.argv[2]) if len(sys.argv) > 2 else 12
    names = sys.argv[3:] or list(PROFILES)
    for name in names:
        for mode in ("anchor", "onboard"):
            res = campaign(PROFILES[name], runs, steps, mode)
            print(f"{res['profile']:18} {mode:8} runs={runs} steps={steps} violations={res['violations'] or 'none'}")
            for k, (seed, step, tr, d) in res["examples"].items():
                print(f"    {k}: seed {seed} step {step} after {tr}: {d}")

"""Executable versions of every attack found during the design (I1, V1, V2, V13, P1, P9) and the
one found while implementing (R5). Each function runs the attack against a given profile and
returns an AttackResult; `succeeded` is decided by the runtime invariants or by a distinguisher's
measured advantage, never by the attack code's own claim.

Run `python -m orbittrust.attacks` for the table: every attack must succeed against the profile
in which it was found and fail against the current profile.
"""
from __future__ import annotations

from dataclasses import dataclass, replace

from . import crypto as c
from .phase1 import run_handshake
from .phase3 import Client, ProxyContextTable, Token, make_gateway_mirror
from .phase5 import (TUN, ConfirmT, Handoff, confirm_keys, confirm_transcript, next_key, psid_of,
                     traffic_keys)
from .profile import (CURRENT, NO_PROXY_AUTH, V02, V03_PRE_V2FIX, V04, V041, V043, V044, V1, Profile)
from .sim import Adversary, World, check_invariants


@dataclass
class AttackResult:
    attack: str
    profile: str
    succeeded: bool
    detail: str


def _forge_confirm(adv_k: bytes, lam, sid, e1, id_s, id_t, ct, profile) -> ConfirmT:
    fk_t, _ = confirm_keys(adv_k, profile)
    return ConfirmT(psid_of(adv_k), c.mac(fk_t, c.H(confirm_transcript(lam, sid, e1, id_s, id_t, ct, profile))))


# ============================================================================ I1
def attack_i1(profile: Profile) -> AttackResult:
    """A corrupted off-path node X injects a HANDOFF for T with its own ciphertext and chain value,
    then sends CONFIRM. It also tries the stronger variant of replaying T's genuine signature."""
    w = World(profile, n_epochs=2, seed=11)
    adv = Adversary(w)
    X = w.spares[0]
    adv.corrupt_node(X)
    s1 = w.node_for(TUN, 1)
    e1, sid = 1, w.sid                          # sid is visible in Phase 1 transcripts / headers
    ct, ss = adv.own_encaps(s1.current_ek)
    c_fake = c.random_bytes(48)
    adv.learn_chain(c_fake, TUN, e1)
    tok_b = w.auth_for(TUN).encode()            # assume the attacker learned A_tun (worst case)
    sigma = b"" if not profile.sign_prepos else c.random_bytes(2420)
    h = Handoff(w.T.subject, sid, TUN, e1, ct, sigma, c_fake,
                tok_b if profile.carry_token else b"", {},
                legacy_caps=w.tok.caps, legacy_h_tok=w.tok.digest())
    s1.on_handoff(X.node_id, h)
    k = next_key(ss, c_fake, TUN, e1, s1.node_id, w.T.subject, ct, profile)
    s1.on_confirm(_forge_confirm(k, TUN, sid, e1, s1.node_id, w.T.subject, ct, profile))
    viol = [v for v in check_invariants(w, adv) if v.name == "INV-AUTH-T"]
    return AttackResult("I1 terminal impersonation", profile.name, bool(viol),
                        viol[0].detail if viol else f"HANDOFF rejected ({s1.stats['rejected']} rejected)")


# ============================================================================ V1
def attack_v1(profile: Profile) -> AttackResult:
    """A corrupted S_e forwards T's genuine sigma_T with escalated capabilities and a later e_end."""
    w = World(profile, n_epochs=2, seed=12, caps={"cc"}, e_end=3)
    adv = Adversary(w)
    t = w.layers[TUN].term
    s0, s1 = w.node_for(TUN, 0), w.node_for(TUN, 1)
    adv.corrupt_node(s0)
    p = t.prepos(0)
    h = s0.on_prepos(w.T.subject, w.sid, p)
    allc = frozenset({"cc", "rtx", "fec", "ackpace", "reorder"})
    h = replace(h, tok_bytes=w.escalated_auth(TUN) if profile.carry_token else b"", legacy_caps=allc)
    ack = s1.on_handoff(s0.node_id, h)
    if ack:
        t.on_prepos_ack(s0.on_handoff_ack(ack))
        cs = s1.on_confirm(t.confirm())
        if cs:
            t.on_confirm_s(cs)
    viol = [v for v in check_invariants(w, adv) if v.name == "INV-CAPS"]
    return AttackResult("V1 capability escalation", profile.name, bool(viol),
                        viol[0].detail if viol else "escalated token rejected (sigma_T over H(Tok))")


# ============================================================================ V2
def attack_v2(profile: Profile) -> AttackResult:
    """Corrupted S_e and corrupted terminal A: A re-signs T's ciphertext as its own; S_e sends that
    HANDOFF instead of T's. T's CONFIRM then lands on A's session (unknown key-share)."""
    w = World(profile, n_epochs=2, seed=13)
    adv = Adversary(w)
    t = w.layers[TUN].term
    s0, s1 = w.node_for(TUN, 0), w.node_for(TUN, 1)
    adv.corrupt_node(s0)
    adv.corrupt_terminal(w.A)
    p = t.prepos(0)
    h_t = s0.on_prepos(w.T.subject, w.sid, p)           # S_e sees ct and c_e; drops T's HANDOFF
    from .phase5 import prepos_signed_part, auth_digest
    from .sim import auth_of_A
    auth_a = auth_of_A(w, TUN)                          # A's own, legitimate authorization
    sid_a = Token.decode(auth_a).sid if not profile.layer_auth else c.random_bytes(16)
    h_auth = auth_digest(TUN, auth_a, profile)
    sig_a = c.sign(adv.term_keys[w.A.subject],
                   prepos_signed_part(TUN, sid_a, 1, s1.node_id, p.ct, w.A.subject, h_auth))
    h_a = Handoff(w.A.subject, sid_a, TUN, 1, p.ct, sig_a, h_t.c_e, auth_a, {},
                  legacy_caps=frozenset({"cc"}), legacy_h_tok=h_auth)
    ack = s1.on_handoff(s0.node_id, h_a)
    if ack:
        t.on_prepos_ack(s0.on_handoff_ack(ack))
        cs = s1.on_confirm(t.confirm())
        if cs:
            t.on_confirm_s(cs)
    viol = [v for v in check_invariants(w, adv) if v.name == "INV-MISB"]
    return AttackResult("V2 identity misbinding", profile.name, bool(viol),
                        viol[0].detail if viol else "A's key differs from T's; T's CONFIRM matched nothing")


# ============================================================================ V13
def attack_v13(profile: Profile) -> AttackResult:
    """Attacker client M opens its own context at P_T and pushes (ctx, nu) to victim client V."""
    w = World(profile, n_epochs=1, seed=14)
    M = Client(w.da, b"M" * 16)
    m_conn = M.connect(w.pt)
    m_ctx, m_nu = w.pt.open_context(m_conn)
    V = Client(w.da, b"V" * 16)
    v_conn = V.connect(w.pt)
    ctx, d = V.delegate(v_conn, w.b, {"cc", "rtx", "fec"}, 0, 3, profile, offered_ctx=(m_ctx, m_nu))
    w.pt.accept(d, 0)
    co = w.pt.contexts[m_ctx]
    stolen = bool(co.caps) and co.caps_owner != co.owner
    return AttackResult("V13 delegation hijack", profile.name, stolen,
                        f"victim's caps {sorted(co.caps)} enabled on attacker's context" if stolen
                        else "victim ignored injected context; delegated its own context")


# ============================================================================ T1 (closed in v0.5)
def attack_t1(profile: Profile) -> AttackResult:
    """A corrupted terminal grants capabilities nobody issued: it tells its current node a
    changed authorization (as a client join or renewal would) with every capability on, signs
    the next PREPOS over it, and hands over. Up to v0.4.4 nodes trusted sigma_T for this (the
    capability lemma excused a corrupted terminal); in v0.5 the next node checks the client
    signatures (tun) or the operator's (acc) itself."""
    from .sim import RawAuth
    w = World(profile, n_epochs=2, seed=18)
    adv = Adversary(w)
    adv.corrupt_terminal(w.T)
    t = w.layers[TUN].term
    forged = w.escalated_auth(TUN)
    w.current_node(TUN).update_auth(w.T.subject, w.sid, TUN, forged)
    t.auth = RawAuth(TUN, forged, profile)
    w.handover(TUN)
    viol = [v for v in check_invariants(w, adv, strict_caps=True) if v.name == "INV-CAPS"]
    s1 = w.node_for(TUN, 1)
    return AttackResult("T1 corrupted terminal self-escalation", profile.name, bool(viol),
                        viol[0].detail if viol else
                        f"next node checked the client signature; applied caps {sorted(map(str, s1.caps_for(w.T.subject, w.sid, TUN)))}")


# ============================================================================ distinguishers (P1, P9)
def _advantage(trials: int, real_or_random) -> float:
    import random
    rng = random.Random(7)
    correct = 0
    for _ in range(trials):
        b = rng.getrandbits(1)
        correct += real_or_random(b) == b
    return abs(2 * correct / trials - 1)


def attack_p1(profile: Profile, trials: int = 2000) -> AttackResult:
    """Key-indistinguishability game for the epoch key. Challenger gives the attacker the session key
    of the design (K_{e+1} for v0.4, where CONFIRM is MAC'd under it; the traffic bundle for v0.4.1+)
    or a random string, plus the public CONFIRM. Attacker: recompute CONFIRM under the candidate."""
    w = World(profile, n_epochs=1, seed=15)
    t = w.layers[TUN].term
    s0, s1 = w.node_for(TUN, 0), w.node_for(TUN, 1)
    p = t.prepos(0)
    t.on_prepos_ack(s0.on_handoff_ack(s1.on_handoff(s0.node_id, s0.on_prepos(w.T.subject, w.sid, p))))
    conf = t.confirm()
    k = t.pending[1].k
    tr = c.H(confirm_transcript(TUN, w.sid, 1, s1.node_id, w.T.subject, p.ct, profile))
    tested = k if not profile.conf_key_sep else traffic_keys(k).k_up + traffic_keys(k).k_down

    def game(b: int) -> int:
        cand = tested if b == 1 else c.random_bytes(len(tested))
        guess_key = cand if not profile.conf_key_sep else cand[:48]
        return 1 if c.mac_verify(confirm_keys(guess_key, profile)[0], tr, conf.conf) else 0

    adv = _advantage(trials, game)
    return AttackResult("P1 CONFIRM under session key", profile.name, adv > 0.2,
                        f"distinguishing advantage {adv:.2f} over {trials} trials")


def attack_p9(profile: Profile, trials: int = 2000) -> AttackResult:
    """Same game for the key Phase 1 exports to Phase 5, using the public Fin_T."""
    w = World(profile, n_epochs=1, seed=16)
    res = w.p1
    fk_t = lambda k: c.hkdf(k, b"ot-fin-T")

    def game(b: int) -> int:
        cand = res.k_tun0 if b == 1 else c.random_bytes(48)
        return 1 if c.mac_verify(fk_t(cand), c.H(res.tr1), res.fin_t) else 0

    adv = _advantage(trials, game)
    return AttackResult("P9 exported key = Finished key parent", profile.name, adv > 0.2,
                        f"distinguishing advantage {adv:.2f} over {trials} trials")


# ============================================================================ R5 (found in implementation)
def attack_r5(profile: Profile) -> AttackResult:
    """Pending-slot pre-emption. The attacker reads one genuine HANDOFF on a leaky ISL and, from an
    off-path corrupted node, injects a copy with a wrong chain value before the real one arrives.
    v0.4.3 then treats the genuine HANDOFF as a retransmission (idempotence on H(ct) alone), so the
    proactive handover can never confirm. Denial of service only; the reactive path recovers."""
    w = World(profile, n_epochs=2, seed=17)
    adv = Adversary(w)
    X = w.spares[0]
    adv.corrupt_node(X)
    t = w.layers[TUN].term
    s0, s1 = w.node_for(TUN, 0), w.node_for(TUN, 1)
    p = t.prepos(0)
    h = s0.on_prepos(w.T.subject, w.sid, p)              # observed on the leaky ISL
    s1.on_handoff(X.node_id, replace(h, c_e=c.random_bytes(48)))
    ack = s1.on_handoff(s0.node_id, h)
    t.on_prepos_ack(s0.on_handoff_ack(ack))
    cs = s1.on_confirm(t.confirm())
    ok = cs is not None and t.on_confirm_s(cs)
    viol = check_invariants(w, adv)
    return AttackResult("R5 pending-slot pre-emption (DoS)", profile.name, not ok,
                        ("proactive handover blocked; reactive path needed" if not ok else
                         "genuine HANDOFF kept as a sibling entry; CONFIRM succeeded")
                        + (f"; invariant violations: {[v.name for v in viol]}" if viol else "; no safety violation"))


ATTACKS = [
    (attack_i1, V1), (attack_v1, V02), (attack_v2, V03_PRE_V2FIX), (attack_v13, NO_PROXY_AUTH),
    (attack_p1, V04), (attack_p9, V041), (attack_r5, V043), (attack_t1, V044),
]


def run_table(current: Profile = CURRENT) -> list[tuple[AttackResult, AttackResult]]:
    return [(fn(old), fn(current)) for fn, old in ATTACKS]


if __name__ == "__main__":
    ok = True
    print(f"{'attack':42} {'vulnerable profile':26} {'current (' + CURRENT.name + ')':22}")
    for old, new in run_table():
        good = old.succeeded and not new.succeeded
        ok &= good
        print(f"{old.attack:42} {old.profile + (': BROKEN' if old.succeeded else ': not reproduced'):26} "
              f"{'blocked' if not new.succeeded else 'STILL WORKS':22} {'ok' if good else 'MISMATCH'}")
        print(f"    old: {old.detail}\n    new: {new.detail}")
    raise SystemExit(0 if ok else 1)

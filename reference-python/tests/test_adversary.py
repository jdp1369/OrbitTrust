"""The attack replays, the randomized adversary, and a mutation test of the checker itself."""
import pytest

from orbittrust import attacks, fuzz, phase5, sim
from orbittrust.profile import CURRENT, V1, V02, V03_PRE_V2FIX


@pytest.mark.parametrize("fn,old", attacks.ATTACKS, ids=[f.__name__ for f, _ in attacks.ATTACKS])
def test_attack_breaks_old_and_fails_on_current(fn, old):
    assert fn(old).succeeded, f"{fn.__name__} should reproduce on {old.name}"
    assert not fn(CURRENT).succeeded, f"{fn.__name__} must fail on {CURRENT.name}"


@pytest.mark.parametrize("mode", ["anchor", "onboard"])
def test_fuzz_current_no_violations(mode):
    assert fuzz.campaign(CURRENT, runs=8, steps=12, mode=mode)["violations"] == {}


def test_fuzz_has_teeth():
    found = {}
    for prof in (V1, V02, V03_PRE_V2FIX):
        found.update(fuzz.campaign(prof, runs=25, steps=14)["violations"])
    assert {"INV-AUTH-T", "INV-CAPS", "INV-MISB"} <= set(found)


def test_secrecy_checker_detects_a_broken_kdf(monkeypatch):
    """Mutation: K_{e+1} that ignores ss. A corrupted S_e then knows the next key; INV-SEC must fire."""
    real = phase5.next_key
    monkeypatch.setattr(phase5, "next_key", lambda ss, *a, **k: real(b"\0" * 32, *a, **k))
    monkeypatch.setattr(sim, "next_key", lambda ss, *a, **k: real(b"\0" * 32, *a, **k))
    w = sim.World(CURRENT, n_epochs=2, seed=4)
    adv = sim.Adversary(w)
    adv.corrupt_node(w.node_for(phase5.TUN, 0))
    w.handover()
    adv.ss.update({h: b"\0" * 32 for h in list(adv.cts)})
    for h in w.isl_log:
        adv.observe_ct(h.ct)
        adv.ss[__import__("orbittrust.crypto", fromlist=["H"]).H(h.ct)] = b"\0" * 32
    names = {v.name for v in sim.check_invariants(w, adv)}
    assert "INV-SEC" in names

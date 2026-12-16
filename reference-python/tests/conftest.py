import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest

from orbittrust.identity import Authority, PufDevice, new_id
from orbittrust.sim import World


@pytest.fixture
def world():
    return World(n_epochs=4, seed=1)


@pytest.fixture
def onboard():
    w = World(mode="onboard", n_epochs=3, seed=2)
    assert w.bootstrap_acc()
    return w


@pytest.fixture
def da():
    return Authority("DA")


@pytest.fixture
def booted(da):
    def make(kind="terminal"):
        d = PufDevice(new_id(kind[0].upper()))
        d.enroll(da, kind)
        d.boot()
        return d
    return make

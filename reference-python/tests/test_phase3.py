"""Phase 2/3 delegation tests."""
from dataclasses import replace

import pytest

from orbittrust import crypto as c
from orbittrust.phase3 import Client, DelegationError, Server, Token, varint
from orbittrust.profile import CURRENT, NO_PROXY_AUTH


def test_token_canonical_roundtrip(world):
    enc = world.tok.encode()
    assert Token.decode(enc) == world.tok and len(enc) == 1 + 16 * 3 + 1 + 16 + 2 + 8 + 48 + 16


def test_token_non_canonical_rejected(world):
    enc = world.tok.encode()
    i = 1 + 48
    long_ctx = enc[:i] + (world.tok.ctx | 0x4000).to_bytes(2, "big") + enc[i + 1:]   # non-minimal varint
    with pytest.raises(DelegationError):
        Token.decode(long_ctx)
    with pytest.raises(DelegationError):
        Token.decode(enc + b"\0")                                                    # trailing byte
    bad_caps = enc[:i + 17] + b"\x80\x00" + enc[i + 19:]                             # reserved bit
    with pytest.raises(DelegationError):
        Token.decode(bad_caps)


def test_T_S_19_context_id_reuse(world):
    conn = world.conn
    ctx, d = world.client.delegate(conn, world.b, {"cc"}, 0, 3)
    world.pt.close_context(ctx)
    world.pt.reopen_same_id(ctx, conn)
    with pytest.raises(DelegationError):
        world.pt.accept(d, 0)


def test_T_S_17_epoch_window(world):
    _, d = world.client.delegate(world.conn, world.b, {"cc"}, 2, 3)
    with pytest.raises(DelegationError):
        world.pt.accept(d, 1)
    with pytest.raises(DelegationError):
        world.pt.accept(d, 4)
    world.pt.accept(d, 2)


def test_wrong_proxy_and_bad_signature(world):
    _, d = world.client.delegate(world.conn, world.b, {"cc"}, 0, 3)
    other = world.pt.__class__(b"Z" * 16, world.pt.id_t, world.pt.id_g, world.sid, world.da.pk)
    other.contexts = world.pt.contexts
    with pytest.raises(DelegationError):
        other.accept(d, 0)
    with pytest.raises(DelegationError):
        world.pt.accept(replace(d, sigma_c=c.random_bytes(3309)), 0)


def test_revoked_client(world):
    _, d = world.client.delegate(world.conn, world.b, {"cc"}, 0, 3)
    world.pt.rl = world.da.revoke(world.client.subject)
    with pytest.raises(DelegationError):
        world.pt.accept(d, 0)


def test_I4_P6_server_binding(world):
    _, d = world.client.delegate(world.conn, world.b, {"cc"}, 0, 3)
    assert Server(world.b).on_ot_delegation(d.tok_bytes)
    assert not Server(c.random_bytes(32)).on_ot_delegation(d.tok_bytes)   # token from another session


def test_A_T8_unauthenticated_proxy_refused(world):
    conn = world.client.connect(world.pt, authenticated=False)
    with pytest.raises(DelegationError):
        world.client.delegate(conn, world.b, {"cc"}, 0, 3)


def test_T_S_26_V13_delegation_hijack(world):
    m_ctx, m_nu = world.pt.open_context(Client(world.da, b"M" * 16).connect(world.pt))
    v = Client(world.da, b"V" * 16)
    ctx, d = v.delegate(v.connect(world.pt), world.b, {"cc", "rtx"}, 0, 3, CURRENT, offered_ctx=(m_ctx, m_nu))
    world.pt.accept(d, 0)
    assert ctx != m_ctx and not world.pt.contexts[m_ctx].caps
    ctx, d = v.delegate(v.connect(world.pt), world.b, {"cc", "rtx"}, 0, 3, NO_PROXY_AUTH, offered_ctx=(m_ctx, m_nu))
    world.pt.accept(d, 0)
    assert world.pt.contexts[m_ctx].caps          # the old design hands the caps to the attacker


def test_6_1_expiry_drops_caps(world):
    world.pt.expire(10**6)
    assert all(not x.caps for x in world.pt.contexts.values())


def test_varint_sizes():
    assert [len(varint(n)) for n in (0, 63, 64, 16383, 16384, 2**30)] == [1, 1, 2, 2, 4, 8]

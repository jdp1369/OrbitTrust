"""Message-size and operation-count report from real protocol runs, compared with spec Section 6.1.

Sizes of Phase 1 flights use the reference encoding (each field with a 4-byte length prefix), so
they are an upper bound on a QUIC encoding by a few tens of bytes. Phase 3/5 sizes follow the
Section 6.2 wire formats.

Usage: python -m orbittrust.sizes
"""
from __future__ import annotations

from . import crypto as c
from .phase1 import GatewayHandshakeServer, Retry, TerminalHandshake
from .phase5 import TUN, ACC
from .sim import World

SPEC_6_1 = {"PREPOS": 3572, "HANDOFF": 3980, "CONFIRM overhead": 24, "DELEGATE": 3500,
            "PREPOS-ACK": 48, "REACTIVE": 3600}


def phase1_sizes(w: World) -> dict:
    out = {}
    srv = GatewayHandshakeServer(w.G0, w.da, w.directory)
    th = TerminalHandshake(w.T, w.da.pk)
    r = srv.on_pdk1("a", th.start_pdk(w.G0.cert))
    m1 = th.start_pdk(w.G0.cert, r.token)
    m2 = srv.on_pdk1("a", m1)
    f = th.on_pdk2(m2)
    out["PDK flight 1 (T->G)"] = len(m1.encode())
    out["PDK flight 2 (G->T)"] = len(m2.encode())
    out["Finished"] = len(f.encode())
    th = TerminalHandshake(w.T, w.da.pk)
    r = srv.on_full1("b", th.start_full())
    m1 = th.start_full(r.token)
    m2 = srv.on_full1("b", m1)
    m3 = th.on_full2(m2)
    m4 = srv.on_full3(m1.n_t, m3)
    out["full flight 1 (T->G)"] = len(m1.encode())
    out["full flight 2 (G->T, with Cert_G)"] = len(m2.encode())
    out["full flight 3 (T->G)"] = len(m3.encode())
    out["full flight 4 (G->T)"] = len(m4.encode())
    out["Retry"] = len(r.encode())
    return out


def phase5_sizes(w: World) -> dict:
    t = w.layers[TUN].term
    s0, s1 = w.current_node(TUN), w.node_for(TUN, 1)
    p = t.prepos(0)
    h = s0.on_prepos(w.T.subject, w.sid, p)
    ack = s1.on_handoff(s0.node_id, h)
    pa = s0.on_handoff_ack(ack)
    conf = t.confirm()
    r = t.reactive(w.spares[0].node_id, w.spares[0].current_ek, s0.node_id)
    _, d = w.client.delegate(w.conn, w.b, {"cc"}, 0, 3)
    from .phase3 import TokSet
    from .phase1 import encode_cert
    ow = World(mode="onboard", n_epochs=2, seed=22)
    ow.bootstrap_acc()
    ta = ow.layers[ACC].term
    pa_ = ta.prepos(ta.epoch)
    ha = ow.current_node(ACC).on_prepos(ow.T.subject, ow.sid, pa_)
    d = next(iter(w.tokset.delegates()))
    cert_len = len(encode_cert(d.cert_c))
    per_client_ref = len(d.encode()) - cert_len + 32
    return {"PREPOS": p.wire_len(), "HANDOFF": h.wire_len(), "PREPOS-ACK": pa.wire_len(),
            "HANDOFF tun, 1 client, cert inline (v0.5)": h.wire_len(),
            "HANDOFF tun, per client with cert by reference (v0.5)": per_client_ref,
            "HANDOFF tun, 0 clients (v0.5)": h.wire_len() - len(h.tok_bytes) + len(TokSet([]).encode()),
            "HANDOFF acc with SD_T (v0.5)": ha.wire_len(),
            "SD_T": len(ow.sd.encode()),
            "CONFIRM overhead": len(conf.psid) + len(conf.conf), "DELEGATE": d.encode_len(),
            "REACTIVE": r.wire_len(), "Token (TLV)": len(w.tok.encode())}


def op_counts() -> dict:
    """PQ operations (all parties) for one proactive and one reactive handover, Cert_T cached.
    The terminal's sign includes its verify-after-sign (V6), which is not counted as a verify."""
    out = {}
    for label, fn in (("proactive", lambda w: w.handover()),
                      ("reactive", lambda w: w.reactive_handover(TUN, w.spares[0]))):
        w = World(n_epochs=2, seed=21)
        for nd in w.all_nodes.values():                 # steady state: Cert_T, Cert_C, sigma_C cached
            nd._term_pk(w.T.subject)
            nd._check_auth(TUN, w.tokset.encode(), w.T.subject, w.sid, 1, None)
        before = dict(c.COUNTERS.__dict__)
        fn(w)
        out[label] = {k: v - before[k] for k, v in c.COUNTERS.__dict__.items()}
    return out


def report() -> str:
    w = World(n_epochs=2, seed=20)
    lines = ["Phase 1 (reference encoding, 4-byte length prefixes)", "-" * 60]
    for k, v in phase1_sizes(w).items():
        lines.append(f"  {k:38} {v:6d} B")
    lines += ["", "Phase 3 / 5 (Section 6.2 wire formats) vs spec Section 6.1", "-" * 60]
    for k, v in phase5_sizes(w).items():
        spec = SPEC_6_1.get(k)
        lines.append(f"  {k:38} {v:6d} B" + (f"   spec {spec:5d} B  ({v - spec:+d})" if spec else ""))
    lines += ["", "PQ operations per handover (all parties together)", "-" * 60]
    for k, v in op_counts().items():
        lines.append(f"  {k:10} " + ", ".join(f"{n}={m}" for n, m in v.items()))
    return "\n".join(lines)


if __name__ == "__main__":
    print(report())

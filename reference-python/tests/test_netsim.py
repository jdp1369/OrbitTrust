"""End-to-end network simulation: every party separate, real bytes on links, real decryption."""
from orbittrust.netsim import Scenario


def test_end_to_end_onboard_with_handovers():
    sc = Scenario()
    rep = sc.run()
    s = rep["summary"]
    assert s["app_sent"] == s["app_delivered_to_server"] == s["replies_delivered_to_client"] > 20
    assert s["acc_epochs_activated"] == 6 and s["local_retransmissions"] >= 1
    assert rep["boot_r"] == 1                                       # fallback step 3 was used once
    # v0.5: the access layer is up before any traffic other than Phase 1 and the bootstrap
    assert not [r for r in rep["trace"] if "no access layer yet" in r["label"]]
    assert s["sensitive_values_in_clear_off_lan"] == [] and not s["eavesdropper_opened_any_layer"]
    # nobody between client and server ever reads application data
    for r in rep["trace"]:
        read = r.get("receiver", {}).get("read", "")
        if "application data" in read:
            assert r["dst"] in ("Server", "C")
        if r["dst"].startswith("S") and r["dst"] != "Server":
            assert "inner: opened" not in " ".join(r.get("receiver", {}).get("steps", []))
            assert "tun: opened" not in " ".join(r.get("receiver", {}).get("steps", []))
    checks = [e for e in rep["events"] if e["kind"] == "check"]
    assert checks and all(e["ok"] for e in checks)

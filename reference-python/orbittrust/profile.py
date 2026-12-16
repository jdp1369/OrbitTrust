"""Protocol profiles: the current design (v0.4.3) and the earlier designs in which attacks were
found. The attack harness runs each attack against the profile that had the flaw (it must
succeed) and against v0.4.3 (it must fail)."""
from __future__ import annotations

from dataclasses import dataclass, replace


@dataclass(frozen=True)
class Profile:
    name: str
    sign_prepos: bool = True        # I1 fix: terminal signs the PREPOS ciphertext
    carry_token: bool = True        # V1 fix: HANDOFF carries the token; caps only from the token
    idT_in_kdf: bool = True         # V2 fix: terminal identity in K_{e+1}
    ct_in_kdf: bool = True          # D3: H(ct) in K_{e+1}
    conf_key_sep: bool = True       # P1: CONFIRM keyed by HKDF(K, "ot-conf-*"), not K itself
    export_sep: bool = True         # P9: Phase 5 receives HKDF(K0, "ot-export"...), not K0
    client_auths_proxy: bool = True  # V13 fix: client takes (ctx, nu) only from its own authenticated connection
    sibling_pending: bool = True    # R5 fix (v0.4.4): duplicate H(ct) with a different c_e adds a sibling
                                    # pending key instead of being swallowed as a retransmission
    layer_auth: bool = True         # v0.5: sigma_T binds H(SD_T) on acc and H(TokSet) on tun; nodes check
                                    # the operator / client signatures themselves (no single client token)


V05 = Profile("v0.5")
V044 = Profile("v0.4.4", layer_auth=False)
V043 = Profile("v0.4.3", sibling_pending=False, layer_auth=False)
CURRENT = V05
V1 = Profile("v1", layer_auth=False, sibling_pending=False, sign_prepos=False, carry_token=False, idT_in_kdf=False, ct_in_kdf=False,
             conf_key_sep=False, export_sep=False)
V02 = Profile("v0.2", layer_auth=False, sibling_pending=False, carry_token=False, idT_in_kdf=False, ct_in_kdf=False,
              conf_key_sep=False, export_sep=False)
V03_PRE_V2FIX = Profile("v0.3-pre-V2-fix", layer_auth=False, sibling_pending=False, idT_in_kdf=False, ct_in_kdf=False,
                        conf_key_sep=False, export_sep=False)
V04 = Profile("v0.4", layer_auth=False, sibling_pending=False, conf_key_sep=False, export_sep=False)
V041 = Profile("v0.4.1", layer_auth=False, sibling_pending=False, export_sep=False)
NO_PROXY_AUTH = replace(V05, name="v0.5-without-V13-fix", client_auths_proxy=False)

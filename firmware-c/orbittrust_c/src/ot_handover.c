#include "ot_handover.h"

#include <string.h>

#include "ot_pq.h"

static void derive(ot_ho_keys *k, const ot_ho_params *p, const uint8_t ss[32], const uint8_t h_ct[OT_HASH_LEN],
                   int is_node) {
    ot_next_key(k->k1, ss, p->c_e, p->lam, p->e1, p->id_s, p->id_t, h_ct);
    ot_confirm_keys(k->fk_t, k->fk_s, k->k1);
    ot_confirm_transcript_hash(k->h_tr, p->lam, p->sid, p->e1, p->id_s, p->id_t, h_ct);
    ot_mac(k->conf, is_node ? k->fk_s : k->fk_t, OT_KEY_LEN, k->h_tr, OT_HASH_LEN);
}

int ot_term_prepos(ot_prepos_msg *out, ot_ho_keys *keys, const ot_ho_params *p, const uint8_t *ek_s,
                   const uint8_t *sk_t, const uint8_t *m_fixed, uint8_t *scratch) {
    uint8_t ss[32], h_ct[OT_HASH_LEN];
    size_t ml;
    int rc = m_fixed ? ot_kem_enc_derand(out->ct, ss, ek_s, m_fixed) : ot_kem_enc(out->ct, ss, ek_s);
    if (rc) return OT_ERR;
    ml = ot_prepos_signed_part(scratch, OT_PREPOS_SCRATCH, p->lam, p->sid, p->e1, p->id_s, out->ct, p->id_t,
                               p->h_auth, p->boot_r);
    if (!ml || ot_dsa44_sign(out->sig, &out->sig_len, scratch, ml, sk_t, 0)) {
        ot_wipe(ss, sizeof ss);
        return OT_ERR;
    }
    ot_H(h_ct, out->ct, OT_KEM_CT_LEN);
    derive(keys, p, ss, h_ct, 0);
    ot_wipe(ss, sizeof ss);
    return OT_OK;
}

int ot_node_accept(ot_ho_keys *keys, const ot_prepos_msg *in, const ot_ho_params *p, const uint8_t *pk_t,
                   ot_keystore *ks, uint8_t *scratch) {
    uint8_t ss[32], h_ct[OT_HASH_LEN];
    size_t ml = ot_prepos_signed_part(scratch, OT_PREPOS_SCRATCH, p->lam, p->sid, p->e1, p->id_s, in->ct, p->id_t,
                                      p->h_auth, p->boot_r);
    if (!ml) return OT_ERR;
    if (ot_dsa44_verify(in->sig, in->sig_len, scratch, ml, pk_t)) return OT_ERR_AUTH;
    int rc = ot_keystore_decaps(ks, ss, in->ct, scratch);
    if (rc) return rc;
    ot_H(h_ct, in->ct, OT_KEM_CT_LEN);
    derive(keys, p, ss, h_ct, 1);
    ot_wipe(ss, sizeof ss);
    return OT_OK;
}

int ot_confirm_check(const ot_ho_keys *keys, const uint8_t peer_tag[OT_MAC_LEN], int is_node) {
    return ot_mac_verify(peer_tag, is_node ? keys->fk_t : keys->fk_s, OT_KEY_LEN, keys->h_tr, OT_HASH_LEN);
}

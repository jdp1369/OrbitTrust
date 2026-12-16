/*
 * The two halves of one key pre-positioning handover (Alg. 5.1 terminal side, Alg. 5.3 node side),
 * as they run on an MCU. Wire framing is omitted: the structs are what the messages carry.
 *
 *   terminal                                         next node S (learns c_e, H(A), pk_T from HANDOFF)
 *   (ct, ss) = Encaps(ek_S)
 *   sigma_T  = Sign(sk_T, m), m = prepos_signed_part(...)
 *   K_{e+1}  = HKDF(ss, c_e || lam || e+1 || id_S || id_T || H(ct))
 *                         ---- PREPOS(ct, sigma_T) ---->
 *                                                    Verify(pk_T, m, sigma_T); ss = Decaps(dk_S, ct)
 *                                                    K_{e+1}; CONF_S = MAC(fk_S, H(tr))
 *                         <--- CONF_S / CONF_T ------>
 */
#ifndef OT_HANDOVER_H
#define OT_HANDOVER_H
#include "ot.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    ot_layer lam;
    uint32_t e1;               /* e+1 */
    uint8_t sid[OT_SID_LEN];
    uint8_t id_s[OT_ID_LEN];   /* next node */
    uint8_t id_t[OT_ID_LEN];   /* terminal */
    uint8_t c_e[OT_KEY_LEN];   /* chain value of the current epoch key on this layer */
    uint8_t h_auth[OT_HASH_LEN];
    int64_t boot_r;            /* -1 unless an access-layer (re-)bootstrap through P_G */
} ot_ho_params;

typedef struct {                /* what PREPOS carries on the air */
    uint8_t ct[OT_KEM_CT_LEN];
    uint8_t sig[OT_DSA44_SIG_LEN];
    size_t sig_len;
} ot_prepos_msg;

typedef struct {
    uint8_t k1[OT_KEY_LEN];
    uint8_t fk_t[OT_KEY_LEN], fk_s[OT_KEY_LEN];
    uint8_t h_tr[OT_HASH_LEN];
    uint8_t conf[OT_MAC_LEN];   /* own CONFIRM tag */
} ot_ho_keys;

/* scratch must hold the PREPOS signed part: >= OT_PREPOS_SCRATCH bytes */
#define OT_PREPOS_SCRATCH 1400

/* Terminal: Encaps to ek_S, sign, derive K_{e+1}, CONF_T. m_fixed != NULL: derandomized encaps (tests). */
int ot_term_prepos(ot_prepos_msg *out, ot_ho_keys *keys, const ot_ho_params *p, const uint8_t *ek_s,
                   const uint8_t *sk_t, const uint8_t *m_fixed, uint8_t *scratch);
/* Node: verify sigma_T, Decaps with the R6 key store, derive K_{e+1}, CONF_S. */
int ot_node_accept(ot_ho_keys *keys, const ot_prepos_msg *in, const ot_ho_params *p, const uint8_t *pk_t,
                   ot_keystore *ks, uint8_t *scratch);
/* Either side: check the peer's CONFIRM tag. is_node = 1 checks CONF_T. */
int ot_confirm_check(const ot_ho_keys *keys, const uint8_t peer_tag[OT_MAC_LEN], int is_node);

#ifdef __cplusplus
}
#endif
#endif

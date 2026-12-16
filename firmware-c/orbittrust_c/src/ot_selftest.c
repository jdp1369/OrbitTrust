/*
 * Known-answer self-test against the Python reference vectors (ot_vectors.h), plus end-to-end
 * handover and R6 fault-injection checks. Same code on the host, under QEMU and on the board.
 * Output: one "KAT <name> PASS|FAIL" line per check, then "SELFTEST <passed>/<total>".
 */
#include <string.h>

#include "fips202.h"
#include "sha2.h"
#include "ot.h"
#include "ot_handover.h"
#include "ot_platform.h"
#include "ot_pq.h"
#include "ot_selftest.h"
#include "ot_vectors.h"
#include "ot_internal.h"

ot_workspace ot_ws;

static int n_pass, n_total;

static void check(const char *name, int ok) {
    n_total++;
    if (ok) n_pass++;
    ot_printf("KAT %-28s %s\n", name, ok ? "PASS" : "FAIL");
}

#define EQ(a, b, n) (memcmp((a), (b), (n)) == 0)

/* big buffers: the shared workspace (ot_ws), not the stack */
#define g_ek ot_ws.ek
#define g_dk ot_ws.dk
#define g_ct ot_ws.ct
#define g_pk ot_ws.pk
#define g_sk ot_ws.sk
#define g_sig ot_ws.sig
#define g_scratch ot_ws.scratch
#define g_node_dk ot_ws.node_dk
#define g_node_ek ot_ws.node_ek
#define g_t_pk ot_ws.pk44
#define g_t_sk ot_ws.sk44
#define g_msg ot_ws.msg

static void t_primitives(void) {
    uint8_t h[48], o[88], tag[16], ct[64], pt[64];
    ot_buf b;
    ot_H(h, V_SHA384_IN, V_SHA384_IN_LEN);
    check("sha384", EQ(h, V_SHA384_OUT, 48));
    ot_buf_init(&b, o, sizeof o);
    ot_buf_lp(&b, (const uint8_t *)"a", 1);
    ot_buf_lp(&b, NULL, 0);
    ot_buf_lp(&b, (const uint8_t *)"xyz", 3);
    check("lp_cat", b.len == V_LPCAT_OUT_LEN && EQ(o, V_LPCAT_OUT, b.len));
    ot_hkdf(o, 48, V_HKDF_IKM, V_HKDF_IKM_LEN, V_HKDF_INFO, V_HKDF_INFO_LEN);
    int ok = EQ(o, V_HKDF_L48, 48);
    ot_hkdf(o, 88, V_HKDF_IKM, V_HKDF_IKM_LEN, V_HKDF_INFO, V_HKDF_INFO_LEN);
    ok &= EQ(o, V_HKDF_L88, 88);
    ot_hkdf(o, 8, V_HKDF_IKM, V_HKDF_IKM_LEN, V_HKDF_INFO, V_HKDF_INFO_LEN);
    check("hkdf_sha384 L48/L88/L8", ok && EQ(o, V_HKDF_L8, 8));
    ot_mac(tag, V_MAC_KEY, V_MAC_KEY_LEN, V_MAC_MSG, V_MAC_MSG_LEN);
    check("hmac_sha384_trunc16", EQ(tag, V_MAC_TAG, 16));
    ot_aead_seal(ct, V_GCM_KEY, V_GCM_NONCE, V_GCM_AD, V_GCM_AD_LEN, V_GCM_PT, V_GCM_PT_LEN);
    ok = EQ(ct, V_GCM_CT, V_GCM_CT_LEN);
    ok &= ot_aead_open(pt, V_GCM_KEY, V_GCM_NONCE, V_GCM_AD, V_GCM_AD_LEN, ct, V_GCM_CT_LEN) == OT_OK &&
          EQ(pt, V_GCM_PT, V_GCM_PT_LEN);
    ct[3] ^= 1;
    ok &= ot_aead_open(pt, V_GCM_KEY, V_GCM_NONCE, V_GCM_AD, V_GCM_AD_LEN, ct, V_GCM_CT_LEN) == OT_ERR_AUTH;
    check("aes256gcm seal/open/reject", ok);

    /* RFC 7748 section 5.2 vector 1 and section 6.1 (Alice/Bob) */
    static const uint8_t k1[32] = {0xa5, 0x46, 0xe3, 0x6b, 0xf0, 0x52, 0x7c, 0x9d, 0x3b, 0x16, 0x15,
                                   0x4b, 0x82, 0x46, 0x5e, 0xdd, 0x62, 0x14, 0x4c, 0x0a, 0xc1, 0xfc,
                                   0x5a, 0x18, 0x50, 0x6a, 0x22, 0x44, 0xba, 0x44, 0x9a, 0xc4};
    static const uint8_t u1[32] = {0xe6, 0xdb, 0x68, 0x67, 0x58, 0x30, 0x30, 0xdb, 0x35, 0x94, 0xc1,
                                   0xa4, 0x24, 0xb1, 0x5f, 0x7c, 0x72, 0x66, 0x24, 0xec, 0x26, 0xb3,
                                   0x35, 0x3b, 0x10, 0xa9, 0x03, 0xa6, 0xd0, 0xab, 0x1c, 0x4c};
    static const uint8_t r1[32] = {0xc3, 0xda, 0x55, 0x37, 0x9d, 0xe9, 0xc6, 0x90, 0x8e, 0x94, 0xea,
                                   0x4d, 0xf2, 0x8d, 0x08, 0x4f, 0x32, 0xec, 0xcf, 0x03, 0x49, 0x1c,
                                   0x71, 0xf7, 0x54, 0xb4, 0x07, 0x55, 0x77, 0xa2, 0x85, 0x52};
    static const uint8_t a_sk[32] = {0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1,
                                     0x72, 0x51, 0xb2, 0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0,
                                     0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a};
    static const uint8_t b_pk[32] = {0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61,
                                     0xc2, 0xec, 0xe4, 0x35, 0x37, 0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78,
                                     0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f};
    static const uint8_t shared[32] = {0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b,
                                       0xf4, 0x80, 0x35, 0x0f, 0x25, 0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1,
                                       0x9e, 0x33, 0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16, 0x17, 0x42};
    static const uint8_t a_pk[32] = {0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d,
                                     0xdc, 0xb4, 0x3e, 0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38,
                                     0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a};
    uint8_t x[32];
    ot_x25519(x, k1, u1);
    ok = EQ(x, r1, 32);
    ot_x25519_base(x, a_sk);
    ok &= EQ(x, a_pk, 32);
    ot_x25519(x, a_sk, b_pk);
    check("x25519 RFC7748", ok && EQ(x, shared, 32));
}

static void t_pq(void) {
    uint8_t ss[32], h[32];
    size_t sl;
    ot_kem_keypair_derand(g_ek, g_dk, V_KEM_SEED);
    sha256(h, g_dk, OT_KEM_DK_LEN);
    check("mlkem768 keygen(d||z)", EQ(g_ek, V_KEM_EK, OT_KEM_EK_LEN) && EQ(h, V_KEM_DK_SHA256, 32));
    ot_kem_enc_derand(g_ct, ss, g_ek, V_KEM_M);
    check("mlkem768 encaps(m)", EQ(g_ct, V_KEM_CT, OT_KEM_CT_LEN) && EQ(ss, V_KEM_SS, 32));
    ot_kem_dec(ss, V_KEM_CT, g_dk);
    int ok = EQ(ss, V_KEM_SS, 32);
    memcpy(g_ct, V_KEM_CT, OT_KEM_CT_LEN);
    g_ct[0] ^= 1;
    ot_kem_dec(ss, g_ct, g_dk);
    check("mlkem768 decaps + implicit rej", ok && EQ(ss, V_KEM_SS_REJ, 32));

    ot_dsa44_keypair_from_seed(g_pk, g_sk, V_DSA44_XI);
    sha256(h, g_sk, OT_DSA44_SK_LEN);
    check("mldsa44 keygen(xi)", EQ(g_pk, V_DSA44_PK, OT_DSA44_PK_LEN) && EQ(h, V_DSA44_SK_SHA256, 32));
    ot_dsa44_sign(g_sig, &sl, V_DSA44_MSG, V_DSA44_MSG_LEN, g_sk, 1);
    check("mldsa44 sign(det)", sl == V_DSA44_SIG_LEN && EQ(g_sig, V_DSA44_SIG, sl));
    ok = ot_dsa44_verify(V_DSA44_SIG, V_DSA44_SIG_LEN, V_DSA44_MSG, V_DSA44_MSG_LEN, V_DSA44_PK) == 0;
    memcpy(g_sig, V_DSA44_SIG, V_DSA44_SIG_LEN);
    g_sig[100] ^= 1;
    ok &= ot_dsa44_verify(g_sig, V_DSA44_SIG_LEN, V_DSA44_MSG, V_DSA44_MSG_LEN, V_DSA44_PK) != 0;
    check("mldsa44 verify/reject", ok);

    ot_dsa65_keypair_from_seed(g_pk, g_sk, V_DSA65_XI);
    sha256(h, g_sk, OT_DSA65_SK_LEN);
    check("mldsa65 keygen(xi)", EQ(g_pk, V_DSA65_PK, OT_DSA65_PK_LEN) && EQ(h, V_DSA65_SK_SHA256, 32));
    ot_dsa65_sign(g_sig, &sl, V_DSA65_MSG, V_DSA65_MSG_LEN, g_sk, 1);
    check("mldsa65 sign(det)", sl == V_DSA65_SIG_LEN && EQ(g_sig, V_DSA65_SIG, sl));
    ok = ot_dsa65_verify(V_DSA65_SIG, V_DSA65_SIG_LEN, V_DSA65_MSG, V_DSA65_MSG_LEN, V_DSA65_PK) == 0;
    check("mldsa65 verify", ok);
}

static void t_phase0_1(void) {
    uint8_t xi[32], dz[64], s[32], k0[48], fk_t[48], fk_g[48], h[48], ft[16], fg[16], kt[48], sid[16];
    ot_device_seeds(xi, dz, V_DEV_S);
    check("device seeds xi,d||z", EQ(xi, V_DEV_XI, 32) && EQ(dz, V_DEV_DZ, 64));
    ot_dsa44_keypair_from_seed(g_pk, g_sk, xi);
    ot_kem_keypair_derand(g_ek, g_dk, dz);
    check("device keys pk_T, ek_T", EQ(g_pk, V_DEV_PK, OT_DSA44_PK_LEN) && EQ(g_ek, V_DEV_EK, OT_KEM_EK_LEN));
    ot_fe_rep(s, V_FE_W_NOISY, V_FE_HELPER, V_FE_KBITS, V_FE_N);
    check("fuzzy extractor Rep (n=31)", EQ(s, V_FE_S, 32));

    ot_p1_k0(k0, V_P1_SS_EPH, V_P1_G_AB, V_P1_SS_T, V_P1_SS_G, V_P1_TR1, V_P1_TR1_LEN);
    check("phase1 K0", EQ(k0, V_P1_K0, 48));
    ot_p1_fin_keys(fk_t, fk_g, k0);
    ot_H(h, V_P1_TR1, V_P1_TR1_LEN);
    ot_p1_fin_tag(ft, fk_t, h);
    ot_p1_fin_tag(fg, fk_g, h);
    check("phase1 fk, Fin_T, Fin_G", EQ(fk_t, V_P1_FK_T, 48) && EQ(fk_g, V_P1_FK_G, 48) &&
                                         EQ(ft, V_P1_FIN_T, 16) && EQ(fg, V_P1_FIN_G, 16));
    ot_p1_export(kt, k0, V_P1_TR1, V_P1_TR1_LEN, ft, fg);
    ot_p1_sid(sid, V_P1_TR1, V_P1_TR1_LEN, ft, fg);
    check("phase1 K_tun0, sid", EQ(kt, V_P1_K_TUN0, 48) && EQ(sid, V_P1_SID, 16));
}

struct p5v {
    ot_layer lam;
    uint32_t e1;
    const uint8_t *k_e, *ss, *ct, *id_s, *id_t, *sid, *c_e, *k1, *psid, *fk_t, *fk_s, *tr, *conf_t, *conf_s,
        *h_tok, *prepos, *k_r, *b0, *b1, *prepos_b1, *ku, *k_up, *iv_up, *k_down, *iv_down;
    size_t tr_len, prepos_len, prepos_b1_len;
};

static void t_phase5_one(const struct p5v *v, const char *tag) {
    uint8_t c_e[48], k1[48], h_ct[48], psid[8], fk_t[48], fk_s[48], tr[160], h_tr[48], m[16], k_r[32], x[48];
    ot_traffic tk;
    char name[40];
    size_t n;
#define NAME(s) (strcpy(name, tag), strcat(name, s), name)
    ot_chain_value(c_e, v->k_e, v->lam);
    check(NAME(" chain c_e"), EQ(c_e, v->c_e, 48));
    ot_H(h_ct, v->ct, OT_KEM_CT_LEN);
    ot_next_key(k1, v->ss, c_e, v->lam, v->e1, v->id_s, v->id_t, h_ct);
    ot_psid(psid, k1);
    check(NAME(" K_{e+1}, psid"), EQ(k1, v->k1, 48) && EQ(psid, v->psid, 8));
    ot_confirm_keys(fk_t, fk_s, k1);
    n = ot_confirm_transcript(tr, sizeof tr, v->lam, v->sid, v->e1, v->id_s, v->id_t, h_ct);
    ot_confirm_transcript_hash(h_tr, v->lam, v->sid, v->e1, v->id_s, v->id_t, h_ct);
    int ok = EQ(fk_t, v->fk_t, 48) && EQ(fk_s, v->fk_s, 48) && n == v->tr_len && EQ(tr, v->tr, n);
    ot_mac(m, fk_t, 48, h_tr, 48);
    ok &= EQ(m, v->conf_t, 16);
    ot_mac(m, fk_s, 48, h_tr, 48);
    check(NAME(" fk, tr, CONF_T/S"), ok && EQ(m, v->conf_s, 16));
    ot_traffic_keys(&tk, k1);
    check(NAME(" traffic keys"), EQ(tk.k_up, v->k_up, 32) && EQ(tk.iv_up, v->iv_up, 12) &&
                                     EQ(tk.k_down, v->k_down, 32) && EQ(tk.iv_down, v->iv_down, 12));
    n = ot_prepos_signed_part(g_scratch, sizeof g_scratch, v->lam, v->sid, v->e1, v->id_s, v->ct, v->id_t, v->h_tok,
                              -1);
    ok = n == v->prepos_len && EQ(g_scratch, v->prepos, n);
    n = ot_prepos_signed_part(g_scratch, sizeof g_scratch, v->lam, v->sid, v->e1, v->id_s, v->ct, v->id_t, v->h_tok,
                              1);
    check(NAME(" prepos m [boot r=1]"), ok && n == v->prepos_b1_len && EQ(g_scratch, v->prepos_b1, n));
    ot_react_key(k_r, v->ss);
    ok = EQ(k_r, v->k_r, 32);
    ot_acc_boot_chain(x, v->k_e, 0);
    ok &= EQ(x, v->b0, 48);
    ot_acc_boot_chain(x, v->k_e, 1);
    ok &= EQ(x, v->b1, 48);
    ot_key_update(x, k1);
    check(NAME(" k_r, boot chain, key upd"), ok && EQ(x, v->ku, 48));
#undef NAME
}

#define P5(L, lam_)                                                                                            \
    {                                                                                                          \
        lam_, V_P5_##L##_E1, V_P5_##L##_K_E, V_P5_##L##_SS, V_P5_##L##_CT, V_P5_##L##_ID_S, V_P5_##L##_ID_T,   \
            V_P5_##L##_SID, V_P5_##L##_C_E, V_P5_##L##_K_NEXT, V_P5_##L##_PSID, V_P5_##L##_FK_T,               \
            V_P5_##L##_FK_S, V_P5_##L##_TR, V_P5_##L##_CONF_T, V_P5_##L##_CONF_S, V_P5_##L##_H_TOK,            \
            V_P5_##L##_PREPOS, V_P5_##L##_K_R, V_P5_##L##_BOOT_R0, V_P5_##L##_BOOT_R1, V_P5_##L##_PREPOS_BOOT1, \
            V_P5_##L##_KU, V_P5_##L##_K_UP, V_P5_##L##_IV_UP, V_P5_##L##_K_DOWN, V_P5_##L##_IV_DOWN,           \
            V_P5_##L##_TR_LEN, V_P5_##L##_PREPOS_LEN, V_P5_##L##_PREPOS_BOOT1_LEN                              \
    }

static void t_phase5(void) {
    static const struct p5v tun = P5(TUN, OT_TUN), acc = P5(ACC, OT_ACC);
    t_phase5_one(&tun, "p5 tun");
    t_phase5_one(&acc, "p5 acc");
}

static void t_auth_blobs(void) {
    ot_token t;
    uint8_t enc[160], h[48], hs[3][48];
    ot_sd sd;
    int ok = ot_token_decode(&t, V_TOK_ENC, V_TOK_ENC_LEN) == OT_OK && t.ctx == V_TOK_CTX && t.caps == V_TOK_CAPS &&
             t.e_start == V_TOK_E_START && t.e_end == V_TOK_E_END;
    size_t n = ot_token_encode(enc, sizeof enc, &t);
    ot_token_digest(h, enc, n);
    ok &= n == V_TOK_ENC_LEN && EQ(enc, V_TOK_ENC, n) && EQ(h, V_TOK_H, 48);
    memcpy(enc, V_TOK_ENC, V_TOK_ENC_LEN);
    enc[49] = 0x40; /* non-minimal varint for ctx=4 is rejected (length also breaks) */
    check("token v2 decode/encode/H", ok && ot_token_decode(&t, enc, V_TOK_ENC_LEN) != OT_OK);

    const uint8_t *toks[3] = {V_TS_TOK0, V_TS_TOK1, V_TS_TOK2};
    size_t lens[3] = {V_TS_TOK0_LEN, V_TS_TOK1_LEN, V_TS_TOK2_LEN};
    ot_tokset_digest(h, toks, lens, 3, hs);
    ok = EQ(h, V_TS_H, 48);
    const uint8_t *rev[3] = {V_TS_TOK2, V_TS_TOK0, V_TS_TOK1};
    ot_tokset_digest(h, rev, lens, 3, hs); /* order-independent */
    ok &= EQ(h, V_TS_H, 48);
    ot_tokset_digest(h, NULL, NULL, 0, hs);
    check("TokSet digest (+order, empty)", ok && EQ(h, V_TS_H_EMPTY, 48));

    ok = ot_sd_parse(&sd, V_SD_ENC, V_SD_ENC_LEN) == OT_OK;
    n = ok ? ot_sd_tbs(g_scratch, sizeof g_scratch, &sd) : 0;
    ot_sd_digest(h, V_SD_ENC, V_SD_ENC_LEN);
    check("SD parse/tbs/H(SD)", ok && n == V_SD_TBS_LEN && EQ(g_scratch, V_SD_TBS, n) && EQ(h, V_SD_H, 48));
    ok = ot_sd_verify(V_SD_ENC, V_SD_ENC_LEN, V_CP_PK, 1000, g_scratch, sizeof g_scratch) == OT_OK;
    ok &= ot_sd_verify(V_SD_ENC, V_SD_ENC_LEN, V_CP_PK, sd.not_after + 1u, g_scratch, sizeof g_scratch) != OT_OK;
    _Static_assert(V_SD_ENC_LEN <= sizeof ot_ws.bad_sd, "bad_sd too small");
    uint8_t *bad = ot_ws.bad_sd;
    memcpy(bad, V_SD_ENC, V_SD_ENC_LEN);
    bad[20 + 4 + 4] ^= 0x20; /* flip a byte of the service class */
    ok &= ot_sd_verify(bad, V_SD_ENC_LEN, V_CP_PK, 1000, g_scratch, sizeof g_scratch) != OT_OK;
    check("SD ML-DSA-65 verify/expiry/tamper", ok);
}

/* End to end: terminal keys from the PUF seed vector, node key store from the KEM seed vector. */
static void t_handover(void) {
    uint8_t xi[32], dz[64];
    ot_keystore ks;
    ot_ho_keys kt, kn;
    ot_ho_params p;
    ot_device_seeds(xi, dz, V_DEV_S);
    ot_dsa44_keypair_from_seed(g_t_pk, g_t_sk, xi);
    ot_keystore_init(&ks, g_node_dk, V_KEM_SEED, g_node_ek);

    memset(&p, 0, sizeof p);
    p.lam = OT_TUN;
    p.e1 = V_P5_TUN_E1;
    memcpy(p.sid, V_P5_TUN_SID, 16);
    memcpy(p.id_s, V_P5_TUN_ID_S, 16);
    memcpy(p.id_t, V_P5_TUN_ID_T, 16);
    ot_chain_value(p.c_e, V_P5_TUN_K_E, OT_TUN);
    memcpy(p.h_auth, V_TS_H, 48);
    p.boot_r = -1;

    int ok = ot_term_prepos(&g_msg, &kt, &p, g_node_ek, g_t_sk, NULL, g_scratch) == OT_OK;
    ok &= ot_node_accept(&kn, &g_msg, &p, g_t_pk, &ks, g_scratch) == OT_OK;
    ok &= EQ(kt.k1, kn.k1, 48) && ot_confirm_check(&kn, kt.conf, 1) == OT_OK &&
          ot_confirm_check(&kt, kn.conf, 0) == OT_OK;
    check("handover tun: K agree + CONFIRM", ok);

    /* acc re-bootstrap through P_G (r = 1): node must use the same r and H(SD) */
    p.lam = OT_ACC;
    ot_acc_boot_chain(p.c_e, V_P5_TUN_K_E, 1);
    memcpy(p.h_auth, V_SD_H, 48);
    p.boot_r = 1;
    ok = ot_term_prepos(&g_msg, &kt, &p, g_node_ek, g_t_sk, NULL, g_scratch) == OT_OK;
    ok &= ot_node_accept(&kn, &g_msg, &p, g_t_pk, &ks, g_scratch) == OT_OK && EQ(kt.k1, kn.k1, 48);
    p.boot_r = 2; /* replayed bootstrap under another counter */
    ok &= ot_node_accept(&kn, &g_msg, &p, g_t_pk, &ks, g_scratch) == OT_ERR_AUTH;
    p.boot_r = 1;
    p.h_auth[0] ^= 1; /* T1: terminal claims a different blob than the one it signed */
    ok &= ot_node_accept(&kn, &g_msg, &p, g_t_pk, &ks, g_scratch) == OT_ERR_AUTH;
    p.h_auth[0] ^= 1;
    g_msg.ct[5] ^= 1; /* ct swapped in flight */
    ok &= ot_node_accept(&kn, &g_msg, &p, g_t_pk, &ks, g_scratch) == OT_ERR_AUTH;
    g_msg.ct[5] ^= 1;
    check("handover acc boot r + rejects", ok);

    /* R6: dk_PKE flip passes the FIPS 203 check, the full-dk tag catches it, re-expansion repairs */
    uint8_t ss_ok[32], ss[32];
    ot_keystore_decaps(&ks, ss_ok, g_msg.ct, g_scratch);
    g_node_dk[17] ^= 0x04;
    ok = ot_dk_fips_ok(g_node_dk); /* the FIPS check alone misses it */
    uint32_t rep = ks.repairs;
    ok &= ot_keystore_decaps(&ks, ss, g_msg.ct, g_scratch) == OT_OK && EQ(ss, ss_ok, 32) && ks.repairs == rep + 1;
    g_node_dk[1152 + 100] ^= 0x80; /* flip inside the embedded ek: FIPS check fails */
    ok &= !ot_dk_fips_ok(g_node_dk);
    ok &= ot_keystore_decaps(&ks, ss, g_msg.ct, g_scratch) == OT_OK && EQ(ss, ss_ok, 32);
    ks.seed[1][3] ^= 1; /* single bad seed copy: scrubbed */
    ok &= ot_keystore_decaps(&ks, ss, g_msg.ct, g_scratch) == OT_OK && ks.seed[1][3] == ks.seed[0][3];
    ks.seed[1][3] ^= 1;
    ks.seed[2][9] ^= 1; /* no majority + damaged dk: key fails closed */
    g_node_dk[0] ^= 1;
    ok &= ot_keystore_decaps(&ks, ss, g_msg.ct, g_scratch) == OT_ERR_KEY && ks.failed;
    check("R6 dk tag / repair / fail-closed", ok);
}

int ot_selftest(void) {
    n_pass = n_total = 0;
    ot_printf("# OrbitTrust v0.5 self-test on %s\n", ot_platform_name());
    t_primitives();
    t_pq();
    t_phase0_1();
    t_phase5();
    t_auth_blobs();
    t_handover();
    ot_printf("SELFTEST %d/%d %s\n", n_pass, n_total, n_pass == n_total ? "OK" : "FAILED");
    return n_total - n_pass;
}

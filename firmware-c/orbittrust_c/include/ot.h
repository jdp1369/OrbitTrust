/*
 * OrbitTrust v0.5 -- portable C core (no malloc, no OS).
 *
 * Mirrors the Python reference (orbittrust_ref/orbittrust): every function below has a vector in
 * vectors/orbittrust_vectors.json. Encoding rules:
 *   cat(f1,...,fn) = lp(f1) || ... || lp(fn),  lp(x) = u32be(len(x)) || x
 *   HKDF = HKDF-SHA-384 with empty salt, default L = 48;  MAC = HMAC-SHA-384 truncated to 16 B
 *   AEAD = AES-256-GCM, key = first 32 bytes of the 48-byte key, 16-byte tag appended
 */
#ifndef OT_H
#define OT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OT_HASH_LEN 48
#define OT_KEY_LEN 48
#define OT_MAC_LEN 16
#define OT_ID_LEN 16
#define OT_SID_LEN 16

#define OT_KEM_EK_LEN 1184
#define OT_KEM_DK_LEN 2400
#define OT_KEM_CT_LEN 1088
#define OT_KEM_SS_LEN 32
#define OT_DSA44_PK_LEN 1312
#define OT_DSA44_SK_LEN 2560
#define OT_DSA44_SIG_LEN 2420
#define OT_DSA65_PK_LEN 1952
#define OT_DSA65_SK_LEN 4032
#define OT_DSA65_SIG_LEN 3309

#define OT_OK 0
#define OT_ERR (-1)        /* malformed input or buffer too small */
#define OT_ERR_AUTH (-2)   /* MAC / AEAD / signature check failed */
#define OT_ERR_KEY (-3)    /* key store failed (R6) */

/* ------------------------------------------------------------------ byte builder (cat / lp) */
typedef struct {
    uint8_t *buf;
    size_t cap, len;
    int overflow;
} ot_buf;

void ot_buf_init(ot_buf *b, uint8_t *mem, size_t cap);
void ot_buf_raw(ot_buf *b, const uint8_t *p, size_t n); /* no length prefix */
void ot_buf_lp(ot_buf *b, const uint8_t *p, size_t n);  /* lp(p) */
void ot_buf_lp_str(ot_buf *b, const char *s);           /* lp(ascii label) */
void ot_buf_lp_u32(ot_buf *b, uint32_t v);              /* lp(u32be(v)) */
void ot_put_u32(uint8_t out[4], uint32_t v);

/* ------------------------------------------------------------------ symmetric primitives */
void ot_H(uint8_t out[OT_HASH_LEN], const uint8_t *in, size_t n);            /* SHA-384 */
void ot_hmac(uint8_t out[OT_HASH_LEN], const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen);
void ot_mac(uint8_t tag[OT_MAC_LEN], const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen);
int ot_mac_verify(const uint8_t tag[OT_MAC_LEN], const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen);
int ot_hkdf(uint8_t *out, size_t olen, const uint8_t *ikm, size_t ilen, const uint8_t *info, size_t infolen);
int ot_ct_eq(const uint8_t *a, const uint8_t *b, size_t n);                    /* 1 if equal */
void ot_wipe(void *p, size_t n);

/* AES-256-GCM, 12-byte nonce. ct buffer = ptlen + 16. */
void ot_aead_seal(uint8_t *ct, const uint8_t key[32], const uint8_t nonce[12],
                  const uint8_t *ad, size_t adlen, const uint8_t *pt, size_t ptlen);
int ot_aead_open(uint8_t *pt, const uint8_t key[32], const uint8_t nonce[12],
                 const uint8_t *ad, size_t adlen, const uint8_t *ct, size_t ctlen);

/* X25519 (RFC 7748), portable reference arithmetic. */
void ot_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);
void ot_x25519_base(uint8_t out[32], const uint8_t scalar[32]);

/* ------------------------------------------------------------------ Phase 0: device keys, PUF */
/* xi = HKDF(s,"ot-sig",32), d||z = HKDF(s,"ot-kem",64) */
void ot_device_seeds(uint8_t xi[32], uint8_t dz[64], const uint8_t s[32]);
/* Repetition-code fuzzy extractor Rep: kbits*n bits of w_noisy and helper (MSB-first bytes). */
int ot_fe_rep(uint8_t s[32], const uint8_t *w_noisy, const uint8_t *helper, unsigned kbits, unsigned n);

/* ------------------------------------------------------------------ Phase 1 key schedule */
void ot_p1_k0(uint8_t k0[OT_KEY_LEN], const uint8_t ss_e[32], const uint8_t dh[32], const uint8_t ss_t[32],
              const uint8_t ss_g[32], const uint8_t *tr1, size_t tr1len);
void ot_p1_fin_keys(uint8_t fk_t[OT_KEY_LEN], uint8_t fk_g[OT_KEY_LEN], const uint8_t k0[OT_KEY_LEN]);
void ot_p1_export(uint8_t k_tun[OT_KEY_LEN], const uint8_t k0[OT_KEY_LEN], const uint8_t *tr1, size_t tr1len,
                  const uint8_t fin_t[OT_MAC_LEN], const uint8_t fin_g[OT_MAC_LEN]);
void ot_p1_sid(uint8_t sid[OT_SID_LEN], const uint8_t *tr1, size_t tr1len, const uint8_t fin_t[OT_MAC_LEN],
               const uint8_t fin_g[OT_MAC_LEN]);
/* H(tr1) is computed once and reused: tr1 is ~5 KB on the MCU. */
void ot_p1_fin_tag(uint8_t tag[OT_MAC_LEN], const uint8_t fk[OT_KEY_LEN], const uint8_t h_tr1[OT_HASH_LEN]);

/* ------------------------------------------------------------------ Phase 5 key schedule (Section 5) */
typedef enum { OT_TUN = 0, OT_ACC = 1 } ot_layer;
const char *ot_layer_label(ot_layer lam); /* "tun" / "acc" */

void ot_chain_value(uint8_t c_e[OT_KEY_LEN], const uint8_t k_e[OT_KEY_LEN], ot_layer lam);
void ot_acc_boot_chain(uint8_t c[OT_KEY_LEN], const uint8_t k_tun[OT_KEY_LEN], uint32_t r);
void ot_key_update(uint8_t k_next[OT_KEY_LEN], const uint8_t k[OT_KEY_LEN]);
/* K_{e+1} = HKDF(ss, cat(c_e, lam, u32(e+1), id_S, id_T, H(ct))) */
void ot_next_key(uint8_t k1[OT_KEY_LEN], const uint8_t ss[32], const uint8_t c_e[OT_KEY_LEN], ot_layer lam,
                 uint32_t e1, const uint8_t id_s[OT_ID_LEN], const uint8_t id_t[OT_ID_LEN],
                 const uint8_t h_ct[OT_HASH_LEN]);
void ot_psid(uint8_t psid[8], const uint8_t k[OT_KEY_LEN]);
void ot_confirm_keys(uint8_t fk_t[OT_KEY_LEN], uint8_t fk_s[OT_KEY_LEN], const uint8_t k[OT_KEY_LEN]);
/* H(tr), tr = cat(lam, sid, u32(e+1), id_S, id_T, H(ct)) */
void ot_confirm_transcript_hash(uint8_t h_tr[OT_HASH_LEN], ot_layer lam, const uint8_t sid[OT_SID_LEN], uint32_t e1,
                                const uint8_t id_s[OT_ID_LEN], const uint8_t id_t[OT_ID_LEN],
                                const uint8_t h_ct[OT_HASH_LEN]);
size_t ot_confirm_transcript(uint8_t *out, size_t cap, ot_layer lam, const uint8_t sid[OT_SID_LEN], uint32_t e1,
                             const uint8_t id_s[OT_ID_LEN], const uint8_t id_t[OT_ID_LEN],
                             const uint8_t h_ct[OT_HASH_LEN]);
typedef struct {
    uint8_t k_up[32], iv_up[12], k_down[32], iv_down[12];
} ot_traffic;
void ot_traffic_keys(ot_traffic *t, const uint8_t k[OT_KEY_LEN]);
/* m = cat("prepos", lam, sid, u32(e+1), id_S, ct, id_T, H(A_lam) [, "boot", u32(r)]); boot_r < 0: no boot part.
   Returns the length (1088-byte ct inside: ~1.3 KB), 0 if cap too small. */
size_t ot_prepos_signed_part(uint8_t *out, size_t cap, ot_layer lam, const uint8_t sid[OT_SID_LEN], uint32_t e1,
                             const uint8_t id_s[OT_ID_LEN], const uint8_t ct[OT_KEM_CT_LEN],
                             const uint8_t id_t[OT_ID_LEN], const uint8_t h_auth[OT_HASH_LEN], int64_t boot_r);
/* k_r = HKDF(ss, "ot-react", 32) */
void ot_react_key(uint8_t k_r[32], const uint8_t ss[32]);

/* ------------------------------------------------------------------ authorization blobs (v0.5, N1) */
/* Token v2 (Section 6.2): returns encoded length or 0. caps is the 16-bit bitmap. */
typedef struct {
    uint8_t v;
    uint8_t id_t[16], id_g[16], sid[16];
    uint64_t ctx;
    uint8_t nu[16];
    uint16_t caps;
    uint32_t e_start, e_end;
    uint8_t h_b[48], n_c[16];
} ot_token;
size_t ot_token_encode(uint8_t *out, size_t cap, const ot_token *t);
int ot_token_decode(ot_token *t, const uint8_t *in, size_t n); /* canonical check */
void ot_token_digest(uint8_t h[OT_HASH_LEN], const uint8_t *enc, size_t n);

/* TokSet digest: H(cat("ot-tokset", sorted H(tok_i)...)). hashes[] is scratch (n*48 B) and gets sorted. */
void ot_tokset_digest(uint8_t h[OT_HASH_LEN], const uint8_t *const *toks, const size_t *lens, size_t n,
                      uint8_t (*hashes)[OT_HASH_LEN]);

/* Service descriptor SD_T. Strings are not NUL-terminated; link caps are a bitmap over
   ("cc","rtx","fec","ackpace","prio") = bits 0..4. */
typedef struct {
    const uint8_t *id_t;       /* 16 B */
    const uint8_t *svc_class;
    size_t svc_class_len;
    uint8_t link_caps;
    uint32_t rate_max_bps, not_after;
    const uint8_t *sig;        /* points into the encoding */
    size_t sig_len;
} ot_sd;
int ot_sd_parse(ot_sd *sd, const uint8_t *enc, size_t n); /* canonical check (sorted caps, exact framing) */
size_t ot_sd_tbs(uint8_t *out, size_t cap, const ot_sd *sd);
void ot_sd_digest(uint8_t h[OT_HASH_LEN], const uint8_t *enc, size_t n);
/* Full node-side check: parse, expiry, ML-DSA-65 signature by the control plane. */
int ot_sd_verify(const uint8_t *enc, size_t n, const uint8_t cp_pk[OT_DSA65_PK_LEN], uint32_t now,
                 uint8_t *scratch, size_t scratch_cap);

/* ------------------------------------------------------------------ R6: node KEM key store */
typedef struct {
    uint8_t seed[3][64];
    uint8_t dk_tag[3][32];  /* SHA3-256(dk) */
    uint8_t ek_hash[32];    /* SHA3-256(published ek) */
    uint8_t *dk;            /* expanded dk, OT_KEM_DK_LEN bytes, caller memory */
    uint32_t repairs;
    int failed;
} ot_keystore;
int ot_dk_fips_ok(const uint8_t dk[OT_KEM_DK_LEN]);           /* embedded H(ek) check only */
int ot_keystore_init(ot_keystore *ks, uint8_t *dk_mem, const uint8_t seed[64], uint8_t *ek_out);
/* Algorithm 0S.3 + full-dk tag, then Decaps with the expanded key. scratch >= OT_KEM_EK_LEN. */
int ot_keystore_decaps(ot_keystore *ks, uint8_t ss[32], const uint8_t ct[OT_KEM_CT_LEN], uint8_t *scratch);

#ifdef __cplusplus
}
#endif
#endif

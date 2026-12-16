/* PQ backend glue + randombytes hook (see ot_pq.h). */
#include <string.h>

#include "ot_pq.h"

#if defined(OT_PQ_PQCLEAN)
#define KEM_KEYPAIR PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair
#define KEM_ENC PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc
#define KEM_DEC PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec
#define D44_KEYPAIR PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair
#define D44_SIGN PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature_ctx
#define D44_VERIFY PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify_ctx
#define D65_KEYPAIR PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair
#define D65_SIGN PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature_ctx
#define D65_VERIFY PQCLEAN_MLDSA65_CLEAN_crypto_sign_verify_ctx
#elif defined(OT_PQ_PQM4)
#define KEM_KEYPAIR ot_pqm4_mlkem768_keypair
#define KEM_ENC ot_pqm4_mlkem768_enc
#define KEM_DEC ot_pqm4_mlkem768_dec
#define D44_KEYPAIR ot_pqm4_mldsa44_keypair
#define D44_SIGN ot_pqm4_mldsa44_sign
#define D44_VERIFY ot_pqm4_mldsa44_verify
#define D65_KEYPAIR ot_pqm4_mldsa65_keypair
#define D65_SIGN ot_pqm4_mldsa65_sign
#define D65_VERIFY ot_pqm4_mldsa65_verify
#else
#error "define OT_PQ_PQCLEAN or OT_PQ_PQM4"
#endif

int KEM_KEYPAIR(uint8_t *pk, uint8_t *sk);
int KEM_ENC(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int KEM_DEC(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
int D44_KEYPAIR(uint8_t *pk, uint8_t *sk);
int D44_SIGN(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen,
             const uint8_t *sk);
int D44_VERIFY(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen,
               const uint8_t *pk);
int D65_KEYPAIR(uint8_t *pk, uint8_t *sk);
int D65_SIGN(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen,
             const uint8_t *sk);
int D65_VERIFY(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen,
               const uint8_t *pk);

/* ------------------------------------------------------------------ randombytes hook */
static uint8_t q[96];
static size_t q_len, q_pos;

void ot_rng_push(const uint8_t *p, size_t n) {
    if (q_pos == q_len) q_pos = q_len = 0;
    if (n > sizeof q - q_len) n = sizeof q - q_len; /* callers push <= 64 B at a time */
    memcpy(q + q_len, p, n);
    q_len += n;
}

void ot_rng_clear(void) {
    memset(q, 0, sizeof q);
    q_len = q_pos = 0;
}

size_t ot_rng_queued(void) { return q_len - q_pos; }

int PQCLEAN_randombytes(uint8_t *out, size_t n) {
    size_t k = q_len - q_pos;
    if (k > n) k = n;
    memcpy(out, q + q_pos, k);
    q_pos += k;
    if (q_pos == q_len) ot_rng_clear();
    if (k < n) return ot_platform_random(out + k, n - k);
    return 0;
}

/* ------------------------------------------------------------------ ML-KEM-768 */
int ot_kem_keypair(uint8_t *ek, uint8_t *dk) { return KEM_KEYPAIR(ek, dk); }
int ot_kem_keypair_derand(uint8_t *ek, uint8_t *dk, const uint8_t dz[64]) {
    ot_rng_clear();
    ot_rng_push(dz, 64);
    return KEM_KEYPAIR(ek, dk);
}
int ot_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *ek) { return KEM_ENC(ct, ss, ek); }
int ot_kem_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *ek, const uint8_t m[32]) {
    ot_rng_clear();
    ot_rng_push(m, 32);
    return KEM_ENC(ct, ss, ek);
}
int ot_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *dk) { return KEM_DEC(ss, ct, dk); }

/* ------------------------------------------------------------------ ML-DSA */
static const uint8_t zero32[32];

int ot_dsa44_keypair_from_seed(uint8_t *pk, uint8_t *sk, const uint8_t xi[32]) {
    ot_rng_clear();
    ot_rng_push(xi, 32);
    return D44_KEYPAIR(pk, sk);
}
int ot_dsa44_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk, int det) {
    ot_rng_clear();
    if (det) ot_rng_push(zero32, 32);
    return D44_SIGN(sig, siglen, m, mlen, NULL, 0, sk);
}
int ot_dsa44_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk) {
    return D44_VERIFY(sig, siglen, m, mlen, NULL, 0, pk);
}
int ot_dsa65_keypair_from_seed(uint8_t *pk, uint8_t *sk, const uint8_t xi[32]) {
    ot_rng_clear();
    ot_rng_push(xi, 32);
    return D65_KEYPAIR(pk, sk);
}
int ot_dsa65_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk, int det) {
    ot_rng_clear();
    if (det) ot_rng_push(zero32, 32);
    return D65_SIGN(sig, siglen, m, mlen, NULL, 0, sk);
}
int ot_dsa65_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk) {
    return D65_VERIFY(sig, siglen, m, mlen, NULL, 0, pk);
}

/* OrbitTrust C core: byte builder, SHA-384, HMAC, HKDF, AES-256-GCM. */
#include <string.h>

#include "aes.h" /* mupq/pqclean common AES-256 (pqm4 assembly on Cortex-M) */
#include "ot.h"
#include "ot_internal.h"

/* ------------------------------------------------------------------ helpers */
void ot_wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

int ot_ct_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

void ot_put_u32(uint8_t out[4], uint32_t v) {
    out[0] = (uint8_t)(v >> 24);
    out[1] = (uint8_t)(v >> 16);
    out[2] = (uint8_t)(v >> 8);
    out[3] = (uint8_t)v;
}

uint32_t ot_get_u32(const uint8_t in[4]) {
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) | ((uint32_t)in[2] << 8) | in[3];
}

void ot_buf_init(ot_buf *b, uint8_t *mem, size_t cap) {
    b->buf = mem;
    b->cap = cap;
    b->len = 0;
    b->overflow = 0;
}

void ot_buf_raw(ot_buf *b, const uint8_t *p, size_t n) {
    if (b->overflow || n > b->cap - b->len) {
        b->overflow = 1;
        return;
    }
    if (n) memcpy(b->buf + b->len, p, n);
    b->len += n;
}

void ot_buf_lp(ot_buf *b, const uint8_t *p, size_t n) {
    uint8_t l[4];
    ot_put_u32(l, (uint32_t)n);
    ot_buf_raw(b, l, 4);
    ot_buf_raw(b, p, n);
}

void ot_buf_lp_str(ot_buf *b, const char *s) { ot_buf_lp(b, (const uint8_t *)s, strlen(s)); }

void ot_buf_lp_u32(ot_buf *b, uint32_t v) {
    uint8_t x[4];
    ot_put_u32(x, v);
    ot_buf_lp(b, x, 4);
}

/* ------------------------------------------------------------------ SHA-384 (FIPS 180-4), streaming */
#if !defined(OT_SHA512_PQM4)
static const uint64_t K512[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL, 0x3956c25bf348b538ULL,
    0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL, 0xd807aa98a3030242ULL, 0x12835b0145706fbeULL,
    0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL, 0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL,
    0xc19bf174cf692694ULL, 0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL, 0x983e5152ee66dfabULL,
    0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL, 0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL, 0x142929670a0e6e70ULL, 0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL,
    0x53380d139d95b3dfULL, 0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL, 0xd192e819d6ef5218ULL,
    0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL, 0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL,
    0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL, 0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL,
    0x682e6ff3d6b2b8a3ULL, 0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL, 0xca273eceea26619cULL,
    0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL, 0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL,
    0x113f9804bef90daeULL, 0x1b710b35131c471bULL, 0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL,
    0x431d67c49c100d4cULL, 0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL};

#define ROR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))

static void sha512_block(uint64_t st[8], const uint8_t *p) {
    uint64_t w[16], a, b, c, d, e, f, g, h, t1, t2;
    int i;
    for (i = 0; i < 16; i++) {
        w[i] = ((uint64_t)p[8 * i] << 56) | ((uint64_t)p[8 * i + 1] << 48) | ((uint64_t)p[8 * i + 2] << 40) |
               ((uint64_t)p[8 * i + 3] << 32) | ((uint64_t)p[8 * i + 4] << 24) | ((uint64_t)p[8 * i + 5] << 16) |
               ((uint64_t)p[8 * i + 6] << 8) | (uint64_t)p[8 * i + 7];
    }
    a = st[0]; b = st[1]; c = st[2]; d = st[3]; e = st[4]; f = st[5]; g = st[6]; h = st[7];
    for (i = 0; i < 80; i++) {
        uint64_t wi;
        if (i < 16) {
            wi = w[i];
        } else {
            uint64_t x = w[(i + 1) & 15], y = w[(i + 14) & 15];
            uint64_t s0 = ROR64(x, 1) ^ ROR64(x, 8) ^ (x >> 7);
            uint64_t s1 = ROR64(y, 19) ^ ROR64(y, 61) ^ (y >> 6);
            wi = w[i & 15] = w[i & 15] + s0 + w[(i + 9) & 15] + s1;
        }
        t1 = h + (ROR64(e, 14) ^ ROR64(e, 18) ^ ROR64(e, 41)) + ((e & f) ^ (~e & g)) + K512[i] + wi;
        t2 = (ROR64(a, 28) ^ ROR64(a, 34) ^ ROR64(a, 39)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d; st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}
#endif

/* Compression: pqm4's SHA-512 block function on Cortex-M (assembly inner loop, state as 64 big-endian
   bytes); the portable C block function elsewhere (state as eight uint64 words in the same buffer). */
#if defined(OT_SHA512_PQM4)
#include "crypto_hashblocks_sha512.h"
static void blocks(ot_sha384_ctx *c, const uint8_t *p, size_t n) {
    crypto_hashblocks_sha512((unsigned char *)c->st, p, n);
}
#else
static void blocks(ot_sha384_ctx *c, const uint8_t *p, size_t n) {
    for (; n >= 128; n -= 128, p += 128) sha512_block(c->st, p);
}
#endif

void ot_sha384_init(ot_sha384_ctx *c) {
    static const uint64_t iv[8] = {0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL,
                                   0x152fecd8f70e5939ULL, 0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL,
                                   0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL};
#if defined(OT_SHA512_PQM4)
    uint8_t *b = (uint8_t *)c->st;
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 8; j++) b[8 * i + j] = (uint8_t)(iv[i] >> (56 - 8 * j));
#else
    memcpy(c->st, iv, sizeof iv);
#endif
    c->n = 0;
    c->total = 0;
}

void ot_sha384_update(ot_sha384_ctx *c, const uint8_t *in, size_t n) {
    c->total += n;
    if (c->n) {
        size_t k = 128 - c->n;
        if (k > n) k = n;
        memcpy(c->buf + c->n, in, k);
        c->n += k;
        in += k;
        n -= k;
        if (c->n == 128) {
            blocks(c, c->buf, 128);
            c->n = 0;
        }
    }
    if (n >= 128) {
        size_t full = n & ~(size_t)127;
        blocks(c, in, full);
        in += full;
        n -= full;
    }
    if (n) {
        memcpy(c->buf, in, n);
        c->n = n;
    }
}

void ot_sha384_final(ot_sha384_ctx *c, uint8_t out[OT_HASH_LEN]) {
    uint64_t bits = c->total * 8;
    c->buf[c->n++] = 0x80;
    if (c->n > 112) {
        memset(c->buf + c->n, 0, 128 - c->n);
        blocks(c, c->buf, 128);
        c->n = 0;
    }
    memset(c->buf + c->n, 0, 128 - c->n);
    for (int i = 0; i < 8; i++) c->buf[127 - i] = (uint8_t)(bits >> (8 * i));
    blocks(c, c->buf, 128);
#if defined(OT_SHA512_PQM4)
    memcpy(out, c->st, OT_HASH_LEN);
#else
    for (int i = 0; i < 6; i++)
        for (int j = 0; j < 8; j++) out[8 * i + j] = (uint8_t)(c->st[i] >> (56 - 8 * j));
#endif
    ot_wipe(c, sizeof *c);
}

void ot_H(uint8_t out[OT_HASH_LEN], const uint8_t *in, size_t n) {
    ot_sha384_ctx c;
    ot_sha384_init(&c);
    ot_sha384_update(&c, in, n);
    ot_sha384_final(&c, out);
}

/* ------------------------------------------------------------------ HMAC / HKDF (RFC 2104 / 5869) */
void ot_hmac_init(ot_hmac_ctx *h, const uint8_t *key, size_t klen) {
    uint8_t k[128], pad[128];
    memset(k, 0, sizeof k);
    if (klen > 128) {
        ot_H(k, key, klen);
    } else if (klen) {
        memcpy(k, key, klen);
    }
    for (int i = 0; i < 128; i++) pad[i] = k[i] ^ 0x36;
    ot_sha384_init(&h->inner);
    ot_sha384_update(&h->inner, pad, 128);
    for (int i = 0; i < 128; i++) pad[i] = k[i] ^ 0x5c;
    ot_sha384_init(&h->outer);
    ot_sha384_update(&h->outer, pad, 128);
    ot_wipe(k, sizeof k);
    ot_wipe(pad, sizeof pad);
}

void ot_hmac_update(ot_hmac_ctx *h, const uint8_t *m, size_t n) { ot_sha384_update(&h->inner, m, n); }

void ot_hmac_final(ot_hmac_ctx *h, uint8_t out[OT_HASH_LEN]) {
    uint8_t ih[OT_HASH_LEN];
    ot_sha384_final(&h->inner, ih);
    ot_sha384_update(&h->outer, ih, sizeof ih);
    ot_sha384_final(&h->outer, out);
    ot_wipe(ih, sizeof ih);
}

void ot_hmac(uint8_t out[OT_HASH_LEN], const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen) {
    ot_hmac_ctx h;
    ot_hmac_init(&h, key, klen);
    ot_hmac_update(&h, msg, mlen);
    ot_hmac_final(&h, out);
}

void ot_mac(uint8_t tag[OT_MAC_LEN], const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen) {
    uint8_t full[OT_HASH_LEN];
    ot_hmac(full, key, klen, msg, mlen);
    memcpy(tag, full, OT_MAC_LEN);
    ot_wipe(full, sizeof full);
}

int ot_mac_verify(const uint8_t tag[OT_MAC_LEN], const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen) {
    uint8_t t[OT_MAC_LEN];
    ot_mac(t, key, klen, msg, mlen);
    int ok = ot_ct_eq(t, tag, OT_MAC_LEN);
    ot_wipe(t, sizeof t);
    return ok ? OT_OK : OT_ERR_AUTH;
}

int ot_hkdf(uint8_t *out, size_t olen, const uint8_t *ikm, size_t ilen, const uint8_t *info, size_t infolen) {
    uint8_t prk[OT_HASH_LEN], t[OT_HASH_LEN], zero_salt[OT_HASH_LEN];
    size_t done = 0;
    uint8_t ctr = 1;
    if (olen > 255 * OT_HASH_LEN) return OT_ERR;
    memset(zero_salt, 0, sizeof zero_salt); /* empty salt == HashLen zeros (RFC 5869 2.2) */
    ot_hmac(prk, zero_salt, sizeof zero_salt, ikm, ilen);
    while (done < olen) {
        ot_hmac_ctx h;
        ot_hmac_init(&h, prk, sizeof prk);
        if (ctr > 1) ot_hmac_update(&h, t, sizeof t);
        ot_hmac_update(&h, info, infolen);
        ot_hmac_update(&h, &ctr, 1);
        ot_hmac_final(&h, t);
        size_t k = olen - done < OT_HASH_LEN ? olen - done : OT_HASH_LEN;
        memcpy(out + done, t, k);
        done += k;
        ctr++;
    }
    ot_wipe(prk, sizeof prk);
    ot_wipe(t, sizeof t);
    return OT_OK;
}

/* ------------------------------------------------------------------ AES-256-GCM (SP 800-38D) */
/* GHASH with Shoup's 4-bit tables (as in mbed TLS): 16-entry tables per key, ~8x fewer operations than
   the bitwise method. Table indices depend on the GHASH input; the tables (384 B) stay resident in
   cache/TCM, and GHASH protects only integrity, so this is the usual trade-off on Cortex-M. */
typedef struct {
    uint64_t hl[16], hh[16];
} gh_tab;

static uint64_t be64(const uint8_t *p) { return ((uint64_t)ot_get_u32(p) << 32) | ot_get_u32(p + 4); }
static void put_be64(uint8_t *p, uint64_t v) {
    ot_put_u32(p, (uint32_t)(v >> 32));
    ot_put_u32(p + 4, (uint32_t)v);
}

static void gh_init(gh_tab *t, const uint8_t h[16]) {
    uint64_t vh = be64(h), vl = be64(h + 8);
    t->hl[8] = vl;
    t->hh[8] = vh;
    t->hl[0] = t->hh[0] = 0;
    for (int i = 4; i > 0; i >>= 1) {
        uint32_t x = (uint32_t)(vl & 1) * 0xe1000000u;
        vl = (vh << 63) | (vl >> 1);
        vh = (vh >> 1) ^ ((uint64_t)x << 32);
        t->hl[i] = vl;
        t->hh[i] = vh;
    }
    for (int i = 2; i <= 8; i *= 2) {
        vh = t->hh[i];
        vl = t->hl[i];
        for (int j = 1; j < i; j++) {
            t->hh[i + j] = vh ^ t->hh[j];
            t->hl[i + j] = vl ^ t->hl[j];
        }
    }
}

static const uint64_t last4[16] = {0x0000, 0x1c20, 0x3840, 0x2460, 0x7080, 0x6ca0, 0x48c0, 0x54e0,
                                   0xe100, 0xfd20, 0xd940, 0xc560, 0x9180, 0x8da0, 0xa9c0, 0xb5e0};

static void gf_mul(uint8_t x[16], const gh_tab *t) {
    uint8_t lo = x[15] & 0xf, hi, rem;
    uint64_t zh = t->hh[lo], zl = t->hl[lo];
    for (int i = 15; i >= 0; i--) {
        lo = x[i] & 0xf;
        hi = (x[i] >> 4) & 0xf;
        if (i != 15) {
            rem = (uint8_t)(zl & 0xf);
            zl = (zh << 60) | (zl >> 4);
            zh = (zh >> 4) ^ (last4[rem] << 48);
            zh ^= t->hh[lo];
            zl ^= t->hl[lo];
        }
        rem = (uint8_t)(zl & 0xf);
        zl = (zh << 60) | (zl >> 4);
        zh = (zh >> 4) ^ (last4[rem] << 48);
        zh ^= t->hh[hi];
        zl ^= t->hl[hi];
    }
    put_be64(x, zh);
    put_be64(x + 8, zl);
}

static void ghash_update(uint8_t y[16], const gh_tab *t, const uint8_t *p, size_t n) {
    while (n) {
        size_t k = n < 16 ? n : 16;
        for (size_t i = 0; i < k; i++) y[i] ^= p[i];
        gf_mul(y, t);
        p += k;
        n -= k;
    }
}

static void gcm_core(uint8_t *out, uint8_t tag[16], const uint8_t key[32], const uint8_t nonce[12],
                     const uint8_t *ad, size_t adlen, const uint8_t *in, size_t n, int encrypt) {
    aes256ctx ctx;
    uint8_t h[16] = {0}, j0[16], ctr[16], ks[16], y[16] = {0}, lens[16];
    aes256_ecb_keyexp(&ctx, key);
    aes256_ecb(h, h, 1, &ctx);
    gh_tab tab;
    gh_init(&tab, h);
    memcpy(j0, nonce, 12);
    j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
    memcpy(ctr, j0, 16);
    ghash_update(y, &tab, ad, adlen);
    if (!encrypt) ghash_update(y, &tab, in, n);
    for (size_t off = 0; off < n; off += 16) {
        uint32_t c = ot_get_u32(ctr + 12) + 1;
        ot_put_u32(ctr + 12, c);
        aes256_ecb(ks, ctr, 1, &ctx);
        size_t k = n - off < 16 ? n - off : 16;
        for (size_t i = 0; i < k; i++) out[off + i] = in[off + i] ^ ks[i];
    }
    if (encrypt) ghash_update(y, &tab, out, n);
    ot_put_u32(lens, 0);
    ot_put_u32(lens + 4, (uint32_t)(adlen * 8));
    ot_put_u32(lens + 8, 0);
    ot_put_u32(lens + 12, (uint32_t)(n * 8));
    ghash_update(y, &tab, lens, 16);
    aes256_ecb(ks, j0, 1, &ctx);
    for (int i = 0; i < 16; i++) tag[i] = y[i] ^ ks[i];
    aes256_ctx_release(&ctx);
    ot_wipe(h, sizeof h);
    ot_wipe(&tab, sizeof tab);
    ot_wipe(ks, sizeof ks);
}

void ot_aead_seal(uint8_t *ct, const uint8_t key[32], const uint8_t nonce[12], const uint8_t *ad, size_t adlen,
                  const uint8_t *pt, size_t ptlen) {
    gcm_core(ct, ct + ptlen, key, nonce, ad, adlen, pt, ptlen, 1);
}

int ot_aead_open(uint8_t *pt, const uint8_t key[32], const uint8_t nonce[12], const uint8_t *ad, size_t adlen,
                 const uint8_t *ct, size_t ctlen) {
    uint8_t tag[16];
    if (ctlen < 16) return OT_ERR;
    gcm_core(pt, tag, key, nonce, ad, adlen, ct, ctlen - 16, 0);
    if (!ot_ct_eq(tag, ct + ctlen - 16, 16)) {
        ot_wipe(pt, ctlen - 16);
        return OT_ERR_AUTH;
    }
    return OT_OK;
}

/* OrbitTrust v0.5 protocol computations (Sections 3, 5, 6.2; Algorithms 0S.3, 5.1-5.7). */
#include <string.h>

#include "fips202.h" /* sha3_256 */
#include "ot.h"
#include "ot_internal.h"
#include "ot_pq.h"

#define LABEL(s) (const uint8_t *)(s), (sizeof(s) - 1)

void ot_sha384_lp(ot_sha384_ctx *c, const uint8_t *p, size_t n) {
    uint8_t l[4];
    ot_put_u32(l, (uint32_t)n);
    ot_sha384_update(c, l, 4);
    ot_sha384_update(c, p, n);
}

static void hkdf_label(uint8_t *out, size_t olen, const uint8_t *ikm, size_t ilen, const char *label) {
    ot_hkdf(out, olen, ikm, ilen, (const uint8_t *)label, strlen(label));
}

/* ================================================================== Phase 0 */
void ot_device_seeds(uint8_t xi[32], uint8_t dz[64], const uint8_t s[32]) {
    hkdf_label(xi, 32, s, 32, "ot-sig");
    hkdf_label(dz, 64, s, 32, "ot-kem");
}

int ot_fe_rep(uint8_t s[32], const uint8_t *w, const uint8_t *helper, unsigned kbits, unsigned n) {
    uint8_t k[64];
    if (kbits > 512 || (kbits & 7)) return OT_ERR;
    memset(k, 0, sizeof k);
    for (unsigned i = 0; i < kbits; i++) {
        unsigned ones = 0;
        for (unsigned j = 0; j < n; j++) {
            unsigned pos = i * n + j;
            ones += (unsigned)(((w[pos >> 3] ^ helper[pos >> 3]) >> (7 - (pos & 7))) & 1);
        }
        unsigned bit = (ones * 2 > n) ? 1u : 0u;
        k[i >> 3] |= (uint8_t)(bit << (7 - (i & 7)));
    }
    hkdf_label(s, 32, k, kbits / 8, "ot-puf");
    ot_wipe(k, sizeof k);
    return OT_OK;
}

/* ================================================================== Phase 1 */
void ot_p1_k0(uint8_t k0[OT_KEY_LEN], const uint8_t ss_e[32], const uint8_t dh[32], const uint8_t ss_t[32],
              const uint8_t ss_g[32], const uint8_t *tr1, size_t tr1len) {
    uint8_t ikm[4 * 36], info[4 + 5 + 4 + OT_HASH_LEN], h[OT_HASH_LEN];
    ot_buf b;
    ot_buf_init(&b, ikm, sizeof ikm);
    ot_buf_lp(&b, ss_e, 32);
    ot_buf_lp(&b, dh, 32);
    ot_buf_lp(&b, ss_t, 32);
    ot_buf_lp(&b, ss_g, 32);
    ot_H(h, tr1, tr1len);
    ot_buf i;
    ot_buf_init(&i, info, sizeof info);
    ot_buf_lp_str(&i, "ot-k0");
    ot_buf_lp(&i, h, sizeof h);
    ot_hkdf(k0, OT_KEY_LEN, ikm, b.len, info, i.len);
    ot_wipe(ikm, sizeof ikm);
}

void ot_p1_fin_keys(uint8_t fk_t[OT_KEY_LEN], uint8_t fk_g[OT_KEY_LEN], const uint8_t k0[OT_KEY_LEN]) {
    hkdf_label(fk_t, OT_KEY_LEN, k0, OT_KEY_LEN, "ot-fin-T");
    hkdf_label(fk_g, OT_KEY_LEN, k0, OT_KEY_LEN, "ot-fin-G");
}

void ot_p1_fin_tag(uint8_t tag[OT_MAC_LEN], const uint8_t fk[OT_KEY_LEN], const uint8_t h_tr1[OT_HASH_LEN]) {
    ot_mac(tag, fk, OT_KEY_LEN, h_tr1, OT_HASH_LEN);
}

static void hash_tr1_fins(uint8_t h[OT_HASH_LEN], const char *prefix, const uint8_t *tr1, size_t tr1len,
                          const uint8_t fin_t[OT_MAC_LEN], const uint8_t fin_g[OT_MAC_LEN]) {
    ot_sha384_ctx c;
    ot_sha384_init(&c);
    if (prefix) ot_sha384_lp(&c, (const uint8_t *)prefix, strlen(prefix));
    ot_sha384_lp(&c, tr1, tr1len);
    ot_sha384_lp(&c, fin_t, OT_MAC_LEN);
    ot_sha384_lp(&c, fin_g, OT_MAC_LEN);
    ot_sha384_final(&c, h);
}

void ot_p1_export(uint8_t k_tun[OT_KEY_LEN], const uint8_t k0[OT_KEY_LEN], const uint8_t *tr1, size_t tr1len,
                  const uint8_t fin_t[OT_MAC_LEN], const uint8_t fin_g[OT_MAC_LEN]) {
    uint8_t h[OT_HASH_LEN], info[4 + 9 + 4 + OT_HASH_LEN];
    ot_buf i;
    hash_tr1_fins(h, NULL, tr1, tr1len, fin_t, fin_g);
    ot_buf_init(&i, info, sizeof info);
    ot_buf_lp_str(&i, "ot-export");
    ot_buf_lp(&i, h, sizeof h);
    ot_hkdf(k_tun, OT_KEY_LEN, k0, OT_KEY_LEN, info, i.len);
}

void ot_p1_sid(uint8_t sid[OT_SID_LEN], const uint8_t *tr1, size_t tr1len, const uint8_t fin_t[OT_MAC_LEN],
               const uint8_t fin_g[OT_MAC_LEN]) {
    uint8_t h[OT_HASH_LEN];
    hash_tr1_fins(h, "ot-sid", tr1, tr1len, fin_t, fin_g);
    memcpy(sid, h, OT_SID_LEN);
}

/* ================================================================== Phase 5 */
const char *ot_layer_label(ot_layer lam) { return lam == OT_ACC ? "acc" : "tun"; }

void ot_chain_value(uint8_t c_e[OT_KEY_LEN], const uint8_t k_e[OT_KEY_LEN], ot_layer lam) {
    uint8_t info[4 + 8 + 4 + 3];
    ot_buf i;
    ot_buf_init(&i, info, sizeof info);
    ot_buf_lp_str(&i, "ot-chain");
    ot_buf_lp_str(&i, ot_layer_label(lam));
    ot_hkdf(c_e, OT_KEY_LEN, k_e, OT_KEY_LEN, info, i.len);
}

void ot_acc_boot_chain(uint8_t c[OT_KEY_LEN], const uint8_t k_tun[OT_KEY_LEN], uint32_t r) {
    uint8_t info[4 + 11 + 4 + 4];
    ot_buf i;
    ot_buf_init(&i, info, sizeof info);
    ot_buf_lp_str(&i, "ot-acc-boot");
    ot_buf_lp_u32(&i, r);
    ot_hkdf(c, OT_KEY_LEN, k_tun, OT_KEY_LEN, info, i.len);
}

void ot_key_update(uint8_t k_next[OT_KEY_LEN], const uint8_t k[OT_KEY_LEN]) {
    hkdf_label(k_next, OT_KEY_LEN, k, OT_KEY_LEN, "ot-ku");
}

void ot_next_key(uint8_t k1[OT_KEY_LEN], const uint8_t ss[32], const uint8_t c_e[OT_KEY_LEN], ot_layer lam,
                 uint32_t e1, const uint8_t id_s[OT_ID_LEN], const uint8_t id_t[OT_ID_LEN],
                 const uint8_t h_ct[OT_HASH_LEN]) {
    uint8_t info[6 * 4 + OT_KEY_LEN + 3 + 4 + 2 * OT_ID_LEN + OT_HASH_LEN];
    ot_buf i;
    ot_buf_init(&i, info, sizeof info);
    ot_buf_lp(&i, c_e, OT_KEY_LEN);
    ot_buf_lp_str(&i, ot_layer_label(lam));
    ot_buf_lp_u32(&i, e1);
    ot_buf_lp(&i, id_s, OT_ID_LEN);
    ot_buf_lp(&i, id_t, OT_ID_LEN);
    ot_buf_lp(&i, h_ct, OT_HASH_LEN);
    ot_hkdf(k1, OT_KEY_LEN, ss, 32, info, i.len);
    ot_wipe(info, sizeof info);
}

void ot_psid(uint8_t psid[8], const uint8_t k[OT_KEY_LEN]) { hkdf_label(psid, 8, k, OT_KEY_LEN, "ot-psid"); }

void ot_confirm_keys(uint8_t fk_t[OT_KEY_LEN], uint8_t fk_s[OT_KEY_LEN], const uint8_t k[OT_KEY_LEN]) {
    hkdf_label(fk_t, OT_KEY_LEN, k, OT_KEY_LEN, "ot-conf-T");
    hkdf_label(fk_s, OT_KEY_LEN, k, OT_KEY_LEN, "ot-conf-S");
}

size_t ot_confirm_transcript(uint8_t *out, size_t cap, ot_layer lam, const uint8_t sid[OT_SID_LEN], uint32_t e1,
                             const uint8_t id_s[OT_ID_LEN], const uint8_t id_t[OT_ID_LEN],
                             const uint8_t h_ct[OT_HASH_LEN]) {
    ot_buf b;
    ot_buf_init(&b, out, cap);
    ot_buf_lp_str(&b, ot_layer_label(lam));
    ot_buf_lp(&b, sid, OT_SID_LEN);
    ot_buf_lp_u32(&b, e1);
    ot_buf_lp(&b, id_s, OT_ID_LEN);
    ot_buf_lp(&b, id_t, OT_ID_LEN);
    ot_buf_lp(&b, h_ct, OT_HASH_LEN);
    return b.overflow ? 0 : b.len;
}

void ot_confirm_transcript_hash(uint8_t h_tr[OT_HASH_LEN], ot_layer lam, const uint8_t sid[OT_SID_LEN], uint32_t e1,
                                const uint8_t id_s[OT_ID_LEN], const uint8_t id_t[OT_ID_LEN],
                                const uint8_t h_ct[OT_HASH_LEN]) {
    uint8_t tr[6 * 4 + 3 + OT_SID_LEN + 4 + 2 * OT_ID_LEN + OT_HASH_LEN];
    size_t n = ot_confirm_transcript(tr, sizeof tr, lam, sid, e1, id_s, id_t, h_ct);
    ot_H(h_tr, tr, n);
}

void ot_traffic_keys(ot_traffic *t, const uint8_t k[OT_KEY_LEN]) {
    uint8_t b[88];
    hkdf_label(b, sizeof b, k, OT_KEY_LEN, "ot-traffic");
    memcpy(t->k_up, b, 32);
    memcpy(t->iv_up, b + 32, 12);
    memcpy(t->k_down, b + 44, 32);
    memcpy(t->iv_down, b + 76, 12);
    ot_wipe(b, sizeof b);
}

size_t ot_prepos_signed_part(uint8_t *out, size_t cap, ot_layer lam, const uint8_t sid[OT_SID_LEN], uint32_t e1,
                             const uint8_t id_s[OT_ID_LEN], const uint8_t ct[OT_KEM_CT_LEN],
                             const uint8_t id_t[OT_ID_LEN], const uint8_t h_auth[OT_HASH_LEN], int64_t boot_r) {
    ot_buf b;
    ot_buf_init(&b, out, cap);
    ot_buf_lp_str(&b, "prepos");
    ot_buf_lp_str(&b, ot_layer_label(lam));
    ot_buf_lp(&b, sid, OT_SID_LEN);
    ot_buf_lp_u32(&b, e1);
    ot_buf_lp(&b, id_s, OT_ID_LEN);
    ot_buf_lp(&b, ct, OT_KEM_CT_LEN);
    ot_buf_lp(&b, id_t, OT_ID_LEN);
    ot_buf_lp(&b, h_auth, OT_HASH_LEN);
    if (boot_r >= 0) {
        ot_buf_lp_str(&b, "boot");
        ot_buf_lp_u32(&b, (uint32_t)boot_r);
    }
    return b.overflow ? 0 : b.len;
}

void ot_react_key(uint8_t k_r[32], const uint8_t ss[32]) { hkdf_label(k_r, 32, ss, 32, "ot-react"); }

/* ================================================================== token (Section 6.2) */
static size_t varint_len(uint64_t v) { return v < (1u << 6) ? 1 : v < (1u << 14) ? 2 : v < (1ul << 30) ? 4 : 8; }

size_t ot_token_encode(uint8_t *out, size_t cap, const ot_token *t) {
    size_t vl = varint_len(t->ctx), n = 1 + 48 + vl + 16 + 2 + 8 + 48 + 16;
    uint8_t *p = out;
    if (cap < n || t->ctx >= ((uint64_t)1 << 62)) return 0;
    *p++ = t->v;
    memcpy(p, t->id_t, 16); p += 16;
    memcpy(p, t->id_g, 16); p += 16;
    memcpy(p, t->sid, 16); p += 16;
    uint64_t v = t->ctx | (vl == 2 ? 0x4000ull : vl == 4 ? 0x80000000ull : vl == 8 ? 0xC000000000000000ull : 0);
    for (size_t i = 0; i < vl; i++) *p++ = (uint8_t)(v >> (8 * (vl - 1 - i)));
    memcpy(p, t->nu, 16); p += 16;
    *p++ = (uint8_t)(t->caps >> 8);
    *p++ = (uint8_t)t->caps;
    ot_put_u32(p, t->e_start); p += 4;
    ot_put_u32(p, t->e_end); p += 4;
    memcpy(p, t->h_b, 48); p += 48;
    memcpy(p, t->n_c, 16); p += 16;
    return (size_t)(p - out);
}

int ot_token_decode(ot_token *t, const uint8_t *in, size_t n) {
    uint8_t re[160];
    size_t i = 49, vl;
    if (n < 50 || in[0] != 2) return OT_ERR;
    t->v = in[0];
    memcpy(t->id_t, in + 1, 16);
    memcpy(t->id_g, in + 17, 16);
    memcpy(t->sid, in + 33, 16);
    vl = (size_t)1 << (in[i] >> 6);
    if (i + vl + 16 + 2 + 8 + 48 + 16 != n) return OT_ERR;
    uint64_t v = in[i] & 0x3f;
    for (size_t k = 1; k < vl; k++) v = (v << 8) | in[i + k];
    t->ctx = v;
    i += vl;
    memcpy(t->nu, in + i, 16); i += 16;
    t->caps = (uint16_t)((in[i] << 8) | in[i + 1]); i += 2;
    if (t->caps >> 5) return OT_ERR; /* reserved capability bits */
    t->e_start = ot_get_u32(in + i); i += 4;
    t->e_end = ot_get_u32(in + i); i += 4;
    memcpy(t->h_b, in + i, 48); i += 48;
    memcpy(t->n_c, in + i, 16);
    /* canonical: re-encoding must be identical (minimal varint) */
    if (ot_token_encode(re, sizeof re, t) != n || memcmp(re, in, n) != 0) return OT_ERR;
    return OT_OK;
}

void ot_token_digest(uint8_t h[OT_HASH_LEN], const uint8_t *enc, size_t n) { ot_H(h, enc, n); }

/* ================================================================== TokSet digest */
static int cmp48(const uint8_t *a, const uint8_t *b) { return memcmp(a, b, OT_HASH_LEN); }

void ot_tokset_digest(uint8_t h[OT_HASH_LEN], const uint8_t *const *toks, const size_t *lens, size_t n,
                      uint8_t (*hashes)[OT_HASH_LEN]) {
    ot_sha384_ctx c;
    for (size_t i = 0; i < n; i++) ot_H(hashes[i], toks[i], lens[i]);
    for (size_t i = 1; i < n; i++) { /* insertion sort: n is small (one token per delegated context) */
        uint8_t tmp[OT_HASH_LEN];
        memcpy(tmp, hashes[i], OT_HASH_LEN);
        size_t j = i;
        while (j > 0 && cmp48(hashes[j - 1], tmp) > 0) {
            memcpy(hashes[j], hashes[j - 1], OT_HASH_LEN);
            j--;
        }
        memcpy(hashes[j], tmp, OT_HASH_LEN);
    }
    ot_sha384_init(&c);
    ot_sha384_lp(&c, LABEL("ot-tokset"));
    for (size_t i = 0; i < n; i++) ot_sha384_lp(&c, hashes[i], OT_HASH_LEN);
    ot_sha384_final(&c, h);
}

/* ================================================================== service descriptor (v0.5) */
/* Sorted byte-string order of the link capabilities and their bit in the SD bitmap. */
static const char *const SD_CAPS[5] = {"cc", "rtx", "fec", "ackpace", "prio"};
static const uint8_t SD_SORTED[5] = {3, 0, 2, 4, 1}; /* ackpace < cc < fec < prio < rtx */

static int next_field(const uint8_t *in, size_t n, size_t *off, const uint8_t **f, size_t *flen) {
    if (*off + 4 > n) return OT_ERR;
    uint32_t l = ot_get_u32(in + *off);
    if (l > n - *off - 4) return OT_ERR;
    *f = in + *off + 4;
    *flen = l;
    *off += 4 + l;
    return OT_OK;
}

int ot_sd_parse(ot_sd *sd, const uint8_t *enc, size_t n) {
    const uint8_t *f[6];
    size_t fl[6], off = 0;
    for (int k = 0; k < 6; k++)
        if (next_field(enc, n, &off, &f[k], &fl[k])) return OT_ERR;
    if (off != n || fl[0] != 16 || fl[3] != 4 || fl[4] != 4) return OT_ERR;
    sd->id_t = f[0];
    sd->svc_class = f[1];
    sd->svc_class_len = fl[1];
    sd->rate_max_bps = ot_get_u32(f[3]);
    sd->not_after = ot_get_u32(f[4]);
    sd->sig = f[5];
    sd->sig_len = fl[5];
    /* link caps: strictly increasing in sorted order => canonical and duplicate-free */
    sd->link_caps = 0;
    size_t o = 0;
    int last = -1;
    while (o < fl[2]) {
        const uint8_t *cf;
        size_t cl;
        int found = -1;
        if (next_field(f[2], fl[2], &o, &cf, &cl)) return OT_ERR;
        for (int r = 0; r < 5; r++) {
            const char *name = SD_CAPS[SD_SORTED[r]];
            if (cl == strlen(name) && memcmp(cf, name, cl) == 0) found = r;
        }
        if (found <= last) return OT_ERR; /* unknown (-1), duplicate or out of order */
        last = found;
        sd->link_caps |= (uint8_t)(1u << SD_SORTED[found]);
    }
    return OT_OK;
}

size_t ot_sd_tbs(uint8_t *out, size_t cap, const ot_sd *sd) {
    ot_buf b;
    ot_buf_init(&b, out, cap);
    ot_buf_lp_str(&b, "ot-sd");
    ot_buf_lp(&b, sd->id_t, 16);
    ot_buf_lp(&b, sd->svc_class, sd->svc_class_len);
    for (int r = 0; r < 5; r++)
        if (sd->link_caps & (1u << SD_SORTED[r])) ot_buf_lp_str(&b, SD_CAPS[SD_SORTED[r]]);
    ot_buf_lp_str(&b, "|");
    ot_buf_lp_u32(&b, sd->rate_max_bps);
    ot_buf_lp_u32(&b, sd->not_after);
    return b.overflow ? 0 : b.len;
}

void ot_sd_digest(uint8_t h[OT_HASH_LEN], const uint8_t *enc, size_t n) { ot_H(h, enc, n); }

int ot_sd_verify(const uint8_t *enc, size_t n, const uint8_t cp_pk[OT_DSA65_PK_LEN], uint32_t now, uint8_t *scratch,
                 size_t scratch_cap) {
    ot_sd sd;
    size_t tl;
    if (ot_sd_parse(&sd, enc, n)) return OT_ERR;
    if (now > sd.not_after) return OT_ERR_AUTH;
    tl = ot_sd_tbs(scratch, scratch_cap, &sd);
    if (!tl) return OT_ERR;
    return ot_dsa65_verify(sd.sig, sd.sig_len, scratch, tl, cp_pk) == 0 ? OT_OK : OT_ERR_AUTH;
}

/* ================================================================== R6 key store */
#define DK_PKE 1152

int ot_dk_fips_ok(const uint8_t dk[OT_KEM_DK_LEN]) {
    uint8_t h[32];
    sha3_256(h, dk + DK_PKE, OT_KEM_EK_LEN);
    return ot_ct_eq(h, dk + DK_PKE + OT_KEM_EK_LEN, 32);
}

int ot_keystore_init(ot_keystore *ks, uint8_t *dk_mem, const uint8_t seed[64], uint8_t *ek_out) {
    memset(ks, 0, sizeof *ks);
    ks->dk = dk_mem;
    if (ot_kem_keypair_derand(ek_out, dk_mem, seed)) return OT_ERR;
    for (int i = 0; i < 3; i++) {
        memcpy(ks->seed[i], seed, 64);
        sha3_256(ks->dk_tag[i], dk_mem, OT_KEM_DK_LEN);
    }
    sha3_256(ks->ek_hash, ek_out, OT_KEM_EK_LEN);
    return OT_OK;
}

/* majority of three copies; returns index of a copy in the majority or -1 */
static int majority(const uint8_t *c0, const uint8_t *c1, const uint8_t *c2, size_t n) {
    if (ot_ct_eq(c0, c1, n) || ot_ct_eq(c0, c2, n)) return 0;
    if (ot_ct_eq(c1, c2, n)) return 1;
    return -1;
}

int ot_keystore_decaps(ot_keystore *ks, uint8_t ss[32], const uint8_t ct[OT_KEM_CT_LEN], uint8_t *scratch) {
    uint8_t tag[32];
    int si, ti, ok;
    if (ks->failed) return OT_ERR_KEY;
    si = majority(ks->seed[0], ks->seed[1], ks->seed[2], 64);
    if (si >= 0) {
        for (int i = 0; i < 3; i++)
            if (!ot_ct_eq(ks->seed[i], ks->seed[si], 64)) {
                memcpy(ks->seed[i], ks->seed[si], 64); /* scrub a single bad copy */
                ks->repairs++;
            }
    }
    ti = majority(ks->dk_tag[0], ks->dk_tag[1], ks->dk_tag[2], 32);
    ok = ot_dk_fips_ok(ks->dk);
    if (ok && ti >= 0) {
        sha3_256(tag, ks->dk, OT_KEM_DK_LEN);
        ok = ot_ct_eq(tag, ks->dk_tag[ti], 32);
    } else {
        ok = 0;
    }
    if (!ok) {
        uint8_t h[32];
        if (si < 0) {
            ks->failed = 1;
            return OT_ERR_KEY;
        }
        if (ot_kem_keypair_derand(scratch, ks->dk, ks->seed[si])) {
            ks->failed = 1;
            return OT_ERR_KEY;
        }
        sha3_256(h, scratch, OT_KEM_EK_LEN);
        if (!ot_ct_eq(h, ks->ek_hash, 32)) { /* regenerated key does not match the published ek */
            ks->failed = 1;
            return OT_ERR_KEY;
        }
        sha3_256(tag, ks->dk, OT_KEM_DK_LEN);
        for (int i = 0; i < 3; i++) memcpy(ks->dk_tag[i], tag, 32);
        ks->repairs++;
    } else if (si < 0) {
        ks->failed = 1;
        return OT_ERR_KEY;
    }
    return ot_kem_dec(ss, ct, ks->dk) == 0 ? OT_OK : OT_ERR;
}

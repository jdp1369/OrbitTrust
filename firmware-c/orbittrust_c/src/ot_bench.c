/*
 * Cycle and stack benchmark for every operation the protocol puts on a terminal or node MCU.
 * Output, one line per operation:
 *   BENCH <op> n=<iters> min=<cycles> med=<cycles> max=<cycles> stack=<bytes|-1>
 * Stack is measured by painting the region below the current SP (Cortex-M only).
 */
#include <string.h>

#include "fips202.h"
#include "ot.h"
#include "ot_handover.h"
#include "ot_platform.h"
#include "ot_pq.h"
#include "ot_selftest.h"
#include "ot_vectors.h"
#include "ot_internal.h"

#ifndef OT_STACK_PROBE
#define OT_STACK_PROBE (80 * 1024) /* bytes painted below SP; must fit the platform's stack */
#endif
#define MAXN 256
#ifndef OT_SIGN_ITERS
#define OT_SIGN_ITERS 200 /* ML-DSA signing time varies (rejection sampling): more samples, report mean */
#endif
static uint32_t t_samples[MAXN];

#define b_ek ot_ws.ek
#define b_dk ot_ws.dk
#define b_ct ot_ws.ct
#define b_ct_bad ot_ws.ct2
#define b_pk44 ot_ws.pk44
#define b_sk44 ot_ws.sk44
#define b_sig44 ot_ws.sig44
#define b_pk65 ot_ws.pk
#define b_sk65 ot_ws.sk
#define b_sig65 ot_ws.sig
#define b_scratch ot_ws.scratch
#define b_pkt ot_ws.pkt
#define b_pkt2 ot_ws.pkt2
#define b_node_dk ot_ws.node_dk
#define b_node_ek ot_ws.node_ek
#define b_msg ot_ws.msg
static size_t b_sl44, b_sl65;
static ot_keystore b_ks;
static ot_ho_params b_p;
static ot_ho_keys b_kt, b_kn;
static volatile int b_sink;

/* ------------------------------------------------------------------ the operations */
static void op_sha384_1k(void) { uint8_t h[48]; ot_H(h, b_scratch, 1024); b_sink += h[0]; }
static void op_sha3_dk(void) { uint8_t h[32]; sha3_256(h, b_dk, OT_KEM_DK_LEN); b_sink += h[0]; }
static void op_hkdf48(void) { uint8_t k[48]; ot_key_update(k, V_P5_TUN_K_E); b_sink += k[0]; }
static void op_gcm_seal(void) { ot_aead_seal(b_pkt, V_GCM_KEY, V_GCM_NONCE, NULL, 0, b_scratch, 1200); }
static void op_gcm_open(void) { b_sink += ot_aead_open(b_pkt2, V_GCM_KEY, V_GCM_NONCE, NULL, 0, b_pkt, 1216); }
static void op_x25519(void) { uint8_t o[32]; ot_x25519_base(o, V_P1_SS_EPH); b_sink += o[0]; }
static void op_kem_keygen(void) { ot_kem_keypair(b_ek, b_dk); }
static void op_kem_enc(void) { uint8_t ss[32]; ot_kem_enc(b_ct, ss, b_ek); b_sink += ss[0]; }
static void op_kem_dec(void) { uint8_t ss[32]; ot_kem_dec(ss, b_ct, b_dk); b_sink += ss[0]; }
static void op_kem_dec_bad(void) { uint8_t ss[32]; ot_kem_dec(ss, b_ct_bad, b_dk); b_sink += ss[0]; }
static void op_d44_keygen(void) { ot_dsa44_keypair_from_seed(b_pk44, b_sk44, V_DSA44_XI); }
static void op_d44_sign(void) { ot_dsa44_sign(b_sig44, &b_sl44, b_scratch, 1300, b_sk44, 0); }
static void op_d44_verify(void) { b_sink += ot_dsa44_verify(b_sig44, b_sl44, b_scratch, 1300, b_pk44); }
static void op_d65_sign(void) { ot_dsa65_sign(b_sig65, &b_sl65, b_scratch, 200, b_sk65, 0); }
static void op_d65_verify(void) { b_sink += ot_dsa65_verify(b_sig65, b_sl65, b_scratch, 200, b_pk65); }
static void op_sd_verify(void) {
    b_sink += ot_sd_verify(V_SD_ENC, V_SD_ENC_LEN, V_CP_PK, 1000, b_scratch + 2048, sizeof b_scratch - 2048);
}
static void op_tokset3(void) {
    static const uint8_t *toks[3] = {V_TS_TOK0, V_TS_TOK1, V_TS_TOK2};
    static const size_t lens[3] = {V_TS_TOK0_LEN, V_TS_TOK1_LEN, V_TS_TOK2_LEN};
    uint8_t h[48], hs[3][48];
    ot_tokset_digest(h, toks, lens, 3, hs);
    b_sink += h[0];
}
static void op_fe_rep(void) { uint8_t s[32]; ot_fe_rep(s, V_FE_W_NOISY, V_FE_HELPER, V_FE_KBITS, V_FE_N); b_sink += s[0]; }
static void op_device_keys(void) { /* boot: PUF seed -> (xi, d||z) -> ML-DSA-44 + ML-KEM-768 key pairs */
    uint8_t xi[32], dz[64];
    ot_device_seeds(xi, dz, V_DEV_S);
    ot_dsa44_keypair_from_seed(b_pk44, b_sk44, xi);
    ot_kem_keypair_derand(b_ek, b_dk, dz);
}
static void op_p1_sym(void) { /* Phase 1 symmetric key schedule over a 5 KB transcript */
    uint8_t k0[48], ft[48], fg[48], h[48], a[16], b[16], kt[48], sid[16];
    ot_p1_k0(k0, V_P1_SS_EPH, V_P1_G_AB, V_P1_SS_T, V_P1_SS_G, V_P1_TR1, V_P1_TR1_LEN);
    ot_p1_fin_keys(ft, fg, k0);
    ot_H(h, V_P1_TR1, V_P1_TR1_LEN);
    ot_p1_fin_tag(a, ft, h);
    ot_p1_fin_tag(b, fg, h);
    ot_p1_export(kt, k0, V_P1_TR1, V_P1_TR1_LEN, a, b);
    ot_p1_sid(sid, V_P1_TR1, V_P1_TR1_LEN, a, b);
    b_sink += kt[0] + sid[0];
}
static void op_p5_sym(void) { /* Phase 5 symmetric part on one side: chain, K_{e+1}, fk, CONF, traffic keys */
    uint8_t c_e[48], k1[48], h_ct[48], fk_t[48], fk_s[48], h_tr[48], m[16];
    ot_traffic tk;
    ot_chain_value(c_e, V_P5_TUN_K_E, OT_TUN);
    ot_H(h_ct, V_P5_TUN_CT, OT_KEM_CT_LEN);
    ot_next_key(k1, V_P5_TUN_SS, c_e, OT_TUN, 7, V_P5_TUN_ID_S, V_P5_TUN_ID_T, h_ct);
    ot_confirm_keys(fk_t, fk_s, k1);
    ot_confirm_transcript_hash(h_tr, OT_TUN, V_P5_TUN_SID, 7, V_P5_TUN_ID_S, V_P5_TUN_ID_T, h_ct);
    ot_mac(m, fk_t, 48, h_tr, 48);
    ot_traffic_keys(&tk, k1);
    b_sink += m[0] + tk.k_up[0];
}
static void op_ks_decaps(void) { uint8_t ss[32]; b_sink += ot_keystore_decaps(&b_ks, ss, b_msg.ct, b_scratch); }
static void op_term_prepos(void) { b_sink += ot_term_prepos(&b_msg, &b_kt, &b_p, b_node_ek, b_sk44, NULL, b_scratch); }
static void op_node_accept(void) { b_sink += ot_node_accept(&b_kn, &b_msg, &b_p, b_pk44, &b_ks, b_scratch); }
static void op_confirm(void) { b_sink += ot_confirm_check(&b_kn, b_kt.conf, 1); }

/* ------------------------------------------------------------------ measurement */
#if defined(__arm__)
/* Lowest address the stack may grow to (end of .bss); platforms override, default: no limit known. */
__attribute__((weak)) uint8_t *ot_stack_floor(void) { return NULL; }
static size_t probe;
static uint8_t *stack_low(void) {
    uint8_t *sp, *floor = ot_stack_floor();
    __asm__ volatile("mov %0, sp" : "=r"(sp));
    probe = OT_STACK_PROBE;
    if (floor && (size_t)(sp - floor) < probe + 512) probe = (size_t)(sp - floor) - 512;
    return sp - probe;
}
__attribute__((noinline)) static void paint(uint8_t *low) { memset(low, 0xA5, probe - 256); }
__attribute__((noinline)) static long used(uint8_t *low) {
    for (uint8_t *p = low; p < low + probe - 256; p++)
        if (*p != 0xA5) return (long)(low + probe - p);
    return 0;
}
#endif

static void sort_u32(uint32_t *a, int n) {
    for (int i = 1; i < n; i++) {
        uint32_t x = a[i];
        int j = i;
        while (j > 0 && a[j - 1] > x) { a[j] = a[j - 1]; j--; }
        a[j] = x;
    }
}

static void run(const char *name, void (*f)(void), int n, void (*reset)(void)) {
    uint32_t *t = t_samples;
    uint64_t sum = 0;
    long stack = -1;
    if (n > MAXN) n = MAXN;
#if defined(__arm__)
    uint8_t *low = stack_low();
    if (reset) reset();
    paint(low);
    f();
    stack = used(low);
    if (stack == 0 || (size_t)stack >= probe - 256) stack = -2; /* overflowed the probe window */
#endif
    for (int i = 0; i < n; i++) {
        if (reset) reset();
        uint32_t t0 = ot_cycles();
        f();
        t[i] = ot_cycles() - t0;
    }
    for (int i = 0; i < n; i++) sum += t[i];
    sort_u32(t, n);
    ot_printf("BENCH %-18s n=%d min=%lu med=%lu max=%lu mean=%lu stack=%ld\n", name, n, (unsigned long)t[0],
              (unsigned long)t[n / 2], (unsigned long)t[n - 1], (unsigned long)(sum / (uint64_t)n), stack);
}

static void fresh_ct(void) { /* new random encapsulation for each decaps sample */
    uint8_t ss[32];
    ot_kem_enc(b_ct, ss, b_ek);
}
static void fresh_prepos(void) { op_term_prepos(); }

void ot_bench(int iters) {
    uint8_t xi[32], dz[64], ss[32];
    ot_printf("# bench on %s, core clock %lu Hz, %d iterations (%d for signing)\n", ot_platform_name(),
              (unsigned long)ot_cpu_hz(), iters, OT_SIGN_ITERS);
    for (size_t i = 0; i < sizeof b_scratch; i++) b_scratch[i] = (uint8_t)(i * 7);

    run("sha384_1KiB", op_sha384_1k, iters, NULL);
    run("sha3_256_dk_tag", op_sha3_dk, iters, NULL);
    run("hkdf_sha384_48", op_hkdf48, iters, NULL);
    run("gcm_seal_1200B", op_gcm_seal, iters, NULL);
    run("gcm_open_1200B", op_gcm_open, iters, NULL);
    run("x25519", op_x25519, iters > 3 ? 3 : iters, NULL);

    run("mlkem768_keygen", op_kem_keygen, iters, NULL);
    run("mlkem768_encaps", op_kem_enc, iters, NULL);
    run("mlkem768_decaps", op_kem_dec, iters, fresh_ct);
    memcpy(b_ct_bad, b_ct, sizeof b_ct);
    b_ct_bad[0] ^= 1;
    run("mlkem768_decaps_rej", op_kem_dec_bad, iters, NULL); /* timing must match decaps */
    run("mldsa44_keygen", op_d44_keygen, iters, NULL);
    run("mldsa44_sign_1300B", op_d44_sign, OT_SIGN_ITERS, NULL);
    run("mldsa44_verify", op_d44_verify, iters, NULL);
    ot_dsa65_keypair_from_seed(b_pk65, b_sk65, V_DSA65_XI);
    run("mldsa65_sign", op_d65_sign, OT_SIGN_ITERS, NULL);
    run("mldsa65_verify", op_d65_verify, iters, NULL);

    run("device_keys_boot", op_device_keys, iters, NULL);
    run("fe_rep_n31", op_fe_rep, iters, NULL);
    run("p1_sym_schedule", op_p1_sym, iters, NULL);
    run("p5_sym_schedule", op_p5_sym, iters, NULL);
    run("sd_verify", op_sd_verify, iters, NULL);
    run("tokset_digest_3", op_tokset3, iters, NULL);

    /* full handover halves with real keys (terminal = device keys, node = R6 key store) */
    ot_device_seeds(xi, dz, V_DEV_S);
    ot_dsa44_keypair_from_seed(b_pk44, b_sk44, xi);
    ot_keystore_init(&b_ks, b_node_dk, V_KEM_SEED, b_node_ek);
    memset(&b_p, 0, sizeof b_p);
    b_p.lam = OT_TUN;
    b_p.e1 = 7;
    memcpy(b_p.sid, V_P5_TUN_SID, 16);
    memcpy(b_p.id_s, V_P5_TUN_ID_S, 16);
    memcpy(b_p.id_t, V_P5_TUN_ID_T, 16);
    ot_chain_value(b_p.c_e, V_P5_TUN_K_E, OT_TUN);
    memcpy(b_p.h_auth, V_TS_H, 48);
    b_p.boot_r = -1;
    run("term_prepos", op_term_prepos, OT_SIGN_ITERS, NULL);
    run("node_accept", op_node_accept, iters, fresh_prepos);
    run("node_ks_decaps", op_ks_decaps, iters, fresh_prepos);
    run("confirm_check", op_confirm, iters, NULL);
    (void)ss;
    ot_printf("BENCH_DONE\n");
}

/*
 * Thin wrapper over the PQ backends: PQClean "clean" on the host (-DOT_PQ_PQCLEAN) and the pqm4
 * Cortex-M4 implementations (ml-kem-768/m4fspeed, ml-dsa-{44,65}/m4f) on the MCU (-DOT_PQ_PQM4),
 * whose symbols are renamed at link time (see fw/Makefile: ot_pqm4_<scheme>_<fn>).
 *
 * Deterministic variants feed the backend's randombytes() from a one-shot queue (ot_rng_push), so the
 * FIPS vectors (seed -> key, m -> ct, rnd = 0^32 -> signature) reproduce byte for byte on every target.
 */
#ifndef OT_PQ_H
#define OT_PQ_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* randombytes hook: pushed bytes are returned first (FIFO), then the platform RNG. */
void ot_rng_push(const uint8_t *p, size_t n);
void ot_rng_clear(void);
size_t ot_rng_queued(void);
/* Supplied by the platform: fill with fresh randomness (host: OS; STM32: RNG peripheral). */
int ot_platform_random(uint8_t *out, size_t n);

/* ML-KEM-768 */
int ot_kem_keypair(uint8_t *ek, uint8_t *dk);
int ot_kem_keypair_derand(uint8_t *ek, uint8_t *dk, const uint8_t dz[64]);
int ot_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *ek);
int ot_kem_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *ek, const uint8_t m[32]);
int ot_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *dk);

/* ML-DSA-44 / -65, pure mode, empty context. */
int ot_dsa44_keypair_from_seed(uint8_t *pk, uint8_t *sk, const uint8_t xi[32]);
int ot_dsa44_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk, int deterministic);
int ot_dsa44_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);
int ot_dsa65_keypair_from_seed(uint8_t *pk, uint8_t *sk, const uint8_t xi[32]);
int ot_dsa65_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk, int deterministic);
int ot_dsa65_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

#ifdef __cplusplus
}
#endif
#endif

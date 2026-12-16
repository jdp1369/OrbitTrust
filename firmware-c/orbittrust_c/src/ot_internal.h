#ifndef OT_INTERNAL_H
#define OT_INTERNAL_H
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint64_t st[8];
    uint8_t buf[128];
    size_t n;
    uint64_t total;
} ot_sha384_ctx;

typedef struct {
    ot_sha384_ctx inner, outer;
} ot_hmac_ctx;

void ot_sha384_init(ot_sha384_ctx *c);
void ot_sha384_update(ot_sha384_ctx *c, const uint8_t *in, size_t n);
void ot_sha384_final(ot_sha384_ctx *c, uint8_t out[48]);
void ot_hmac_init(ot_hmac_ctx *h, const uint8_t *key, size_t klen);
void ot_hmac_update(ot_hmac_ctx *h, const uint8_t *m, size_t n);
void ot_hmac_final(ot_hmac_ctx *h, uint8_t out[48]);
uint32_t ot_get_u32(const uint8_t in[4]);

/* lp-framed hashing without materialising the concatenation (used for the 1.3 KB PREPOS part). */
void ot_sha384_lp(ot_sha384_ctx *c, const uint8_t *p, size_t n);
#include "ot_handover.h"

/* One shared workspace for the self-test and the benchmark (~36 KB): keeps .bss small enough that
   the CM7 stack (ML-DSA-65 signing needs ~69 KB) and data both fit in the 128 KB DTCM. */
typedef struct {
    uint8_t ek[1184], dk[2400], ct[1088], ct2[1088];
    uint8_t pk[1952], sk[4032], sig[3309];
    uint8_t pk44[1312], sk44[2560], sig44[2420];
    uint8_t scratch[3600];
    uint8_t node_dk[2400], node_ek[1184];
    uint8_t pkt[1216], pkt2[1200];
    uint8_t bad_sd[3400];
    ot_prepos_msg msg;
} ot_workspace;
extern ot_workspace ot_ws;
#endif

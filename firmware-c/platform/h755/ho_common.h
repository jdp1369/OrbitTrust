#ifndef HO_COMMON_H
#define HO_COMMON_H
#include <stdint.h>

#include "ot_handover.h"

#define HO_ROUNDS 20
#ifndef OT_ITERS
#define OT_ITERS 20
#endif

void ho_params(ot_ho_params *p, uint32_t round);
void ho_terminal_seed(uint8_t s[32]);
void sort_u32(uint32_t *a, int n);
#endif

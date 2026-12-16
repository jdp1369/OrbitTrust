/* Handover parameters both cores agree on (in the protocol the node learns them from HANDOFF). */
#include <string.h>

#include "ho_common.h"
#include "ot_vectors.h"

void ho_params(ot_ho_params *p, uint32_t round) {
    memset(p, 0, sizeof *p);
    p->lam = OT_TUN;
    p->e1 = V_P5_TUN_E1 + round;
    memcpy(p->sid, V_P5_TUN_SID, 16);
    memcpy(p->id_s, V_P5_TUN_ID_S, 16);
    memcpy(p->id_t, V_P5_TUN_ID_T, 16);
    ot_chain_value(p->c_e, V_P5_TUN_K_E, OT_TUN);
    memcpy(p->h_auth, V_TS_H, 48);
    p->boot_r = -1;
}

void ho_terminal_seed(uint8_t s[32]) {
    /* the PUF read: Rep(w', helper) with the reference noisy response (5 % bit errors) */
    ot_fe_rep(s, V_FE_W_NOISY, V_FE_HELPER, V_FE_KBITS, V_FE_N);
}

void sort_u32(uint32_t *a, int n) {
    for (int i = 1; i < n; i++) {
        uint32_t x = a[i];
        int j = i;
        while (j > 0 && a[j - 1] > x) {
            a[j] = a[j - 1];
            j--;
        }
        a[j] = x;
    }
}

/*
 * OrbitTrust v0.5 board test, Cortex-M4 image (flash bank 2, 0x08100000). Plays the TERMINAL.
 * No UART and no RNG access of its own: text goes through the SRAM4 ring (CM7 prints it), randomness
 * comes from a SHAKE256 DRBG seeded by the CM7's RNG.
 */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "fips202.h"
#include "h755_hw.h"
#include "ho_common.h"
#include "ot.h"
#include "ot_handover.h"
#include "ot_platform.h"
#include "ot_pq.h"
#include "ot_selftest.h"

static char name_buf[96];

/* ---------------------------------------------------------------- text ring to the CM7 */
static void ring_puts(const char *s) {
    while (*s) {
        uint32_t next = (MBX->ring_head + 1u) % MBX_RING;
        while (next == MBX->ring_tail) {
        } /* full: wait for the CM7 to drain */
        MBX->ring[MBX->ring_head] = *s++;
        __DMB();
        MBX->ring_head = next;
    }
}

void ot_printf(const char *fmt, ...) {
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    ring_puts("CM4|");
    ring_puts(buf);
}

uint32_t ot_cycles(void) { return DWT->CYCCNT; }
uint32_t ot_cpu_hz(void) { return SystemCoreClock; }
const char *ot_platform_name(void) { return name_buf; }
uint8_t *ot_stack_floor(void) {
    extern uint8_t _ebss[];
    return _ebss;
}

/* ---------------------------------------------------------------- DRBG: SHAKE256(seed || ctr) */
static uint8_t drbg_key[48];
static uint64_t drbg_ctr;
int ot_platform_random(uint8_t *out, size_t n) {
    uint8_t in[56];
    memcpy(in, drbg_key, 48);
    for (int i = 0; i < 8; i++) in[48 + i] = (uint8_t)(drbg_ctr >> (8 * i));
    drbg_ctr++;
    shake256(out, n, in, sizeof in);
    return 0;
}

void HardFault_Handler(void) {
    char b[120];
    snprintf(b, sizeof b, "CM4|HARDFAULT cfsr=%08lx hfsr=%08lx bfar=%08lx\n", (unsigned long)SCB->CFSR,
             (unsigned long)SCB->HFSR, (unsigned long)SCB->BFAR);
    ring_puts(b);
    MBX->state = ST_ERROR;
    for (;;) {
    }
}

/* ART accelerator: the CM4's flash cache (the CM4 has no core cache) */
static void art_init(void) {
    RCC->AHB1ENR |= RCC_AHB1ENR_ARTEN;
    (void)RCC->AHB1ENR;
    MODIFY_REG(ART->CTR, ART_CTR_PCACHEADDR, ((FLASH_BANK2_BASE >> 12u) & 0x000FFF00u));
    ART->CTR |= ART_CTR_EN;
}

static uint32_t wait_cmd(uint32_t seq) {
    while (MBX->cmd_seq == seq) {
    }
    __DMB();
    return MBX->cmd;
}

static void wait_state(uint32_t want) {
    while (MBX->state != want) {
    }
    __DMB();
}

/* ---------------------------------------------------------------- terminal side of the handover */
static uint8_t t_pk[OT_DSA44_PK_LEN], t_sk[OT_DSA44_SK_LEN], t_ek_s[OT_KEM_EK_LEN], t_scratch[OT_PREPOS_SCRATCH];
static ot_prepos_msg t_msg;

static void handover_rounds(void) {
    uint8_t s[32], xi[32], dz[64], h[48];
    ot_ho_params p;
    ot_ho_keys kt;
    ho_terminal_seed(s); /* PUF -> fuzzy extractor -> s */
    ot_device_seeds(xi, dz, s);
    ot_dsa44_keypair_from_seed(t_pk, t_sk, xi);
    memcpy(MBX->pk_t, t_pk, sizeof t_pk);
    memcpy(t_ek_s, MBX->ek_s, sizeof t_ek_s); /* node ek from the signed schedule */
    for (uint32_t r = 0; r < HO_ROUNDS; r++) {
        while (MBX->round != r || MBX->state != ST_IDLE) {
            if (MBX->cmd == CMD_STOP) return;
        }
        __DMB();
        ho_params(&p, r);
        uint32_t t0 = DWT->CYCCNT;
        if (ot_term_prepos(&t_msg, &kt, &p, t_ek_s, t_sk, NULL, t_scratch) != OT_OK) {
            ot_printf("HO ERROR term_prepos round %lu\n", (unsigned long)r);
            MBX->state = ST_ERROR;
            return;
        }
        uint32_t t1 = DWT->CYCCNT;
        memcpy(MBX->ct, t_msg.ct, OT_KEM_CT_LEN); /* send */
        memcpy(MBX->sig, t_msg.sig, t_msg.sig_len);
        MBX->sig_len = t_msg.sig_len;
        MBX->t_cycles_term = t1 - t0;
        __DMB();
        MBX->state = ST_PREPOS_READY;
        wait_state(ST_CONF_S_READY);
        int ok = ot_confirm_check(&kt, MBX->conf_s, 0) == OT_OK;
        ot_H(h, kt.k1, OT_KEY_LEN);
        memcpy(MBX->k1_hash_t, h, 16);
        memcpy(MBX->conf_t, ok ? kt.conf : (const uint8_t *)"\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 16);
        MBX->t_cycles_round = DWT->CYCCNT - t0;
        __DMB();
        MBX->state = ST_CONF_T_READY;
        if (!ok) ot_printf("HO round %lu: CONF_S did not verify on the terminal\n", (unsigned long)r);
    }
}

int main(void) {
    hw_dwt_init();
    art_init();
    SystemCoreClockUpdate();
    snprintf(name_buf, sizeof name_buf, "STM32H755 CM4 @ %lu Hz, ART on", (unsigned long)SystemCoreClock);

    /* hello: pick a value different from any stale ack, repeat until the CM7 echoes it */
    uint32_t h = MBX->cm7_ack + 1u;
    if (h == 0) h = 1;
    while (MBX->cm7_ack != h) {
        MBX->cm4_hello = h;
        hw_delay_cycles(64000);
    }
    MBX->cm4_hz = SystemCoreClock;
    uint32_t seq = MBX->cmd_seq;
    for (;;) {
        uint32_t cmd = wait_cmd(seq);
        seq = MBX->cmd_seq;
        SystemCoreClockUpdate(); /* the CM7 may have switched to 480/240 MHz since the last command */
        MBX->cm4_hz = SystemCoreClock;
        snprintf(name_buf, sizeof name_buf, "STM32H755 CM4 @ %lu Hz, ART on", (unsigned long)SystemCoreClock);
        if (cmd == CMD_RUN_SUITE) {
            memcpy(drbg_key, MBX->drbg_seed, sizeof drbg_key);
            int fails = ot_selftest();
            ot_bench(OT_ITERS);
            MBX->cm4_fail = (uint32_t)fails;
            __DMB();
            MBX->state = ST_SUITE_DONE;
        } else if (cmd == CMD_HANDOVER) {
            handover_rounds();
        } else if (cmd == CMD_STOP) {
            for (;;) {
                __WFI();
            }
        }
    }
}

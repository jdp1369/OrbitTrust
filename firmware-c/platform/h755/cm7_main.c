/*
 * OrbitTrust v0.5 board test, Cortex-M7 image (flash bank 1). Plays the NODE in the cross-core handover.
 *
 *  1. bring-up: DWT, flash wait states, MPU (SRAM4 non-cacheable), I/D-cache, USART3 (ST-LINK VCP), RNG
 *  2. handshake with the CM4 image through the SRAM4 mailbox
 *  3. self-test + benchmark on CM7
 *  4. self-test + benchmark on CM4 (CM7 relays its text to the UART)
 *  5. HO_ROUNDS handovers: CM4 terminal -> PREPOS -> CM7 node -> CONFIRM both ways
 * Everything is printed as "CM7|..." / "CM4|..." lines at 115200 8N1; tools/collect.py parses them.
 */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "clock_hs.h"
#include "h755_hw.h"
#include "ho_common.h"
#include "ot.h"
#include "ot_handover.h"
#include "ot_platform.h"
#include "ot_pq.h"
#include "ot_selftest.h"

#ifndef OT_FLASH_WS
#define OT_FLASH_WS 2 /* VOS3 at 64 MHz needs 1; 2 keeps a margin. Reset default is 7. */
#endif
#define FW_VERSION "ot-h755-1.1"

static int cm4_alive;
static char name_buf[96];

/* ---------------------------------------------------------------- UART (USART3 on PD8/PD9, AF7) */
static void uart_set_baud(uint32_t pclk1) {
    while (!(USART3->ISR & USART_ISR_TC)) {
    } /* let the last byte leave */
    USART3->CR1 = 0;
    USART3->BRR = (pclk1 + 115200u / 2u) / 115200u;
    USART3->CR1 = USART_CR1_TE | USART_CR1_UE;
}

static void uart_init(void) {
    RCC->AHB4ENR |= RCC_AHB4ENR_GPIODEN;
    RCC->APB1LENR |= RCC_APB1LENR_USART3EN;
    (void)RCC->APB1LENR;
    GPIOD->MODER = (GPIOD->MODER & ~(3u << 16 | 3u << 18)) | (2u << 16 | 2u << 18);
    GPIOD->OSPEEDR |= (1u << 16 | 1u << 18);
    GPIOD->AFR[1] = (GPIOD->AFR[1] & ~0xFFu) | 0x77u;
    USART3->CR1 = 0;
    /* kernel clock after reset = pclk1 = 64 MHz HSI */
    USART3->BRR = (SystemD2Clock + 115200u / 2u) / 115200u; /* pclk1 = hclk (D2PPRE1 = 1 after SystemInit) */
    USART3->CR1 = USART_CR1_TE | USART_CR1_UE;
}

static void uart_putc(char c) {
    while (!(USART3->ISR & USART_ISR_TXE_TXFNF)) {
    }
    USART3->TDR = (uint8_t)c;
}

static void uart_puts(const char *s) {
    while (*s) {
        if (*s == '\n') uart_putc('\r');
        uart_putc(*s++);
    }
}

void ot_printf(const char *fmt, ...) {
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    uart_puts("CM7|");
    uart_puts(buf);
}

/* ---------------------------------------------------------------- platform hooks */
uint32_t ot_cycles(void) { return DWT->CYCCNT; }
uint32_t ot_cpu_hz(void) { return SystemCoreClock; }
const char *ot_platform_name(void) { return name_buf; }
uint8_t *ot_stack_floor(void) {
    extern uint8_t _ebss[];
    return _ebss;
}

static int rng_ok;
static void rng_init(void) {
    uint32_t t0 = DWT->CYCCNT;
    RCC->CR |= RCC_CR_HSI48ON;
    while (!(RCC->CR & RCC_CR_HSI48RDY))
        if (DWT->CYCCNT - t0 > 64000000u) return; /* 1 s */
    RCC->AHB2ENR |= RCC_AHB2ENR_RNGEN;
    (void)RCC->AHB2ENR;
    RNG->CR |= RNG_CR_RNGEN;
    rng_ok = 1;
}

static int rng_word(uint32_t *w) {
    uint32_t t0 = DWT->CYCCNT;
    while (DWT->CYCCNT - t0 < 6400000u) { /* 100 ms */
        uint32_t sr = RNG->SR;
        if (sr & (RNG_SR_SECS | RNG_SR_CECS | RNG_SR_SEIS | RNG_SR_CEIS)) {
            RNG->CR &= ~RNG_CR_RNGEN; /* recover per RM: clear, re-enable */
            RNG->SR = 0;
            RNG->CR |= RNG_CR_RNGEN;
            continue;
        }
        if (sr & RNG_SR_DRDY) {
            *w = RNG->DR;
            return 0;
        }
    }
    return -1;
}

int ot_platform_random(uint8_t *out, size_t n) {
    if (!rng_ok) return -1;
    while (n) {
        uint32_t w;
        if (rng_word(&w)) {
            ot_printf("ERROR RNG timeout\n");
            return -1;
        }
        size_t k = n < 4 ? n : 4;
        memcpy(out, &w, k);
        out += k;
        n -= k;
    }
    return 0;
}

/* ---------------------------------------------------------------- bring-up */
static void flash_ws(uint32_t ws) {
    if (SystemCoreClock > 64000000u) return; /* only valid at the reset clock */
    MODIFY_REG(FLASH->ACR, FLASH_ACR_LATENCY, ws << FLASH_ACR_LATENCY_Pos);
    while (((FLASH->ACR & FLASH_ACR_LATENCY) >> FLASH_ACR_LATENCY_Pos) != ws) {
    }
}

static void mpu_cache_init(void) {
    ARM_MPU_Disable();
    /* region 0: SRAM4 mailbox, normal non-cacheable, shareable, no execute */
    ARM_MPU_SetRegion(ARM_MPU_RBAR(0, MBX_ADDR), ARM_MPU_RASR(1, ARM_MPU_AP_FULL, 1, 1, 0, 0, 0, ARM_MPU_REGION_SIZE_64KB));
    ARM_MPU_Enable(MPU_CTRL_PRIVDEFENA_Msk);
    SCB_EnableICache();
    SCB_EnableDCache();
}

void HardFault_Handler(void) {
    char b[120];
    snprintf(b, sizeof b, "CM7|HARDFAULT cfsr=%08lx hfsr=%08lx bfar=%08lx mmfar=%08lx\n", (unsigned long)SCB->CFSR,
             (unsigned long)SCB->HFSR, (unsigned long)SCB->BFAR, (unsigned long)SCB->MMFAR);
    uart_puts(b);
    for (;;) {
    }
}

/* ---------------------------------------------------------------- CM4 relay */
static void relay(void) {
    uint32_t head = MBX->ring_head, tail = MBX->ring_tail;
    __DMB(); /* the ring bytes up to head are visible once head is */
    while (tail != head) {
        char c = MBX->ring[tail];
        tail = (tail + 1u) % MBX_RING;
        if (c == '\n') uart_putc('\r');
        uart_putc(c);
    }
    __DMB();
    MBX->ring_tail = tail;
}

static int wait_state(uint32_t want, uint32_t timeout_cycles) {
    uint32_t t0 = DWT->CYCCNT;
    while (MBX->state != want) {
        relay();
        if (MBX->state == ST_ERROR) return -1;
        if (DWT->CYCCNT - t0 > timeout_cycles) return -2;
    }
    __DMB();
    relay();
    return 0;
}

static void cm4_command(uint32_t cmd) {
    MBX->state = ST_IDLE;
    MBX->cmd = cmd;
    __DMB();
    MBX->cmd_seq = MBX->cmd_seq + 1u;
}

/* ---------------------------------------------------------------- cross-core handover (node side) */
static uint8_t node_dk[OT_KEM_DK_LEN], node_scratch[OT_PREPOS_SCRATCH], node_pk_t[OT_DSA44_PK_LEN];
static ot_keystore node_ks;
static ot_prepos_msg node_msg;

static void handover_rounds(int last) {
    uint8_t seed[64], h[48];
    uint32_t acc[HO_ROUNDS], term[HO_ROUNDS], rnd[HO_ROUNDS];
    int ok_rounds = 0, n = 0;
    ot_ho_params p;
    ot_ho_keys kn;

    if (ot_platform_random(seed, sizeof seed) ||
        ot_keystore_init(&node_ks, node_dk, seed, MBX->ek_s) != OT_OK) {
        ot_printf("HO ERROR node key generation\n");
        return;
    }
    ot_wipe(seed, sizeof seed);
    MBX->round = 0;
    cm4_command(CMD_HANDOVER);
    for (uint32_t r = 0; r < HO_ROUNDS; r++) {
        if (wait_state(ST_PREPOS_READY, 64000000u * 20u)) {
            ot_printf("HO ERROR round %lu: no PREPOS from CM4\n", (unsigned long)r);
            break;
        }
        if (r == 0) memcpy(node_pk_t, MBX->pk_t, sizeof node_pk_t); /* stands in for the DA certificate */
        ho_params(&p, r);
        uint32_t t0 = DWT->CYCCNT;
        memcpy(node_msg.ct, MBX->ct, OT_KEM_CT_LEN); /* receive */
        node_msg.sig_len = MBX->sig_len;
        memcpy(node_msg.sig, MBX->sig, node_msg.sig_len);
        int rc = ot_node_accept(&kn, &node_msg, &p, node_pk_t, &node_ks, node_scratch);
        uint32_t t1 = DWT->CYCCNT;
        ot_H(h, kn.k1, OT_KEY_LEN);
        memcpy(MBX->conf_s, kn.conf, 16);
        memcpy(MBX->k1_hash_s, h, 16);
        __DMB();
        MBX->state = rc == OT_OK ? ST_CONF_S_READY : ST_ERROR;
        if (rc != OT_OK) {
            ot_printf("HO round %lu node_accept rc=%d\n", (unsigned long)r, rc);
            break;
        }
        if (wait_state(ST_CONF_T_READY, 64000000u * 5u)) {
            ot_printf("HO ERROR round %lu: no CONF_T\n", (unsigned long)r);
            break;
        }
        int conf_ok = ot_confirm_check(&kn, MBX->conf_t, 1) == OT_OK;
        int k_ok = memcmp(MBX->k1_hash_t, MBX->k1_hash_s, 16) == 0;
        acc[n] = t1 - t0;
        term[n] = MBX->t_cycles_term;
        rnd[n] = MBX->t_cycles_round;
        n++;
        ok_rounds += conf_ok && k_ok;
        ot_printf("HO round=%lu e1=%lu node_accept=%lu term_prepos_cm4=%lu round_cm4=%lu K_match=%d conf_T=%d\n",
                  (unsigned long)r, (unsigned long)p.e1, (unsigned long)(t1 - t0), (unsigned long)MBX->t_cycles_term,
                  (unsigned long)MBX->t_cycles_round, k_ok, conf_ok);
        MBX->round = r + 1;
        __DMB();
        MBX->state = ST_IDLE;
    }
    if (n) {
        sort_u32(acc, n);
        sort_u32(term, n);
        sort_u32(rnd, n);
        ot_printf("HO_SUMMARY rounds=%d ok=%d node_accept_cm7_med=%lu term_prepos_cm4_med=%lu round_cm4_med=%lu "
                  "cm7_hz=%lu cm4_hz=%lu\n",
                  n, ok_rounds, (unsigned long)acc[n / 2], (unsigned long)term[n / 2], (unsigned long)rnd[n / 2],
                  (unsigned long)SystemCoreClock, (unsigned long)MBX->cm4_hz);
    }
    if (last) cm4_command(CMD_STOP);
}

static void set_name(void) {
    snprintf(name_buf, sizeof name_buf, "STM32H755 CM7 @ %lu Hz, flash %lu WS, I/D-cache on",
             (unsigned long)SystemCoreClock, (unsigned long)((FLASH->ACR & FLASH_ACR_LATENCY) >> FLASH_ACR_LATENCY_Pos));
}

/* one pass = CM7 self-test + bench, CM4 self-test + bench, cross-core handovers */
static int run_pass(const char *tag, int last, uint32_t *cm4_fail_total) {
    set_name();
    ot_printf("PASS %s cm7_hz=%lu cm4_hz=%lu flash_ws=%lu\n", tag, (unsigned long)SystemCoreClock,
              (unsigned long)SystemD2Clock, (unsigned long)((FLASH->ACR & FLASH_ACR_LATENCY) >> FLASH_ACR_LATENCY_Pos));
    int fails = ot_selftest();
    ot_bench(OT_ITERS);
    if (cm4_alive) {
        if (ot_platform_random(MBX->drbg_seed, sizeof MBX->drbg_seed)) ot_printf("ERROR no seed for CM4\n");
        cm4_command(CMD_RUN_SUITE);
        int rc = wait_state(ST_SUITE_DONE, 0xFFFFFFFFu);
        ot_printf("CM4 suite %s, failed checks=%lu\n", rc ? "ERROR" : "done", (unsigned long)MBX->cm4_fail);
        *cm4_fail_total += MBX->cm4_fail;
        handover_rounds(last);
        hw_delay_cycles(SystemCoreClock / 10u);
        relay();
    }
    return fails;
}

int main(void) {
    hw_dwt_init();
    SystemCoreClockUpdate();
    flash_ws(OT_FLASH_WS);
    mpu_cache_init();
    uart_init();
    rng_init();

    memset((void *)MBX, 0, sizeof(ot_mbx)); /* CM4 keeps re-announcing itself, so clearing is safe */
    __DMB();
    RCC->GCR |= RCC_GCR_BOOT_C2; /* boot the CM4 even if option byte BCM4 = 0 */

    /* power: the user's CubeMX setting for this board (LDO supply, voltage scale 0); clocks stay 64 MHz */
    int supply = clk_supply_vos0();
    SystemCoreClockUpdate();

    uart_puts("\n\n");
    ot_printf("BOOT %s idcode=%08lx uid=%08lx%08lx%08lx sysclk=%lu d2clk=%lu rng=%d supply_ldo_vos0=%d\n", FW_VERSION,
              (unsigned long)hw_rev_id(), (unsigned long)hw_uid_word(2), (unsigned long)hw_uid_word(1),
              (unsigned long)hw_uid_word(0), (unsigned long)SystemCoreClock, (unsigned long)SystemD2Clock, rng_ok,
              supply);

    uint32_t t0 = DWT->CYCCNT;
    while (DWT->CYCCNT - t0 < 2u * 64000000u) { /* up to 2 s for the CM4 to say hello */
        uint32_t h = MBX->cm4_hello;
        if (h) {
            MBX->cm7_ack = h;
            cm4_alive = 1;
            break;
        }
    }
    hw_delay_cycles(640000); /* let the CM4 see the ack */
    ot_printf("CM4 %s\n", cm4_alive ? "alive" : "NOT DETECTED (check option byte BCM4 / CM4 image in bank 2)");

    uint32_t cm4_fails = 0;
    int fails = run_pass("64MHz", supply != 0, &cm4_fails);

    if (supply == 0) {
        while (!(USART3->ISR & USART_ISR_TC)) {
        }
        int rc = clk_480(); /* CM4 is idle, spinning on the mailbox, while the clocks change */
        SystemCoreClockUpdate();
        uart_set_baud(clk_pclk1());
        ot_printf("CLOCK switch rc=%d sysclk=%lu hclk=%lu pclk1=%lu\n", rc, (unsigned long)SystemCoreClock,
                  (unsigned long)SystemD2Clock, (unsigned long)clk_pclk1());
        if (rc == 0) fails += run_pass("480MHz", 1, &cm4_fails);
        else if (cm4_alive) cm4_command(CMD_STOP);
    } else {
        ot_printf("CLOCK full-speed pass skipped: supply setup rc=%d (power-cycle the board and retry)\n", supply);
    }
    ot_printf("ALL_DONE cm7_fail=%d cm4_fail=%ld\n", fails, cm4_alive ? (long)cm4_fails : -1L);
    for (;;) {
        relay();
    }
}

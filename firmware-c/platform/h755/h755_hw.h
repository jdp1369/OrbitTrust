/* NUCLEO-H755ZI-Q bare-metal helpers shared by the CM7 and CM4 images (register level, no HAL). */
#ifndef H755_HW_H
#define H755_HW_H
#include <stddef.h>
#include <stdint.h>

#include "stm32h7xx.h"

/* ---------------------------------------------------------------- inter-core mailbox in D3 SRAM4 */
#define MBX_ADDR 0x38000000u /* SRAM4, 64 KB, reachable by both cores; MPU makes it non-cacheable on CM7 */
#define MBX_RING 16384u

enum { CMD_NONE = 0, CMD_RUN_SUITE = 0x5355u, CMD_HANDOVER = 0x484fu, CMD_STOP = 0x5354u };
enum { ST_IDLE = 0, ST_SUITE_DONE = 1, ST_PREPOS_READY = 2, ST_CONF_S_READY = 3, ST_CONF_T_READY = 4, ST_ROUND_DONE = 5,
       ST_ERROR = 0xEEu };

typedef struct {
    volatile uint32_t cm4_hello;  /* CM4 writes, CM7 echoes into cm7_ack */
    volatile uint32_t cm7_ack;
    volatile uint32_t cmd, cmd_seq; /* CM7 -> CM4 */
    volatile uint32_t state;        /* handover / suite state machine */
    volatile uint32_t round;
    volatile uint32_t cm4_fail;     /* failed self-test checks on CM4 */
    volatile uint32_t cm4_hz;
    uint8_t drbg_seed[48];          /* CM7 RNG -> CM4 DRBG (CM4 does not touch the RNG) */
    /* handover messages (terminal = CM4, node = CM7) */
    uint8_t ek_s[1184];
    uint8_t pk_t[1312];
    uint8_t ct[1088];
    uint8_t sig[2420];
    volatile uint32_t sig_len;
    uint8_t conf_t[16], conf_s[16];
    uint8_t k1_hash_t[16], k1_hash_s[16];
    volatile uint32_t t_cycles_term, t_cycles_round; /* CM4 cycles: PREPOS build, full round */
    /* CM4 -> CM7 text ring */
    volatile uint32_t ring_head, ring_tail;
    char ring[MBX_RING];
} ot_mbx;

#define MBX ((ot_mbx *)MBX_ADDR)

void hw_dwt_init(void);
static inline uint32_t hw_cycles(void) { return DWT->CYCCNT; }
uint32_t hw_uid_word(int i);
uint32_t hw_rev_id(void);
void hw_delay_cycles(uint32_t n);

#endif

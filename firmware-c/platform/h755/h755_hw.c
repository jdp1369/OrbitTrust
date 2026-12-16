#include "h755_hw.h"

void hw_dwt_init(void) {
    CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
#if defined(CORE_CM7)
    DWT->LAR = 0xC5ACCE55u; /* Cortex-M7: unlock the DWT before enabling CYCCNT */
#endif
    DWT->CYCCNT = 0;
    DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;
}

uint32_t hw_uid_word(int i) { return ((volatile uint32_t *)UID_BASE)[i]; }
uint32_t hw_rev_id(void) { return DBGMCU->IDCODE; }

void hw_delay_cycles(uint32_t n) {
    uint32_t t0 = DWT->CYCCNT;
    while ((DWT->CYCCNT - t0) < n) {
    }
}

/* Power supply: ST's system file (system_stm32h7xx_dualcore_boot_cm4_cm7.c) is compiled with no
 * USE_PWR_* define, so its ExitRun0Mode() leaves PWR->CR3 at the reset configuration. At the 64 MHz
 * reset clock that is all we need, and it avoids the one mistake that can lock an SMPS board until
 * recovery (programming the wrong supply mode). */

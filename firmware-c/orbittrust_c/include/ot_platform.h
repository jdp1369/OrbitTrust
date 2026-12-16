/* What the self-test and benchmark need from the platform. Host: tests/host_platform.c.
 * QEMU MPS2: platform/qemu/. STM32H755 (CubeIDE): platform/h755/ot_platform_h755.c. */
#ifndef OT_PLATFORM_H
#define OT_PLATFORM_H
#include <stddef.h>
#include <stdint.h>

void ot_printf(const char *fmt, ...);  /* line-oriented output (UART / semihosting / stdout) */
uint32_t ot_cycles(void);              /* free-running cycle counter (DWT->CYCCNT on Cortex-M) */
uint32_t ot_cpu_hz(void);              /* core clock, for converting cycles to time */
const char *ot_platform_name(void);    /* e.g. "STM32H755 CM7" */
int ot_platform_random(uint8_t *out, size_t n);

#endif

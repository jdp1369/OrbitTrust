/* QEMU mps2-an386 (Cortex-M4) / mps2-an500 (Cortex-M7) platform: CMSDK UART0, SysTick time.
 * Functional testing only -- QEMU does not model cycle timing. */
#include <stdarg.h>
#include <stdio.h>
#include "hal.h"
#include "ot_platform.h"
#include "ot_selftest.h"

void ot_printf(const char *fmt, ...) {
    char buf[200];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n > 0 && buf[n - 1] == '\n') buf[n - 1] = 0; /* hal_send_str appends '\n' */
    hal_send_str(buf);
}
uint32_t ot_cycles(void) { return (uint32_t)hal_get_time(); }
uint32_t ot_cpu_hz(void) { return 25000000u; }
const char *ot_platform_name(void) {
#if defined(OT_CORE_M7)
    return "QEMU mps2-an500 (Cortex-M7, pqm4 m4f code)";
#else
    return "QEMU mps2-an386 (Cortex-M4, pqm4 m4f code)";
#endif
}
/* xorshift: QEMU has no TRNG; fine for functional tests, never for keys */
int ot_platform_random(uint8_t *out, size_t n) {
    static uint32_t s = 0x9e3779b9u;
    for (size_t i = 0; i < n; i++) { s ^= s << 13; s ^= s >> 17; s ^= s << 5; out[i] = (uint8_t)s; }
    return 0;
}
int main(void) {
    hal_setup(CLOCK_BENCHMARK);
    int fails = ot_selftest();
#ifdef OT_RUN_BENCH
    ot_bench(OT_RUN_BENCH);
#endif
    hal_send_str(fails ? "#FAIL" : "#OK");
    return 0;
}

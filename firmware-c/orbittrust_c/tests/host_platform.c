#define _POSIX_C_SOURCE 200809L
/* Host platform for the self-test: stdout, clock_gettime-based "cycles", /dev/urandom. */
#include <stdarg.h>
#include <stdio.h>
#include <time.h>
#include "ot_platform.h"
void ot_printf(const char *fmt, ...) { va_list ap; va_start(ap, fmt); vprintf(fmt, ap); va_end(ap); fflush(stdout); }
uint32_t ot_cycles(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint32_t)(t.tv_sec * 1000000000ull + t.tv_nsec); }
uint32_t ot_cpu_hz(void) { return 1000000000u; } /* "cycles" are nanoseconds on the host */
const char *ot_platform_name(void) { return "host (PQClean clean)"; }
int ot_platform_random(uint8_t *out, size_t n) { FILE *f = fopen("/dev/urandom", "rb"); size_t k = fread(out, 1, n, f); fclose(f); return k == n ? 0 : -1; }

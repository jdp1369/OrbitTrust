#ifndef OT_SELFTEST_H
#define OT_SELFTEST_H
#include <stdint.h>
int ot_selftest(void);                 /* returns the number of failed checks */
void ot_bench(int iterations);         /* cycle counts per operation, "BENCH ..." lines */
#endif

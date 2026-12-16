#ifndef CLOCK_HS_H
#define CLOCK_HS_H
#include <stdint.h>
int clk_supply_vos0(void); /* 0 = LDO supply + VOS0 active */
int clk_480(void);         /* 0 = CM7 480 MHz, AHB (CM4) 240 MHz */
uint32_t clk_pclk1(void);
#endif

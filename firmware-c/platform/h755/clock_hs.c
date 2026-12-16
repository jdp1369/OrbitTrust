/*
 * CM7 clock setup for the full-speed pass. The register sequence is the user's CubeMX
 * SystemClock_Config() for this board, unchanged, split in two:
 *   clk_supply_vos0()  at boot (64 MHz): HAL_PWREx_ConfigSupply(PWR_LDO_SUPPLY) + voltage scale 0
 *   clk_480()          later: HSI -> PLL1 (M=4, N=60, P=2) = 480 MHz, AHB/2 = 240 MHz, APBx/2, flash 4 WS
 * The LDO supply mode is the one that already ran on this board at 480 MHz.
 */
#include "stm32h7xx_hal.h"

#include "clock_hs.h"

void SysTick_Handler(void) { HAL_IncTick(); }

int clk_supply_vos0(void) {
    if (HAL_Init() != HAL_OK) return -1; /* SysTick for HAL timeouts */
    if (HAL_PWREx_ConfigSupply(PWR_LDO_SUPPLY) != HAL_OK) {
        HAL_SuspendTick();
        return -2; /* supply already locked in another mode since power-on: stay at 64 MHz */
    }
    __HAL_PWR_VOLTAGESCALING_CONFIG(PWR_REGULATOR_VOLTAGE_SCALE0);
    uint32_t t0 = HAL_GetTick();
    while (!__HAL_PWR_GET_FLAG(PWR_FLAG_VOSRDY)) {
        if (HAL_GetTick() - t0 > 1000) {
            HAL_SuspendTick();
            return -3;
        }
    }
    HAL_SuspendTick(); /* no tick interrupts while benchmarking */
    return 0;
}

int clk_480(void) {
    RCC_OscInitTypeDef osc = {0};
    RCC_ClkInitTypeDef clk = {0};
    HAL_ResumeTick();
    osc.OscillatorType = RCC_OSCILLATORTYPE_HSI;
    osc.HSIState = RCC_HSI_DIV1;
    osc.HSICalibrationValue = RCC_HSICALIBRATION_DEFAULT;
    osc.PLL.PLLState = RCC_PLL_ON;
    osc.PLL.PLLSource = RCC_PLLSOURCE_HSI;
    osc.PLL.PLLM = 4;
    osc.PLL.PLLN = 60;
    osc.PLL.PLLP = 2;
    osc.PLL.PLLQ = 2;
    osc.PLL.PLLR = 2;
    osc.PLL.PLLRGE = RCC_PLL1VCIRANGE_3;
    osc.PLL.PLLVCOSEL = RCC_PLL1VCOWIDE;
    osc.PLL.PLLFRACN = 0;
    if (HAL_RCC_OscConfig(&osc) != HAL_OK) {
        HAL_SuspendTick();
        return -1;
    }
    clk.ClockType = RCC_CLOCKTYPE_HCLK | RCC_CLOCKTYPE_SYSCLK | RCC_CLOCKTYPE_PCLK1 | RCC_CLOCKTYPE_PCLK2 |
                    RCC_CLOCKTYPE_D3PCLK1 | RCC_CLOCKTYPE_D1PCLK1;
    clk.SYSCLKSource = RCC_SYSCLKSOURCE_PLLCLK;
    clk.SYSCLKDivider = RCC_SYSCLK_DIV1;
    clk.AHBCLKDivider = RCC_HCLK_DIV2;
    clk.APB3CLKDivider = RCC_APB3_DIV2;
    clk.APB1CLKDivider = RCC_APB1_DIV2;
    clk.APB2CLKDivider = RCC_APB2_DIV2;
    clk.APB4CLKDivider = RCC_APB4_DIV2;
    if (HAL_RCC_ClockConfig(&clk, FLASH_LATENCY_4) != HAL_OK) {
        HAL_SuspendTick();
        return -2;
    }
    HAL_SuspendTick();
    return 0;
}

uint32_t clk_pclk1(void) { return HAL_RCC_GetPCLK1Freq(); }

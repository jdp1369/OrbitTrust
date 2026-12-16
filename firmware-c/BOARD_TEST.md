# OrbitTrust v0.5 — board test on NUCLEO-H755ZI-Q

One image runs on both cores of your board:

| Core | Role | Runs |
|---|---|---|
| Cortex-M7 (flash bank 1) | satellite **node** | 40 known-answer checks, cycle/stack benchmark of every protocol operation, node side of 20 real handovers |
| Cortex-M4 (flash bank 2) | ground **terminal** | the same 40 checks and benchmark, terminal side of the 20 handovers |

The two cores exchange real PREPOS / CONFIRM messages through shared SRAM4. Both must derive the same epoch key K_{e+1} and verify each other's CONFIRM tag.

All results are printed over the ST-LINK virtual COM port.

The same C code has already passed all 40 checks in three places:
- on a PC, against PQClean;
- under QEMU on an emulated Cortex-M4 (mps2-an386);
- under QEMU on an emulated Cortex-M7 (mps2-an500), using the same pqm4 assembly that goes on your board.

QEMU does not model timing, so the cycle counts are what the board run adds. The STM32H7 bring-up code (UART, RNG, cache, inter-core mailbox) has only been compiled, never run, so this run also tests that code.

## Firmware 1.1: two passes in one run

1. **64 MHz pass.** Both cores run at the 64 MHz HSI clock with 2 flash wait states. These cycle counts are comparable with pqm4.
2. **Full-speed pass.** The M7 runs at 480 MHz and the M4 at 240 MHz, with 4 flash wait states. These give real latency.

Each pass runs the self-test, the benchmark and 20 cross-core handovers. Signing operations are timed 200 times each, and the mean is reported, because ML-DSA signing time varies. SHA-384 now uses pqm4's assembly SHA-512 core, and GHASH uses 4-bit tables.

## What the firmware does and does not touch

- **Power and clocks:** the CubeMX `SystemClock_Config()` from your own project for this board is used unchanged. It sets the supply with `HAL_PWREx_ConfigSupply(PWR_LDO_SUPPLY)` and the voltage scale to 0 at boot, while still at 64 MHz. After the 64 MHz pass it switches to the PLL at 480 MHz, with the AHB bus at 240 MHz, the APB buses divided by 2 and 4 flash wait states.
  - The supply setting can be written only once per power-up. If it can't be applied, the firmware skips the full-speed pass and says so (`CLOCK full-speed pass skipped`); unplug USB for a few seconds and run again.
- **Option bytes:** not touched. The CM7 sets `RCC_GCR.BOOT_C2`, which starts the CM4 even if its boot option is off. This setting is cleared at the next reset.
- **Flash:** the firmware never writes flash. Flashing it does replace whatever program is on the board now.
- **RNG:** the hardware RNG is used for real key generation on the CM7. The CM4 uses a SHAKE256 DRBG seeded by the CM7's RNG.

## Steps

1. **Install STM32CubeProgrammer.** It is free from st.com. If you already have STM32CubeIDE, it bundles the same tool.
2. **Connect the board.** Plug USB into the ST-LINK connector (CN1, at the top edge, next to the ST-LINK chip).
3. **Flash `firmware/orbittrust_h755_dualcore.hex`.** This one file holds both cores' images.
   - **In the GUI:**
     1. Set ST-LINK, port SWD, mode *Normal* (or *Under reset* if Connect fails), then click **Connect**.
     2. Open the file through *Erasing & Programming → File path*.
     3. Tick *Verify programming* and click **Start Programming**.
     4. Click **Disconnect**.
   - **From the command line:**
     ```
     STM32_Programmer_CLI -c port=SWD mode=UR -w orbittrust_h755_dualcore.hex -v -rst
     ```
   - Alternatively, flash the two `.elf` files one after the other: `orbittrust_cm7.elf` goes to 0x08000000 and `orbittrust_cm4.elf` to 0x08100000.
4. **Open the serial port.**
   - Port: *STMicroelectronics STLink Virtual COM Port* (Windows `COMx`, Linux `/dev/ttyACM0`, macOS `/dev/cu.usbmodem*`).
   - Settings: **115200 8N1**, no flow control.
   - Best option, which saves the log and writes the summary automatically:
     ```
     pip install pyserial
     python3 tools/collect.py --port COM5          # or /dev/ttyACM0
     ```
   - Any terminal works too (PuTTY with logging on, Tera Term, `screen`, the CubeIDE console). Afterwards, run `python3 tools/collect.py --log yourlog.txt`.
5. **Press the black RESET button (B2).** Output starts with a `CM7|BOOT ...` line, then `PASS 64MHz`, a `CLOCK switch` line and `PASS 480MHz`, and ends with `CM7|ALL_DONE ...`. A run takes about 5–10 minutes; most of it is the 200 signing iterations at 64 MHz.
6. **Send me the log.** That is `orbittrust_h755_run.log` if you used collect.py, or the raw terminal text. If the run stops early, send whatever was printed; the last lines tell me where it stopped.
7. **Optional, for the paper:** run it 3 times, unplugging USB for a few seconds between runs, and send all three logs. This gives run-to-run variation, and real power-on RNG and SRAM states.

## What a good run looks like

```
CM7|BOOT ot-h755-1.1 idcode=... uid=... sysclk=64000000 d2clk=64000000 rng=1 supply_ldo_vos0=0
CM7|CM4 alive
CM7|PASS 64MHz cm7_hz=64000000 cm4_hz=64000000 flash_ws=2
CM7|# OrbitTrust v0.5 self-test on STM32H755 CM7 @ 64000000 Hz, flash 2 WS, I/D-cache on
CM7|KAT sha384                       PASS
...                                                        (40 KAT lines)
CM7|SELFTEST 40/40 OK
CM7|BENCH mlkem768_keygen    n=20 min=... med=... max=... stack=...
...                                                        (25 BENCH lines)
CM4|# OrbitTrust v0.5 self-test on STM32H755 CM4 @ 64000000 Hz, ART on
CM4|KAT ...  PASS                                         (40 lines)
CM4|SELFTEST 40/40 OK
CM4|BENCH ...                                             (25 lines)
CM7|CM4 suite done, failed checks=0
CM7|HO round=0 e1=7 node_accept=... term_prepos_cm4=... round_cm4=... K_match=1 conf_T=1
...                                                        (20 rounds)
CM7|HO_SUMMARY rounds=20 ok=20 ...
CM7|CLOCK switch rc=0 sysclk=480000000 hclk=240000000 pclk1=120000000
CM7|PASS 480MHz cm7_hz=480000000 cm4_hz=240000000 flash_ws=4
...                                                        (the same again at full speed)
CM7|ALL_DONE cm7_fail=0 cm4_fail=0
```

`expected_output_qemu.txt` shows the full format from the emulator run. Its cycle numbers are not real.

## Troubleshooting

| Symptom | Likely cause / what to do |
|---|---|
| Nothing on the terminal | Wrong COM port or baud rate. Open the terminal *first*, then press RESET. Make sure no other program, such as CubeIDE, holds the port. |
| Garbage characters | Baud rate is not 115200. |
| `CM4 NOT DETECTED` | The CM4 image is missing from bank 2. In CubeProgrammer, view memory at 0x08100000: it should not be all `FF`. Reflash the combined `.hex` or `orbittrust_cm4.elf`. The CM7 tests still run. |
| `HARDFAULT cfsr=...` line | Send me the whole line. It identifies the fault and the address. |
| `ERROR RNG timeout` | HSI48 or the RNG did not start. The self-test still runs on fixed vectors. Send me the log. |
| Programmer cannot connect | Use mode *Under reset*, or hold RESET while you click Connect and release it right after. |
| `CLOCK switch rc=` not 0, or a HARDFAULT right after it | Send the log. The 64 MHz results are still complete. |
| Stops in the middle of the CM4 part | Send what was printed. The last `CM4|BENCH` line tells me which operation hung. |

## How the numbers will be used

- **Cycles:** each operation is timed with the DWT cycle counter. The benchmark reports min, median, max and mean, plus peak stack, measured by painting the stack before each run.
- **Two passes:** the 64 MHz pass gives cycle counts comparable with pqm4. The 480/240 MHz pass gives the latency a real deployment would see, including flash wait states; this matters most on the M4, which has only the ART flash cache.
- **X25519** uses a small portable C implementation. The paper will cite an optimised Cortex-M4 figure for it.
- **PUF:** the SRAM-PUF read is not measured on this board. The H7's SRAMs have ECC, which corrects or faults on uninitialised reads. The test uses the reference noisy PUF response and measures the fuzzy-extractor cost.

## Rebuilding (optional)

```
./fetch_deps.sh                                   # pqm4, ST CMSIS headers and HAL at the pinned commits
make -f Makefile.arm h755                         # -> build/h755/*.hex/.elf
make -f orbittrust_c/tests/Makefile.host -C orbittrust_c && orbittrust_c/build/host_selftest
make -f Makefile.arm CORE=m4 qemu && qemu-system-arm -M mps2-an386 -nographic -semihosting -kernel build/m4/ot_qemu.elf
```

You need the xPack `arm-none-eabi-gcc` 14.2.1, or pass `TC=<your toolchain prefix>`.

The test vectors come from the Python reference: `python3 orbittrust_c/tools/gen_vectors_h.py orbittrust_vectors.json > orbittrust_c/gen/ot_vectors.h`.

#!/bin/sh
# Fetch the exact dependency versions used to build the shipped images (only needed to rebuild).
set -e
mkdir -p third_party toolchain && cd third_party
[ -d pqm4 ] || { git clone https://github.com/mupq/pqm4 && git -C pqm4 checkout 1e8dc49a41a51682a944db28d47ff71e6cc48696 && git -C pqm4 submodule update --init mupq; }
[ -d cmsis-device-h7 ] || { git clone https://github.com/STMicroelectronics/cmsis-device-h7.git && git -C cmsis-device-h7 checkout 693f8f0a37e7396b234e177f7570b818de0f45bd; }
[ -d cmsis-core ] || { git clone https://github.com/STMicroelectronics/cmsis-core.git && git -C cmsis-core checkout 1f0cb46299afcb71934d25ce1763915d407c2a5b; }
[ -d stm32h7xx-hal-driver ] || { git clone https://github.com/STMicroelectronics/stm32h7xx-hal-driver.git && git -C stm32h7xx-hal-driver checkout 983e052cab4ff085978aaa7c598911b97561970c; }
echo "toolchain: xPack arm-none-eabi-gcc 14.2.1-1.1 -> unpack into toolchain/ (or pass TC=<prefix> to make)"

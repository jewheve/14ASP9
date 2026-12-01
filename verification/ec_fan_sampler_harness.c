#include <stdint.h>

#include "emu8051.h"

int sample_ec_fans(uint8_t *code, uint16_t count_a, uint16_t count_b,
                   uint16_t result[static 2])
{
    uint8_t xdata[65536] = {0};
    struct em8051 cpu = {
        .mCodeMem = code,
        .mCodeMemMaxIdx = UINT16_MAX,
        .mExtData = xdata,
        .mExtDataMaxIdx = UINT16_MAX,
    };
    reset(&cpu, false);
    cpu.mPC = 0x94be;
    /* This emulator's stack helper addresses upper bytes as SFRs.
     * The isolated routine has no stack-address dependency.
     */
    cpu.mSFR[REG_SP] = 0x52;
    cpu.mLowerData[0x51] = 0xff;
    cpu.mLowerData[0x52] = 0xff;
    xdata[0x181e] = (uint8_t)count_a;
    xdata[0x181f] = (uint8_t)(count_a >> 8);
    xdata[0x1820] = (uint8_t)count_b;
    xdata[0x1821] = (uint8_t)(count_b >> 8);
    xdata[0x8700] = 1;
    xdata[0x8701] = 2;
    xdata[0x8702] = 3;
    xdata[0x8703] = 4;
    for (unsigned step = 0; step < 4000; ++step) {
        tick(&cpu);
        if (cpu.mPC == 0xffff) {
            if (cpu.mSFR[REG_SP] != 0x50)
                return 2;
            result[0] = (uint16_t)((xdata[0x8700] << 8) | xdata[0x8701]);
            result[1] = (uint16_t)((xdata[0x8702] << 8) | xdata[0x8703]);
            return 0;
        }
    }
    return 1;
}

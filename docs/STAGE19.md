# Stage 19 — verified EC fan speed arithmetic

Started at main `7de5369afcb509aaf9b7755f663cc944c62f4e78`. Reused the pinned common plus bank 1 view generated from PSEC24WW. The sampler at bank 1 CODE `0x94be` reads two adjacent high/low counter pairs and stores a speed word per channel. The conversion in the recovered C model is zero for a zero counter. For other counters, it takes the integer quotient of 2,156,250 divided by the count, narrows it to 16 bits, then clamps the narrowed word to 10,000. The order matters for small nonzero counts: 16 maps to 3,693 and 32 maps to 1,846. A count of 215 maps to 10,000 and 216 maps to 9,982.

## Evidence and emulation

- Original operand and storage trace. Bank 1 CODE `0x94be–0x9548` fetches the two bytes, tests for zero, and invokes the integer division helper at common CODE `0x7369`. The division operands include dividend `0x20e6da`. The caller sends the low quotient word to the two-byte store helper at common CODE `0x6cef` before comparing it with the limit `0x2710`. The stage 17 target word addresses and byte order remain the same.
- Independent execution. `verification/ec_fan_sampler_harness.c` executes the original instructions in the separately reviewed [emu8051](https://github.com/jarikomppa/emu8051/tree/5dc681275151c4a5d7b85ec9ff4ceb1b25abd5a8) emulator with static counter registers and RAM. Its stack routines use direct addressing for the high area, so the harness deliberately places the stack in lower internal RAM and verifies it returns balanced. It runs both channels at once with complementary 16-bit values to cover every value on each channel without claiming every pair. Both compiled C model builds agree for all 131,072 output words per build, 262,144 total. No physical pulses, timing, calibration, hardware or complete EC behavior was tested.
- Ghidra checking. Ghidra's 8051 p-code emulator was run separately for 612 input pairs. It disagrees with emu8051 on 384 of 1,224 output words. Repeated imports reproduce the same TSV. Two isolated synthetic flag probes expose that Ghidra 12.2 reports carry clear for both `SUBB A,#0xff` and `ADDC A,#0xff` with accumulator zero and incoming carry set. The 8051 instruction definitions require carry set. The bundled `8051_main.sinc` uses an eight-bit temporary for operand plus carry before computing output flags. For this input, that wraps `0xff+1` before the flag computation. Keep the Ghidra disagreements as a tool limitation, and use the independent emulation and instruction trace for the recovered result. The exact trace responsible for every mismatching word was not enumerated. [Atmel 8051 instruction set, §§1.14.3 and 1.14.47](https://www.microchip.com/content/dam/mchp/documents/OTH/ProductDocuments/UserGuides/doc4316.pdf).

## Reproduce

Use the verified bank 1 view from `scripts/inventory_ec.py`. Run Ghidra with the raw binary loader and `8051:BE:16:default`, using `-noanalysis -scriptPath scripts -postScript EmulateEcFanSampler.java /path/to/sampler.tsv`. Save the upstream emulator sources in a separate local folder. The verifier checks each source's SHA-256 against the exact revision used above.

```fish
python3 scripts/verify_ec_fan_speed.py ../ec-views/common-bank1.bin ../emu8051 ../sampler.tsv
```

This closes the scoped stable-counter-to-cached-word behavior of the two-channel EC sampler. It does not validate RPM against a tachometer, compute pulse rate from a physical waveform, or add a whole-firmware equivalence percentage. Firmware-side PMC2 and host AML framing remain documented in stages 17–18. Next identify a compatible OS consumer or verify live mailbox ownership, then tie the counter factor and channel assignment to measured hardware.

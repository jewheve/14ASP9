# Stage 40 — permanent-memory registration and ordinary page migration

## Original service identity

The pinned PeiCore PE is `335c8fdf3f9b4fa69df7db36c0da2dafc264743c7a03322efe43293d1c973874`, preferred base `0x09b01220`. Its previously verified `PEI SERV` template at file offset 0x5650 has the InstallPeiMemory pointer at member offset 0x44, which equals `0x09b03157`. The Stage 34 caller issues that member call with a 64-bit base and length. The new differential test enters this original native service body instead of merely returning a synthetic status at that boundary.

The full routine at `0x09b03157` returns zero even if its byte gate at argument pointer +0x65 is nonzero. When the gate is zero, it records the requested base, length and sum (64-bit wrapping arithmetic) at argument offsets 0x104, 0x10c and 0x114, and sets byte +0x64. For the private-state-relative host projection, the original argument points four bytes into the private state, consistent with the Stage 39 frame setup and the Stage 38 HOB list pointer slot. The corresponding offsets are 0x108, 0x110, 0x118, 0x68 and 0x69. The names of these flags are inferred; the code does not show that a successful registration immediately means physical memory has migrated. Repeated registrations may update the stored values until the tested byte gate is nonzero.

## Ordinary page-copy path

Two reviewed original call sites at `0x09b03d5e` and `0x09b03d79` invoke the helper at `0x09b031a3` with DL equal to one or zero. The full helper obtains the initial HOB pointer from private-state offset 0x64. It subtracts the low word of PHIT free-memory-top from the low word of memory-top, preserving the 32-bit arithmetic, and records the byte count at state offset 0x138. A zero count skips the copy and other relocation fields. Otherwise, it records the original free-memory-top, subtracts the count from the registered top with a 64-bit borrow and aligns down to a 4 KiB boundary. On a nonzero DL input it adjusts the low source address by the magnitude and direction fields at offsets 0x120 and 0x124. The copy request uses the low source/destination words and the count.

The original invokes a wrapper at `0x09b05506` that skips zero or same-address copies and otherwise calls the original overlap-aware memory-copy helper at `0x09b01480`. The selected fixtures enter those actual instructions, including forward dword/tail copies, backward byte copies and restoration of the direction flag. The recovered host model uses bounded ordinary memmove semantics, not a replacement target memory-management service. The helper then compares the full aligned destination and original (unadjusted) source, records the direction flag and the low-word difference, and updates the stored top. Actual physical-address dereferences, stack transfer and subsequent HOB/pointer relocation are outside the model.

The [two C models](../models/pei_core_memory.c) use an explicit disjoint byte arena. The host guard rejects a copy outside the declared buffer before state or buffer mutation. This is not an original EFI status or a claim about firmware input validation.

## Verification

Both strict C11 GCC builds with fail-fast UBSan matched 108 direct registration fixtures, 12 two-request registration sequences, 432 PHIT-to-registration-to-copy fixtures, and 34 composed Stage 34 placement-to-native-registration fixtures per build. The PHIT comparison uses the original and compiled Stage 39 initialization, then the same explicitly synthetic previously allocated-page fields in each path. Both independent models preserve the complete guarded state and arena. The table-backed native InstallPeiMemory method replaces the previous mock in the composed placement comparison; the other platform services remain synthetic.

Of the 432 migration fixtures, 54 issue no request, 42 request a same-address no-op, and 336 actually interpret ordinary copy operations (306 forward, 30 backward) per build. The 64-bit field comparisons, nonzero DL variants, gates, wrapping registration sums, alignment, overlap and untouched bytes are checked. A separate host-only bounds test preserves both buffers. All 126 original selected instruction starts were visited. GNU, LLVM and standalone Ghidra 12.2 agree on the complete boundaries of the four selected functions. Twelve additional caller instruction starts agree between GNU and LLVM. The original code is interpreted offline rather than launched on the host.

The [model report](../verification/stage40-pei-core-memory.json) reproduced byte for byte. The [Ghidra audit](../verification/stage40-ghidra-audit.json) records successful native decompilation of all four functions. Reuse the Stage 36 verified standalone read-only Ghidra environment with `ApobWriterAudit.java` and entries `09b03157 09b031a3 09b05506 09b01480`. A fresh standalone Ghidra import independently reproduced the audit. A new targeted REA FFS extraction reproduced the pinned Stage 38 section/provenance report. The earlier REA Linux native bridge socket restriction is separate from the working standalone tools.

```fish
python3 scripts/verify_pei_core_memory.py ../cont-inventory/inventory ../cont-firmware.fd
python3 scripts/verify_pei_core_memory_ghidra.py ../cont-inventory/inventory ../stage40-ghidra.log
```

The next connected work is recovery of the post-copy ordinary allocation-HOB relocation/update path, with remaining runtime and target linkage evidence kept separate. No firmware image is produced or flashed.

## Unified regression

The [unified regression](../verification/stage40-suite.json) completed with 40 passes, four skips and zero failures. Both host source-tree builds link all 46 registered exports. The four skips retain the previous reasons (native opt-in, absent EC emulator/TSV and two absent matching-seed tasks). These results do not establish target bootability.

# Stage 41 — post-copy PHIT and allocation-HOB relocation

## Original path

The PeiCore PE is pinned at SHA-256 `335c8fdf3f9b4fa69df7db36c0da2dafc264743c7a03322efe43293d1c973874`, preferred base `0x09b01220`. In the post-copy branch of the original function at `0x09b0167e`, the selected PHIT rewrite slice is `0x09b01845` to just before the call at `0x09b018c6`. The slice obtains the list pointer from private-state offset 0x64 and adjusts the PHIT end-of-list field by the low-word magnitude at offset 0x120. The direction is addition for nonzero state byte 0x124 and subtraction for zero, with the original high-word carry/borrow. These are the earlier temporary-region relocation fields, not the page-copy magnitude from Stage 40. It writes the permanent memory base, memory top (registered base plus length), the new free-memory-top, and free-memory-bottom (adjusted end plus eight). The existing PHIT header, version and boot mode remain unchanged. The original call at the slice boundary invokes the allocation-HOB helper.

The complete routine at `0x09b0325b` checks the recorded byte count at private-state offset 0x138. Zero skips even GetHobList. Otherwise the original obtains the list through `0x09b051be`, whose descriptor-based wrapper calls member 0x30 of the PEI service table. The tested path enters the original GetHobList leaf at `0x09b04317` rather than supplying a mock return. Descriptor registers and the service-table pointer are synthetic ordinary-memory fixtures. The type scanner at `0x09b051e7` walks the original header lengths, tests type 2 and stops at type 0xffff.

For each matching allocation HOB, the original tests its 64-bit base at offset 24 against the half-open interval defined by the recorded original free-memory-top and page-copy count. Both comparisons are unsigned and the interval-end calculation preserves 64-bit wrapping arithmetic. Only the base is adjusted, by the low-word magnitude at state offset 0x13c and direction byte 0x140 established in Stage 40. The allocation length, type, other record fields and nonmatching records are preserved. In particular the test uses the base alone, not intersection with the whole described range. The return value is not projected; the host result counts selected record writes, including a zero-delta write.

## Differential verification

The [C reconstruction](../models/pei_core_relocation.c) uses a bounded synthetic ordinary HOB arena, never machine physical pointers; pre-validating the list before writes is a host safety guard, not a claim about original firmware input checks. Both strict C11 GCC builds (-O0 and -O2, fail-fast UBSan) matched 144 direct PHIT rewrite cases, 252 direct HOB relocation cases and 135 combined Stage 40 registration/page-copy-to-Stage 41 update cases per build. The direct comparison covers the high and low limbs of the end pointer and memory fields, as well as zero count, unsigned interval boundaries, 4-GiB crossings, overflowing range end, direction, zero and nonzero deltas, multiple HOBs and unrelated records. The original and compiled state and entire guarded arena bytes agree. Four additional host-only malformed/truncated-arena checks reject without changing the buffers.

The composed fixtures use Stage 39's original PHIT initialization and a synthetic valid list. Page-allocation and earlier heap placement fields are explicitly synthetic. Cases cover no prior heap move and both directions of a synthetic prior heap move. The original Stage 40 instructions and copy helper update the state, followed by the original PHIT rewrite, list wrapper, GetHobList leaf and allocation-HOB scan. These effects match the independently built models at each boundary. The restored PHIT end and free-bottom are also compared to the actual fixture list endpoints. The tests record 432 direct and 297 composed allocation-base updates per build. They do not execute a stack transfer, real hardware operation or the surrounding native initialization routine.

## Analysis tools

GNU, LLVM and standalone Ghidra 12.2 agree on 143 selected starts (37 in the PHIT slice and 106 in the four selected full functions, including the already recovered GetHobList leaf). All 143 were visited. Ghidra completed the four selected function decompilations and the containing function; the latter is audited only for the slice here. The previously established auto-analysis miss for GetHobList is resolved by checking the pinned service table and seeding the known entry in the transient read-only import database. The call at the slice end is independently checked by GNU and LLVM.

The [model report](../verification/stage41-pei-core-relocation.json) reproduced byte for byte. The [Ghidra audit](../verification/stage41-ghidra-audit.json) preserves function and slice counts. Reuse the Stage 36 standalone read-only Headless workflow with post script `PeiCoreRelocationAudit.java` on the pinned PeiCore PE. A fresh standalone Ghidra import independently reproduced the audit, and a fresh targeted REA extraction independently reproduced the pinned Stage 38 provenance report. The earlier REA native bridge socket restriction remains separate from the working standalone and static tools.

```fish
python3 scripts/verify_pei_core_relocation.py ../cont-inventory/inventory
python3 scripts/verify_pei_core_relocation_ghidra.py ../cont-inventory/inventory ../stage41-ghidra.log
```

Next connected work: the ordinary allocation-HOB reuse/build path and remaining pointer updates in the surrounding PEI core. Physical memory, stack transfer, runtime inputs and target linkage remain unresolved. No bootable image is produced.

## Unified regression

The [unified regression](../verification/stage41-suite.json) completed with 41 passes, four skips and zero failures. Both host source-tree builds link all 48 registered exports. The remaining skips require native opt-in, EC emulator/TSV inputs and matching-seed inputs. No whole-firmware equivalence or bootability claim is made.

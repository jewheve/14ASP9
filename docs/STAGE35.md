# Stage 35 — Stage1 reservation PPI and tool readiness

This stage recovers the source of the reservation size consumed by [Stage 34](STAGE34.md). The Stage1 PE is pinned at SHA-256 `355ec9a0efe05f9cc1a4b8d44d69ffff42634de3902bd2118e39e392dbad4cf6`. Its memory-install PPI method begins at RVA `0x69c`; the full selected ordinary method ends at RVA `0x7e3`.

## Reservation calculation and memory-type table

The original obtains the boot-mode output and attempts to read `MemoryTypeInformation` into a 136-byte buffer. The method uses the returned boot-mode value. With valid initialized synthetic responses, its base reservation is 256 MiB in the non-recovery case and 192 MiB for mode `0x20`.

The separate helper at RVA `0x608` checks the PCD gate already identified in [Stage 28](STAGE28.md), the maximum supported extended CPUID leaf and bit 26 of the reported extended feature word. If these predicates pass, the original contributes `0x201000` bytes; otherwise it contributes `0x40201000` bytes. The original CPUID wrapper is interpreted with synthetic register values. Actual machine support is unobserved.

A nonzero variable-interface lookup status, negative read status, a record type above 16 or a page count with bit 31 set selects the pinned fallback table. The method iterates through every complete eight-byte record in the selected table. It shifts each page count left by 12 in 32 bits before adding the result to its 64-bit reservation. Its scan includes records after an earlier type-16 record. This differs from the Stage 33 memory-type budget scan, which terminates on the first type-16 record.

The method tests the last complete record. When its type is 16, the original requests publication of the existing table. Otherwise it allocates eight additional bytes, copies the selected table and appends a type-16 record with zero pages. A nonzero pool-allocation status returns that status. The 64-bit reservation has already been written at that point. The method publishes the memory-type GUID HOB and returns `0x80000009` when its HOB allocation returns null.

With the exact pinned PCD fallback table and synthetic CPUID responses the original produced these reservation sizes.

| Extended feature bit | Non-recovery bytes | Recovery bytes |
| --- | ---: | ---: |
| Set, all other predicates pass | 390598656 | 323489792 |
| Clear, other predicates pass | 1464340480 | 1397231616 |

These are offline fixture results, not measured values on the laptop.

## Verification

The [host model](../models/stage1_reservation.c) was checked against the original full method, CPUID helper, variable and PCD wrappers, GUID HOB builder and ordinary copy helper. All PEI and variable services and CPUID inputs are synthetic. The original output was guarded and the created HOB bytes, including the GUID, were checked.

Both strict C11 builds with fail-fast UBSan matched 2,880 fixtures per build and 30 additional composed placement cases per build. The composed cases feed the original Stage1 reservation and published table into the original consumer and independently run both compiled C models. GNU objdump and LLVM agreed on all 318 selected boundaries. The fixtures visited 311 starts. The seven remaining starts belong to backward or no-op copy paths and CPUID outputs this callback does not request.

## REA and related tools

The [tool-readiness report](../verification/stage35-rea-readiness.json) summarizes actual local calls without retaining machine or user paths. REA 7.0.0 completed its built-in PE import and export inspection of the pinned Stage1 image. Both reports identified an empty table, matching the previous independent PE-header inventory. The UEFI parser and extraction were verified on the same firmware in the preceding stages.

The explicit `rea doctor --provider ghidra` check reported the Ghidra provider unconfigured. An actual `rea function ... --provider ghidra` request on this method returned `provider_unavailable`. The bundled static parsers work, while the optional deep native provider, Codex registration and several external analysis programs are unavailable in this executor. GNU objdump, the LLVM disassembler library and GCC were used directly for the verified comparison. The standalone `llvm-objdump` executable remains missing.

```fish
python3 scripts/verify_stage1_reservation.py ../cont-inventory/inventory ../cont-firmware.fd
```

Pass `--llvm-library` for the independent instruction-length comparison. The [deterministic report](../verification/stage35-stage1-reservation.json) reproduced byte for byte. This recovery remains a finite offline model. Native service dispatch, real CPUID values, runtime variable state and hardware bootability remain open.

The [broader regression](../verification/stage35-suite.json) passed 28 checks. Eight were skipped, and the three historical checks requiring the missing `llvm-objdump` executable remain blocked. The two host builds linked all 38 registered exports.

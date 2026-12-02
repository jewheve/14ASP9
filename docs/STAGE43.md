# Stage 43 — native AllocatePages and ordinary fallback

## Native service

The pinned PeiCore image is `335c8fdf3f9b4fa69df7db36c0da2dafc264743c7a03322efe43293d1c973874` (preferred base `0x09b01220`). The PEI service table at file offset 0x5650 identifies member 0x48 as `0x09b035c5`, the full allocation routine. It accepts only numeric memory types 0–6, 9 and 10, and returns `0x80000002` for other types before testing the list pointer. A zero list pointer yields `0xa0000002`. With the registration byte (private state offset 0x68) nonzero and byte 0x69 zero, the service uses the registered top at state +0x118 and base at +0x108. Otherwise it uses PHIT free-memory-top and free-memory-bottom.

The native path computes the low-word free-space difference and alignment padding, returns `0x80000009` if the former is below the latter, and otherwise aligns the 64-bit top down to 4 KiB and stores it even if the subsequent page count is too large. The available page count uses the low-word subtraction and shift of the original. When sufficient, it subtracts the requested page bytes, writes the output address, and calls the Stage 42 record helper with the requested type. The native helper may fail to create a record while the service still returns zero. The verification records this distinction rather than inventing an error propagation rule. The model never dereferences or allocates at a physical address.

## Fallback and coalescing

The complete routine at `0x09b034fa` interprets the page count as a 32-bit count shifted by 12 into a 64-bit requested size. It scans type-2 allocation records of memory type 7 in list order. The first qualifying extent is selected when its size covers the request and the aligned candidate address at its upper end is not below its base. It passes the selected range to the Stage 42 split helper; the caller's requested type is assigned to the selected record. The returned address and actual record-request results are projected.

If no extent qualifies, the original calls the helper at `0x09b0342b`. It scans type-2 memory-type-7 records and, for each, searches forward beginning at that very record. When the two 64-bit intervals touch at an endpoint, the later record receives the combined length and the lower base when required, and the original outer record is marked type 0xfffe. An inclusive scan may mark a zero-length record unused by comparing it with itself. Each successful merge reduces the number of live type-2 records. No sorting or overlapping-interval merge is invented. The fallback repeats the scan if any merges occurred, and returns `0x8000000e` when none remain. The public allocation service maps a negative fallback result to `0x80000009`. This behavior is reconstructed from original control flow, not presumed standard library semantics.

## Verification

The [three C models](../models/pei_core_pages.c) use a bounded synthetic list, state and output value. The host pre-validation rejects malformed arenas before these operations, distinct from original firmware input rules. Both strict C11 GCC builds with fail-fast UBSan match 13 merge cases, 702 direct fallback cases, and 462 full public service cases per build. The complete original Stage 42 record reuse/creation/split and native GetHobList/CreateHob instructions are entered in the composed path. The tested cases include both selection gates, all admitted types and rejected types, null list, zero pages, alignment/space checks, reversed and forward-adjacent records, merge retries, zero-length records, unsuccessful allocations, insufficient HOB space, and large numeric extents/page counts crossing four GiB. These extents are numeric synthetic HOB descriptions, not actual hardware memory assignments. The complete guarded arena, private-state bytes, output pointer value/writes, service status, merge and record-request effects agree. Two host-only malformed-arena checks pass.

The 462 service cases produce 187 zero statuses, 258 resource errors, eight invalid-type errors and nine null-list errors per build. The service enters fallback in 163 cases and performs 132 merges. The record requests include 27 reuses, 117 creations and 12 expected creation failures. Expected EFI errors in test fixtures are successful differential comparisons, not failed tests.

All 551 selected instruction starts agree between GNU, LLVM and Ghidra, across twelve functions including earlier Stage 42 dependencies. The interpreter visits 549 starts; the remaining two are the native CreateHob out-of-range length rejection, unreachable from these helpers' fixed 48-byte request and previously verified in Stage 38. Standalone Ghidra completed twelve decompilations using the pinned service-table check and the known GetHobList seed. The new import independently reproduces the nine function audit of Stage 42. The model and audit report parsers reproduced byte for byte. A second independent fresh Ghidra run produced the identical audit, and fresh targeted REA extraction matched the pinned Stage 38 evidence.

Unified regression: 43 passes, four skips and zero failures. Skipped tasks: `stage12-native`, `stage19-speed`, `stage24-match`, `stage24-match-negative`. The registry contains 53 host exports (18 scoped tested-equivalent claims and 35 partial models). No new complete-function proof is claimed.

```fish
python3 scripts/verify_pei_core_pages.py ../cont-inventory/inventory
python3 scripts/verify_pei_core_pages_ghidra.py ../cont-inventory/inventory ../stage43-ghidra.log
```

Use the Stage 36 standalone read-only Headless workflow with post script `PeiCoreAllocationAudit.java` and entries `09b0342b 09b034fa 09b035c5 09b032fa 09b03379 09b052bd 09b05257 09b051be 09b051e7 09b04317 09b04327 09b014c0`. The earlier REA native bridge socket restriction remains separate from standalone Ghidra and static REA.

Next connected work is ordinary FreePages and the top-of-memory reclamation path. Target ABI linkage, hardware state, stack migration and bootability remain unverified. No firmware is flashed or executed on a physical device.

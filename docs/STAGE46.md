# Stage 46 — aligned-page allocation caller

The pinned PeiCore image (SHA-256 `335c8fdf3f9b4fa69df7db36c0da2dafc264743c7a03322efe43293d1c973874`, preferred base `0x09b01220`) contains the complete caller at `0x09b05055`–`0x09b05119`. It accepts the page count in EDX and alignment in its first stack argument. Zero pages return zero without calling a service. Alignment at most 4096 uses the ordinary AllocatePages wrapper with memory type 4; a negative status returns zero. The returned address is the low word of the native output.

For larger alignments, the original requests the input page count plus the rounded-up alignment page count using 32-bit addition. It applies the low-word alignment mask (without an explicit power-of-two check), computes the leading page count by ceiling division, and calls the release wrapper for this prefix with the full original 64-bit address. It computes the suffix page count by subtraction and releases it using a zero high word. Both release statuses are ignored by the original, which returns the aligned low word. All these arithmetic and call-order details are preserved rather than treating the helper as a standard allocator.

The [C host model](../models/pei_core_aligned.c) composes the Stage 45 wrappers and ordinary Stage 42–44 services. Both strict GCC C11 builds with fail-fast UBSan match 867 cases per build, comparing the returned address, original requested count, ordered release arguments/statuses, and all guarded state and HOB bytes. Cases exercise zero count, small and larger alignments, non-power-of-two alignments, large numeric counts and addresses, private and PHIT sources, free-list fallback and insufficient space. The original attempts allocation in 699 cases (343 return zero status and 356 return resource error); 174 cases make two release requests and 79 make one. All 84 new instruction starts are visited. GNU, LLVM and standalone Ghidra agree on 820 starts across seventeen functions; 800 are visited in these fixtures, with twenty unvisited instructions in earlier dependencies. The result is not a target ABI or physical allocator.

The model report reproduced byte for byte; fresh targeted static REA extraction matched Stage 38 evidence. The REA native bridge remains socket-restricted.

```fish
python3 scripts/verify_pei_core_aligned.py ../cont-inventory/inventory
python3 scripts/verify_pei_core_aligned_ghidra.py ../cont-inventory/inventory ../stage46-ghidra.log
```

Use the Stage 36 read-only Headless workflow with `PeiCoreMemoryServicesAudit.java` and entries `09b05055 09b053d6 09b05400 09b036af 09b0372c 09b0342b 09b034fa 09b035c5 09b032fa 09b03379 09b052bd 09b05257 09b051be 09b051e7 09b04317 09b04327 09b014c0`. Next: GUID search and equality. Target linkage and physical execution remain unverified.

Unified regression: 46 passes, four skips, zero failures. Both host builds linked all 61 registered exports. Skips: `stage12-native`, `stage19-speed`, `stage24-match`, `stage24-match-negative`.

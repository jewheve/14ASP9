# Stage 44 — ordinary FreePages and top-of-memory reclamation

## Original path and linked behavior

The PeiCore image is the same pinned IA-32 image as Stage 43 (SHA-256 `335c8fdf3f9b4fa69df7db36c0da2dafc264743c7a03322efe43293d1c973874`, preferred base `0x09b01220`). Its `PEI SERV` table, file offset 0x5650, identifies member 0x84 as `0x09b0372c`. This is the full ordinary page-release service. The direct callee at `0x09b036af` performs top reclamation.

The public service forms the unsigned 64-bit size from the 32-bit page count shifted by 12, rejects zero counts, non-page-aligned bases, and requests whose wrapped inclusive last address is less than or equal to the base. It checks for a nonzero HOB list after these checks. The return statuses are respectively 0x80000002 and 0xa0000002. The service scans type-2 records in list order, excludes memory type 7, and selects the first nonconventional record satisfying both 64-bit start and exclusive-end containment comparisons. No suitable record yields 0x8000000e. The service does not combine multiple allocated records to satisfy a release. It calls the original Stage 42 splitting routine to recategorize the selected range as type 7, then calls the top reclamation helper and returns zero even if a split remainder creation failed.

The helper uses the same registration-state selection as AllocatePages: normally PHIT free-memory-top, or state +0x118 when byte 0x68 is nonzero and byte 0x69 is zero. If the supplied record base equals the 64-bit top, it adds the record length to the top and marks the record type 0xfffe. It then starts a new type-2 scan from the head, taking the first type-7 record beginning at the new top. Every reclaimed record restarts this scan; other types and nonmatching addresses are skipped. The original direct helper does not check the supplied first record's memory type. A zero-length matching record is still marked unused. If the initial base differs, the helper returns immediately without scanning other records. The source preserves these behaviors.

## Differential verification

The [two C host models](../models/pei_core_free.c) operate on synthetic, guarded HOB bytes and private state; host validation checks list bounds and record membership before interpreting offsets. The original instructions are interpreted, not directly executed. Both strict C11 builds (GCC -O0/-O2, fail-fast UBSan) match 276 direct reclamation cases, 3,056 release cases, 259 successful-allocation followed by release sequences (both intermediate and final snapshots), and 189 unsuccessful allocation attempts. Status, selected record, reclamation count, ordered actual split requests, and the complete guarded arena and state agree. One host-only invalid record address check passes. Fixtures include reversed record ordering, zero-length conventional records, typed/nonconventional neighbors, overlapping descriptions, high-word differences, numeric 64-bit wrapping addresses, insufficient HOB space, and both private/PHIT top sources. These numeric descriptions are not real page mappings.

The release cases per build observe 390 zero statuses, 1,170 invalid requests, 1,489 not-found results and seven missing-list results. They reclaim 258 records and observe 176 expected creation failures, 60 record reuses and 244 native creations during remainder requests. These are expected status/effect comparisons, not differential failures.

GNU, LLVM and standalone Ghidra 12.2 agree on all 698 selected starts in fourteen decompiled original functions. Both new functions' 147 starts are visited. Across the complete composed path 686 starts are visited. Of the remaining twelve, ten belong to prior AllocatePages type/null-list gates already visited in Stage 43; the other two are native CreateHob's out-of-range length rejection verified in Stage 38. The model report independently reproduced byte for byte. Fresh targeted REA static extraction reproduced the pinned Stage 38 evidence; REA's native bridge remains socket-restricted.

```fish
python3 scripts/verify_pei_core_free.py ../cont-inventory/inventory
python3 scripts/verify_pei_core_free_ghidra.py ../cont-inventory/inventory ../stage44-ghidra.log
```

Use the Stage 36 read-only Headless workflow with `PeiCoreMemoryServicesAudit.java` and entries `09b036af 09b0372c 09b0342b 09b034fa 09b035c5 09b032fa 09b03379 09b052bd 09b05257 09b051be 09b051e7 09b04317 09b04327 09b014c0`. The script checks the actual service-table entries including FreePages and AllocatePool. Next work: pool allocation and the corresponding native runtime helpers. Actual target placement, native runtime state, hardware and bootability remain unverified.

The unified regression completed with 44 passes, 4 skips and zero failures. Both complete host builds linked all 55 registered exports. Skips: `stage12-native`, `stage19-speed`, `stage24-match`, `stage24-match-negative`.

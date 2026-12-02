# Stage 47 — GUID equality and inclusive HOB lookup

The pinned PeiCore image (SHA-256 `335c8fdf3f9b4fa69df7db36c0da2dafc264743c7a03322efe43293d1c973874`, preferred base `0x09b01220`) contains the GUID comparator at 0x09b0554d. It compares four successive 32-bit words and returns a Boolean in AL, not necessarily a normalized full EAX. The two pointer arguments arrive in ECX and EDX. It does not modify either input.

Entry 0x09b05216 accepts a GUID pointer in ECX and starting HOB pointer in EDX. It uses the native type scanner (0x09b051e7) to find type 4, compares the GUID stored eight bytes into the record, and returns the first matching HOB address. On mismatch it advances by the record's 16-bit length and repeats. The start is inclusive, not the next record after the argument; a terminator or exhausted search returns null. The wrapper at 0x09b05245 obtains the original HOB list through 0x09b051be and the actual GetHobList service, then tail-jumps into the search entry. Direct call sites at 0x09b02269 and 0x09b02279 establish in-module usage of the wrapper and comparator. Those callers are not reconstructed here.

The [three C host models](../models/pei_core_guid.c) operate on bounded byte arrays, with extra host-only checks for record length, starting record boundary and arena extent. The native routine assumes well-formed HOBs. Both strict C11 GCC builds with fail-fast UBSan match 330 comparator, 496 inclusive lookup and 80 list-head lookup cases per build, including mismatches at each byte, duplicate GUIDs, mixed HOB types, non-head starts, empty lists, end markers and absent GUIDs. Across the 576 lookup cases per build, 186 find a record and 390 return null. The original instruction interpreter and host projection agree on outputs and all guarded memory bytes; two malformed host-bound fixtures reject without writes.

All 92 selected starts are visited and agree across GNU, LLVM and Ghidra 12.2. Ghidra auto-analysis merges the search entry into the wrapper because the wrapper tail-jumps to it. The audit records five complete decompilations, with the combined 30-start Ghidra body covering both original entry ranges exactly; it does not falsely count a separate sixth decompilation. The comparison directly enters both original start addresses, thereby checking both entry contracts. Model and audit reports reproduced byte for byte. Fresh static REA extraction again matched the pinned Stage 38 report; the native REA socket restriction remains.

```fish
python3 scripts/verify_pei_core_guid.py ../cont-inventory/inventory
python3 scripts/verify_pei_core_guid_ghidra.py ../cont-inventory/inventory ../stage47-ghidra.log
```

Use the Stage 36 read-only Headless workflow with `PeiCoreMemoryServicesAudit.java` and entries `09b0554d 09b05216 09b05245 09b051be 09b051e7 09b04317`. Next: trace ordinary GUID HOB publication and actual consumers. Physical memory state, target linkage and hardware boot remain unverified.

Unified regression: 47 passes, four skips, zero failures. Both host builds linked all 64 registered exports. Skips: `stage12-native`, `stage19-speed`, `stage24-match`, `stage24-match-negative`.

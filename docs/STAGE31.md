# Stage 31 — APOB memory-map provider

## Provenance and original path

Repeated the targeted REA 7.0.0 extraction of the `AmdMemFp8StxPei` FFS at offset `0xcf968` in the pinned decoded AMD PEI stream. Rehashed all five output files and compared the 4,448-byte PE section byte for byte with the existing inventory. Its SHA-256 is `cb21466792475ba4c90c542f9b10d896a268ce5d39f61777de500ff4ed985d44`. The new reconstruction follows the slot linked to the map builder in [Stage 29](STAGE29.md), using the GUID HOB published in [Stage 30](STAGE30.md).

| Original RVA | Observed behavior |
| --- | --- |
| `0x535` | Obtains the HOB list, searches for the APOB GUID, and returns its payload pointer. |
| `0x56e` | Reads the support byte, locates the APOB header through the low address word of the HOB payload, checks the signature, length sentinels and minimum version, then gathers matching entry selectors. |
| `0x73f` | Selects exactly one matching instance zero. Missing instances return `0x8000000e`. Duplicate instance-zero records return `0x80000003` and issue diagnostic code `0x20320241`. |
| `0x39e` | Calls the preceding selection path with selectors 9 and 9. Copies a fixed `0x1f0`-byte prefix, reads the range count at entry offset `0x38`, and requests `0x1d8 + 24 * count` bytes when that count is positive. |

The successful allocation path copies the entry again into the allocated buffer, writes the original prefix's range count to the caller, returns the 64-bit value at copied-entry offset `0x30`, and gives the caller a pointer at copied-entry offset `0x40`. A zero range count returns success with the three caller output values untouched. A nonzero allocation status returns that exact status and also leaves those outputs untouched.

The caller in `AmdMemoryHobInfoPeim` initializes its record pointer at stack offset `0x24` to zero, passes output pointers for count, the 64-bit field, and the records, and tests that record pointer after the call. The subsequent count resides at stack offset `0x34`. This corrects the earlier Stage 29 description of the immediate zero check. The zero-count success in the provider therefore reaches the caller's null-pointer rejection path and returns `0x8000000e`.

The provider uses the size in the mapped APOB header for its record walk. A synthetic HOB whose reported size differs from the actual complete mapped APOB produced the same projection in both implementations. A synthetic successful allocator that changes two source fields demonstrates the difference between the initial count snapshot and the second copy. The original state word clears on invalid signature, invalid length sentinels and old header version. The version branch also issues diagnostic code `0x20320161`.

## Reconstruction and verification

The [host C model](../models/apob_memory_map.c) uses the existing HOB traversal and GUID equality helpers. Its service contract describes ordinary complete HOB lists and APOB records, and simulated allocation, mapping and diagnostics. The original interpreter executes the full PPI method, the two selector functions, HOB traversal, GUID comparison and ordinary copy helpers. The model compares status, the selected state word, count, 64-bit value, normalized output pointer, service trace and the full allocated-memory fixture including guards. The synthetic service boundary replaces the PEI HOB-list and allocation services, diagnostics and logging.

The deterministic fixture matrix contains 3,888 cases per build. Both GCC `-O0` and `-O2` strict C11 builds with fail-fast UBSan matched. It covers absent and disabled HOBs, first-match HOB selection, GUID mismatches, header checks, selection errors, three allocation statuses, empty and nonempty range counts, and synthetic source changes during allocation. GNU and LLVM agreed on 409 selected provider instruction boundaries and 45 caller boundaries. The original interpreter visited 399 of the provider boundaries. The remaining ten are branches outside these fixtures, covering the backward-copy path, no-op copy path, null output argument to the internal HOB helper, and a diagnostic following a zero entry length.

The tested projection does not establish hardware behavior, arbitrary buffer validity, native service execution, the full producer code, target linkage, or the semantics of every memory range. The full original firmware remains outside this finite comparison.

## Reproduce

```fish
python3 scripts/verify_apob_memory_map.py ../cont-inventory/inventory
```

For the independent instruction-boundary comparison, pass `--llvm-library` with the path to a compatible local LLVM library. The [report](../verification/stage31-apob-memory-map.json) records the selected original ranges, hashes, counts and deterministic projection digest.

The [broader regression](../verification/stage31-suite.json) passed 24 checks, with eight skipped and three historical checks blocked by the missing `llvm-objdump` executable. Both the Stage 30 checks and this new model check passed. The source tree linked all 33 registered exports in both host builds.

# Stage 33 — PEI range selection and memory budget

Repeated the targeted REA 7.0.0 extraction of `CpuInstallEfiMemoryPei` from FFS offset `0x8aee8` in the decoded AMD PEI. Rehashed five output files. The PE matches the independent inventory exactly, with SHA-256 `24d3da6e4def856cdd21d9725fa9e5c53685f4cd4c38382013f5c34524ed190f`.

## Map consumption

The original function starts at RVA `0x34d`. It obtains the HOB list, finds the map GUID from [Stage 32](STAGE32.md), clears its output arrays and reads the count from HOB offset `0x2a`. Records begin at HOB offset `0x2e`. The loop ends at RVA `0x571`.

The original repeatedly scans the input records to find the smallest base strictly greater than the last selected base. Equal-base ties select the earliest record in the input; later records with the same base are skipped. Available ranges (type 1) whose base is below 4 GiB compete for the largest length. The original chooses a strictly greater length, retaining the first such range on ties. It checks the start address, so a range starting below 4 GiB may cross that boundary. It retains at most eight available ranges starting at or above 4 GiB. Separate arrays receive UMA (type 2), MMIO (type 3), and other types. The host model uses complete maps and at most eight selected records in each of these other arrays.

The [reconstruction](../models/pei_memory_selection.c) was checked against the original instruction slice and the exact ordinary HOB traversal, GUID equality and zeroing helpers. The PEI service wrapper was simulated. Outputs compared include the largest low range and every byte-defined base and length in the four arrays, including zero-initialized unused slots. Tested 216 standalone cases and 85 composed cases per build. The composed tests run the original map builder and consumer, and independently compare the two compiled C models using each defined output payload. The three unvisited selection instructions belong to the missing-target branch of the HOB traversal helper. The selection contract requires the map HOB to be present.

## Memory-type budget

The later slice at RVAs `0x664–0x6cb` searches the HOB list for `MemoryTypeInformation`. It sums 32-bit page counts up to the type-16 terminator. A missing HOB or a zero sum yields zero budget and skips the boot-mode request. Otherwise it computes `(pages + 16) << 12` using 32-bit arithmetic. A nonnegative boot-mode status and mode `0x20` add 32 MiB. The model preserves these integer widths and the boot-mode gate.

In the synthetic original execution with the exact pinned 10-row default table (29,312 pages, with the terminator appended as in Stage 28), the calculated budget is 120,127,488 bytes for normal mode and 153,681,920 bytes for recovery mode. The actual running system may contain different memory-type records. The earlier static code at RVA `0x96f` subtracts the computed budget before `InstallPeiMemory`; the remaining placement logic and the actual native installation remain open.

All 95 selected budget-path instruction starts were exercised, excluding the mocked native service wrappers. Across both slices GNU and LLVM independently agreed on 266 unique instruction boundaries, and the combined fixtures reached all of those selected boundaries. Two strict C11 builds with fail-fast UBSan matched 301 selection cases (including the 85 composed cases) and 96 budget cases per build. The deterministic report reproduced byte for byte. No live firmware, actual boot-mode values or hardware operations were executed.

```fish
python3 scripts/verify_pei_memory_selection.py ../cont-inventory/inventory ../cont-firmware.fd
```

The [report](../verification/stage33-pei-memory-selection.json) includes the original range hashes, instruction counts, static-table budget results and the composed test counts. Pass `--llvm-library` to repeat the independent instruction-length comparison.

The [broader regression](../verification/stage33-suite.json) passed 26 checks, including both new stage checks, with eight skipped and three historical checks blocked by the missing `llvm-objdump` executable. Both strict host builds linked all 36 registered exports.

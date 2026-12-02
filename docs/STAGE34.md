# Stage 34 — PEI memory placement and resource descriptors

This stage continues the `CpuInstallEfiMemoryPei` selected range at RVA `0x571` through the installation call at RVA `0x985`. The original PE SHA-256 is `24d3da6e4def856cdd21d9725fa9e5c53685f4cd4c38382013f5c34524ed190f`. The original selection and memory-type budget models are described in [Stage 33](STAGE33.md).

## Platform response provenance

Targeted REA 7.0.0 extractions of `PlatformStage1Pei` and `ChipsetSvcPei` from the decoded AMD PEI yielded five and four files respectively. All nine were rehashed, and both selected PE files matched their independent inventory copies.

The caller's first PPI GUID is `30eb2979-b0f7-4d60-b2dc-1a2c96ceb1f4`. The matching Stage1 descriptor at file offset `0x3748` is in the registered descriptor list. Its interface points to RVA `0x5a9`. This callback clears four caller outputs and conditionally delegates to offset `0x24` of the interface under GUID `544c6934-1616-4ae5-90d0-b1dc3844ba27`. A negative locate status, absent interface, undersized interface, or null callback skips delegation; the wrapper returns success on all observed branches.

The pinned `ChipsetSvcPei` implementation builds the matching 0x30-byte interface and binds slot `0x24` to RVA `0x112c`. Its registration invokes the standard PEI installation service. That callback sets the second output word by OR with `0x80050101`. With the zero-initialized Stage1 outputs, successful dispatch therefore supplies this constant to the consumer. The static placement arithmetic using it produces a 32 MiB platform reservation. The real boot-time PPI lookup and invocation remain unobserved.

## Placement and publication path

The code calls the first platform interface, may compute an aligned reservation address, and obtains a separate 64-bit reservation size via the Stage1 memory-install PPI. It then uses the 32-bit memory-type budget computed in Stage 33.

The observed placement calculation selects the end of the chosen available range less the Stage1 reservation size. In the conditional first reservation path, the code replaces the stored range length with the aligned address before this calculation. The host model retains that instruction-derived arithmetic. The installation request length is the 64-bit Stage1 reservation less the 32-bit budget.

An optional layout interface under GUID `3acf33ee-d892-40f4-a2fc-3854d2e1323d` is called on selector `0x12`. Its two input/output fields are 32-bit, and the returned status determines whether the interface pointer is retained. The fixture simulates the interface response without assigning unverified names or effects to those fields beyond the selected range.

The original emits type-3 resource HOB requests in an ordered sequence, including two fixed legacy ranges, the computed low and installation ranges, the platform reservation description, then the four arrays from Stage 33. The conditional reservation path issues an earlier request for that reservation as well. Resource allocation failure does not stop the remaining requests or the final installation call. These effects were verified by entering the original resource HOB constructor and checking the full 48-byte synthetic HOB, including its zeroed owner GUID, base, length, type and attributes.

## Verification scope

The [C reconstruction](../models/pei_memory_placement.c) reuses the Stage 33 range-selection and memory-type budget code. The test composes the original selection with the original placement slice, then compares compiled C selection and placement. Both strict C11 GCC builds (-O0 and -O2, fail-fast UBSan) matched 1,202 fixtures per build. The original interpreted path visited all 418 selected instruction boundaries. The fixtures captured 9,671 resource requests per build, including 7,446 successful synthetic HOB allocations. The original output bytes and final recorded installation arguments matched the projected values. GNU and LLVM independently agreed on all 418 consumer boundaries and on 87 additional provider boundaries in the static provenance trace.

All PPI, boot mode, CreateHob and InstallPeiMemory service responses are synthetic. The tests include the verified static platform word, complete synthetic maps, absent and empty memory-type HOBs, recovery-mode fixtures, mixed resource failures and a two-word reservation size. No native service routine, vendor updater or real hardware operation was executed. The full live memory-installation function and later post-installation path remain outside the model.

```fish
python3 scripts/verify_pei_memory_placement.py ../cont-inventory/inventory ../cont-firmware.fd
```

The [deterministic report](../verification/stage34-pei-memory-placement.json) reproduced byte for byte. The optional `--llvm-library` argument repeats the independent instruction-length comparison.

The [broader regression](../verification/stage34-suite.json) passed 27 checks, including the new placement check. Eight checks were skipped and the three historical checks still require the unavailable `llvm-objdump` executable. Both strict host builds linked all 37 registered exports.

# Stage 52 — complete ordinary SCI2 caller and provider response boundary

## Recovered caller

The containing routine in the pinned SoC image (SHA-256 `48265d505fcbd63f60a63a7f15de92d0ff72b04fe83425117d07802bf5757aaa`, base 0x09bd0c60) runs from 0x09bd1310 to 0x09bd1652. Stage 50 recovered its initial and final slices and index/address helpers; Stage 51 recovered its actual APOB enumeration/selection dependency at 0x09bd2011. The [new C model](../models/amd_soc_sci2_full.c) composes those paths with the intervening original caller instructions, preserving the observed external-provider response contract without implementing the external service itself.

After creating and zero-initializing the fixed SCI2 HOB, the routine selects an APOB record with group/type 3,3 and instance 0. It does not branch on selection status at this point. It calls the original LocatePpi service slot 0x20 with the pinned GUID at 0x09bd9880; a negative status is returned directly and the previously created HOB remains. The two provider-method calls use members +8 (extended) and +4 (legacy). The interpreter supplies responses to these **explicit synthetic boundaries** and verifies the original service/argument pointers, initial capacities and ordered invocation path. No provider hardware instruction is executed.

On extended success, the original checks up to the reported count of supplied flag bytes; any nonzero byte in that count changes the first byte to 1. Its later Boolean uses that first byte, including when the reported count is zero. For the fixed SCI2 layout it copies one first-bitmap byte and up to two second-bitmap bytes, bounded by the extended returned length. On extended failure it invokes the legacy method. A negative legacy status is translated to 0x80000007; on legacy success it copies one first-bitmap byte and both second-bitmap bytes, irrespective of the legacy reported length. Both routes accept nonnegative statuses. It writes the flag Boolean and the Boolean of the selected APOB record's byte +0x34 into the SCI2 header, then executes the Stage 50 postprocessing loops using that selected record's data. The complete ordinary success path returns zero.

The model's additional host guards exclude situations where provider success would reach a missing/short selected record, excessive synthetic flag counts or unsupported bounds. Earlier legitimate creation side effects may already have occurred; these host rejections are not original EFI results or a claim that the native invalid path is safe.

## Differential verification

Both GCC C11 builds (-O0/-O2, fail-fast UBSan) match 760 full-caller cases each. Every fixture compares the complete guarded arena, original return status, selected address/status, observed diagnostic/log invocation trace, actual HOB service effects, provider calls, and bitmap copy lengths. The original CPU interpreter enters the complete containing function, native Stage 51 lookup/selection, native Core HOB service instructions, original GUID builder, zero/copy and table index/address helpers. The provider and diagnostic/log bodies remain synthetic boundaries.

Per build: 24 initialization failures; 160 LocatePpi failures; 432 extended successes; 96 legacy successes; 48 legacy failures. These are expected fixture outcomes. Added orthogonal response cases cover returned bitmap lengths 0, 1, 2, larger values, zero and maximum fixture flag counts, flags inside/outside that count, and legacy reported length independence. Invalid APOB marker/version/length, missing, duplicate and nonmatching records also exercise original early errors. Three separate host-only guards reject unsupported data-processing inputs without interpreting invalid native reads.

GNU, LLVM and standalone Ghidra agree on all 851 starts across eighteen complete audited bodies. 832 starts are visited, including 296 of 301 starts of the containing SCI2 function. The five remaining caller starts (0x09bd1479, 0x09bd14e2, 0x09bd14e7, 0x09bd154d, 0x09bd154f) concern larger or inconsistent fixed table descriptors or invalid index/bitmap conditions not reached by the native initialization; related synthetic slice cases were exercised in Stage 50. Other unvisited dependencies are the ordinary overlap-copy, zero-size zeroing, null HOB-output and Core invalid-length paths verified in earlier stages, and the three excluded zero-stride instructions from Stage 51. These are not new claims of all-branch completeness. The complete model report reproduced byte for byte. Fresh REA static extraction matches both pinned FFS selections again; standalone Ghidra works despite the known REA native bridge socket restriction.

## Provider-reference evidence and remaining work

An additional byte scan verifies the pinned 489-image PE inventory and each PE hash. The GUID occurs in the SoC image and AmdCcxZen5Pei (SHA-256 `a14e60ca9802c59d18fce0abcbcfc4c9060954e286c8943dd54bba1092a9a351`, offset 0x7650). Two direct references in the CCX image are ordinary LocatePpi consumer calls, at 0x09c05995 and 0x09c070de. GNU and LLVM independently agree on the sixteen selected CCX starts. This is a static consumer finding, not proof of interface installation or actual hardware output. The next connected step is locating the actual interface installation and methods, using both consumers and additional local data/inventory evidence.

```fish
python3 scripts/verify_amd_soc_sci2_full.py ../cont-inventory/inventory
python3 scripts/verify_amd_soc_sci2_full_evidence.py ../cont-inventory/inventory ../cont-firmware.fd ../stage52-rea-soc.json ../stage52-rea-soc ../stage52-rea-core.json ../stage52-rea-core ../stage52-soc-ghidra.log ../stage52-core-ghidra.log
```

Use the Stage 48 standalone read-only Headless workflow with SoC entries `09bd1310 09bd4a02 09bd4a36 09bd1766 09bd172e 09bd1693 09bd0ee0 09bd2011 09bd1e40 09bd1e07 09bd16a4 09bd16cd 09bd16fb 09bd1652 09bd1676 09bd0ea0` and Core entries `09b04317 09b04327`. Actual external provider behavior, physical hardware state, target ABI/linkage and bootability remain unverified.

Fresh standalone Ghidra imports and a second fresh REA extraction of both images reproduced the pinned two-image evidence report byte for byte.

Unified regression: 52 passes, four skips, zero failures. Both host builds linked all 76 registered exports. Skips: `stage12-native`, `stage19-speed`, `stage24-match`, `stage24-match-negative`.

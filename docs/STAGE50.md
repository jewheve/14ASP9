# Stage 50 — SCI2 GUID HOB publication and record processing

## Scope and original path

The original AmdSocFp8StxKrkPei image (SHA-256 `48265d505fcbd63f60a63a7f15de92d0ff72b04fe83425117d07802bf5757aaa`, preferred base `0x09bd0c60`) contains a function beginning at 0x09bd1310 and ending at 0x09bd1652. It creates an ordinary GUID HOB with an SCI2 marker and later processes bitmap and seven-byte records. This stage reconstructs two precise slices of the larger function and two complete index/address dependencies; it does **not** reconstruct the intervening provider calls.

The initial slice (0x09bd1310 to 0x09bd138d, and the shared failure epilogue 0x09bd164b to 0x09bd1652) calls the verified GUID builder with the pinned GUID at 0x09bd9a20 and a 207-byte payload. The builder calls the actual PeiCore CreateHob service, requesting a total of 231 bytes rounded to 232 by the native service. Null result returns 0x80000009. On success the original zero wrapper and zero implementation clear all 207 payload bytes, then the caller writes the SCI2 marker, size, dimensions (1,2,8), and three region descriptors: offset/length (0x5c,1), (0x5d,2), and (0x5f,0x70). The original reaches call 0x09bd138d targeting 0x09bd2011; the test verifies its argument boundary but does not enter it. A zero status in the model's successful creation projection means it reached this boundary, not that the enclosing native function returned success.

The original complete index helper at 0x09bd4a02 checks the SCI2 marker and three unsigned dimensional bounds, then calculates (a * second_dimension + b) * third_dimension + c in 32-bit arithmetic. It returns 0xffffffff for rejected inputs. The record helper at 0x09bd4a36 returns null on a rejected index or if the product index * 7 is not less than the declared record byte extent. Otherwise it adds that offset, the record start offset and original base in 32-bit arithmetic; the direct numeric projection never dereferences an arbitrary returned pointer.

The later slice (0x09bd14c1 to 0x09bd164a, exclusive) receives an initialized table and externally supplied provider data. It loops over the three dimensions. First, it reads the corresponding bitmap values with the original inclusive byte-index comparisons, sets/clears bit 0 of each qualifying record, and when bit 0 is clear writes a 32-bit value at record +1 according to the second index. Next it consumes the provider's bounded 0x33-byte group, 0x19-byte subgroup and three-byte row organization, skips the 0xff sentinel indices, resolves the specified record, sets bit 1 and optionally bit 2 according to the row's third byte. The ordinary host model preserves the actual observed operations without asserting the vendor's unavailable field names. Host-only checks enforce nonoverlapping mutable record/header regions, complete seven-byte records, bounded group dimensions and supplied provider length.

## Differential results

The four [C host exports](../models/amd_soc_sci2.c) match both strict C11 GCC builds (-O0 and -O2, fail-fast UBSan). Per build: fifteen creation slice cases (nine reach the query, six return insufficient-space status), 400 direct index cases, 400 direct numerical address cases, 504 postprocessing slice cases and 24 composed creation/postprocessing sequences. The last sequences run the actual original publication first, supply explicitly synthetic bitmap and provider bytes between the two slices, and compare the complete resulting arena and intermediate state. They do not imply that the missing provider path produced those bytes on hardware. The native interpreter's independent nine zero-helper cases include its zero-size branch; two separate host-bound checks reject invalid buffers.

Fixtures cover the real 1x2x8 layout, additional bounded synthetic shapes, zero dimensions, wrong markers, empty and shortened record regions, bitmap bounds and values, sentinels, nonmatching and valid provider indices, conditional flag effects, and numeric overflow in the direct helpers. The full guarded buffers and return values agree. The two builds produce identical model reports when independently replayed.

The standalone Ghidra audit completed eight containing/helper/service decompilations. GNU, LLVM and Ghidra agree on 473 starts across their complete audited bodies. Of those, 358 are selected for this stage and 356 are visited, including **all 296 selected SoC starts**. The two unvisited original Core starts are the out-of-range length error previously verified in Stage 38/48; this caller's fixed 231-byte request cannot enter it. The other 115 audited starts (the intervening provider path and unselected epilogue start) are expressly excluded from recovery and execution claims. Both fresh targeted REA FFS extractions independently match the earlier pinned two-image evidence. The REA native bridge remains socket-restricted; standalone Ghidra and static REA are working.

```fish
python3 scripts/verify_amd_soc_sci2.py ../cont-inventory/inventory
python3 scripts/verify_amd_soc_sci2_evidence.py ../cont-inventory/inventory ../cont-firmware.fd ../stage50-rea-soc.json ../stage50-rea-soc ../stage50-rea-core.json ../stage50-rea-core ../stage50-soc-ghidra.log ../stage50-core-ghidra.log
```

Use the Stage 48 standalone read-only Headless workflow for the SoC entries `09bd1310 09bd4a02 09bd4a36 09bd1766 09bd172e 09bd1693 09bd0ee0` and Core entry `09b04327`. Next connected work: trace 0x09bd2011 and the intervening provider request/response path before connecting the two slices with actual recovered provider behavior. Actual hardware state, target linkage and bootability remain unverified.

Fresh standalone Ghidra imports and a second fresh REA extraction of both images reproduced the full pinned evidence report byte for byte.

Unified regression: 50 passes, four skips, zero failures. Both host builds linked all 72 registered exports. Skips: `stage12-native`, `stage19-speed`, `stage24-match`, `stage24-match-negative`.

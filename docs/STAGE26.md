# Stage 26 — SPD cache read path

Base `5a0c3206e2d4c0ac0d606aaedfc6354c4fd3c963`. The attached updater and the repository copy match `firmware/SOURCES.json`. The archive extractor verified the FD without launching the updater. All 489 known PE images were regenerated and checked with GNU objdump. The `source-tree`, `stage15-spd`, `stage25-claims`, and `stage25-claims-negative` tasks passed on the complete base checkout.

## Caller and provider

`PlatformSpdReadPei` produces the GUID-extension HOB described in [Stage 9](STAGE9.md). At RVA `0x360` it uses PEI `LocatePpi` with the `d18338dc-65e8-4819-a6f7-6e71cf03861a` GUID at RVA `0x730`. With a non-error locate status it calls the first slot at RVA `0x37c`, passing the PEI services pointer, a device address, two record keys and the destination. A true `AL` sets the per-attempt status to zero before the caller updates the record result. With a false `AL` it calls the second slot at RVA `0x393`. [Stage 6](../verification/stage6-spd.md) covers that second method under separate mocks. In `SpdDataReadPei`, the descriptor at RVA `0x730` pairs the same PPI GUID with the interface at RVA `0x73c`, whose slots reference `0x282` and `0x4c9`. The two GUID literals and these relationships are checked against the hash-pinned producer and consumer. The static caller provides a concrete connection to the first method. Whether this path runs on the laptop's physical LPDDR5X initialization path remains open.

## Method at RVA `0x282`

- `GetHobList` supplies the head. The method walks the list by HOB length and stops at the matching type-4 GUID HOB or at the end of the list. Without a match it returns false. For a supplied valid list, the service status is unused. The PI service ordering and HOB layout are corroborated by the [EDK II PEI interface](https://github.com/tianocore/edk2/blob/46548b1adac82211d8d11da12dd914f41e7aa775/MdePkg/Include/Pi/PiPeiCis.h) and the pinned definitions cited in [Stage 8](STAGE8.md).
- The first PCD `Get8` count skips the prefix. A second count controls entry to the search and the method rereads the count after each missed record. A matching pair uses the first match. Exhaustion uses the terminating index, which is the count for a stable table. Stage 15's model covers only the stable-count search and address arithmetic.
- The method reads the SPD type after masking the device address to seven bits. An error returns false. Types `0x08` through `0x0a`, `0x0b`, and `0x0c` compare 18, 11 and 11 selected bytes, respectively, against the selected cache entry. The `0x0c` path selects and restores the second page around each byte above offset 255, including on comparison failure. Its page-call statuses do not affect the result. A comparison mismatch or a read error returns false. Other type values reach the copy without the type-specific comparisons. Success copies all 512 bytes and returns true.

The [host model](../models/spd_cache_read.c) expresses the caller-level behavior with synthetic HOB, PCD, bus, and cache services. `GetHobList` is simulated as producing a well-formed list. The PCD LocatePpi wrapper and the two bus helpers are intercepted. The original GUID comparison, copy wrapper and forward copy run in the restricted interpreter. No alternate behavior is inferred when a service does not provide its documented output.

## Offline verification

GNU objdump 2.44 and LLVM 19.1 independently agree on 239 instruction boundaries in the pinned method and helper ranges. The differential runner validates instruction bytes and relative targets against the original PE. It compares the exact original `AL` byte, output and guard bytes, and the ordered synthetic service and cache trace. It also checks preservation of callee-saved registers and restoration of the stack in the original. Both builds pass 2,593 cases each (1,121 accepted, 1,472 rejected, 34,139 events per build). The cases reach all 188 instruction starts in the method. The matrix covers producer records, a first match among duplicates, no match, zero entries, a changing count that stays within the fixture, no matching HOB, tested type families, byte mismatches and service errors. See [the report](../verification/stage26-spd-cache-read.json) for range hashes and scope.

The registry classifies this as `PARTIALLY_RECOVERED` because the original device services, target ABI, firmware dispatch, and hardware mapping remain outside the comparison. The reached instruction starts measure exercised code in this method. Whole-firmware semantic coverage remains unknown.

All six checks in the targeted run passed. The [broader run](../verification/stage26-suite.json) recorded 19 passes, eight skips and three historical failures. `stage8-models`, `stage11-fan`, and `stage13-gate` stopped at the unavailable `llvm-objdump` executable. The LLVM library used for Stage 26's separate boundary cross-check does not supply that CLI. The broader run left the native leaf-slice opt-in disabled and lacked inputs for the other seven skipped tasks.

With the extracted FD and work inventory from [the handoff](RESUME.md), run from the repository root:

```fish
python3 scripts/verify_spd_cache_read.py ../work-inventory/inventory
python3 scripts/run_recovery_checks.py ../work-inventory ../WinPSCN24WW.fd ../stage26-checks --only source-tree stage15-spd stage25-hob stage25-claims stage25-claims-negative stage26-spd-cache-read
```

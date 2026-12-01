# Stage 27 — Platform SPD read request

Base `2e290a92610efd99174f45ed8acc298046637280`. The attached PSCN24WW updater and the tracked updater match the recorded SHA-256. The extractor reproduced the pinned FD without launching the updater. The existing offline inventory supplied the pinned PE inputs. The real source-tree check, claims gate and Stage 26 differential check passed on the base checkout.

## Request behavior

[The C model](../models/spd_read_request.c) reconstructs the `PlatformSpdReadPei` callback at RVA `0x28a`. The PE's RVA `0x501` stores this callback in the PPI interface whose PPI GUID is at RVA `0x740`. The original code can register or reinstall the PPI. The PI services table and PPI descriptor flag are corroborated by [EDK II PiPeiCis.h](https://github.com/tianocore/edk2/blob/46548b1adac82211d8d11da12dd914f41e7aa775/MdePkg/Include/Pi/PiPeiCis.h#L885). The code at RVA `0x28a` uses request bytes at `+0x29` and `+0x2a` as keys and the pointer at `+0x2c` as the destination. The C interface exposes those values as separate arguments.

The callback gets the HOB list through PEI, skips other types and GUIDs, and returns `0x80000002` when no matching GUID HOB exists. On a match, the first PCD count determines the record-prefix length. A separate count controls the search, and each mismatch rereads it. The callback keeps the terminating index, including when the search exhausts or sees a zero count. It looks up the reader PPI and calls its cache reader when the lookup status has bit 31 clear. A nonzero first-slot AL selects success with status zero. A zero AL selects the second slot, whose full status is returned. After the attempted lookup and read, the original sets the chosen record's byte 4 to 1 when bit 31 of the final status is clear and 0 otherwise.

## HOB producers and consumer

The `PlatformSpdReadPei` producer in [Stage 9](STAGE9.md) builds a prefix plus five-byte records. `PlatformStage1Pei` RVA `0x586` calls a GUID HOB builder with the same GUID and a **four-byte payload**. Its helper adds the 24-byte HOB header, requests a type-4 HOB, stores the GUID and copies the requested payload. Which matching HOB appears first in a given boot remains unresolved.

`SaveSpdToRomDxe` looks for the same GUID at RVA `0x19ad`. At RVA `0x19c1` it adds the 24-byte header and then skips the PCD-sized prefix. It tests record byte 4 at RVA `0x1aa1` and advances the pointer by five at RVA `0x1ec0`. This provides a static consumer for the flag. Producer dispatch on the laptop and the callback's role in physical LPDDR5X training remain open.

## Verification

The [pinned report](../verification/stage27-spd-read-request.json) records 1,944 caller cases and 48 cases with the actual two reader models per build. The test compares compiled C with restricted interpretation of original IA-32, checking EFI status, the full writable HOB list, the destination and its guards, and ordered synthetic calls. The composed checks use each original reader slot through its audited interpreter and the corresponding compiled C model. Both optimized and fail-fast UBSan builds passed. The matrix reaches 110 of 110 callback instruction starts and all 165 instruction starts in the selected caller/helper ranges. GNU objdump 2.44 and LLVM 19.1's disassembler library independently agreed on those 165 boundaries and 308 boundaries across the reader/helper ranges.

The original GetHobList wrapper includes SIDT, which the interpreter supplies from a synthetic IDT. The PCD count and PEI service outputs are mocked. Fixtures provision a writable row at the terminating index and always provide a well-formed HOB list. The set excludes real PEI dispatch, a standalone four-byte HOB used as the record list, unresolved original PCD/bus implementations, hardware timing and target linkage. The new export is `PARTIALLY_RECOVERED`.

All eight targeted regression checks passed. The [broader run](../verification/stage27-suite.json) recorded 20 passes, eight skips and three historical failures caused by the unavailable `llvm-objdump` executable. The Stage 6 matrix was also repeated in a local check by feeding the existing harness the boundary-checked decoder output. Both builds passed 256 cases and reproduced the prior output digest.

From the repository root, use the pinned FD and offline inventory.

```fish
python3 scripts/run_recovery_checks.py ../work-inventory ../WinPSCN24WW.fd ../stage27-checks --only source-tree stage9-pcd-negative stage15-spd stage25-hob stage25-claims stage25-claims-negative stage26-spd-cache-read stage27-spd-read-request
```

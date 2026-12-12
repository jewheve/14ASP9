# Stage 57 · How two RAW string packages reach the HII registration path

**NEEDS_REVIEW · PSCN24WW · Batch 7**

The [two stream-only packages](STAGE57_REA_HII.md) have a candidate loader. **HiiLayoutPkgDxe** asks for their enclosing file and builds a list from an image package and both language packages. The form browser and a display engine look up the same private interface and can use its handle field. The driver never needs to contain the packages inside its own PE. The central catalog therefore keeps their existing FFS and stream coordinates.

[REA and native audit](../../verification/stage57-rea-layout.json) · [Review records](../../evidence/setup/stage57/layout-review.json) · [Python checks](../../scripts/verify_stage57_rea_layout.py) · [Node comparison](../../scripts/stage57_rea_layout.mjs) · [Combined suite](../../verification/stage57-batch7-suite.json)

```mermaid
flowchart TD
    A["HiiLayoutPkgDxe entry · 2e0"] --> B["Install private interface · 322"]
    A --> C["Request notification · 359"]
    C -. "callback required" .-> D["974 calls 644"]
    D --> E["FV2 ReadSection · 72b"]
    E --> F["Layout buffer"]
    E --> G["Images and two string packages"]
    F --> H["Private interface +20"]
    G --> I["NewPackageList request · 1864"]
    I --> J["Private interface +18 · handle or zero"]
    H -.-> K["Browser and Metro layout cache"]
    J -.-> L["String and image requests"]
```

Dotted edges require matching runtime events or interface instances. Site and member numbers are hexadecimal. The ROM version is PSCN24WW. Module IDs identify offsets in decoded-main. Instruction addresses below are **PE RVAs**, equal to raw file offsets in the selected windows. The [report](../../verification/stage57-rea-layout.json) includes all half-open ranges, window hashes, direct edges, GUID sites and module identities. Names come from the [catalog](../../evidence/setup/modules.json). Private structure field names are inferred.

| DXE module | Identity and SHA-256 | Checked starts |
| --- | --- | ---: |
| HiiLayoutPkgDxe | `PE:decoded-main:87b26c` · `cfc012b3dab75846f8464da50f40f5c9010dd5129ae6aa355d88fb200cdb2f89` | 478 |
| H2OFormBrowserDxe | `PE:decoded-main:87d168` · `c8413a1ba49906770137b32e430bd6f8a6408754fea414487e396437657ff989` | 354 |
| H2ODisplayEngineLocalMetroDxe | `PE:decoded-main:8c8be4` · `b504b7b58cb6f36fafd98b66c5e42375d7e7a7c69578bf0612c43e55faa274c3` | 429 |

## Find the data independently of the code

The [REA walker](https://github.com/morluto/rea/blob/fc6867c5145d81031fe7637a56b75e4b720f20c9/src/uefi/FfsSections.ts) found one RAW section inside `FFS:decoded-main:5a0448`. File SHA-256 is `4fad275b5e130f3244cc9ab174eb8a6369651eb8b24fd9edc2ae0680144d5be3`. Section framing starts at 0x5a0460. The table uses **decoded-main byte offsets** and excludes the four-byte section header.

| Half-open range | Bytes | Use on the observed framing path |
| --- | ---: | --- |
| [0x5a0464, 0x5d5f09) | 219,813 | Type 0xe0, copied separately with a four-byte size prefix. |
| [0x5d5f09, 0x87a415) | 2,770,188 | Type 6, copied into the registration input. |
| [0x87a415, 0x87a442) | 45 | Seven-byte marker, four more bytes and two terminated names. Excluded from both copies. |
| [0x87a442, 0x87a720) | 734 | Type 4, `HS:decoded-main:87a442`, en-US, IDs 1 through 33. |
| [0x87a720, 0x87a814) | 244 | Type 4, `HS:decoded-main:87a720`, zh-CN, IDs 1, 4–11 and 14–16. Ends exactly at the file boundary. |

At 0x7da the driver tests for an image package. It uses a 24-bit length and compares the subsequent bytes to its local marker at 0x801. With a match it advances by 11 and walks two terminated strings. The checks at 0x853 and 0x892 take the two type 4 packages. The scan ends at the parent boundary. The [repository string parser](../../scripts/hii_string_inventory.py) and a separate bounded Node walk agree on all 45 defined language/ID pairs. Three skip blocks account for 21 absent zh-CN positions. The two language packages share an ID space. A missing translation does not identify the language the browser will use.

**Reconstructed input.** The first buffer totals 219,817 bytes. The second has a four-byte prefix followed by 2,771,166 bytes of image and strings. At 0x1734 the helper subtracts the prefix, adds a 20-byte list header and a four-byte END package, and puts the list GUID first. Python and Node independently constructed the same **2,771,190-byte** input with SHA-256 `3c7fccd0bee31f2af1ab54f0d3787601c4730abe4c4715db6898856820b8d2dd`. The Node route uses the actual list GUID at 0x1a20 and END at 0x1a88. The four layout-specific prefix bytes, marker region and separate type 0xe0 package are absent from that input. Only lengths, coordinates and digests are published.

## Who can publish the handle?

| Distinct identity | Static evidence in the driver | Why it matters |
| --- | --- | --- |
| File `0e8b5f41-6845-484d-8d53-efa3174d0a0c` | 0x708 takes the address at 0x1a10. 0x713 selects RAW, with instance zero. 0x72b calls the FV2 member at +0x18. | Selects the container that holds both language packages. |
| Private interface `27f4ffbe-6c7f-4814-b27d-a165b36e3d9c` | 0x304 and 0x9c9 refer to 0x1910. The entry requests installation and the callback looks up an instance. | Holds separate fields for a handle, layout data and cache. |
| List `a7958683-3242-4963-b642-a7c977343fd4` | 0xa04 passes the address at 0x1a20 to 0x1734. | Identifies the list passed to the HII database. No separate form package occurs in that list. |

REA used its [GUID codec](https://github.com/morluto/rea/blob/fc6867c5145d81031fe7637a56b75e4b720f20c9/src/uefi/UefiGuid.ts) and [declared PE mappings](https://github.com/morluto/rea/blob/fc6867c5145d81031fe7637a56b75e4b720f20c9/src/domain/native/peImage.ts). A search across the exact 489 PE payloads found one literal each for the file and list, both in the driver, and three for the private interface, one per module. The driver also has two references to the FV2 GUID and three selected references to the HII database GUID. Across the three modules the test checks 25 GUID address calculations. These are static matches. A computed identity, another provider or a later replacement remains possible.

| Condition and RVA | Observed branch or effect |
| --- | --- |
| 0x2e0 entry, 0x2eb allocation for 0x38 bytes | On success, request installation at 0x322. The entry can reach 0x359 even when allocation failed. A zero return at 0x35e does not certify installation. |
| 0x346 supplies callback 0x974, 0x352 supplies the HII database GUID | 0xa90 requests CreateEvent, RegisterProtocolNotify and SignalEvent. The explicit signal request matters even if no new installation is observed. Dispatch and scheduling remain unknown. |
| 0x98f calls 0x644 | Enumerate FV2 handles, try HandleProtocol and ReadSection. A negative status can advance to another handle. Length at most 12 or a first type other than 0xe0 takes 0x94c. Allocation failure can reach 0x940. |
| 0x997, 0x9ba or 0x9d9 sees a negative result | Leave before the observed publication. Later fields cannot be inferred from entry success. |
| Both lookups succeed | 0x9ec stores the first buffer at +0x20 and 0x9f4 clears +0x28. A missing second buffer skips 0xa10. |
| 0xa10 calls 0x1734 | The helper can exit early with zero. At 0x1864 it requests NewPackageList with a null driver handle. On a negative result 0x1874 selects zero. The caller stores the result at +0x18 and requests release of the second buffer. |

## Two downstream users

Both consumers locate the private interface and use its +0x18 field. Their independent string and image protocol lookups, member offsets, argument positions and status branches narrow the interpretation beyond a GUID match. These routes use the same firmware source family and may share library code.

| Path | Form browser | Metro display engine |
| --- | --- | --- |
| Private GUID address sites | 0x2b748, 0x2c0c0, 0x2c65d, 0x2eaa7 | 0x22e5, 0xeb6f, 0x2f914, 0x306ae, 0x30e20, 0x31341, 0x3304f |
| String helper calls with +0x18 | 0x2b771, 0x2c0f7, 0x2c7ca, 0x2c80c → 0x2a888 | 0x2309, 0x2f93a, 0x30e54, 0x314ab, 0x314ea → 0x2e57c |
| GetString through +8, including the buffer-too-small branch | 0x2a938 and 0x2a985 via slot 0x3a108 | 0x2e62e and 0x2e696 via slot 0x25b418 |
| GetImage through +8 with +0x18 as the handle | 0x2c151 and 0x2c887 | 0xeba9, 0x30eae and 0x31565 |
| Layout data and cache | 0x2eaeb takes +0x20. 0x2eb08 calls 0x2db78. On zero, 0x2eb1a and 0x2eb26 publish +0x28 and +0x30. | 0x33093 takes +0x20. 0x330b0 calls 0x320f8. On zero, 0x330c2 and 0x330ce publish the two fields. 0x306cc also reads +0x30. |

At 0x2c0d6 and 0x30e36 a tag of 13 can select a nonzero string ID. Tag 14 can select image handling instead. On a separate pair of image paths a negative result at 0x2c890 or 0x3156e leads to clearing an output field and freeing the local allocation. That output field belongs to the caller's record. It must not be merged with the private interface cache merely because both offsets are +0x28.

ABI checks use pinned EDK II headers for [boot services](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Uefi/UefiSpec.h), [FV2](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Protocol/FirmwareVolume2.h), [RAW](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Pi/PiFirmwareFile.h), [HII package kinds](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Uefi/UefiInternalFormRepresentation.h), [database](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Protocol/HiiDatabase.h), [strings](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Protocol/HiiString.h) and [images](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Protocol/HiiImage.h). The private interface role comes from the PSCN24WW instructions. None of these checks proves selection of a display engine, successful registration, a visible setting, or the language chosen at runtime.

## Reproduction

Use a fresh local output directory and the existing pinned input procedure in [the selector study](STAGE57_RAID_SELECTORS.md#replay-and-limits). The REA checkout must match [all 24 source digests](../../evidence/stage57-rea-sources.json) at [fc6867c](https://github.com/morluto/rea/tree/fc6867c5145d81031fe7637a56b75e4b720f20c9). These commands run from the repository root. The first two need only published evidence. The numerical check and layout audit produce JSON on standard output.

```sh
python3 scripts/query_stage57.py package HS:decoded-main:87a720 --limit 4
python3 scripts/verify_stage56_setup.py --lookup function PE:decoded-main:e06440@0x115d0
python3 scripts/verify_stage57_rea.py local-only/rea local-only/work local-only/WinPSCN24WW.fd
python3 scripts/verify_stage57_raid_providers.py local-only/work --llvm-library /usr/lib/x86_64-linux-gnu/libLLVM-19.so
python3 tests/test_stage57_raid_providers.py local-only/work --llvm-library /usr/lib/x86_64-linux-gnu/libLLVM-19.so
python3 scripts/verify_stage57_rea_layout.py local-only/rea local-only/work local-only/WinPSCN24WW.fd --llvm-library /usr/lib/x86_64-linux-gnu/libLLVM-19.so
python3 tests/test_stage57_rea_layout.py local-only/rea local-only/work local-only/WinPSCN24WW.fd --llvm-library /usr/lib/x86_64-linux-gnu/libLLVM-19.so
python3 scripts/check_recovery_claims.py
python3 scripts/run_recovery_checks.py local-only/work local-only/WinPSCN24WW.fd local-only/batch7-final --stage56-llvm-library /usr/lib/x86_64-linux-gnu/libLLVM-19.so --legacy-llvm-library /usr/lib/x86_64-linux-gnu/libLLVM-19.so --z3-library /usr/lib/x86_64-linux-gnu/libz3.so.4 --stage57-rea-source local-only/rea --stage57-raid
```

The [original replay](STAGE57_REA_REPLAY.md) ran before this batch, using native TypeScript, in-memory transformation and temporary ES modules for FFS. These share REA code. It reproduced 718 FFS records, 489 PE images and 2,131 PE sections. The full FD scan remains partial. The first two loaders also agreed here. Python used separate package boundaries and list construction. GNU objdump and LLVM agreed on 1,261 starts in 25 layout windows. REA checked all 25 windows plus the [23 RAID windows](STAGE57_RAID_PROVIDERS.md) and four RAID data spans. The [29 layout mutations](../../tests/test_stage57_rea_layout.py) and [40 RAID mutations](../../tests/test_stage57_raid_providers.py) were rejected with LLVM 19 and again under Python -O with LLVM 17. Both configurations produced identical report bytes. The LLVM builds share implementation lineage.

An early synthetic transfer exposed a fixture error in translating an advanced NVMe buffer token. The fixture now translates the displacement as well as the base. An initial integrated run pinned the smaller layout report before two additional image paths were checked. It rejected the expanded output at the report hash comparison. That output matches the final layout report. The [suite](../../verification/stage57-batch7-suite.json) uses a fresh destination with the expanded report in place. Node printed experimental transformation notices. GNU objdump ignored IMAGE_SCN_MEM_NOT_PAGED on three RAID sections. The [tool record](../../TOOLCHAIN.lock) and [verification status](../../VERIFICATION_STATUS.json) give the exact versions and exclusions. No original firmware, update executable, HII service or device operation was run.

The final suite passed 69 checks, skipped nine and failed none. All 74 prior records match the [previous suite](../../verification/stage57-batch6-suite.json), including output hashes and skip reasons. Stage 12 native execution was disabled. Four Stage 14–18 checks lacked iASL or ACPI execution inputs. Stage 19 lacked emulator sources and the Ghidra TSV. The two Stage 24 checks lacked seeds and Clang. Stage 30 lacked its separate historical REA evidence. The Stage 57 source, ranges, HII and layout checks all ran. The recovery gate retained 19 tested helpers and 60 partial models. Stage 56 metrics remain byte-identical.

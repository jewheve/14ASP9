# Stage 30 — REA extraction and the AMD APOB handoff

The real REA 7.0.0 CLI ran locally on the hash-pinned PSCN24WW FD. The attached source archive lacked compiled JavaScript. The published `rea-agents@7.0.0` package supplied it, and its launcher matched the attached source. The runtime initially reported a worker path error because the default temporary directory was absent. `UefiLzmaSession` uses `PrivateRuntimeRoot`, which uses the Node temporary directory. The same command succeeded with a writable private `TMPDIR`. See [the matching release](https://github.com/morluto/rea/releases/tag/rea-agents-7.0.0).

| Input | Result |
| --- | --- |
| Original FD | 1,700 extracted files, 74,404,439 output bytes, 19 pad extents and 5 unparsed regions. The 36,573,184-byte LZMA-derived main stream matches the independent decode byte for byte. |
| Decoded AMD PEI | The two AMD zlib carriers decode separately to the same 3 MiB image. REA extracted 512 files and 12 derived streams from that input, with 96 pad extents in its gap records. |
| Combined evidence | All 2,212 extracted files were rehashed and all 489 known PE images matched by SHA-256. All 718 known FFS records matched by stream, offset, length, GUID, type and SHA-256. |
| AMD directories | The REA report found two `$PSP` and two `$PL2` directories. The source code in `src/uefi/UefiPspDirectory.ts` recognizes those two signatures. The existing independent checker verified two additional `$BL2` directories using both Fletcher calculations. Both contain a type-`0x61` record with zero size, zero source, and destination `0x09f00000`. |
| NVRAM | On this update image, the REA NVRAM command returned zero stores for the AMI NVAR and EDK2 formats it supports. Live SPI contents and other store formats remain open. |

The independently decoded AMD stream and the REA extraction agree at the `AmdSocFp8StxKrkPei` PE offset `0xd0c60`. Its caller at preferred VA `0x09bd10fe` invokes the writer at `0x09bd20e4`. Entry gates skip the publication branch when the first predicate returns true or the same GUID HOB lookup succeeds. The selected writer branch requests type `0x61` with instance `0xff`. The directory helper has a path that validates the `$BL2` signature, scans 24-byte entries and copies the 64-bit destination field to the caller's output. The selected directory on a running machine remains unobserved. [AMD PSP integration guide](https://doc.coreboot.org/soc/amd/psp_integration.html#bios-directory-table-entry-types)

At preferred VA `0x09bd217d` the writer checks the live buffer's `APOB` signature. It calls a diagnostic helper on a zero or all-ones length read, rereads the field and branches away if the length remains a sentinel. On the accepted path it requests a type-4 HOB with a 4,096-byte payload under GUID `30b174f3-7712-4cca-bd13-d0b8a8801997`. Selected fields at payload offsets 0, 4 and 8 hold the support byte, length and 64-bit address. The copy request uses a fixed size of 4,096 bytes and the address and length are the demonstrated payload fields. The downstream reader is [Stage 29](STAGE29.md).

The original separately requests a type-2 allocation HOB of total size `0x30`, with EFI memory type 10 (`EfiACPIMemoryNVS`). It uses the same APOB address and rounds the length upward in 32-bit arithmetic to 4 KiB. That request still occurs when the GUID HOB allocation fails or when the copy reports zero. The wrap at the top of the 32-bit range is preserved in the host model. [UEFI PI allocation HOB definition](https://uefi.org/specs/PI/1.10/V3_HOB_Code_Definitions.html) · [UEFI memory type definition](https://uefi.org/sites/default/files/resources/UEFI_Spec_Final_2.11.pdf#page=239)

The host C model projects the lookup outcome, signature and stable length checks, diagnostic code, GUID HOB allocation and copy decisions, and allocation-HOB request. The bounded IA-32 interpreter covered all 91 instruction starts in that branch. The model matched 6,624 cases in each of two independent builds. The services and APOB bytes are synthetic. The helpers, preceding gates, bytes beyond the observed fields, actual PEI services, runtime selection, LPDDR5X training and target linkage remain outside the model. GNU and LLVM independently agreed on the boundaries of 369 selected instructions across the wider static trace.

## Reproduce locally

From the root of this checkout, provide the installed REA CLI, extracted FD, and inventory from the previous stages. The evidence directory must be absent, and contains proprietary decoded bytes.

```fish
python3 scripts/run_rea_uefi.py ../rea-runtime/node_modules/.bin/rea ../cont-firmware.fd ../cont-inventory/decoded-main.bin ../rea-recheck
python3 scripts/verify_rea_apob.py ../cont-firmware.fd ../cont-inventory/inventory ../rea-recheck
python3 scripts/verify_apob_hob_model.py ../cont-inventory/inventory
```

The [REA comparison](../verification/stage30-rea-apob.json) and [model comparison](../verification/stage30-apob-hob-model.json) reproduced byte for byte. REA's optional `function --provider ghidra` command failed provider discovery because Ghidra 12.2 was unavailable. The native instruction trace used GNU objdump and LLVM locally.

The [regression run](../verification/stage30-suite.json) passed both Stage 30 checks, the source-tree and claim checks, and 19 other checks. Three historical checks stopped at the missing `llvm-objdump` executable. Eight checks required separate inputs or an explicit native-test opt-in. The Stage 28 and Stage 29 reports also reproduced byte for byte.

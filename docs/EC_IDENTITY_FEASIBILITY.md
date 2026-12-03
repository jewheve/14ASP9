# EC identity and replacement feasibility — 2026-12-03

Read-only supplementary research note, not a completed numbered stage. The live device was not accessed, and no firmware was executed or installed. Coreboot remains canceled; this note does not authorize an EC replacement.

## Evidence from the exact update

The owner-supplied `pscn24ww.exe` SHA-256 is `1db5bd13ad8e623c5df646aa8dbd3468e9838d58785e1d638326945a5e20f0a2`, matching the published [Lenovo PSCN24WW download](https://support.lenovo.com/us/en/downloads/ds570271). The extracted PSEC24WW image has the SHA-256 recorded in [ec-image.json](../firmware/ec-image.json). See [Stage 17](STAGE17.md) for extraction and banking. Image metadata: ITE EC-V14.4, Huaqin, Lenovo, AMD Strix Point, NB6767D, EC 01.24.00.00, 128 KiB payload. The capacity of the physical chip and its running firmware version are not measured.

New static observation: common CODE 0x2947–0x2971 is reached by the call at 0x2972. The routine reads successive identification bytes, checks the first byte for 0x55 and the upper nibble of the second for 0x7, then combines the low nibble with a further byte's low nibble; the alternative paths store zero. Verified by direct examination of the pinned bytes and independent Ghidra 12.2 MCS-51 disassembly/decompilation. This is evidence of recognition of the 0x557x family, **not** an exact chip ID, boot-authentication policy, or proof of compatibility with all suffixes. A field report on another machine is corroboration of the identification interpretation, not a measurement of 83HN. No exact IT-number string was found in the inspected update images or five updater archive members.

## Physical board

[Lenovo compatible parts catalog for 83HN](https://pcsupport.lenovo.com/us/en/products/laptops-and-netbooks/yoga-series/yoga-pro-7-14asp9/83hn/parts/display/compatible) lists four system-board FRUs: 5B21P00774, 5B21P00775, 5B21P00776, 5B21P00777. The first two have official photographs. The [774 front](https://download.lenovo.com/Images/Parts/5B21P00774/5B21P00774_A.jpg) shows both NB6766A_MB_V4 and NB6767A_MB_V4 silk legends. The [774 rear](https://download.lenovo.com/Images/Parts/5B21P00774/5B21P00774_B.jpg) and [775 rear](https://download.lenovo.com/Images/Parts/5B21P00775/5B21P00775_B.jpg) show the apparent ITE device near the lower-middle board edge, but the chip's full printed part number is unreadable even from the original JPEGs. The actual owner's FRU is unknown. NB6767D is an image project label, not confirmed PCB silk.

The catalog's schematic view returned no matching data. Searches for the model, FRUs, silk identifiers and firmware project identifier, including English and Chinese queries and repair/boardview indexes, did not yield a verified electrical schematic or boardview for 83HN. This is a negative search result, not proof that a schematic does not exist.

[LenovoLegionLinux issue #630](https://github.com/johnfanv2/LenovoLegionLinux/issues/630) records DMI product 83E3, BIOS NCCN30WW and an EC ID of 0x5571. [Project device notes](https://johnfanv2.github.io/LenovoLegionLinux/docs/FEATURES_AND_TESTING.html) identify this as Yoga Pro 7 14AHP9, a related Hawk Point product. The field report and notes are not independent measurements. It is **not** the owner's 14ASP9 (83HN). Combined with the exact-image family discriminator, ITE IT5571 is the leading candidate; IT5570 and package/capacity suffixes are not ruled out. Exact silicon requires board-specific documentation, a readable part marking, or separately authorized reliable identification.

## Open-source code

Inspected the actual [System76 EC tree at 8faf1c2c16e54dd1ea0b605de7bd5684f5e77931](https://github.com/system76/ec/tree/8faf1c2c16e54dd1ea0b605de7bd5684f5e77931). `src/ec/ite/Makefile.mk` and ITE driver sources have explicit IT5570E and IT5571E build support (GPL-3.0-only source). The controller documentation lists IT5570E and IT8587E; no IT5571E board configuration was found in that tree, and no board port for Yoga Pro 7 14ASP9/NB6767D was found. The open-source base is promising, not an installable or tested image for this laptop. The [related ITE IT5570 datasheet mirror](https://datasheet13.com/download.php?file=IT5571E-128#page=1) describes 8051 and 128/256 KiB embedded-flash variants, but its filename is misleading: the document identifies IT5570, not an authoritative exact IT5571 specification.

## Authorization and recovery

Lenovo documents an OEM update workflow and EC version change in PSCN24WW. That does not establish acceptance or bootability of independently built EC firmware. Exact hardware protection, verification/authorization requirements, board pin mapping, recovery route, and alternative-image compatibility remain unresolved. The owner-reported PSB does not resolve these EC-specific questions. No supported third-party installation path was found. No hardware writes, access attempts, protection changes, or update trials were made. A readable EC marking or verified schematic/BOM and documented authorized recovery/installation policy are prerequisites for revisiting the replacement decision.

The numbered stage baseline, code models, coverage and verification registry are unchanged.

## Follow-up: discriminate IT5570 from IT5571 using GPIO — 2026-12-03

This is a focused offline follow-up, not a numbered stage, hardware experiment, or chip certification. Rechecked the EC carve's pinned SHA-256 and decoded banked views with Ghidra 12.2 / 8051:BE:16:default.

- Common CODE 0x2947 recognizes the 0x557x family, combining the model nibble and a further byte's low nibble. It does not demand 0x5571. Direct consumers at common CODE 0x04e1 and first switched-bank CODE 0xe48b mask off the model nibble and test the low nibble against 6. These selected paths cannot distinguish IT5570 from IT5571. Other indirect consumers are not excluded.
- Common CODE table 0x4741–0x4890 consists of 112 three-byte initialization records. First switched-bank CODE 0x89ab calls 0xac11, whose loop uses the stride calculation in 0xac43/0x6f5c and applies every record (including index 40, CODE 0x47b9). That record targets GPCRB7 according to the reference GPIO map. This is a decoded initialization loop, not a coincidental occurrence of a register value.
- Further direct bit-7 handling of GPIO port B occurs at common CODE 0x0de0 and third switched-bank CODE 0xb610, 0xc40b and 0xa4a6. Verified the selected instructions against the pinned offline views. This is compiled behavior beyond an unused GPIO-table entry; complete live reachability and the PCB net remain unverified.
- The inspected [System76 GPIO header, commit 8faf1c2c](https://github.com/system76/ec/blob/8faf1c2c16e54dd1ea0b605de7bd5684f5e77931/src/ec/ite/include/ec/gpio.h#L121-L124) conditionally defines GPCRB7 for IT5571E and IT8587E, not IT5570E. This is not a manufacturer's complete variant matrix.
- An independent [electrical schematic mirrored by device.report, PDF page 32](https://device.report/m/e3c93bf55fd927a9e5965326a46832fb47fdcca62ba710342f86892a5906ff6d.pdf#page=32) explicitly distinguishes VSTBY0 on IT5570 from GPB7 on IT5571. This is **another board**, not 83HN. The [Schenker XMG NEO 17 parts and schematic document](https://download.schenker-tech.de/temp/Manual_Parts-and-Schematics_XMG-NEO-17_GM7PXxN.pdf#page=26) separately identifies IT5571E and includes GPB7. The mirrored IT5570 datasheet's extracted visual pin text is inconsistent with its numeric pin table; the browser could not open the original PDF, so do not rely on that extraction alone.
- Rechecked all 489 indexed PE images for little-endian 0x5570/0x5571 words: 427 had neither; 62 were disassembled with objdump, and no exact 0x5570 or 0x5571 immediate operand was found. Eight four-byte literal-looking matches resolved to unrelated instruction displacements/call targets or nonsection data. This screening does not exclude computed values, differently encoded data or unindexed content.
- The exact [Lenovo NCCN30WW update for the sister 14AHP9](https://support.lenovo.com/eg/en/downloads/ds567010-bios-update-for-windows-10-64-bit-yoga-pro-7-14ahp9) is published, matching the field report's BIOS version. Browser requests timed out; it was not downloaded or compared. No new electrical schematic/BOM for 83HN was found.

**Decision:** IT5571 is considerably better supported than IT5570 by the distinguishing GPIO evidence, original 0x557x discriminator, and sister-device report. This strongly favors the model but does not prove the silicon fitted on this owner's board, its E/VG package, flash capacity suffix, silicon revision, or protection/authorization state. Shared firmware and accesses to absent GPIO registers are possible. The 128 KiB update image and board photographs do not prove a full part number. Obtain a readable chip marking or verified board-specific BOM before considering any hardware change. No physical probes, vendor executable launches or hardware writes were performed. Do not use these static findings as a flash-compatibility certificate. Numbered stages, registry, C models and historical regression results remain unchanged.

## Sister platform comparison: verified NCCN30WW extraction — 2026-12-03

Resolved the previous browser-download blocker. Downloaded the official [NCCN30WW updater for Yoga Pro 7 14AHP9](https://support.lenovo.com/eg/en/downloads/ds567010-bios-update-for-windows-10-64-bit-yoga-pro-7-14ahp9) without executing it. Its SHA-256 `43f242c729f220268cdf2fb762223e7a5e3c333bf64cb1b5cf8a4d1b1dcc8102` matches Lenovo's published checksum and its size is 20,292,288 bytes. Bounded libarchive extraction of the single regular named FD member produced `WinNCCN30WW.fd` (35,611,768 bytes, SHA-256 `38e2f8bb8cafb973956b59be24b841200cc049317fc377daa8115008ec8be280`). The candidate 128 KiB NCEC30WW payload begins at FD 0x268370, matching the relative header location, reset-vector layout, bank geometry and internal metadata. Its SHA-256 is `21bab8ff3b1d088e2a5395a561ada45cdad8a8426112cebbda4d0b96e04e65ca`. Unlike PSCN24WW it lacks a preceding contiguous FF fill (the two bytes immediately before this candidate are non-FF); both have 128 KiB of FF padding after the selected image. These are update-image boundaries, not a measured capacity of physical flash. Original firmware and comparison binary data remain local.

| Field | 14ASP9 owner update | 14AHP9 sister update |
| --- | --- | --- |
| BIOS | PSCN24WW | NCCN30WW |
| EC | PSEC24WW | NCEC30WW |
| Project | NB6767D | NB6767A |
| SoC | AMD Strix Point | AMD HawkPoint |
| OEM/customer | HUAQIN / Lenovo | HUAQIN / Lenovo |
| EC header | ITE EC-V14.4 | ITE EC-V14.4 |
| Embedded library string | IT557x V1.06 E00 - 20210812 | IT557x V1.06 E00 - 20210812 |

Exact selected-region comparison (EC-image offsets, not a recommended live-access method):

| Region | PSEC offset | NCEC offset | Exact result |
| --- | --- | --- | --- |
| Common chip identification routine | 0x2947 | 0x293d | 43/43 bytes equal |
| Complete GPIO initialization records | 0x4741 | 0x4723 | 336/336 bytes equal; 112/112 records |
| Selected GPIO B7 read/control instruction sequences | common and third switched bank | corresponding relocated sequences | equal in the checked projections |

Identification routine SHA-256 `af12b4bf1ce51c0c6b3b81dfa9ad7a1f99e11961367558468c73c8f9c93600de`; GPIO table SHA-256 `8f5a0dec74e89efe1a70e7c8f6e956ef387808f5cb085c2afb3a3f4c07deb188`. Ghidra 12.2 independently decoded the sister image's identity routine and 112-record GPIO initialization loop (CODE 0xac15, caller 0x89a8 and indexing helper 0xac47). The selected original-image equivalents were checked in the earlier follow-up. The complete two 128 KiB payloads are different; do not treat them as interchangeable.

The [sister-machine field report](https://github.com/johnfanv2/LenovoLegionLinux/issues/630) explicitly logs 83E3, NCCN30WW, read EC ID 0x5571. Inspected current upstream [kernel_module/legion-laptop.c](https://github.com/johnfanv2/LenovoLegionLinux/blob/main/kernel_module/legion-laptop.c) (blob `b72c86344c59e474200affb3c16d7a14c4836a1c`): `read_ec_id` combines two read results and the logged value is returned by that function rather than the configured expected ID. The current source is not necessarily the exact build used in the report. The log remains a public field observation of a different unit, not a measurement of the owner's 83HN.

Additional exact-83HN searches and official [Lenovo parts catalog](https://pcsupport.lenovo.com/us/en/products/laptops-and-netbooks/yoga-series/yoga-pro-7-14asp9/83hn/parts/display/compatible) inspection yielded no readable complete semiconductor marking or component-level BOM. The 5B21P00775 gallery includes detail and side views; its Specs panel names CPU/GPU/RAM/DPK but not the EC. [Independent replacement-board listing](https://www.dw4it.de/5b21p00774-lenovo-yoga-mainboard-amd-ryzen-ai-9-365-32gb-pro-7-14asp9) corroborates the FRU/model but shows catalog images, not a verified chip marking. No exact schematic or direct 83HN silicon-ID field result was found.

**Conclusion:** the comparison corroborates IT5571 much more strongly than merely comparing model names: the exact official update for the reported 0x5571 sister machine shares both the complete GPIO initialization table and the identity routine with the owner firmware. Nevertheless, firmware reuse and hardware substitutions remain possible. Exact fitted part, package/capacity suffix and revision require a readable marking on the owner's board or a reliable matching component-level BOM. Exact chip identity alone would still not establish alternative-image authorization, compatibility or recovery. No hardware access, flash operation, or vendor executable launch was performed. No numbered-stage/coverage/registry changes or fresh whole-project regression claims.


## Three-way EC firmware comparison — 2026-12-04

The additional candidate was selected because the related 14-inch 2024 Hawk Point board photos have the same dual NB6766A_MB_V4 / NB6767A_MB_V4 PCB legends. This does not imply identical populated boards. The additional [Lenovo IdeaPad Pro 5 14AHP9 BIOS package (NBCN32WW, DS566992)](https://support.lenovo.com/ng/en/downloads/ds566992-bios-update-for-windows-11-64-bit-ideapad-pro-5-14ahp9) and the NCCN30WW package were downloaded again directly from Lenovo's download CDN, without running them. Both updater SHA-256 values matched Lenovo's published checksums, as did the owner's supplied PSCN24WW. The official support page returned a maintenance error in the browser; the CDN download succeeded and the official indexed checksum was available.

### Provenance and layout

| Platform | Yoga Pro 7 14ASP9 (83HN) | Yoga Pro 7 14AHP9 (83E3) | IdeaPad Pro 5 14AHP9 (83D3) |
| --- | --- | --- | --- |
| BIOS | PSCN24WW | NCCN30WW | NBCN32WW |
| EC | PSEC24WW | NCEC30WW | NBEC32WW |
| EC version | 01.24.00.00 | 01.30.00.00 | 01.32.00.00 |
| EC project | NB6767D | NB6767A | NB6766A |
| SoC | AMD Strix Point | AMD HawkPoint | AMD HawkPoint |
| OEM/customer | HUAQIN/Lenovo | HUAQIN/Lenovo | HUAQIN/Lenovo |
| Header/library | ITE EC-V14.4 / IT557x V1.06 E00 - 20210812 | same | same |
| Selected update payload | 131,072 bytes | 131,072 bytes | 131,072 bytes |

New provenance: [nbcn32ww.exe](https://download.lenovo.com/consumer/mobiles/nbcn32ww.exe) is 19,658,432 bytes, SHA-256 `c92a9540bddeb833c4acc1851b19ef8570297896c326d93558fb3ae8df847bf4`. The embedded 7z archive runs from file offset 0x3c106d to exclusive 0x12bcd64; both start-header and next-header CRCs match. The single regular named WinNBCN32WW.fd member extracted with bounded libarchive reads is 35,611,768 bytes, SHA-256 `ab30522a321649ce4b2838f589cf11995b1dd8cc0e439f269524dcce84832a1f`. The candidate NBEC32WW EC payload SHA-256 is `d942718a5edbf1c6686e0db1333dd05a9523c1376c2b251539e9e65c5fdc30c4`. Re-extracted [NCCN30WW](https://download.lenovo.com/consumer/mobiles/nccn30ww.exe) and matched its preceding documented updater, FD and EC SHA-256 values exactly. The source binaries, bank views and disassembly remain local.

All three have a unique ITE header marker 0x50 bytes after the candidate start, the identical FD interval [0x268370, 0x288370), valid seven common-bank vector slots, coherent metadata and 128 KiB of following FF padding. The two Hawk Point builds have two non-FF bytes immediately before the start and FF in the preceding 4094 bytes; this is not claimed to be identical prefix padding. These are candidate update payloads, not physical flash dumps or capacity measurements.

### Full-image versus selected-region comparison

| Pair | Equal byte positions out of 131,072 | Different byte positions | Exact positional equality |
| --- | ---: | ---: | ---: |
| PSEC24WW / NCEC30WW | 41,621 | 89,451 | 31.7543% |
| PSEC24WW / NBEC32WW | 40,387 | 90,685 | 30.8128% |
| NCEC30WW / NBEC32WW | 78,758 | 52,314 | 60.0876% |

All three complete SHA-256 hashes differ. Positional equality includes padding and is sensitive to relocation; it is not a measure of semantic equivalence or hardware compatibility.

A second relocation-tolerant projection marks the union of bytes covered by equal 32-byte sliding windows, unique in both corresponding 32 KiB banks and not constant-byte windows. The covered byte counts in each respective image were PSEC/NCEC 50,991/50,995; PSEC/NBEC 50,459/50,463; NCEC/NBEC 74,433/74,434. This is a bounded exact-substring statistic; it excludes repeated windows, misses relocated references, includes some data/padding near matched windows, and does not prove code or functional coverage.

| Selected region | PSEC24WW offset | NCEC30WW offset | NBEC32WW offset | Result |
| --- | --- | --- | --- | --- |
| Common chip-family identification routine | 0x2947 | 0x293d | 0x293d | 43/43 identical in all three |
| Complete GPIO initialization table | 0x4741 | 0x4723 | 0x4717 | 336/336 identical; 112/112 records |
| First switched-bank table consumer | 0xac11 | 0xac15 | 0xac15 | same record traversal; relocated table/indexer references |
| Selected direct GPIO B7 read/control sequences | common/third switched bank | relocated equivalents | relocated equivalents | identical checked subsequences |

Each identification routine and GPIO table occurs exactly once in each EC payload, and their hashes match the preceding comparison. Ghidra 12.2 (8051:BE:16:default, first common + switched-bank view) independently decoded the NBEC32WW identity routine and the GPIO loop/call/indexer: the actual loop accesses all 112 three-byte records and has a caller. Index 40 is identical and corresponds to GPCRB7 according to the previously checked reference map. For NCEC/NBEC, the table-consumer loop region including its initial return is 31 bytes, with only the two low-byte table address operands differing. The multiplication/address helper also matches in the selected bytes after relocation. The checked GPIO B7 common-bank read and third-bank set/clear subsequences also match. This confirms that the table is not simply an unreferenced literal found by string matching; it does not establish full dynamic reachability.

### Physical-photo follow-up

- The [83E3 Lenovo compatible parts gallery](https://pcsupport.lenovo.com/us/en/products/laptops-and-netbooks/yoga-series/yoga-pro-7-14ahp9/83e3/parts/display/compatible) lists six system-board FRUs. Original 2400x1600 rear JPEGs of 5B21M50992, 5B21M50993, 5B21M50994 and 5B21M50995 show the ITE-looking package in the corresponding location; 5B21N84723 and 5B21N84724 had no photos. The chip marking cannot be read at native resolution.
- The [83D3 Lenovo parts gallery](https://pcsupport.lenovo.com/us/en/products/laptops-and-netbooks/5-series/ideapad-pro-5-14ahp9/83d3/parts) lists 17 system-board entries; eight had 2400x1600 rear photographs (5B21M64687, 5B21M64688, 5B21M64685, 5B21M64686, 5B21M50996, 5B21M50997, 5B21M50998, 5B21M64684). All eight were inspected. The most informative original images are [64685 rear](https://download.lenovo.com/Images/Parts/5B21M64685/5B21M64685_B.jpg), [64686 rear](https://download.lenovo.com/Images/Parts/5B21M64686/5B21M64686_B.jpg) and [50997 rear](https://download.lenovo.com/Images/Parts/5B21M50997/5B21M50997_B.jpg). Their SHA-256 values at inspection were respectively `f69b5ff19d0c1889c8ca15c71da196fdfb1e56bd6784742c0c7dea7b99a1fef2`, `22185f1ec493b10e35df2414c710bd01135d739244d5384974bc71475bf6616e`, `8ef40d86e0c43dd3fff0c89a957d539158e6cd829b4ede5eb3177cbbe03e6b90`. The marking is too few native pixels for a reproducible complete reading; conventional crop/contrast and OCR did not recover a consistent full part number. No generative image enhancement was used.
- An [independently photographed NB6766A_MB_V4 board](https://khomainlaptop.vn/main-lenovo-xiaoxin-pro-14ahp9-nb6766a-mb-v4) (FRU 5B21N98676, identified as 83D3 through a separate parts listing) shows the dual NB6766A_MB_V4 / NB6767A_MB_V4 silk and an ITE logo at the corresponding location. The native rear photo is 1339x1006; chip text is unreadable. The [independent used 5B21M50992 listing](https://prom.ua/ua/m8546710783540310406-nerabochaya-materinskaya-plata.html?p=3270582212) has distinct repair-shop photos; silk corroborates the shared PCB design, but chip marking is again unreadable. These are separate units, not the owner's board.
- The StoneTaskin 5B21M50992 supplier image and an eBay 5B21M50995 image were copies/re-encodings of catalog photos, not independent chip evidence. The generic 83HN self-repair guide motherboard photo was excluded: its silk read NB6767C_MB_V4 and the pictured populated board differs from the exact 83HN parts gallery.
- Targeted searches for NB6766A/NB6767A and IT5571, and for 83D3/83HN and 0x5571, did not reveal an additional direct hardware-ID observation or a readable exact target marking. A shared PCB silk can be used to select a firmware comparison candidate but cannot establish that the populated EC is the same.

**Decision:** the new third image strengthens shared IT557x firmware and the use of the IT5571-associated GPIO B7 considerably. It does not add an independent hardware read of model 0x5571; that evidence is still the 83E3 field report only. IT5571 is the strongest model candidate for 83HN. The exact fitted part/package/capacity/revision and replacement feasibility are still unresolved, including hardware protection, authorization and recovery. Different firmware images must not be treated as interchangeable. No real device, updater execution, protection change or firmware installation was involved. No numbered stages, recovery models, registry or coverage claims were altered.

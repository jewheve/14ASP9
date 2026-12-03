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

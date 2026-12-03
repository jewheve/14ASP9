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

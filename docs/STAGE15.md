# Stage 15 — SPD cache and board ID

Started at main `10bad28e3d07a4c40f76e41b3a5a8ce2c7a870bd`. Reused stage 14's verified inventory. Ghidra imported five PE images and exported decompilation for 293 discovered functions. The code listings remain local. Cross-checked selected instructions with GNU objdump and the original PE bytes.

## SPD cache provenance

Three modules agree on GUID HOB `d9a0b452-f7f7-4eba-8a0f-4410442d3b63`. The GUID is at RVA `0x700` in PlatformSpdReadPei, `0x6f0` in SpdDataReadPei, and `0x4030` in SaveSpdToRomDxe.

- PlatformSpdReadPei is the HOB producer identified in stage 9. In SpdDataReadPei, the first interface method (RVA `0x282`) skips the GUID header and the PCD-count prefix, advances through the five-byte records, and compares fields 1 and 2 to the request. A hit uses the first matching index. With stable count and no hit, it uses the final loop index, equal to the count. This preserves the observed original behavior in the scoped model.
- SpdDataReadPei RVAs `0x35e` and `0x366) form the firmware address from the index using 32-bit add of `-0x1428` and shift by nine. SaveSpdToRomDxe RVAs `0x1a83` through `0x1a98` independently form the same base `0xffd7b000` and 512-byte stride. At RVA `0x1ea5` it passes the address as the source for a 512-byte copy; Ghidra shows the temporary buffer as the destination. This evidence identifies the peer cache consumer and the source address calculation. No FD file offset, live contents, or hardware mapping is inferred from the numeric address.
- After its SMBus read, the PEI code compares selected bytes against the selected record for type values `0x08..0x0c`. On an applicable successful comparison path it copies a full 512-byte entry via RVA `0x58c`. The C model covers only selection and address arithmetic, stopping before comparisons or any physical access.

Both compiled builds match the independent operand-derived reference for all 65,536 request-key pairs against the four firmware records, plus 22 synthetic cases per build covering count bounds and duplicate keys. Reports reproduced byte for byte. The 131,116 comparisons check a scoped software model. Full original instruction execution, status/ABI/timing and live SPD contents remain unverified.

## Board ID, memory and EC provenance

PlatformBoardIdPei calls the PI PCD PPI at IA-32 offsets `0x18` (GetBool), `0x10` (Get64), `0x00` (SetSku) and `0x2c` (Set64), corroborated by EDK II `MdePkg/Include/Ppi/PiPcd.h` blob `f60f46a5d557b61991f7a460dfc4156b53ab5898`. The v7 PEI and DXE database mappings agree: namespace `4f5aa185-a1f1-4988-afbf-d1c6de62897d` token `0x19000012` is an initialized BOOL with default 1; namespace `c51f1883-df00-4f6a-08a0-369f6098fdaf` token `0x20000032` is a zero-initialized UINT64. The routine compares its low 32-bit value with the result from a separate PPI, checks the high half is zero, and carries the accepted low value in an installed PPI object. The defaults are database state. The live board ID and the independent PPI's value provenance remain open.

Lenovo's [PSREF memory specification](https://psref.lenovo.com/syspool/Sys/PDF/Yoga/Yoga_Pro_7_14ASP9/Yoga_Pro_7_14ASP9_Spec.PDF#page=2) describes soldered dual-channel LPDDR5X-7500. The SPD cache code alone cannot establish which path initializes that memory. The coreboot Glinda `src/soc/amd/glinda/Makefile.mk` blob `1184f3d48af33f83e4bed030725493e7cb96ae55` selects FSP-M parameters during romstage. The corresponding `fsp_m_params.c` blob `f8640fccd4dea28b1313c187cc89c1c2f9b5617e` exposes the platform memory callback. The board's memory configuration and training inputs for a port remain open.

The pinned updater's 7z lists ten regular members. `WinPSCN24WW.fd` is the only standalone firmware-image member identified by archive metadata. No distinct EC image is named. The FD may contain additional payloads. The archive listing does not classify members' internal data. The extraction regression reproduced the FD byte for byte and rejected an unrelated executable as input. Original programs were never launched.

## Reproduce

```fish
python3 scripts/extract_fd.py --list pscn24ww.exe
python3 scripts/verify_spd_cache.py ../work-inventory ../WinPSCN24WW.fd
```

The verification covers the SPD record and address-calculation block and the static PCD tokens. It adds no complete-equivalence count and no FD coverage. Follow the WMI, embedded EC payload and platform firmware identity paths next.

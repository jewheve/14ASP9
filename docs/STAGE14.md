# Stage 14 — PSCN24WW ACPI fan paths and PMF hook

Started at main `f07f44f60e692a115b51bf36fa09ed3089bb5b89`. The updater in Git matches SHA-256 in `firmware/SOURCES.json` and Lenovo download DS570271. The existing offline libarchive extractor reproduced the pinned FD without launching the updater. The base workflow reproduced all five prior PE, FFS, DEPEX, ACPI and HII reports byte for byte.

## ACPI inventory

iASL disassembled all 84 static candidates individually. 83 generated AML again without forcing compilation, and 12 reproduced the AML body after the 36-byte header. ALIB failed standalone compilation with 38 diagnostics classified as errors, including calls expected to return a value with no return value inferred by the compiler. The compile results are format checks. A source-to-machine or firmware-wide equivalence claim would require separate semantic evidence. A focused `-e` pass with DSDT, CPMCMN, CPMPMF, THERMAL0 and OEMPMF still showed `\\_SB.OPM7` as an external declaration and `\\_SB.APX7` as a distinct definition.

- The 84 tables have no selected standard fan or yogafan names in raw AML or iASL tokens. Searches cover the ACPI fan HID in its string and compressed EISA encodings, `_FST`, `_FIF`, `_FPS`, `_FSL`, and the `FANS`, `FA1S`, `FA2S`, and `FAN0..2` candidates. This is a result for the known static inventory.
- `\\_SB.PCI0.LPC0.EC0.VPC0` declares `VPC2004`. `VPCR` selects the command or data byte and returns it. `VPCW` writes the corresponding mailbox field under its EC-availability and mutex checks. The upstream IdeaPad driver exposes the response of its fan command as `fan_mode`. No PSCN24WW RPM units or per-fan selector were identified for this mailbox.
- `FNSP` is read as a single bit by `HALS` and set/cleared by `SALS`. `VPC0.MHIF` conditionally copies `FULB`, `FUHB` and eight bytes from `BTFW` into one ten-byte buffer. These are the only raw occurrences of the two fields beyond their declarations in the extracted tables. No dataflow shows these bytes forming a tachometer sample.
- WMI devices `WMIU`, `GZFD`, and `WMI4` are present in the DSDT, and `AOD` is present in a separate SSDT. Their presence does not establish an RPM interface. Several other firmware and runtime paths remain open.

Upstream checks include [ACPI 6.6 §11.3.1.4](https://uefi.org/sites/default/files/resources/ACPI_Spec_6.6.pdf#page=804) for the standard status layout, Linux `drivers/hwmon/yogafan.c` Git blob `285bc71843525b71f23841aa6e4cab1120d5030c` for DMI selection and actual ACPI handle resolution, Linux v6.17 `drivers/platform/x86/lenovo/ideapad-laptop.c` blob `fcebfbaf04605e8a6e43a0202305abe76247873d` for the fan-mode attribute, and Linux v6.17 `drivers/platform/x86/amd/pmf/acpi.c` blob `f75f7ecd8cd91c9d55abc38ce6e46eed7fe69fc0` for `apmf_update_fan_idx`. The yogafan generic Yoga match depends on finding a real ACPI handle and registers no hwmon device when none resolves. These source revisions do not identify the running Fedora kernel.

## How the firmware connects OPM7 to APX7

Ghidra imported ten selected DXE/PEI modules and decompiled 278 automatically identified functions for local review. Function discovery missed the address-taken PMF callback. GNU objdump and exact-byte checks cover that callback below. The exported C listings contain vendor-derived code and stay local.

| Module and coordinates | Evidence |
| --- | --- |
| AmdCpmPmfBoardPeim, RVA `0x220`; data file offsets `0x300`, `0x49f` | PEIM registers the static `$AE0` table via PPI member `+0x1ec` unless the variable read succeeds with first byte zero. The table word at `+0x19f` is `APX7`. |
| AmdCpmPmfDxe, RVAs `0x548`, `0x649`, `0x6c2` | Fetches `$AE0`, copies its `+0x19f` word into callback arguments at `+0x18`, and requests the CPMPMF FFS by GUID through protocol member `+0x420`. The callback address is RVA `0x328`. |
| AmdCpmPmfDxe, RVAs `0x3c3`, `0x3fd`, `0x40d` | The callback matches `OPM7`, fetches configured word `+0x18`, and writes it when nonzero. In the route examined here, that word is `APX7` if the PEIM table reaches the callback unchanged. |
| AmdCpmInitDxe, RVAs `0x9b0`, `0x1ce8` | Implements protocol member `+0x420`; reads RAW sections using FirmwareVolume2, filters SSDT, invokes the callback on successive byte positions, then uses ACPI Table protocol InstallAcpiTable in its successful installation path. |
| AmdCpmPmfBoardDxe, RVAs `0x928`, `0x95a`, `0x970` | Uses the same protocol installer with the OEMPMF FFS GUID and no callback. Separate registration conditions govern whether each table is installed. |

The CPMPMF FFS GUID is `662e317e-1e42-49ed-819d-970408baef72`; OEMPMF is `3cbafda6-cd23-4a52-82f3-63bd2a414685`. Module stream offsets and file SHA-256 are in the stage evidence index or the pinned PE inventory. Verified protocol layouts against EDK II `MdePkg/Include/Protocol/FirmwareVolume2.h` blob `2de5994ccfa7add920168fa225bd923932ec930e` and `MdePkg/Include/Protocol/AcpiTable.h` blob `9ab0de1fbc87c52438102a161c9fb2942e042e46`. This closes the static hook identification gap from stage 3. Live table publication and actual `$AE0` contents are unobserved.

## Verification in the ACPICA simulator

Ran original CPMPMF and OEMPMF AML with a synthetic DSDT providing a no-op debug method and observation helpers. The active variant models only the OPM7 word replacement and header checksum in a temporary copy of CPMPMF. The unmodified variant exercises the unresolved hook. ACPICA's userspace SystemIO simulation remains enabled and initialization methods are disabled. The pinned ACPICA release source `source/tools/acpiexec/aeregion.c` (Git blob `f5f10647d2f0fe10b02e553344e8c535800dc6d6`) implements the simulated backing buffer.

Across 18 requests per variant, the compiled C model matches all 255 returned bytes and the simulated port value with GCC `-O2` and `-O0` UBSan. That is 36 original-AML evaluations and 72 model comparisons. With the hook resolved, the first ten bytes encode length 10, index `0xffffffff`, and RPM `0xffffffff`; the trace word depends on the request. Without the hook, sampled buffer state remains as initialized and the simulated port value stays zero. The test covers finite values and a mocked namespace. There is no runtime table, real RPM, physical fan count, control verification or firmware execution on hardware.

## Reproduce

Run from the repository root. Use a fresh work directory for generated material.

```fish
python3 scripts/extract_fd.py pscn24ww.exe ../WinPSCN24WW.fd
python3 scripts/prepare_handoff.py ../WinPSCN24WW.fd ../work-inventory
python3 scripts/aml_fan_inventory.py ../work-inventory/inventory /path/to/iasl ../asl-review
python3 scripts/verify_pmf7.py ../work-inventory/inventory /path/to/iasl /path/to/acpiexec
```

For Ghidra, copy selected PE files from the inventory to a local folder, naming them from each inventory record. On the pinned Java and Ghidra versions, use `analyzeHeadless` with `-import` for the named PE files and `-scriptPath scripts -postScript FirmwareDecompile.java /path/to/local-export`. Use the script output only for local review. Stage 14 adds no FD range or complete function-equivalence count. Next follow the board ID and SPD provider interests from the PEI exports and inventory updater member metadata for separate EC payload evidence.

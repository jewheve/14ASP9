# Stage 28 — PEI memory installation and its inputs

Base `7f69cda540fd2c2b587746271ea385f2cc273bc1`. The attached and tracked PSCN24WW updaters match the pinned hash. The existing offline extractor regenerated the pinned FD and inventory of 489 PE images. GNU objdump 2.44 and LLVM 19.1 agreed on 632 instruction boundaries across the selected portions of four IA-32 images. The [evidence report](../verification/stage28-pei-memory.json) records the module hashes, instruction range hashes and PCD coordinates. The firmware was analyzed as data.

## Stage1 sizes the PEI reservation

`CpuInstallEfiMemoryPei` looks up the PPI `9a7ef41e-c140-4bd1-b884-1e11240b4ce6` at RVA `0x64a` and calls slot 0 at RVA `0x65f`. The descriptor in `PlatformStage1Pei` points to RVA `0x69c`. The caller supplies an eight-byte destination on its stack. The callback writes a reservation size there and produces a `MemoryTypeInformation` GUID HOB under `4c19049f-4137-4dd3-9c10-8b97a83ffdfa`. The [EDK II definition](https://github.com/tianocore/edk2/blob/46548b1adac82211d8d11da12dd914f41e7aa775/MdeModulePkg/Include/Guid/MemoryTypeInformation.h#L22) matches the GUID, variable name, and eight-byte memory-type and page-count records.

1. The callback requests `MemoryTypeInformation` from the ReadOnlyVariable2 PPI with a buffer length of `0x88`. A failing status, a signed negative page count or a type above `0x10` selects the PCD fallback. The branch uses the size returned by the variable call before selecting the table. A size of `0x20` selects an initial reservation of `0x0c000000` bytes, and other sizes select `0x10000000` bytes.
2. The helper at RVA `0x608` adds a size based on a Boolean PCD and CPUID. If the Boolean is true and the extended CPUID leaf is available and reports EDX bit 26, the helper contributes `0x201000` bytes. Otherwise it contributes `0x40201000` bytes. The [CPUID definition](https://github.com/tianocore/edk2/blob/46548b1adac82211d8d11da12dd914f41e7aa775/MdePkg/Include/Register/Intel/Cpuid.h#L3822) identifies the bit for 1 GiB pages. These are static branch values.
3. The callback adds each table row's page count shifted left by 12. The instruction at RVA `0x770` shifts each entry in a 32-bit register before the two-word addition to the destination. When the terminal row is absent, it allocates a copy with an extra `(0x10, 0)` row, then publishes the resulting table as the HOB. A successful HOB allocation produces success, and a null result becomes `0x80000009`.

The fallback uses PI PCD `GetPtr` and `GetSize` with namespace `c51f1883-df00-4f6a-08a0-369f6098fdaf`, token `0x20000031`. Both databases map it to local token 828. The pointer-size table has an 80-byte maximum and current size. Its data contains ten matching records, with page counts totaling 29,312 pages (`0x07280000` bytes). That sum is the table contribution only. The Boolean gate is token `0x1005e` in namespace `a1aff049-fdeb-442a-b320-13ab4cb72bbc`, local token 724, with a static default of 1 in both databases. The selected live variable contents and CPUID result were not measured. The data and size-table offsets were cross-checked against [EDK II GetWorker](https://github.com/tianocore/edk2/blob/46548b1adac82211d8d11da12dd914f41e7aa775/MdeModulePkg/Universal/PCD/Pei/Service.c#L838), [GetSizeTableIndex](https://github.com/tianocore/edk2/blob/46548b1adac82211d8d11da12dd914f41e7aa775/MdeModulePkg/Universal/PCD/Pei/Service.c#L1042) and [GetPtrTypeSize](https://github.com/tianocore/edk2/blob/46548b1adac82211d8d11da12dd914f41e7aa775/MdeModulePkg/Universal/PCD/Pei/Pcd.c#L1652).

## AMD memory map and service call

| Image | Evidence |
| --- | --- |
| `AmdMemFp8StxPei` | Its PPI `e54e6e84-020b-4081-8156-37e9c62c1ed6` has a slot at `+0x34` pointing to RVA `0x39e`. The callback requests APOB group 9, type 9. The lookup starting at RVA `0x535` reads the APOB information HOB, and the instruction at RVA `0x639` tests the `APOB` signature. The callback returns a record count, a 64-bit field, and a pointer to 24-byte records. |
| `AmdMemoryHobInfoPeim` | At RVA `0x407` it calls that slot. At RVA `0xa78` it requests a GUID HOB, and at RVA `0xa88` it copies the constructed payload. The requested length grows by 24 bytes per additional map record. The GUID is `1bce3d14-a5fe-4a0b-9a8d-69ca5d9838d3`. The module then publishes a PPI whose GUID is a dependency of `CpuInstallEfiMemoryPei`. |
| `CpuInstallEfiMemoryPei` | It finds that map HOB by GUID at RVAs `0x36c` and `0x371`. At RVA `0x3fa` it reads the count at HOB offset `0x2a` and starts walking 24-byte records at offset `0x2e`. After the Stage1 call it also reads the `MemoryTypeInformation` HOB starting at RVA `0x66b`. At RVA `0x96f` it subtracts a page-count-derived adjustment from the Stage1 size, and at RVA `0x985` it calls service-table slot `+0x44` with a computed base address and length. The slot matches [InstallPeiMemory](https://github.com/tianocore/edk2/blob/46548b1adac82211d8d11da12dd914f41e7aa775/MdePkg/Include/Pi/PiPeiCis.h#L913). |

[EDK II's PEI implementation](https://github.com/tianocore/edk2/blob/46548b1adac82211d8d11da12dd914f41e7aa775/MdeModulePkg/Core/Pei/Memory/MemoryServices.c#L73) records the supplied range for use by PEI. On this path, the original Lenovo image selects and registers a region using an AMD memory map already available through HOBs. The chain establishes a concrete upstream input for memory installation. The origin of the live APOB record values, the training logic and electrical configuration for this board, exact physical bounds, and cold-boot versus resume dispatch remain open.

## Reproduce the inputs

From the repository root, using fresh output paths:

```fish
python3 scripts/extract_fd.py pscn24ww.exe ../stage28-firmware.fd
python3 scripts/prepare_handoff.py ../stage28-firmware.fd ../stage28-inventory
```

Use `image_base` plus the range RVAs in the evidence report for disassembly. For these selected images, the code RVAs coincide with their PE file offsets. The report is an offline analysis of these already decoded stages and pins the observed inputs and outputs. It adds no recovered-function coverage.

# Stage 28 — Permanent PEI memory reservation

Base `7f69cda540fd2c2b587746271ea385f2cc273bc1`. The attached PSCN24WW updater matched the recorded SHA-256. The existing extractor reproduced the pinned FD without launching the updater. Rebuilt the 489-image inventory and reproduced its PE, FFS, ACPI and DEPEX hashes. This stage follows the memory-install PPI from the [Stage 27 follow-up](STAGE27-SPD-MEMORY.md).

## Hand-off between PEIMs

| Module | Original evidence |
| --- | --- |
| `AmdMemoryHobInfoPeim` | RVA `0xa6f` selects GUID `1bce3d14-a5fe-4a0b-9a8d-69ca5d9838d3`. Its helper requests a type-4 HOB through `CreateHob` at RVA `0xc2f`, stores the GUID and returns the payload pointer. The path at RVA `0xa88` copies the payload. |
| `CpuInstallEfiMemoryPei` | RVA `0x371` looks up that HOB. The caller takes the record count from HOB offset `0x2a` and walks 24-byte records from `0x2e` to select memory ranges. At RVA `0x65f` it invokes the first slot of the distinct Stage1 memory-install PPI. |
| `PlatformStage1Pei` | RVA `0x69c` writes a reservation size through the caller's third argument and publishes a GUID HOB for `MemoryTypeInformation` at RVA `0x7c4`. The variable and HOB share the GUID defined by EDK II. |
| `CpuInstallEfiMemoryPei` | The caller looks up the memory-type HOB at RVA `0x670` and sums its page counts up to the type-`0x10` terminator. For a nonzero sum it budgets 16 extra pages and adds 32 MiB on its recovery branch. At RVA `0x96f` it subtracts that derived budget from the size supplied by Stage1 before calling `InstallPeiMemory` at `0x985`. |

EDK II corroborates the [memory-type record and variable GUID](https://github.com/tianocore/edk2/blob/46548b1adac82211d8d11da12dd914f41e7aa775/MdeModulePkg/Include/Guid/MemoryTypeInformation.h), [PEI service members](https://github.com/tianocore/edk2/blob/46548b1adac82211d8d11da12dd914f41e7aa775/MdePkg/Include/Pi/PiPeiCis.h#L883) and [permanent memory installation behavior](https://github.com/tianocore/edk2/blob/46548b1adac82211d8d11da12dd914f41e7aa775/MdeModulePkg/Core/Pei/Memory/MemoryServices.c#L73). The source corroborates the interface semantics. The Lenovo evidence is the hash-pinned PE instructions.

## Stage1 inputs and fallback

- Stage1 asks the read-only variable PPI for `MemoryTypeInformation` with a `0x88`-byte buffer. A failing read, a type above `0x10`, or a page count with bit 31 set selects the PCD fallback at RVAs `0x734–0x758`. The two PCD slots are `GetPtr` and `GetSize`. [Variable interface](https://github.com/tianocore/edk2/blob/46548b1adac82211d8d11da12dd914f41e7aa775/MdePkg/Include/Ppi/ReadOnlyVariable2.h) · [PCD interface](https://github.com/tianocore/edk2/blob/46548b1adac82211d8d11da12dd914f41e7aa775/MdePkg/Include/Ppi/PiPcd.h)
- Both decoded PCD databases map token `0x20000031` in namespace `c51f1883-df00-4f6a-08a0-369f6098fdaf` to local token 828. Resolving the string head and the two UINT16 size entries yields the same 80-byte payload in both phases. It describes ten eight-byte records and 29,312 pages, or 114.5 MiB at 4 KiB per page. These are static default reservation entries. [Size table indexing](https://github.com/tianocore/edk2/blob/46548b1adac82211d8d11da12dd914f41e7aa775/MdeModulePkg/Universal/PCD/Pei/Service.c#L1042)
- Stage1 calculates its output from the boot-mode base, the contribution gated by PCD token `0x1005e` and CPUID, and each record's page count shifted left 12 bits. The default table lacks the terminator. The callback allocates eight additional bytes and appends type `0x10` with zero pages before publishing its HOB. Allocation failure returns the status from the allocation service. HOB construction failure yields `0x80000009`.

This path begins with an already described memory map and ends in PEI memory installation. Live HOB order, live variables, the origin of the AMD map inputs, and the relationship between the separate SPD request and LPDDR5X training remain open.

## Reproduce

Run the verifier with the extracted FD and offline inventory from the [handoff](RESUME.md).

```fish
python3 scripts/verify_pei_memory_reservation.py ../work-inventory/inventory ../WinPSCN24WW.fd
```

Two runs produced the same [pinned report](../verification/stage28-pei-memory-reservation.json). GNU objdump and the LLVM 19.1 disassembler library independently agreed on 400 selected instruction boundaries across the three PEIMs. No vendor executable, device operation or target firmware was launched.

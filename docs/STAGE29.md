# Stage 29 — Source of the AMD PEI memory map

Base `80b9665178903f3086cfd3a0d5e92610390b2588`. Reused the extracted inventory from [Stage 28](STAGE28.md) and rechecked both original PE hashes in the new verifier.

| Component | Verified binary path |
| --- | --- |
| `AmdMemFp8StxPei` | The installation path writes the PPI GUID `e54e6e84-020b-4081-8156-37e9c62c1ed6` into the descriptor. Its interface slot at offset `0x34` points to RVA `0x39e`. |
| APOB lookup | The slot passes selectors `9, 9` to the lookup at RVA `0x73f`. The lookup gets its input through GUID HOB `30b174f3-7712-4cca-bd13-d0b8a8801997`. It checks the `APOB` signature and a version field of at least 5, then matches entry selectors and chooses instance 0. Zero matching entries or an ambiguous instance selection return errors. |
| `AmdMemoryHobInfoPeim` | It locates the matching PPI and calls slot `0x34` with three output pointers. The provider returns the range count, a 64-bit field from the selected entry at offsets `0x30` and `0x34`, and the record pointer at entry offset `0x40`. The provider allocates and copies the selected entry on the nonzero-count success path. |
| Published map | The builder stops on a nonzero PPI status or a null returned record pointer, as verified in [Stage 31](STAGE31.md). It prepares 24-byte output records and publishes the GUID HOB consumed by `CpuInstallEfiMemoryPei` in Stage 28. |

GNU objdump and the LLVM 19.1 disassembler agreed on 244 selected instruction boundaries across the two modules. The verifier reproduced the [same report](../verification/stage29-amd-memory-map-source.json) in two runs. The work verifies static links and selected branches. The source of the live APOB buffer and its relationship with LPDDR5X training remain open.

```fish
python3 scripts/verify_amd_memory_map_source.py ../work-inventory/inventory
```

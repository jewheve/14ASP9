# Stage 32 — AMD memory-map HOB builder

The targeted REA 7.0.0 extraction of the `AmdMemoryHobInfoPeim` FFS at decoded AMD PEI offset `0x10ed68` produced four files. Rehashed those files and compared the selected PE with the existing inventory. The original PE SHA-256 is `2fa53333a2fb5166d85a12513425e9c3a3bc6594a471accdb85a315d081a7f04`. The relevant function spans RVAs `0x3a6–0xaaa` and uses the memory-map PPI recovered in [Stage 31](STAGE31.md).

## Range conversion

The source and output records have a 24-byte stride. The verified fields are a 64-bit base, a 64-bit length, and a 32-bit type. Original diagnostic labels corroborate the output type descriptions.

| Input type | Output type |
| --- | --- |
| 0, PCD nonzero | 2, UMA |
| 0, PCD zero | 1, available |
| 1 | 3, MMIO |
| 8 | 9, reserved SMU features |
| 17 | 11, reserved ABL output |
| Other | 4, reserved |

The loop inserts available records for gaps and merges type-zero inputs into the preceding available record when the PCD flag is zero. The next gap following such a merge extends that same record. At the end, a gap up to the supplied top address becomes a separate available record. A zero-length nonmerged record triggers the original diagnostic path. The tested input ranges are ordered, complete, nonoverlapping and limited to eight records, with real two-limb arithmetic exercised across the 4 GiB boundary.

The call at RVA `0x6cc` requests token `0x4120c` in namespace `7788adf0-9788-4a3f-83fa-cb512e7cf8dd`. Both pinned PCD v7 databases map it to initialized UINT8 local token 173 with value 1. Actual boot-time overrides remain unobserved.

## Published payload

The 22-byte header begins with `0x110`, then copies selected fields from the caller's metadata argument. Its count is at offset 18, followed by 24-byte output records. The builder asks for the payload length `22 + 24 * count` under the GUID verified in Stage 28. It copies the payload when HOB allocation returns a pointer. The final return is success when the copy returns a pointer, and `0x8000000e` otherwise. Lookup and PPI error statuses return directly before normalization.

The [host reconstruction](../models/amd_map_builder.c) was compared with restricted interpretation of the original full builder function. The comparison projects the defined header, all defined output record fields, request length, PCD reads, zero-length diagnostics and status. Four bytes of each output record remain outside the reconstructed field projection. PPI, PCD, logging, diagnostic and HOB services are synthesized.

GNU objdump and LLVM independently agreed on 561 instruction boundaries. The fixtures visited 520 original instruction starts. The remaining 41 selected instructions belong to diagnostic label alternatives outside the established output type paths. Both C11 builds (`-O0`, `-O2`, strict warnings, fail-fast UBSan) matched 340 cases. No live memory training, native firmware execution, physical ranges, or target linkage was verified.

```fish
python3 scripts/verify_amd_map_builder.py ../cont-inventory/inventory ../cont-firmware.fd
```

The [deterministic report](../verification/stage32-amd-map-builder.json) reproduced byte for byte. The optional `--llvm-library` argument enables the independent instruction-length comparison.

# Stage 27 follow-up — SPD layout and memory-install links

This follow-up extends Stage 27 at `a5325ceeeb66987f4764d92feb03536720ac438f` using its existing request model and interpreter.

## Static evidence

| Path | Verified relationship |
| --- | --- |
| `PlatformStage1Pei` → SPD HOB | The copy at RVA `0x56f` sources the four bytes at RVA `0x3710`. Those four bytes match the prefix of the full `PlatformSpdReadPei` table, whose four five-byte records follow them. Stage1 also publishes a PPI whose interface carries the count and the address of its table. |
| `PlatformSpdReadPei` → reader PPI | The producer's install and reinstall paths publish the request callback. The reader's separate PPI table contains the cache slot at RVA `0x282` and the direct slot at RVA `0x4c9`. |
| `SaveSpdToRomDxe` → SPD HOB | The GUID lookup supplies the prefix used by DXE, and its loop reads byte 4 of each five-byte record. See [Stage 27](STAGE27.md) for the consumer instructions. |
| `CpuInstallEfiMemoryPei` → `PlatformStage1Pei` | At RVAs `0x64a` and `0x65f`, the memory-install PEIM locates the PPI `9a7ef41e-c140-4bd1-b884-1e11240b4ce6` and calls its first slot. Stage1 publishes the matching descriptor at its RVA `0x538`; that slot points to Stage1 RVA `0x69c`. |

The byte scan covered 489 hash-pinned PE images, 472 dependency expressions, the FD, and the two pinned decoded streams. The GUID for the platform SPD request PPI occurs in `PlatformSpdReadPei` alone among the known PE images, and in no indexed dependency expression. This limits the static evidence for an external caller. HOB selection in a real boot and the LPDDR5X training path remain open.

## Connected check with the full producer table

The expanded matrix compares full status, destination guards, HOB bytes and ordered synthetic service calls. It uses the existing request model and both existing reader models, comparing them with the corresponding original instructions. Fixtures use all four producer records, both starting values of the result byte, three SPD types, successful and failed lookups, and cache and device read errors. A separate case provides a valid list with no matching GUID. The four-byte Stage1 HOB is checked structurally here.

Each strict build passed 865 cases. That includes 192 cache-only cases, 384 cases reaching the fallback slot, 288 lookup failures and one list with no matching HOB. The matrix reached 108 of 110 callback instruction starts. The two remaining starts belong to the selector branch outside the four producer keys. Original dispatch, target linkage and hardware effects remain outside this offline comparison.

Run the expanded check with the inventory and FD generated according to the [handoff](RESUME.md).

```fish
python3 scripts/verify_spd_read_request.py ../work-inventory/inventory --full-table-fd ../WinPSCN24WW.fd
```

[Pinned report](../verification/stage27-spd-memory-links.json).

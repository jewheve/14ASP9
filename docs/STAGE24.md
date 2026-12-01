# Stage 24 — source matching for BIOS memory libraries

Base 49dff330613a78caab5d4b2278a5e6485dd793a9. Rehashed the local original PSCN24WW updater and FD. Regenerated five earlier inventory reports from the pinned FD using the archived stage7 extraction code, including 489 PE images; the four core PE/FFS/DEPEX/ACPI digests agree with the recorded earlier values. HII candidate digest c74efd4f82b5ee68d6ee0e4dbd0b54c4a3dfa71ebbbbb90d73609fe319c708e8. No vendor program or target code executed. Direct clone failed on DNS. Ghidra, iASL, AcpiExec and SDCC were not on PATH. Clang 17 was available.

## Source identity and target assembly

The original AmdCpmPmfBoardDxe routines at file offsets 0x2a0, 0x2c0 and 0x300 correspond instruction for instruction to TianoCore EDK II BaseMemoryLibRepStr X64 ZeroMem, CopyMem and CompareMem. Reviewed 24 NASM bodies and BaseMemoryLibRepStr.inf at upstream commit 48056df9e08858a0743ad45d10942b18ae302be9, including copyright and BSD-2-Clause-Patent license. See src/bios/libraries/edk2-repstr/UPSTREAM.json for all source Git blobs. Adapted the reviewed assembly to GAS/COFF syntax with separate sections per routine and architecture-specific external symbols. Preserved the internal implementations, including CompareMem zero-length behavior and scan/set internal preconditions; these are not public checked wrappers. Do not call them on hardware or treat them as validated replacements for full modules.

Clang targets x86_64-pc-windows-msvc and i686-pc-windows-msvc generated COFF objects. The new parser checks architecture, 12 routine sections per object, no routine relocations, expected external symbol names and entry offsets. The three previous BIOS memory helpers' original SHA-256 values match the assembled bodies exactly. This is the first source-to-target machine-byte comparison for these library routines, not a new C host helper test. The vendor's precise EDK II release, original symbol table and assembler version are not established by matching bodies.

## Exact results

All 489 pinned images were checked inside executable PE sections (bounded by raw and virtual sizes). The 24 architecture-specific routines were built; 18 have at least one exact occurrence. Six candidates have zero matches and are retained as upstream references only. The matched ranges are nonoverlapping per image.

| Architecture | Matching routine variants | Exact occurrences | Bytes in occurrences | Stage7 direct-call seeds |
| --- | ---: | ---: | ---: | ---: |
| X64 | 10 | 1523 | 48068 | 947 |
| IA32 | 8 | 411 | 14009 | 179 |
| Total | 18 | 1934 | 62077 | 1126 |

458 distinct PE images contain at least one match. A second complete scan reproduced both summary and coordinate index byte for byte. A regex search independently agreed on all 1934 coordinate tuples (shared compiled patterns and pinned PE inventory). Six malformed COFF cases rejected. The stage7 archived dual-disassembler seed report is pinned by SHA-256 f697cb6903dc780f8f375cef527efb2495a342c7f3d1ffdad5732431544bdff2; 1126 matches are also direct-call target candidates on agreed instruction boundaries. Historical linear-sweep corroboration is not validated reachability. The archive is available locally but extraction/disassembly-seeds.json was not found at the base ref. Generate the optional seed report using the original workflow, or omit --seeds for byte matching alone; a different seed report is deliberately rejected. The complete coordinate index is locally regenerated, not uploaded; digest in verification/stage24-edk2-matching.json.

## Reproduce

From repository root, using the exact regenerated work inventory and Clang with COFF targets:

    python3 scripts/match_edk2_memory.py ../work-inventory/inventory ../matching-local.json --seeds ../work-inventory/disassembly-seeds.json
    python3 tests/test_match_edk2_memory.py ../work-inventory/inventory ../matching-local.json

Omit --seeds if the pinned seed index is unavailable; exact occurrence counts remain the same but report hash and seed fields differ. Do not commit objects, extracted PE files or vendor-derived listings. Summary and negative report are hash-pinned. Stage23 C registry remains 29 host exports and is separate from 24 target assembly candidates and 18 matched variants. Old host regression was not rerun as part of this matching stage. No increase in classified raw FD ranges or claim of whole-firmware semantic equivalence, native execution, target firmware linkage or bootability. Next identify additional reusable library families, recover public wrappers and real module callers, and build connected firmware components rather than treating library copies as distinct developer-authored functions.

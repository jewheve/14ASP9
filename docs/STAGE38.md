# Stage 38 — native PeiCore HOB services and composed APOB publication

## Service identity and provenance

The `PeiCore` PE is pinned at SHA-256 `335c8fdf3f9b4fa69df7db36c0da2dafc264743c7a03322efe43293d1c973874`, preferred base `0x09b01220`. REA 7.0.0 extracted the selected FFS at offset 4584 of the independently decoded AMD stream. All four extracted section files matched the declared SHA-256 and exact stream ranges. The PE is 23,008 bytes at stream offset 4640 and matches the independent inventory.

The original `PEI SERV` table at PE offset `0x5650` has size `0x88`. Its members at offsets `0x30` and `0x34` point to `0x09b04317` and `0x09b04327`, exactly the slots called by the Stage 37 wrappers. Two original code sites copy the 0x88-byte table template; GNU and LLVM agree on 35 selected starts in the copy sites and ordinary copy helper. The table and code identities are pinned. Static evidence identifies the native GetHobList and CreateHob service bodies; actual runtime table selection and hardware state are not observed.

## Original ordinary service behavior

GetHobList writes the private-state pointer field at offset `0x60` to the output pointer and returns zero. The model projects that field, including zero, without accessing hardware.

CreateHob first sets its output to the original handoff-list pointer. It checks the low 16-bit length, returning `0x80000002` for values above `0xfff8`. The accepted length is rounded to an eight-byte boundary in 16-bit arithmetic. The original compares the 64-bit difference of the PHIT free-memory-top and free-memory-bottom fields against the aligned length. An insufficient amount returns `0x80000009`; the output remains the handoff-list pointer. On the accepted path, it replaces the current end-of-list marker with the requested generic HOB header (low 16-bit type/length and zero reserved field), writes a new type-`0xffff` eight-byte marker at the aligned new end, updates the end and free-bottom fields, and returns zero. It does not initialize the entire new HOB payload. For the bounded zero-length fixture the new end marker occupies the same location as the requested header; no alternative rejection was present in the tested original instructions.

The [C models](../models/pei_core_hob.c) use an explicit synthetic address-to-buffer mapping. They never dereference firmware physical pointers. The bounds check prevents undefined host access if the requested byte span is outside the declared fixture. The fixture checks are distinct from original EFI statuses. The direct comparison includes length alignment boundaries, invalid high low-word lengths, high/low limbs, successful and insufficient free-space cases, and exact guarded buffer updates. Five direct GetHobList cases and 216 direct CreateHob cases pass in each of two strict C11/UBSan builds. The create cases include 153 successes, 27 insufficient-space statuses and 36 invalid-length statuses per build. One additional host-only bounds test rejects an insufficient fixture buffer without changing its bytes.

The composed comparison enters the Stage 36 original APOB writer, the Stage 37 original helper wrappers and HOB builders, and the two new original PeiCore service bodies, across two distinct PE images. It compares against the compiled three-model chain in 480 fixtures per build. The test records actual interpreted service outcomes (116 successful GUID creations and 120 insufficient-space GUID requests, 118 successful allocation-HOB creations and 118 insufficient-space allocation-HOB requests in each build) and the complete bounded HOB arena including guard bytes. Only the three independently established APOB copy fields are projected; the real 4096-byte source copy remains outside this scope. The CPUID, directory lookup, diagnostic/logging and descriptor registers are synthetic. No vendor code is executed natively and no device is accessed.

## Ghidra discovery and REA

Standalone Ghidra 12.2 initially discovered CreateHob but missed the small GetHobList routine. The table-backed `PeiCoreHobAudit.java` script verifies the original table signature and service pointers and requests disassembly and function discovery at that established entry if absent. It modifies only the read-only import's transient analysis database. Both functions then decompiled successfully. Their instruction starts match GNU and LLVM exactly (6 plus 62, totaling 68), and all 68 were visited by the original instruction interpreter. The [analysis evidence](../verification/stage38-pei-core-evidence.json) preserves the initial miss, the seeded entry and independently verified REA section provenance. The actual REA native provider is still blocked by the Linux socket restriction demonstrated in Stage 37. No bypass is used; REA static extraction and direct Ghidra analysis work.

```fish
python3 scripts/verify_pei_core_hob.py ../cont-inventory/inventory
python3 scripts/verify_pei_core_evidence.py ../cont-inventory/inventory ../cont-firmware.fd ../stage38-rea-extract.json ../stage38-rea-extract ../stage38-ghidra.log ../stage38-ghidra-seeded.log
```

The model and evidence verification reports reproduced byte for byte. A fresh REA extraction and a fresh seeded Ghidra project independently reproduced the same stage 38 evidence report. A fresh Ghidra project also reproduced the stage 37 function audit. Recreate the local inputs by extracting offset 4584 from the pinned decoded AMD PEI stream with REA, and using `ApobWriterAudit.java` (entries `09b04317 09b04327`) and `PeiCoreHobAudit.java` as post scripts with the Stage 36 standalone Ghidra read-only workflow. Raw extraction and decompiler material stay local. Next work is original PHIT construction and permanent-memory migration, with runtime dependencies and source-matching track still open. There is no bootable firmware or full functional-equivalence claim.

## Unified regression

The [unified regression](../verification/stage38-suite.json) completed with 38 passes, four skips and zero failures. Both host source-tree builds link all 43 registered exports. The four skips remain the native opt-in, missing EC emulator/TSV inputs, and two missing matching-seed tasks. The original firmware is not a linked output of these builds.

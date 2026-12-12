# Stage 57 · Which firmware ranges actually contain the reviewed references?

**OFFLINE_TESTED.** In 91 of 493 sections marked executable, the RVA differs from the file offset. Another distinction matters even where the numbers agree. REA excludes 54,464 bytes of raw section tails from declared executable content across 483 sections. All 2,600 instruction spans in the pinned setup reference catalog and all 81 RAID windows fit the declared file-backed content.

[Range results](../../verification/stage57-rea-ranges.json) · [Source replay](STAGE57_REA_REPLAY.md) · [RAID interpretation](STAGE57_RAID_DECISIONS.md) · [Suite](../../verification/stage57-batch5-suite.json)

## Method

The [source manifest](../../evidence/stage57-rea-sources.json) pins 24 files from [morluto/rea 7.0.0](https://github.com/morluto/rea/tree/fc6867c5145d81031fe7637a56b75e4b720f20c9). The first replay used the native TypeScript, in-memory module and temporary ES module routes described in the [previous report](STAGE57_REA_REPLAY.md). The FFS adapter matched 503 + 200 + 15 records. The other two loaders matched all 489 PE images, 2,131 sections and 489 entries. Output SHA-256 was identical to the [batch 4 source replay](../../verification/stage57-rea-source.json). The original FD scan is partial. The two additional decoded families supply overlapping or complementary views. No full CLI, MCP or Ghidra run is claimed here.

The new [range driver](../../scripts/stage57_rea_ranges.mjs) runs with the first two loaders and compares their complete summaries. It uses [readPeImage and peDeclaredFileMappings](https://github.com/morluto/rea/blob/fc6867c5145d81031fe7637a56b75e4b720f20c9/src/domain/native/peImage.ts), [the virtual extent rule](https://github.com/morluto/rea/blob/fc6867c5145d81031fe7637a56b75e4b720f20c9/src/domain/peSectionHeader.ts) and [resolveMappedFileOffset](https://github.com/morluto/rea/blob/fc6867c5145d81031fe7637a56b75e4b720f20c9/src/domain/virtualFileMapping.ts). The Python [cross-check](../../scripts/verify_stage57_rea_ranges.py) joins the existing module identities by stream, offset and hash. It uses the repository's section-based RVA translation and an independent LLVM decode of each recorded instruction span. Both loaders use the same REA code. LLVM 17 and 19 are versions of the same decoder family.

```mermaid
flowchart TD
    A["Pinned stream, module and SHA-256"] --> B["Python inventory and xrefs"]
    A --> C["REA full PE reader"]
    B --> D["RVA plus length, expected file offset"]
    C --> E["Raw, declared and executable mappings"]
    D --> F["Check exact range and bytes"]
    E --> F
    F --> G["LLVM instruction widths"]
    F --> H["Operand byte witnesses"]
    F --> I["RAID range digests"]
```

| Input | Decision | Result |
| --- | --- | --- |
| 489 SHA-256 identities | Require distinct PE records and matching source coordinates. Check the entry byte in both declared and executable mappings. | 489 entries matched |
| 493 executable sections | For each section take the smaller of raw size and virtual size, using raw size when virtual size is zero. Check the full content extent. | 15,440,480 bytes of declared content. The executable attribute alone does not classify every byte as code. |
| 483 raw tails | Require the tail to map through the raw mapping, and require an unmapped verdict through the declared and executable mappings. | 54,464 raw bytes outside those content ranges |
| [Setup targets](../../evidence/setup/xrefs.json) in 321 modules | Map all 1,412 target ranges. Require an executable mapping for every listed instruction and one LLVM instruction of the specified extent. | 2,600 unique module/start pairs |
| x64 references | Look for the signed four-byte difference between target RVA and end RVA inside the instruction. | 2,520 witnesses |
| IA-32 references | Look for the preferred image base plus target RVA as an unsigned four-byte value. | 80 witnesses |
| RAID reports | Compare every declared span and SHA-256 from [selectors](../../verification/stage57-raid-selectors.json), [routing](../../verification/stage57-raid-routing.json) and [decisions](../../verification/stage57-raid-decisions.json). | 32 + 24 + 25 windows. The separate union counts distinct instruction starts. |

The ordered digest covers the module hash, RVA, raw offset, length and byte digest for each checked positive span, in inventory order. A four-byte match can be coincidental. It does not by itself identify the operand or establish a service call. This check validates existing references, without searching for every possible producer. The [negative run](../../tests/test_stage57_rea_ranges.py) first requires an unchanged positive control. It then rejects shifted target, x64 and IA-32 offsets, shortened instructions in both families, an incorrect RAID digest and a span that crosses from real content into the raw tail with the correct underlying file offset.

## Reproduction

Run from the repository root with the original updater stored as data, the reviewed checkout at the commit above in `local-only/rea`, Node v24.24.0, Python 3.12.16 and the local libraries in [the tool record](../../TOOLCHAIN.lock). The first two commands create the pinned FD and local inventory. Omit them if these outputs already exist. Use a fresh output directory for the suite. No package installation or vendor executable launch is involved.

```sh
python3 scripts/extract_fd.py pscn24ww.exe local-only/WinPSCN24WW.fd
python3 scripts/prepare_handoff.py local-only/WinPSCN24WW.fd local-only/work
python3 scripts/verify_stage57_rea.py local-only/rea local-only/work local-only/WinPSCN24WW.fd
python3 scripts/verify_stage57_raid_decisions.py local-only/work --llvm-library /usr/lib/x86_64-linux-gnu/libLLVM-19.so
python3 tests/test_stage57_raid_decisions.py local-only/work --llvm-library /usr/lib/x86_64-linux-gnu/libLLVM-19.so
python3 scripts/verify_stage57_rea_ranges.py local-only/rea local-only/work local-only/WinPSCN24WW.fd --llvm-library /usr/lib/x86_64-linux-gnu/libLLVM-19.so
python3 tests/test_stage57_rea_ranges.py local-only/rea local-only/work local-only/WinPSCN24WW.fd --llvm-library /usr/lib/x86_64-linux-gnu/libLLVM-19.so
python3 scripts/check_recovery_claims.py
python3 scripts/run_recovery_checks.py local-only/work local-only/WinPSCN24WW.fd local-only/batch5-final --stage56-llvm-library /usr/lib/x86_64-linux-gnu/libLLVM-19.so --legacy-llvm-library /usr/lib/x86_64-linux-gnu/libLLVM-19.so --z3-library /usr/lib/x86_64-linux-gnu/libz3.so.4 --stage57-rea-source local-only/rea --stage57-raid
```

The new RAID pair runs with `--stage57-raid` and the LLVM argument. The two new REA range checks run when the source checkout is supplied as well. The existing Stage 30 requirement for a different extraction artifact stays in place. Both new report files also matched byte for byte using Python's `-O` and LLVM 17.0.6. Both negative tests passed under the same alternative. Node reported experimental transformations. GNU objdump ignored a section attribute on three RAID sections. No inference about device memory policy relies on it. Initial development runs encountered an indirect historical jump, a decimal shift count and a missing synthetic register in an expanded fixture. The final checks delimit the existing dispatch, handle the count and explicitly supply the synthetic input. The earlier [dispatch audit](../../scripts/verify_stage57_raid_routing.py) remains in the suite.

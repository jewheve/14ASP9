# Stage 57 · Can the setup catalog be traced back to mapped bytes?

**OFFLINE_TESTED.** The 115 recorded PE containers cover 186 HII packages in 41 modules. All 41 forms packages fit the declared file-backed sections. The check follows 19,025 IFR opcodes through their scope stacks. It matches all 2,339 question headers and all 1,852 condition records. Two additional strings packages are checked only against their recorded stream digests. Their PE ownership remains unresolved.

[Results and input hashes](../../verification/stage57-rea-hii.json) · [RAID application](STAGE57_RAID_SELECTION.md) · [Suite](../../verification/stage57-batch6-suite.json) · [Source manifest](../../evidence/stage57-rea-sources.json)

## What was compared

```mermaid
flowchart TD
    A["PSCN24WW · pinned decoded stream"] --> B["Python inventory and IFR walk"]
    A --> C["REA PE reader and declared mappings"]
    C --> D["Resolve container and package spans"]
    D --> E["Node IFR walk with REA GUID decoding"]
    B --> F["Compare each header, parent and scope"]
    E --> F
    G["Central setup records"] --> F
    C --> H["Executable mappings for RAID windows"]
    I["GNU and LLVM range checks"] --> H
```

| Evidence | Check and denominator |
| --- | --- |
| [Containers](../../evidence/setup/hii-containers.json) | Check each mapped digest and length. 114 length-prefixed arrays have four header bytes. One HII package list has a 20-byte header including a GUID. All children fill their parents in order and occur once. |
| [Packages](../../evidence/setup/packages.json) | Verify 41 forms, 141 strings, three images and one end marker inside PEs. For 14 string packages the RVA differs from the file offset. Verify the two remaining strings at decoded-main 0x87a442 and 0x87a720 only by stream hash. These are 188 catalog records in total. |
| [Forms](../../evidence/setup/forms.json) and [FormSets](../../evidence/setup/formsets.json) | Compare the opcode address, type, length, scope bit and depth with the Python walk. Validate 41 FormSet IDs and GUIDs, 42 class GUIDs and 330 form records with their owners. |
| [Stores](../../evidence/setup/varstores.json) | Verify all 47 declaration GUIDs and IDs, 36 buffer sizes, ten EFI buffer sizes and one name/value declaration. Together with the package list and FormSet data there are 131 GUID occurrences, 55 distinct values. Equal GUIDs do not merge stores. |
| [Questions](../../evidence/setup/questions.json) | Check 2,339 headers including prompt/help token numbers, question ID, store ID, info, flags, parent form and ordered conditions. The 2,081 question-to-condition occurrences count each enclosing scope once per question. |
| [Conditions](../../evidence/setup/conditions.json) | Check 1,852 kinds, parent scopes and closing offsets. The walk validates structure. It does not evaluate all expressions or verify visibility, defaults or dynamic registration. |
| [RAID selection report](../../verification/stage57-raid-selection.json) | Verify 41 window hashes against declared and executable mappings in the pinned module. The [earlier audit](STAGE57_REA_RANGES.md) rechecked the other 81 windows and 2,600 setup instruction sites separately. Overlapping windows remain separate observations. |

The [Python driver](../../scripts/verify_stage57_rea_hii.py) joins the inventory to exact module SHA-256 and stream coordinates. It uses the existing [Python IFR parser](../../scripts/setup_ifr_map.py). A second [walk in Node](../../scripts/stage57_rea_hii.mjs) resolves every package, opcode header and opcode span using [REA readPeImage and peDeclaredFileMappings](https://github.com/morluto/rea/blob/fc6867c5145d81031fe7637a56b75e4b720f20c9/src/domain/native/peImage.ts) and [resolveMappedFileOffset](https://github.com/morluto/rea/blob/fc6867c5145d81031fe7637a56b75e4b720f20c9/src/domain/virtualFileMapping.ts). [REA UefiGuid](https://github.com/morluto/rea/blob/fc6867c5145d81031fe7637a56b75e4b720f20c9/src/uefi/UefiGuid.ts) decodes each GUID in mixed-endian order and checks the reverse encoding. The executable checks use the same PE reader. The ordered digest includes module ID, RVA, raw offset, length and digest for every span, including repeated header and full-opcode reads. Only summaries leave the workspace.

The Node and Python scope stacks are separate implementations using the same pinned image and catalog. The IFR walk in Node is project code. REA supplies PE resolution and GUID operations. The two Node loaders exercise the same upstream source. GNU and LLVM independently check native boundaries. LLVM 17 and 19 belong to one decoder family.

## Reproduction

Start in the repository root with a trusted checkout of [REA 7.0.0 at fc6867c](https://github.com/morluto/rea/tree/fc6867c5145d81031fe7637a56b75e4b720f20c9) at `local-only/rea`. The 24 imported TypeScript files are checked against the source manifest. The original updater is read only by the extractor. Use fresh extraction and suite destinations. When reusing an already verified inventory, omit the extraction steps.

```sh
python3 scripts/extract_fd.py pscn24ww.exe local-only/WinPSCN24WW.fd
python3 scripts/prepare_handoff.py local-only/WinPSCN24WW.fd local-only/work
python3 scripts/verify_stage57_rea.py local-only/rea local-only/work local-only/WinPSCN24WW.fd
python3 scripts/verify_stage57_rea_ranges.py local-only/rea local-only/work local-only/WinPSCN24WW.fd --llvm-library /usr/lib/x86_64-linux-gnu/libLLVM-19.so
python3 scripts/verify_stage57_raid_selection.py local-only/work --llvm-library /usr/lib/x86_64-linux-gnu/libLLVM-19.so
python3 tests/test_stage57_raid_selection.py local-only/work --llvm-library /usr/lib/x86_64-linux-gnu/libLLVM-19.so
python3 scripts/verify_stage57_rea_hii.py local-only/rea local-only/work local-only/WinPSCN24WW.fd
python3 tests/test_stage57_rea_hii.py local-only/rea local-only/work local-only/WinPSCN24WW.fd
python3 scripts/check_recovery_claims.py
python3 scripts/run_recovery_checks.py local-only/work local-only/WinPSCN24WW.fd local-only/batch6 --stage56-llvm-library /usr/lib/x86_64-linux-gnu/libLLVM-19.so --legacy-llvm-library /usr/lib/x86_64-linux-gnu/libLLVM-19.so --z3-library /usr/lib/x86_64-linux-gnu/libz3.so.4 --stage57-rea-source local-only/rea --stage57-raid
```

The [source replay](STAGE57_REA_REPLAY.md) ran first using native TypeScript, an in-memory transform and temporary ES modules for the FFS adapter. It repeated 718 FFS matches, 489 PE hashes and 2,131 section comparisons. The prior source and range summaries matched byte for byte. The original whole-image scan remains partial. The new HII checks run with the first two loaders. Both new summaries also reproduced under Python -O with LLVM 17 for the selection audit. The [41 selection mutations](../../tests/test_stage57_raid_selection.py) and [13 HII mutations](../../tests/test_stage57_rea_hii.py) were rejected under both configurations.

Initial checks caught an incorrect assumed MB option flag, a partial instruction at the end of the buffer allocation window, and a scope depth mismatch on END. The MB flag is zero. The complete branch ends at 0xd500. Python records END depth after removing the scope. The Node comparison now uses this convention and separately checks the closing offset. The synthetic evaluator also required a corrected offset default and zero-flag handling on the retry decrement.

The [tool record](../../TOOLCHAIN.lock) identifies versions. Node printed experimental transform warnings. GNU objdump ignored IMAGE_SCN_MEM_NOT_PAGED on three RAID sections. No memory-policy conclusion depends on it. This run used source modules without npm installation. The packaged CLI, MCP, Ghidra and Kuna were not run. Stage 30 requires its separate historical extraction input. No updater, original native code or device operation ran.

## Regression result

The [combined suite](../../verification/stage57-batch6-suite.json) passed 65 checks, skipped nine and failed none. All 70 [batch 5](../../verification/stage57-batch5-suite.json) records matched, including the recorded output hashes and skip reasons. The four new checks cover both reports and both mutation suites. Audited native execution was disabled for Stage 12. Four Stage 14–18 checks lacked iASL or ACPICA execution inputs. Stage 19 lacked emulator sources and the Ghidra TSV. Both Stage 24 checks lacked matching seeds and Clang. Stage 30 lacked its historical REA evidence. The Stage 57 REA source, range and HII checks all ran separately. The Stage 56 metrics were byte-identical. The recovery registry retains 19 scoped tested helpers and 60 partial models.

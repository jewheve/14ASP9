# Stage 57 — Replaying REA source without the packaged CLI

**OFFLINE_TESTED.** This run tests whether REA reaches the same files through a recursive image scan and explicit volume traversal, and whether two PE reader APIs map the same input bytes. It verifies the source of the [RAID routing study](STAGE57_RAID_ROUTING.md). The whole-flash view alone accounts for 378 of the 489 known PE images. A separate AMD stream accounts for the remaining 111. The two views of the main image overlap.

[Source pins](../../evidence/stage57-rea-sources.json) · [Replay report](../../verification/stage57-rea-source.json) · [Suite](../../verification/stage57-batch4-suite.json) · [Earlier packaged run](../../verification/stage57-tools.json)

## What ran

The checkout is [morluto/rea at fc6867c](https://github.com/morluto/rea/tree/fc6867c5145d81031fe7637a56b75e4b720f20c9), the 7.0.0 research pin in TOOLCHAIN.lock. The [Python driver](../../scripts/verify_stage57_rea.py) checks SHA-256 for 24 TypeScript sources and copies only those modules into a fresh temporary folder. The original files remain unchanged. The tests used Node v24.24.0 on Debian 13. The two main processes have read access to that folder under Node permissions. They load only local sources and the buffer and crypto built-ins from REA. The legacy adapter can write only within its output subdirectory. The Node permission model supplements source review. Use trusted local tools.

| Invocation | Code path and outcome |
| --- | --- |
| Native TypeScript | Node's experimental transform flag and a local resolver map relative JS specifiers to the checked TS sources. The [driver](../../scripts/stage57_rea.mjs) calls the original image scanner, FFS functions and PE readers. |
| In-memory ES modules | A load hook invokes the built-in TypeScript transform and serves JavaScript directly. The complete result must equal the native loader result. |
| File-based adapter | The existing [subset adapter](../../scripts/rea-subset.cjs) now accepts an explicit `--node-transform` flag. It writes temporary ES modules, compares 503 + 200 + 15 FFS records through the Python driver and checks the section counts. The original compiler path remains the default. |

All three paths share REA implementation lineage and use Node's experimental TypeScript transformation in this run. Their agreement helps catch loading, traversal and input errors. The separate comparison uses the repository's [Python inventory](../../scripts/prepare_inventory.py) pinned by [Stage 30](../../scripts/verify_rea_apob.py). This is not three independent parsers.

The CLI was absent, the local npm cache check for rea-agents@7.0.0 returned ENOTCACHED and the original adapter could not load the typescript package. Network policy excluded the npm registry. The source route required no dependency installation. Neither the full CLI extraction, MCP session, Ghidra bridge nor Headless ran in this batch. Prior results for those tools retain their original dates and inputs. Node printed its experimental API notices. GNU objdump warned that it ignores IMAGE_SCN_MEM_NOT_PAGED in three sections of the RAID module. Section flags were not used to infer device memory behavior.

## Inputs and differences

The [REA scanner](https://github.com/morluto/rea/blob/fc6867c5145d81031fe7637a56b75e4b720f20c9/src/uefi/UefiImageScan.ts) takes a decoder argument. The driver indexes known carriers by their exact compressed hash. It rechecks LZMA framing and decoded bytes with bounded Python decoding and uses Node inflate for a matched zlib request. Unrecognized carriers are reported to the scanner as unavailable. REA's own LZMA worker was not run. The central FD, decoded main, AMD carrier index, FFS catalog and PE catalog have fixed input identities. No archive, PE image or raw parse output is included.

| Entry to scanUefiImage | Volumes | FFS rows | Matching PE payloads | REA coverage and omissions |
| --- | ---: | ---: | ---: | --- |
| Original FD | 5 | 509 | 378 | Partial, five unparsed regions and 19 pad records |
| Decoded main | 1 | 503 | 378 | Partial, one unparsed region and 16 pad records |
| AMD PEI family | 2 | 215 | 111 | Complete within REA's scan definition, 96 pad records |

The main and AMD scans together match **718 FFS tuples** by stream, offset, length, GUID, type and hash. The explicit cursor reports 1,698, 469 and 30 section records in the three file-bearing streams. Header checks passed. Body integrity verdicts are 606 unchecked and 112 pad-file-unchecked. Exact SHA-256 agreement with the inventory does not certify a firmware signature or each file's data checksum.

A flat [volume search](https://github.com/morluto/rea/blob/fc6867c5145d81031fe7637a56b75e4b720f20c9/src/uefi/FirmwareVolume.ts) also detects a header at decoded-main offset 0x115bac8 with a valid header checksum and an unsupported file-system GUID. Its declared length is 65,536 bytes. The containing FFS file starts at 0x115ba90 and spans 184 bytes. Only 128 bytes remain in that file from the header onward. The recursive scan skips nested signatures during top-level discovery. The direct walk records this candidate separately and does not parse its body. Counting a second supported volume from this signature would cross the parent boundary. Its intended role is unknown.

The [PE mapping comparison](https://github.com/morluto/rea/blob/fc6867c5145d81031fe7637a56b75e4b720f20c9/src/domain/native/peImage.ts) calls readPeImage on each entire file and readPeImageFromReader with a 64-byte prefix and bounded reads. Their returned mappings agree over 1,956 range requests per main loader. The inventory also agrees on 378 x64 and 111 IA-32 machine types, image bases, 2,131 section rows and 489 nonzero entry points. The driver reads each entry RVA at the optional-header offset found by REA and recomputes its raw file offset from the executable section. No module is loaded for execution.

## Replay

Use a local checkout of the exact commit above and the pinned PSCN24WW inputs prepared in the [selector procedure](STAGE57_RAID_SELECTORS.md#replay-and-limits). Run from this repository's root. The example assumes the REA checkout is in local-only/rea. The commands use only existing files and a fresh suite destination. Keep the generated files local.

```sh
python3 scripts/verify_stage57_rea.py local-only/rea local-only/work local-only/WinPSCN24WW.fd
python3 tests/test_stage57_rea.py local-only/rea local-only/work local-only/WinPSCN24WW.fd
python3 scripts/verify_stage57_raid_routing.py local-only/work --llvm-library /usr/lib/x86_64-linux-gnu/libLLVM-19.so
python3 tests/test_stage57_raid_routing.py local-only/work --llvm-library /usr/lib/x86_64-linux-gnu/libLLVM-19.so
python3 scripts/run_recovery_checks.py local-only/work local-only/WinPSCN24WW.fd local-only/batch4 --stage56-llvm-library /usr/lib/x86_64-linux-gnu/libLLVM-19.so --legacy-llvm-library /usr/lib/x86_64-linux-gnu/libLLVM-19.so --z3-library /usr/lib/x86_64-linux-gnu/libz3.so.4 --stage57-rea-source local-only/rea --stage57-raid
```

The [negative replay](../../tests/test_stage57_rea.py) requires rejection of altered source, FFS location, PE location, machine, entry offset and section RVA. The RAID audits separately check the previous 14 mutations and 16 routing mutations. An early integrated run started with the shorter routing report and correctly failed its pinned comparison when the routing lookup window was added during the run. Its output matched the expanded report. The published suite is a fresh run against the expanded inputs. The two new flags add six checks. The earlier Stage 30 CLI extraction remains separately gated by its own evidence option.

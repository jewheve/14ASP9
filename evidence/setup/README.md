# PSCN24WW setup evidence database

The [RAID selection study](../../docs/setup/STAGE57_RAID_SELECTION.md) adds five provisional notes. Query Q:decoded-main:e59c97 for size conversion and PE:decoded-main:e06440@0x1c344 for provider results. The [REA HII check](../../verification/stage57-rea-hii.json) compares catalog identities, mapped package spans and IFR scopes. It adds no lifecycle credit.

The [RAID decision study](../../docs/setup/STAGE57_RAID_DECISIONS.md) adds four provisional scope reviews. Query Q:decoded-main:e5e8c1 for the class reduction and PE:decoded-main:e06440@0x23420 for import and display. The [REA range results](../../verification/stage57-rea-ranges.json) check the physical mapping of existing xrefs without modifying them.

The [routing study](../../docs/setup/STAGE57_RAID_ROUTING.md) adds three provisional annotations to [scope reviews](stage57/scope-reviews.json). Look up Q:decoded-main:e59dbe for the Create Array and cache notes, and PE:decoded-main:e06440@0x197e8 for the name comparison. These notes do not enter the historical metrics.

[Stage 57 scope reviews](stage57/scope-reviews.json) annotate disputed or incomplete attributions in the question and reverse queries. They do not change the accepted lifecycle records or counts. In particular, see [the RAID package distinction](../../docs/setup/STAGE57_RAID_SELECTORS.md) before interpreting the early 0x3416 fixture.

The active analysis is [Stage 57](../../docs/STAGE57.md). [Stage 56](../../docs/STAGE56.md) preserves the closed semantic-analysis baseline and [Stage 55](../../docs/STAGE55.md) preserves the engineering reference baseline. The files here remain the central machine-readable database; Stage 57 candidate indexes and review packets will join these original IDs instead of duplicating their records. Each record has a stable ID scoped to the pinned input. Offsets in IDs are hexadecimal and numeric fields in JSON use decimal. The Markdown maps reference these IDs. If a record has no individual status, its schema and scope determine what was verified.

| File | Identity and joins |
| --- | --- |
| `inventory.json`, `modules.json`, `ffs.json`, `depex.json` | Stream identities, PE and FFS SHA-256, PE sections, entry coordinates, DEPEX expressions. A module's `depex` references its candidate dispatch expressions. |
| `packages.json`, `hii-containers.json` | Framed forms, strings and additional HII packages. Generated array and PE resource membership, package offsets, associated form sets and English string evidence. |
| `formsets.json`, `forms.json`, `questions.json`, `varstores.json` | Structural IFR identities and containing package. Form and question IDs can repeat in different contexts. `reference` contains possible static targets. A null or absent target can be supplied by a callback or a later package. |
| `conditions.json`, `ifr-extensions.json` | Condition and rule expressions, with native offsets, target links, REF inputs, and unresolved extension context. The expression rows are in source order. Scope delimiters are retained. |
| `interfaces.json`, `paths.json`, `activation-tables.json`, `runtime-variables.json`, `unknowns.json` | Reviewed hypotheses and verified relationships, path windows, variables, table rows, and non-IFR interface roles. Runtime reachability and support are independent fields. |
| `app-interfaces.json` | All four PE Subsystem 10 applications joined to FFS file type 9 and reviewed entry/consumer evidence. Two extend the prior interface inventory. |
| `paths-stage56.json` | Additional native members, decisions and byte/call evidence keyed to the same module, question, interface and open IDs as the Stage 55 pins. |
| `lifecycle.json` | Thirteen checkpoints, scoped value classes and three state axes, additional native fields, order/dependency edges and open observations. Inherited decisions carry their original path IDs and evidence status. The query script resolves joins against all 2,339 original question IDs. |
| `observations.json` | Board-specific owner observations with their own IDs and edges into executable/store evidence. |
| `xrefs.json`, `xref-summary.json` | Exact literal matches and operand evidence. Each instruction row is `[start_rva, end_rva, interpretation]`. Preferred VA in IA-32 is heuristic. An occurrence by itself does not identify an executed reader or writer. |
| [stage55-setup.json](../../verification/stage55-setup.json) | Hashes and coordinates for all reviewed native windows, independent IFR check, and structural assertions. |
| [stage55-tools.json](../../verification/stage55-tools.json) | Pinned REA, Kuna and Ghidra identities, native decoder comparisons and bridge limitations. |

Coordinates differ by layer. A record with `stream` and `offset` addresses the named original stream. A PE offset is relative to the PE's first byte in its stream. An RVA is relative to the preferred image base and maps through that image's section headers. `locations[].windows` are requested half-open PE RVA windows, and the verification report gives each bounded original instruction range and its PE file coordinate. The SHA-256 field in that report hashes the mapped contiguous bytes. The associated module record supplies its FFS GUID and PE hash.

On a reviewed path, `decisions` holds tested predicates and their effects in the original control flow. `data_checks` binds a GUID or little-endian integer to a data RVA. `call_checks` preserves a decoded direct call's originating and target RVAs. The verifier checks the original bytes, required offsets and signed relative target. For an indirect call, follow the protocol GUID and member-pointer evidence recorded for its consumer and provider. `counterevidence` records a concrete difference that changes a previous interpretation.

The question `range` stores integer minimum, maximum and step in that order. A OneOf's valid choices are the option records and their conditions. Buffer offsets are bytes unless `bit_offset` is explicit. For a name/value VarStore the numeric field references a string ID. String sources have `[package_id, stream_offset, byte_length, encoding, sha256]`. The repository retains exact original help locators and hashes without redistributing the vendor's full help prose. The SCSU decoder resolves its invariant ASCII subset. Whole-language translations and dynamically installed strings require further evidence.

## Query examples

Use the [lifecycle query](../../docs/setup/LIFECYCLE.md#query-and-replay) for Stage 56 decision contexts, raw question records and derived coverage.

The lifecycle query returns the Stage 55 AOD writer, the NBIO reader, and the original PCD evidence together. The field and consumer reverse queries use the same source records.

```fish
python3 scripts/verify_stage56_setup.py --question Q:decoded-main:df4fa8
python3 scripts/verify_stage56_setup.py --lookup variable AMD_PBS_SETUP
python3 scripts/verify_stage56_setup.py --lookup consumer 'CPM WWAN ACPI hook'
```

To query a profile, use its ID in `activation-tables.json`, then join each `rows[].formset` into `formsets.json`. Join a FormSet into its package owner and module to retrieve FFS identity and image hash. For reviewed executable behavior continue through `interfaces.json` and `paths.json`, then `verification/stage55-setup.json` for the exact ranges.

## Reproduce

The parsers and checker work on the pinned PSCN24WW image with Python 3.12. All output paths below are new scratch paths. The first two commands produce local firmware bytes, which stay local.

```fish
python3 scripts/extract_fd.py pscn24ww.exe ../WinPSCN24WW.fd
python3 scripts/prepare_handoff.py ../WinPSCN24WW.fd ../stage55-input
python3 scripts/setup_ifr_map.py ../stage55-input ../WinPSCN24WW.fd ../stage55-replay
python3 scripts/setup_code_xrefs.py ../stage55-input ../stage55-replay /lib/x86_64-linux-gnu/libLLVM.so.19.1
```

For the independent check, use the reviewed [IFRExtractor-RS v1.6.1](https://github.com/LongSoft/IFRExtractor-RS/releases/tag/v1.6.1) Linux archive. Its published SHA-256 is `5a18e253e560270387657d0165f317d7319cf6296cd5e58b1f13074557514c57`. In a separate directory, run `ifrextractor decoded-main.bin verbose` on the local decoded-main stream or a link to it. This produces local-only vendor-derived text. The verifier reads those verbose files as a second parser result.

```fish
python3 scripts/verify_setup_map.py ../stage55-input evidence/setup /lib/x86_64-linux-gnu/libLLVM.so.19.1 ../ifr-export ../stage55-verified.json
```

`setup_ifr_map.py` also compares the earlier scanner and pinned forms candidates in decoded-main. Do not use the English label printed by an arbitrary reference-decoder pairing as proof of correct registration. Earlier stages and replay artifacts remain scoped as described in [Stage 55](../../docs/STAGE55.md).

### Alternate analysis engines

Use the pinned REA launcher, Kuna binary and Ghidra Headless installation described in [Stage 55](../../docs/STAGE55.md). Set `rea`, `rea_source`, `kuna`, `headless`, `aod_pe`, `browser_pe` and `scratch` to absolute local paths. The two PE paths must match the digests in the module records. For Ghidra, select the pinned JDK in the local analysis environment.

```fish
node "$rea" extract-uefi-firmware ../stage55-input/decoded-main.bin "$scratch/aod-rea" --file-offset 14458976 --json
node "$rea" mcp doctor --json
begin
    set -lx TMPDIR "$scratch"
    set -lx REA_KUNA_COMMAND "$kuna"
    node "$rea" function "$browser_pe" 0x20f0 --provider kuna --json
end
"$kuna" raw-pcode "$aod_pe" 0xf567-0xf599 --json
printf '0xf3d8\tfunction\n' > "$scratch/aod-seeds.tsv"
"$headless" "$scratch" stage55-aod -import "$aod_pe" -readOnly \
    -scriptPath "$rea_source/bridge/ghidra;$PWD/scripts" \
    -preScript ReaGhidraApplySeeds.java "$scratch/aod-seeds.tsv" \
    -postScript ApobWriterAudit.java f3d8 6cf8 6d58 aa9c
```

The seed comes from the original operation-6 descriptor in `S55-AOD-DISPATCH`. The output is local instruction-start and decompiler evidence. Compare the starts against GNU and LLVM, then review the original instruction bytes, branch targets and call/data checks. The verified report preserves only scoped coordinates, counts and hashes.

## Decision fixtures

Run the selected original PE in read-only Headless analysis with the pinned JDK already configured. Set `monitor_pe`, `bds_pe`, `aod_pei_pe` and the earlier tool variables to absolute paths. The audited inputs and expected counts are in the decision section of the tool report.

```fish
"$headless" "$scratch" stage55-monitor -import "$monitor_pe" -readOnly \
    -scriptPath "$PWD/scripts" -postScript Stage55DecisionAudit.java monitor
"$headless" "$scratch" stage55-bds -import "$bds_pe" -readOnly \
    -scriptPath "$PWD/scripts" -postScript Stage55DecisionAudit.java bds
"$headless" "$scratch" stage55-aod-pei -import "$aod_pei_pe" -readOnly \
    -scriptPath "$PWD/scripts" -postScript Stage55DecisionAudit.java aod
```

Expected `STAGE55_DECISIONS` counts are 10, 68 and 36. The harness emulates bounded instruction fragments with synthetic RAM, stops before service transactions, and reports a failing assertion if a branch or output differs.

For the MonitorKey getter discovery, use a one-row TSV containing `0x7dc` and `function` separated by a tab with the same unmodified REA pre-script. Pass `7dc 9ac a7c d70 1944` to `ApobWriterAudit.java`. The seed has provenance in original pointer construction. The stage's matched starts and widths are separate from the branch fixtures.

# Setting lifecycle and coverage

[Stage 56](../STAGE56.md) · [Lifecycle records](../../evidence/setup/lifecycle.json) · [Original code paths](../../evidence/setup/paths-stage56.json)

An IFR question always has a package/stream offset ID. Resolve its FormSet and positional evidence from the existing catalog. The declared store may be a browser buffer, EFI buffer or name/value declaration. A common UUID, field name or byte offset needs evidence of shared effective storage before paths can be merged. Native reads can copy a structure or a prefix before testing a field. The two Setup readers in the first checkpoint illustrate why searching for direct loads only would miss a connection.

| Axis | States | Evidence scope |
| --- | --- | --- |
| Visibility/editability | `VISIBLE`, `HIDDEN`, `CONDITIONAL`, `DISABLED`, `UNREGISTERED`, `UNKNOWN` | Select the browser, form handle and entry route. Record the active registration, suppression, disable or filter rules. |
| Value processing | `ACCEPTED`, `REJECTED`, `NORMALIZED`, `CLAMPED`, `RESET_TO_DEFAULT`, `OVERWRITTEN`, `UNKNOWN` | Select the phase, question/value class and calling path. Record the status, effective value, save and later readback separately. |
| Application | `APPLIED`, `CONDITIONAL_APPLIED`, `STORED_ONLY`, `IGNORED`, `NO_CONSUMER_FOUND`, `UNSUPPORTED_ON_BOARD`, `SUPERSEDED`, `UNKNOWN` | Select the actual consumer and platform context. An install, transport call or hardware command establishes attempted delivery. Application requires independent consumer evidence. |

A lifecycle projection supplies thirteen checkpoints, including initialization with scoped facts. Its default view marks firmware presence from the original catalog and leaves the subsequent outcomes unresolved unless a matching context contains evidence. Value classes are stored per decision with their prerequisites. In particular, the RAID early main package can reject generic routing and ignore a value in a callback while the browser may handle its working buffer through other calls.

## Query and replay

Run from the repository root. The query returns the original question, FormSet and form, all linked interface records, storage, declared option and default values, and original condition expressions. It includes scoped decisions, evidence roles, owner observations, dependencies and the remaining open IDs. Use any IFR question ID or an internal field ID such as `FIELD:AMD_PBS_SETUP:2f:2`.

```fish
python3 scripts/verify_stage56_setup.py --question Q:decoded-main:e59ba9
python3 scripts/verify_stage56_setup.py --metrics
python3 scripts/verify_stage56_setup.py --breakdown
python3 scripts/verify_stage56_setup.py --lookup variable Setup
python3 scripts/verify_stage56_setup.py --lookup consumer 'GOP mode list'
python3 scripts/verify_stage56_setup.py --lookup module AmdCpmModernStandbyInitDxe
python3 scripts/verify_stage56_setup.py --lookup pcd 7788adf0-9788-4a3f-83fa-cb512e7cf8dd:0x41284
python3 scripts/verify_stage56_setup.py --lookup function PE:decoded-main:d1da8c@0x1ce8
python3 scripts/verify_stage56_setup.py --lookup protocol AcpiTable
```

For a field lookup, pass the `declared_coordinate` returned by a question query to `--lookup field`. The key carries storage kind, GUID, name and declared size plus unit, start and width. Internal field IDs also work. Names, IDs and the qualified PCD key are compared exactly aside from case. A numeric PCD token without a namespace can group evidence with unresolved identity. Variable lookup can return several declaration IDs and a runtime link. A module lookup separates its IFR ownership from reviewed consumption in its code. Literal candidates are indexed independently.

Run the grouped native candidate scan from the same extraction. It resolves a direct Win64 first-argument stack address at reviewed variable-reader callsites and follows in-range branch edges. The output joins exact field spans and overlapping spans independently. Pass `--seed` followed by an existing VarStore ID, PE ID and reader RVA to extend the pass.

```fish
python3 scripts/setup_field_candidates.py ../stage56-input ../stage56-candidates.json
```

The candidate pass assumes a stable RSP or RBP base. Indexed operands, implicit aliases, writes by a callee, status feasibility, path mergers and protocol dispatch require review. The verification report preserves examples that were independently checked against the original instructions. All 47 declarations receive a literal inventory; literal hits and candidate field spans carry their own scope.

### Raw p-code candidate trace

`SetupPcodeExport.java` exports local raw instruction p-code over explicit half-open PE RVA windows. `setup_pcode_flow.py` follows reachable p-code operations with byte-level reaching definitions. IA-32 uses stack arguments for EFIAPI and explicit ECX/EDX seeds for selected internal fastcall helpers. Win64 uses the four register arguments and stack home area. A source summary needs a reviewed call target or indirect service site, output argument, evidence ID and copy extent. Exact-zero fixtures mark bytes supplied by successful reads. The warning and error scenarios carry no assumed stored bytes.

Each reachable abstract state carries separate register, temporary, stack and absolute-memory bytes. Known aliases, partial writes, local copies, arithmetic and direct callees use the same state. Data-dependent branches retain both feasible abstract successors. Unsupported operations and unresolved indirect calls terminate the affected path. An unresolved store invalidates memory provenance. The scope omits MMIO, atomic operations, cross-image protocol reconstruction and whole-firmware path feasibility. Widened arithmetic dependencies describe byte candidates. A candidate never changes a verified lifecycle record by itself.

The unified Stage 56 replay performs the scoped p-code trace on DelayUefiRaidOprom, the Agesa and FCH PBS readers, and the PMF PEIM. It checks the resulting source coordinates and separately matches instruction widths with pinned LLVM. Standalone analysis of an exported scope takes a JSON scope and emits candidate JSON. The store survey retains name-only, GUID-only and same-image matches by declaration, including the persistent name `Setup`. Use its local file for further matrix analysis.

```fish
python3 scripts/setup_store_inventory.py ../stage56-input ../stage56-store-survey.json
python3 scripts/setup_pcode_flow.py ../scoped.pcode ../scope.json
```

With the pinned extraction and restored tools, set `work`, `fd`, `llvm_library`, `headless`, and `rea_source` to their absolute paths. Configure the pinned JDK as in [TOOLCHAIN.lock](../../TOOLCHAIN.lock). The output path must be new.

```fish
python3 scripts/run_recovery_checks.py "$work" "$fd" ../stage56-review \
    --only stage56-setup --stage56-llvm-library "$llvm_library" \
    --stage56-headless "$headless" --stage56-rea-ghidra-scripts "$rea_source/bridge/ghidra"
```

Include the ordinary runner options and omit `--only` for the full regression. Without Headless flags the new check still validates original PE coordinates and hashes with GNU/LLVM. The p-code part is recorded as not run.

## Counting rules

The 2,339 IFR records give 1,952 questions with mapped byte-buffer coordinates. The 1,635 distinct declared coordinates group by store kind, GUID, name, declared size, starting byte and width. Field overlaps, actions, name/value IDs and aliases across runtime stores are separate cases. The full unique setting denominator and live interface denominator remain unknown.

Count each IFR record, declared coordinate and internal field once per axis. A single decision can contain several questions and a question may have several decisions. Report visibility, editing, value acceptance, persistence, initialization, whole-store copies, field reads, consumer dispatch, actual application, documented ignores, unsupported cases and value overrides independently. A record with only unknown outcomes contributes zero. Questions with some scoped evidence can still contain many unresolved outcomes. Scope reported numerators to context. A scoped `IGNORED` callback contributes to callback coverage only.

`--breakdown` reports all 47 declaration IDs and the explicitly tagged native subsystems. Counts are deduplicated within each row. A question or path can participate in several subsystems. The subsystem grouping describes reviewed paths, and its full denominators remain unknown. The new query axes include exact question, FormSet GUID or ID, function key as `PE-ID@RVA`, and typed protocol, HOB and hardware-endpoint labels when present in the evidence.

Variable and module queries include `verified_variable_access`, with the exact store record, service, original site and buffer shape for the reviewed paths that record these details. The [bulk discovery replay](STAGE56_BATCH6.md#reproduce-discovery) records candidate argument states separately. The handler or wrapper determines the role of each argument after the pair is found.

## Board evidence boundaries

For `U56-RAID-GATES`, an observation of the standard firmware menu can establish the displayed storage label during a known cold boot or restart. Linux exposes the post-boot PCI device class in `class` under `/sys/bus/pci/devices/`. For mass storage class `0x01xxxx`, record only the class code and the basename of the same device’s `driver` symlink. A known-boot pre-OS trace is still required to attribute that outcome to a marker publisher or effective policy value. Keep only the boot type, menu label, PCI class code and bound driver name. [Linux sysfs reference](https://docs.kernel.org/filesystems/sysfs.html)

For `U56-RAID-LEVEL`, the original later browser callback or consumer is the next missing evidence. Continue from `MyRCVirtDisks` and the later RAID Config Access and browser-buffer helpers. Controller claims require a supported read-only query of observed state or an authorized trace. Static fields do not establish compatible storage topology.

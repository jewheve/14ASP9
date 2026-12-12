# Unknowns

## Current research scope (Stage 57 in progress)

- [RAID controller and header paths](docs/setup/STAGE57_RAID_PROVIDERS.md) explain the two positions under a shared 512-byte view. Establish the count produced by 0x9b80 and its callers, later mapping changes, lower-call outcomes and validation after 0x21034. A synthetic readback cannot establish controller acceptance, durability or a supported setting. Keep U55-DYNAMIC, U55-PERSIST, U56-RAID-GATES and U56-RAID-LEVEL open.
- [HiiLayoutPkgDxe](docs/setup/STAGE57_REA_LAYOUT.md) supplies a candidate loader for HS:decoded-main:87a442 and HS:decoded-main:87a720. Their bytes remain outside the PE. Confirm the selected volume, notification order, list handle and lifetime, cache replacement and a concrete token-to-display path before drawing visibility conclusions. The private interface, list and file have separate identities.

### Batch 6 questions at handoff

- [Selection and result paths](docs/setup/STAGE57_RAID_SELECTION.md) narrow the earlier bounds, class and reset questions. The initial 48 and 22 limits, the T object lookup and a fresh allocation clear are scoped observations. Later overrides, class producers, reused slots and selection order relative to the alternate size path remain unresolved. Neither the provider context nor a successful record round trip has been established. Keep 0x3418 without a static question here and 0x3450 open. Retain U55-DYNAMIC, U55-PERSIST, U56-RAID-GATES and U56-RAID-LEVEL.
- [REA and the HII catalog](docs/setup/STAGE57_REA_HII.md) leave the module ownership of HS:decoded-main:87a442 and HS:decoded-main:87a720 unresolved. Scope nesting alone cannot prove that the browser registers or displays the forms.

### Prior scope notes

- [RAID eligibility, import and display](docs/setup/STAGE57_RAID_DECISIONS.md) identifies both working flags, the 0x1bfd split and tag and policy consumers. The connection between an emitted and a later imported record, initial slot contents, class sources, effective limits and browser refresh remain open. RAIDTIER is an internal label. It does not add a selectable value to 0x3416. Retain U55-DYNAMIC, U55-PERSIST, U56-RAID-GATES and U56-RAID-LEVEL.
- [REA range checks](docs/setup/STAGE57_REA_RANGES.md) establish where the existing reference bytes fit. Additional references, indirect users and their semantics remain open.

- [RAID routing and Create Array](docs/setup/STAGE57_RAID_ROUTING.md) narrow the static unknowns. Check the downstream consumers of the cache fields, the alternate inner result, the source of ID 0x3450 and the browser's treatment of question 0x109. No successful operation, persistence or board menu was observed.
- [REA replay](docs/setup/STAGE57_REA_REPLAY.md) found a flat-only volume header that extends outside its parent file. Its intended role and the remaining unparsed regions are unresolved. The complete packaged CLI and native provider were unavailable in this replay.

- [RAIDXpert2](docs/setup/STAGE57_RAID_SELECTORS.md) has two distinct package bindings. Scope review remains open for the historical attribution of the early handler to question 0x3416. The later callback computes working fields. Actual package lifetime, dispatch ID 0x3450, disabled-scope references, effective device counts, eligibility, validation and controller acceptance remain unresolved. Retain U55-DYNAMIC, U55-PERSIST, U56-RAID-GATES and U56-RAID-LEVEL.

- AOD SMM profile replacement follows the variable submissions. The profile descriptor source and live contents, snapshot reader and effective board behavior are open. [Scoped gaps](docs/setup/UNKNOWN.md#checkpoint-12)
- The selected Cloud boot object dispatches by its exact title. The supported board presentation and actual launch request producer remain open. [Scoped gaps](docs/setup/UNKNOWN.md#checkpoint-11)
- CBS and FCH can write the same two USB4 router tokens. Actual PEI dispatch order, the effective handoff and adapter acceptance are open. [Scoped gaps](docs/setup/UNKNOWN.md#checkpoint-10)
- Front Page enrollment now has a proved BDS checkpoint. The producer of the root LoadFile request and supported menu entry remain open. The SystemConfig shadow copy is separate from eventual Setup persistence. [Scoped gaps](docs/setup/UNKNOWN.md#checkpoint-9)
- Checkpoint 8 resolves the native Cloud confirmation result. Board-level Boot option selection and IPv6 reboot retention remain unknown, as do the later AOD snapshot reader and final consumers. [Scoped gaps](docs/setup/UNKNOWN.md#checkpoint-8)
- Checkpoint 7 establishes three Cloud Recovery producers and the conditional BDS application launch. Actual menu access, service dispatch and option persistence on 14ASP9 remain open. IPv6 still needs advanced-list validation and reboot restore verification. [Scoped gaps](docs/setup/UNKNOWN.md#checkpoint-7)
- Checkpoint 6 reaches PXE URI child creation, H2O dialog registration and cleanup, and the CPM UMA save attempt. Board persistence, interface selection, and the actual framebuffer allocation remain open. [Scoped gaps](docs/setup/UNKNOWN.md#checkpoint-6)

- Checkpoint 5 leaves camera and UPEP board installation, full IPv4/IPv6 assignment and HTTP Boot menu reachability open. The last verified executable boundaries are recorded individually. [Scoped open evidence](docs/setup/UNKNOWN.md#checkpoint-5)

- Checkpoint 4 leaves the persisted PBS marker writer, FCH board policy and AOD consumers' effective buffer requirements open. It corrects the historical delayed RAID coordinate while leaving board dispatch unresolved. [Scoped open evidence](docs/setup/UNKNOWN.md#checkpoint-4)

- Checkpoint 3 binds six PBS DXE paths to original fields and callback contexts. Board application and the later table install/select outcomes remain open. The Front Page and CBMR search bounds exact literals across 489 PEs. Dynamic entry producers remain open. [Scoped open evidence](docs/setup/UNKNOWN.md#checkpoint-3)

- BDS PBS working-buffer selection is verified. Downstream USB4, sensor, graphics and storage effects still require field-level consumers and board evidence. CbmrApp renders its recovery title through UEFI console output. Its supported 14ASP9 root launcher and actual enrollment remain open. [Exact evidence gaps](evidence/setup/lifecycle.json)

- RAIDXpert2 effective DEPEX and controller policy, the later RAID Level value consumer, and the root Front Page producer remain open after the first Stage 56 checkpoint. [Stage 56 unresolved evidence](docs/setup/UNKNOWN.md#stage-56-checkpoint-updates)

- Owner reports AMD PSB enabled; the live policy, applicable trust boundaries and any board-specific scope are not independently verified here. Coreboot is canceled, not an active blocker or workstream.
- Live firmware versions, actual board revision, runtime ACPI installation, physical address mapping and supported configuration interfaces remain unverified.
- [Stage 56 open findings, including inherited U55 IDs](docs/setup/UNKNOWN.md) track actual form registration by route, supported engineering access, physical key and EC producers, BDS dynamic option sources, live H2O child eligibility, board-specific AOD capability provenance, CBS TjMax and final hardware-policy ordering. The documented static OS/Novo routes and owner reports have separate evidence records.
- PSEC24WW has been identified in the updater; the exact physical EC model/revision, live firmware identity, update/boot authorization policy, documented supported alternate firmware route and safe recovery remain unverified. EC replacement feasibility is unknown.
- Runtime thermal/fan calibration and physical channel mapping, memory training, AMD PSP/SMU/AGESA dependencies and external service behavior remain incomplete.
- Historical whole-firmware equivalence has no verified denominator. Existing source counts and historical regression results are preserved rather than interpreted as understanding coverage.

## Historical stage-specific unknowns

The following records describe unknowns at their respective stages; later evidence may supersede individual items. See [active research direction](docs/RESEARCH_DIRECTION.md) for current priorities.

One reconstructed helper exists, but timing, MMIO semantics, full ABI and direct binary differential verification remain unknown.

Stage 2: three helpers now directly differentially tested in ordinary RAM only. Remaining concerns: complete ABI, faults, timing and hardware behavior. Two VSS-style candidates overlap; raw guided section is not decoded. DSDT EC0/ERAM host interface known, but actual EC firmware, hardware addresses at runtime, fan tachometer field, units and read-only supported RPM method remain unknown. Full AML disassembly requires iASL; no live tables obtained.

Stage 3: duplicate raw guided carriers resolved to AMD zlib PEI/recovery FV, plus nested LZMA. SEC/PEI and recovery module inventory expanded but no recovered executable semantics for them. VSS overlap remains unresolved. Earlier seven ACPI candidates superseded by 84; live installation and namespace still unknown. OEMPMF APX7 writes constant 0xffffffff to RPM-labelled field, not a sensor reading; linkage to OPM7 and actual fan RPM still unverified. TCPU thermal dataflow observed but scale and safety thresholds not verified. No new functional-equivalence tests.

Stage 4: SPD selector block and HOB helper recovered; actual SPD PPI identity, channel meaning, physical memory topology, PMF variable first-byte meaning, board ID provider and GPIO configuration not established. Native IA-32 execution unavailable; audited restricted x86-64 tests and hand-lifted SPD model proof do not establish whole-function timing/ABI/hardware equivalence. Outer certificate parsed, trust still unknown. No new EC/RPM result.

Stage 5: SPD provider identity resolved statically (SpdDataReadPei to standard SMBus2), actual bus topology, complete transaction policy, memory training still unknown. THERMAL0 arithmetic and initial CRTT recovered; runtime threshold, namespace, mutex behavior and real protections not established. No measured RPM or internal EC firmware. Uniform byte runs and repeated spans described without claiming padding, physical erase state or recovery role. No new complete function proven or directly tested.

Stage 6: second SPD interface method's caller-level control flow recovered with mocked dependencies; underlying byte/page helper behavior, first interface method, actual hardware topology, full ABI and timing still unknown. No new EC or fan RPM evidence. All 69 instruction locations visited under finite tests, not all possible paths or formal proof.

Stage 7: all 489 known PE images inventoried and linear-swept, but actual function count/reachability, CFG/call graph, instruction/data separation and semantics remain unknown. 189 images have row disagreements; preserve and inspect. HII candidates lack full operand/string/consumer/dynamic registration linkage. DEPEX does not prove providers or runtime dispatch. EC firmware, actual RPM and hardware-specific memory/thermal behavior remain unresolved. Ghidra/iASL not available or run. No new functional equivalence claim.

Stage 8: exact GUID literal references do not prove providers or executed xrefs. Nine PDB names but no PDB symbols. HII string framing complete only for 142 recognized candidates; SCSU decoding and runtime package linkage, setting semantics and consumers unresolved. SPD type-4 HOB and PCD Get8 call chain located statically, comparison source address and token semantics still unknown. New fixed-GUID helper has AL-model proof only; no full-state/compiled-code proof. EC internal image, live RPM, full hardware behavior, raw-region roles and formal function equivalence remain unknown. Current environment not exhausted.

Stage 9: PCD v7 metadata and static SPD count=4 resolved; names table absent, actual runtime PCD state, full pointer-size-table semantics, other PCD consumers and complete SPD comparison source remain unknown. HOB payload mock verified only for stable counts >=4 and successful services. No physical memory topology, complete PEI service behavior, native EC image, RPM source or new formal equivalence proof. Further current-environment analysis possible.

Stage 10: six AMD directory structures validated, but payload meaning, physical flash mapping, authentication, slot roles and APCB exact header semantics remain unknown. Six APCB candidates not included in strict coverage. No new EC/RPM evidence, functional recovery or formal proof. Stage9 tests not rerun here; stage9 archive not mounted. Current environment not exhausted.

Stage 11: APCB V3 framing resolved for six copies; entry payload semantics, integrity/authentication, runtime selection and board configuration remain unknown. UefiDiagnosticsApp has confirmed chart-label reference and RPM strings, but the acquisition path, protocol and board support remain unknown. EC internal image, VSS layout, actual hardware and full functional equivalence unresolved. Current environment not exhausted.

Stage 12: actual static diagnostic RPM acquisition chain and EC byte-read backend identified; provider activation on this Yoga, actual EC map and safe OS integration remain UNKNOWN. Restored decoding method tested with mocked callbacks only; physical units/calibration and timing not validated. Internal EC image still not located. No formal whole-function proof or raw coverage increase.

Stage 13: stage12 diagnostic provider is conditionally rejected if runtime SMBIOS BIOS version starts PSCN24WW, based on the extracted ET-format gate and null ID. Live BIOS version/family and runtime module identity not checked. Alternative providers and Yoga-specific RPM path remain unknown; do not assume the generic diagnostic EC map applies to this device. Internal EC firmware, calibration and complete functional equivalence unresolved.

Stage 14: The static PMF hook mapping and scoped simulated output are resolved. Live $AE0, table installation, WMI/EC provider semantics, VPC mailbox responses, actual fan count, all RPM paths and the internal EC payload still require evidence. ALIB standalone recompilation failed. No full hardware/mutex/timing or whole-firmware equivalence.

Stage 15: The SPD cache source calculation and peer DXE consumer are identified statically. Physical cache contents, live cache use by the soldered LPDDR5X path, complete SPD method semantics and independent board-ID PPI provenance remain open. The archive list does not identify a distinct EC member; embedded EC data still needs investigation.

Stage 16: The pinned upstream Other Mode RPM calls are ruled out by the extracted WMAE method and absent static capability GUIDs. Live ACPI identity, OEM Windows paths, other vendors/alternate endpoints, actual RPM values and internal EC image are still unknown.

Stage 17: PSEC24WW is identified inside the vendor FD. Running EC bytes, exact chip suffix, pin-to-fan mapping, EC bank transitions, physical flash mapping, tachometer calibration, and host PMC2 assignment and access remain unresolved. No whole-EC or BIOS functional equivalence.

Stage 18: Host PMC2 addresses are present in board AML and the EC logical device is enabled by its configuration table. Actual SoC forwarding and mailbox ownership, runtime read behavior, and scope of the EC divide/clamp arithmetic still need verification.

Stage 19: Cached-word arithmetic for stable counts is recovered and checked. Pulse calibration, fan location assignment, dynamic sampling and timing are still unknown. SoC forwarding, live ownership and an OS reader are unresolved. Ghidra 12.2 8051 p-code has demonstrated carry/borrow discrepancies; do not use its unadjusted sampler output as ground truth.

Stage 20: initial source registry and host-side builds are in place. Original function denominator, detailed legacy ABI/call-graph/state effects, target compiler/linker and bootability remain unknown. The common EC pointer helper is tested for its returned data in fixed views, not full CPU flags, bank transitions, interrupts, stack or timing. Fifteen runner checks not selected; missing historical checks still need integration. Whole-firmware functional equivalence and live fan RPM remain unverified.

Stage 21: Eight common EC arithmetic helpers are tested within the selected register/A/CY projection. Full PSW flags, register-bank selection, stack, interrupts, timing, original call graph and remaining common arithmetic helpers are open. Upstream emu8051 auxiliary-carry source concern is untested; no implication for stage19 cached-output results established. Full regression, firmware target build and whole-firmware semantic coverage remain unknown.

Stage 22: compare-helper projected-state proof excludes stack, return address, interrupts, hardware and compiled C equivalence. Keil C51-family runtime hypothesis is supported by documented register convention, but exact compiler/library byte identity and call graph remain unknown. Two partial models lack consolidated original ranges. Six selected checks are not the complete regression. No target build or semantic denominator.

Stage 23: CODE loads verified in three fixed logical views, DPTR product verified in finite synthetic inputs. Full bank switching, validated reachability of caller sites, exact runtime compiler/library, target ABI, stack, interrupts and timing remain unknown. Whole-firmware semantic coverage and full regression still unverified.

Stage 24: exact machine-byte library matches do not prove original EDK II version, symbol names, reachability of all occurrences or whole-module linkage. Six unmatched architecture-specific candidates remain references. Public wrappers and callers require reconstruction, compiler identification remains open, and the full C regression and firmware-wide denominator are not established.

Stage 25: the claim gate pins reviewed metadata, not a semantic proof or authenticated approval. Full source-tree and actual full claim validation on a clone, stage19 emulator replay with a trusted TSV digest, full historical regression, target compiler/library identity and connected firmware linkage remain open. No new original-function denominator or recovery credit.

Stage 26: actual source-tree and claim validation now ran on a clone. The SPD cache model compares the first method under well-formed HOBs and simulated PCD, device and cache services. The caller and fallback are confirmed statically. PEI dispatch on the laptop, SMBus state and timing, physical flash mapping, target linkage and the role of this call path in LPDDR5X initialization remain unverified.

Stage 27: The platform SPD request callback and its two readers agree under scoped offline comparison. Actual dispatch, the consumer of the installed request interface, HOB ordering with the alternative four-byte PlatformStage1Pei payload, physical memory training, real bus effects and target linkage remain unresolved.

Stage 28: The permanent memory installation path consumes a preexisting AMD memory-map HOB and a separate Stage1 reservation. Live map inputs, variable values, HOB order, dispatch conditions and any link from the platform SPD request to physical LPDDR5X training are unresolved.

Stage 29: The AMD memory-map builder consumes selected APOB data through the pinned memory PPI. The live APOB input HOB producer/address, boot-time map contents and physical LPDDR5X training linkage remain unresolved.

Stage 30: The static APOB writer and the two declared directory destinations are verified. The populated APOB buffer, runtime directory selection, both early writer gates, full GUID payload state, and original DRAM training remain open. The REA NVRAM query covers AMI NVAR and EDK2 stores in the update image. Its optional Ghidra provider could not open the PE, and the full native function has no recovered implementation.

Stage 31: The downstream memory-map PPI has a verified finite host projection with complete synthetic records, HOBs and services. The actual APOB contents and producer, native PEI services, complete range record meanings, map-builder normalization, target linkage and physical memory training remain open. The ten unvisited selected provider instructions and mocked diagnostics are outside the equivalence scope.

Stage 32: The map builder's defined record fields and header now have a finite host projection. Actual normalized physical ranges, runtime PCD overrides, remaining record bytes, native services, firmware linkage and physical memory training remain open.

Stage 33: The consumer's map ordering, range selection and budget slices have finite offline reconstructions. The actual map and memory-type HOBs, later placement branches, remaining native services, platform-specific memory installation and the APOB producer remain unresolved. The synthetic complete-map contract includes category capacities and a terminating memory-type list.

Stage 34: Placement arithmetic and ordered resource requests now have a finite offline projection. The platform-word provider is statically linked, and its dispatch result has not been observed on hardware. Actual reservation values from native services, complete layout-interface semantics, the post-installation continuation, original APOB producer and physical memory training remain open.

Stage 35: The Stage1 memory-type fallback, reservation and HOB publication have a finite offline projection linked to the consumer. Actual variable values, boot-mode and CPUID responses, native allocator and PEI dispatch, complete post-installation behavior, APOB production and physical memory training remain unknown. The REA native deep-analysis provider and external tools listed in the readiness report are unavailable in this executor.

Stage 36: The complete APOB writer control flow and selected fields have a finite offline projection; the actual CPUID, HOB list, directory runtime selection, allocation service behavior, complete 4096-byte payload, APOB buffer producer and physical memory initialization remain unobserved. Ghidra Headless and the native decompiler work directly. REA's Linux Unix-socket bridge is blocked by environment restrictions, even though the scoped doctor checks pass. No target firmware linkage or hardware validation.

Stage 37: The ordinary APOB HOB construction helpers are verified with initialized synthetic service outputs and bounded record bytes. The native PEI allocation service, runtime descriptor and physical payload copy remain unobserved. Ghidra direct native analysis works; REA native bridge remains restricted. No hardware bootability or target linkage.

Stage 38: Static PeiCore service identity and the two ordinary HOB leaf implementations have a verified bounded arena projection linked to Stage 36 and 37. Runtime service table selection, initial PHIT construction, permanent-memory migration and actual memory initialization, full payload copy and native target linkage are still open. REA native socket restriction persists; its static extraction and standalone Ghidra analysis work.

Stage 39: The initial PHIT construction has a verified bounded projection including the synthetic handoff size carry and exact header/terminator bytes. The surrounding function, actual SEC handoff inputs, permanent-memory migration, full payload copy and target firmware linkage are not validated.

Stage 40: The permanent-memory registration and ordinary page-copy helpers have bounded full-function projections and two-image placement integration. The prior allocated-page fields, other platform services, actual runtime handoff, later relocation/stack transition, complete target linkage and bootability remain unvalidated. No physical memory is accessed.

Stage 41: The post-copy PHIT slice and type-2 allocation-base relocation now have bounded original-instruction projections and Stage 40 integration. Prior heap placement, allocated-page inputs, the preceding general pointer updates, native stack/hardware transition, actual runtime dispatch and firmware target linkage remain unvalidated.

Stage 42: Ordinary allocation HOB reuse, construction and splitting have bounded projections. Caller selection and page-allocation fallback, actual hardware state, target runtime linkage, stack migration and bootability remain unvalidated.

Stage 43: AllocatePages and conventional-record fallback/merge have verified bounded state and arena projections. Native FreePages, top reclamation, actual physical page management, hardware/stack migration, target ABI linkage, and bootability remain open.

Stage 44: Ordinary FreePages and top reclamation have bounded original-instruction projections, including allocate/release composition. AllocatePool and native runtime helpers, physical page management, actual runtime migration, target linkage and bootability remain open.

Stage 45: Ordinary AllocatePool, raw/zeroed pool helpers and page allocation/release wrappers have verified bounded projections. The aligned-page allocation caller, GUID HOB search/comparator, other PEI runtime services and their callers, actual memory state and stack migration, target ABI linkage and bootability remain open.

Stage 46: Aligned-page allocation has a guarded synthetic projection, including original page-service composition. GUID HOB lookup, other PEI runtime interfaces, physical memory and target linkage remain open.

Stage 47: GUID equality and HOB lookup have guarded projections, including the tail-jump wrapper and native GetHobList. GUID HOB publication and actual callers, target linkage, runtime/hardware state and bootability remain unresolved.

Stage 48: Ordinary heap GUID HOB allocation, find and locate have guarded final-state/call projections with original native copy/fill and two actual HOB service bodies. The get-or-allocate caller and other lifetime/consumer behavior, actual stack contents and runtime dependencies, target ABI linkage and bootability remain unverified.

Stage 49: The ordinary get-or-allocate wrapper is composed with the original heap services. Diagnostic callee effects, other ordinary GUID HOB consumers, actual runtime and target linkage remain unresolved.

Stage 50: SCI2 initial publication, index/address helpers and later table flags have bounded projections. The intervening provider query at 0x09bd2011 and its returned bytes, other native provider calls, actual hardware state, target ABI/linkage and bootability remain unresolved.

Stage 51: Ordinary APOB lookup, bounded record enumeration and unique selection are composed with native GetHobList. Zero-stride behavior beyond the diagnostic, actual runtime blob and external provider/diagnostic effects, target linkage and bootability remain unverified.

Stage 52: The complete ordinary SCI2 caller has a bounded composed projection; actual provider installation/method bodies and real provider/topology responses, diagnostic external behavior, unsupported malformed data paths, physical state, target linkage and bootability remain unresolved.

Stage 53: Provider dependency and additional CCX consumers are verified, but no installation or actual provider body has been identified. Literal GUID searches do not cover dynamically generated or undecoded forms. Subsequent CCX hardware/provider operations, runtime data, target linkage and bootability remain unresolved.

Stage 54: Native PEI lookup behavior is tested for bounded ordinary descriptor-list fixtures and both CCX caller slices. Actual provider installation, runtime descriptor list/pointer identities, concrete provider methods, invalid pointer behavior outside the scope, target ABI/compiler linkage and bootability remain unresolved.
# Stage 56 carry-forward status — Stage 57 active

Stage 56 was closed administratively as the semantic-analysis baseline by owner direction. Stage 57 is now active. No unknown was resolved or removed by either transition. The 11 inherited U55 findings and 15 U56 findings retain their existing identifiers and statuses; see [the detailed setup unknowns](docs/setup/UNKNOWN.md), [Stage 56 handoff](docs/STAGE56.md) and [Stage 57 plan](docs/STAGE57.md).

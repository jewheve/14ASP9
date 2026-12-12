# Yoga-Pro-7-14ASP9-Firmware

## Project objective — firmware understanding

Understand how the original BIOS and embedded controller (EC) firmware of the Lenovo Yoga Pro 7 14ASP9 work, especially device-specific configuration, decision paths, power/thermal/fan policy, and communication between subsystems. The primary deliverables are evidence-linked architecture and flow diagrams, decision tables, settings research, and clear subsystem explanations.

The owner reports AMD Platform Secure Boot (PSB) enabled on this device; the live policy and its scope have not been independently verified here. Coreboot development is canceled. The former whole-BIOS source-reconstruction and 99% equivalence objectives are retired. All previously recovered source, models, tests and evidence are retained as useful verification references; write new BIOS code only where it materially helps understanding or verification.

An independent open-source EC firmware is a separate conditional possibility, subject to verified hardware compatibility, authorization and a documented supported installation/recovery path. Do not infer EC feasibility from PSB or from static extraction alone. No hardware writes or alteration of trust protections are part of the research.

**Active priorities and deliverables:** [Stage 57](docs/STAGE57.md) prepares large-scale cross-module evidence and review packets. Stage 56 is preserved as the semantic-analysis baseline; open questions carry forward.

All contributors and automated agents must follow [AGENTS.md](AGENTS.md). Historical stage plans are retained for provenance and do not override the active research direction.

## Current status — Stage 57 in progress

**Latest review · batch 7.** [RAID providers and header readback](docs/setup/STAGE57_RAID_PROVIDERS.md) explains why a header at 0x5001 can supply a 16-unit input starting at 0x5000. The 315 synthetic examples assume the same logical store. [The RAW layout path](docs/setup/STAGE57_REA_LAYOUT.md) links two language packages to a candidate registration request in HiiLayoutPkgDxe and follows the handle into the form browser and Metro display engine. Registration, visibility and device persistence remain open.

**Batch 6.** [Applying a RAID selection](docs/setup/STAGE57_RAID_SELECTION.md) separates 32 checkbox positions per family, the 64-byte form count and an initialized scan limit of 22. RAID 6 needs at least four selections at Apply. The size fields can round in opposite directions. A zero return can occur without either provider call. [REA and HII](docs/setup/STAGE57_REA_HII.md) checks the mapped bytes behind 19,025 IFR opcodes, 2,339 questions and 1,852 conditions. These findings cover static paths and bounded fixtures. Device support and persistence remain open.

**Batch 5.** [RAID eligibility, record import and display](docs/setup/STAGE57_RAID_DECISIONS.md) connects the two form flags to separate checks. The reader converts a zero tag to one and merges cache policy bits. The display decoder names internal level 15 RAIDTIER. Board availability and persistence remain unresolved. [REA mapping checks](docs/setup/STAGE57_REA_RANGES.md) cover 2,600 instruction spans across the setup catalog. The [batch 5 suite](verification/stage57-batch5-suite.json) passed 61 checks, skipped nine and failed none.

**Batch 4.** [RAID configuration and cache policy](docs/setup/STAGE57_RAID_ROUTING.md) distinguishes the two callback links from a third Create Array reference. Name acknowledgement leaves controller acceptance and persistence open. [Three REA loading paths](docs/setup/STAGE57_REA_REPLAY.md) reproduced the 718-file FFS inventory. Whole-file and range PE readers agreed on 489 modules. The [expanded offline suite](verification/stage57-batch4-suite.json) passed 57 checks, skipped nine and failed none.

**Earlier review.** [RAIDXpert2 package identity and selectors](docs/setup/STAGE57_RAID_SELECTORS.md) separates the File Explorer handler tested in Stage 56 from the RAID callback. The latter has a working-buffer path for RAID level. The audit checked 748 questions, 1,085 conditions, six 32-option selectors and 5,084 bounded cases. Controller acceptance and board visibility remain open. The [earlier offline replay](docs/setup/STAGE57_RAID_CONTROLLER_PROGRESS.md) passed 51 checks, skipped nine and failed none. Older replay totals below retain their own input scopes.

| Metric | Current verified result |
| --- | --- |
| Active stage | [Stage 57 cross-module evidence preparation](docs/STAGE57.md) |
| Previous baseline | [Stage 56 semantic-analysis baseline; goals remain incomplete](docs/STAGE56.md) |
| Registered C host exports | 79 |
| Whole helpers tested within explicit scopes | 19 |
| Partial behavioral models | 60 |
| Registered C source files | 43 |
| Stage 55 offline regression | [54 passed, 4 skipped, 0 failed](verification/stage55-suite.json) |
| Stage 56 recorded offline regression | [56 passed, 4 skipped, 0 failed](verification/stage56-checkpoint13-suite.json) |
| Stage 57 batch 5 offline regression | [61 passed, 9 skipped, 0 failed](verification/stage57-batch5-suite.json) |
| Stage 57 batch 6 offline regression | [65 passed, 9 skipped, 0 failed](verification/stage57-batch6-suite.json) |
| Stage 57 batch 7 offline regression | [69 passed, 9 skipped, 0 failed](verification/stage57-batch7-suite.json) |
| IFR questions with scoped lifecycle evidence | [232 of 2,339](COVERAGE.json) |
| Complete original functions formally proven equivalent | 0 |
| Whole-firmware functional equivalence | Unknown; no verified denominator |
| Bootable reconstructed firmware | Not verified |

Stage 54 recovered the original PEI lookup service and composed it with the recovered CCX consumers using synthetic descriptor lists. The [Stage 55 setup reference](docs/STAGE55.md) links the original catalog to executable browser selection, BDS request/input paths, the internal Front Page to Device Manager edge, and selected AMD and Lenovo power-policy consumers. The [evidence database](evidence/setup/README.md) includes branch and original-byte records plus separately scoped owner observations. Stage 55 remains the engineering reference baseline; Stage 56 is preserved as the semantic-analysis baseline. Unresolved interface and setting questions keep their original IDs for continued analysis.

Stage 56 remains the preserved semantic-analysis baseline. Its checkpoint 13 traced storage and boot gates, internal application routes, AMD PBS DXE consumers, ACPI submission and AOD profile provenance. The central query joins the directly cited Stage 55 question records to lifecycle evidence. Its 2,107 questions without scoped lifecycle evidence and all existing open records remain unresolved and are carried into Stage 57. [Stage 56 findings](docs/STAGE56.md) · [Setting queries](docs/setup/LIFECYCLE.md)

Stage 57 restored REA 7.0.0 and the pinned analysis stack outside the repository, verified REA extraction against all 489 PE hashes, and replayed the existing offline regression: 55 checks passed, five skipped for documented missing optional inputs, and none failed. Candidate indexes now cover 293 GUIDs, 1,831 unresolved instruction sites, 1,852 IFR conditions and 2,107 questions grouped into 63 Sol review packets. These counts prepare review and do not establish producer/consumer links or hardware effects. [Stage 57 status](docs/STAGE57.md) · [Coverage](verification/stage57-coverage.json) · [Tests](verification/stage57-tests.json)

PEI analysis now covers PBS working-buffer migration, the FCH Type-C policy projection, the exact-success PMF branch and AOD buffer validation. The native replay also corrects the Setup coordinate of Power Up In Standby Support in the delayed RAID driver. [Checkpoint 4](docs/STAGE56.md#checkpoint-4--pei-migration-type-c-policy-and-storage-correction)

The camera and Modern Standby paths now reach original SSDT selection and submission. The IPv4, IPv6 and HTTP Boot route handlers have separate validation, delivery and save evidence. [Checkpoint 5](docs/STAGE56.md#checkpoint-5--acpi-delivery-and-network-setup-routes)

The variable-call pass traced raw p-code across 86 PEs and identified 193 scoped candidates. Reviewed paths cover the PMF working-table projection, CPM UMA synchronization, PXE replay of saved HTTP options and the eight H2O dialog contexts. [Checkpoint 6](docs/STAGE56.md#checkpoint-6--variable-call-discovery-and-new-consumers)

Cloud Recovery now has three firmware-side producers and a conditional BDS launch. IPv6 general save reaches ordered SetData calls and a per-interface variable write attempt. [Checkpoint 7](docs/setup/STAGE56_BATCH7.md)

The Cloud consent handoff, IPv6 startup reader and AOD snapshot write now have linked native evidence. [Checkpoint 8](docs/setup/STAGE56_BATCH8.md)

BDS checkpoint dispatch reaches the Front Page HII enrollment callback. The browser uses per-target bounds for SystemConfig shadow copies. [Checkpoint 9](docs/setup/STAGE56_BATCH9.md)

CBS now has verified AmdSetup staging and five USB4 policy field reads. Four router and tunnel tokens and a shared pre-CM token have original writer evidence. [Checkpoint 10](docs/setup/STAGE56_BATCH10.md)

BDS has an exact Cloud option title check before the confirmation path and a separate Setup-gated boot option removal route. [Checkpoint 11](docs/setup/STAGE56_BATCH11.md)

AOD has a verified SMM variable reader and two original SMM writer branches. The same working buffer can reach a profile that replaces VDDIO and other memory fields after the variable calls. [Checkpoint 12](docs/setup/STAGE56_BATCH12.md)

For the authoritative detailed history, verification counts, coverage and continuation instructions, see [PROGRESS.md](PROGRESS.md), [VERIFICATION_STATUS.json](VERIFICATION_STATUS.json), [COVERAGE.json](COVERAGE.json), [UNKNOWN.md](UNKNOWN.md) and [docs/RESUME.md](docs/RESUME.md). Keep this status and the stage history below synchronized with those records whenever a stage is completed.

## Stage history

Work directly on `main`. Stage 7: batch structural analysis and handoff prepared for all 489 known PE images, 472 DEPEX sections, 84 ACPI candidates and 41 HII forms candidates. See [HANDOFF.md](docs/HANDOFF.md) and [stage7-summary.json](extraction/stage7-summary.json) for tested reproduction workflow and limitations. Four complete helpers and one SPD selector block tested in defined scopes; one hand-lifted model checked with Z3. Two thermal arithmetic models and one SPD read method partially recovered. No complete function formally proven; no bootable coreboot port. See [PROGRESS.md](PROGRESS.md), [COVERAGE.json](COVERAGE.json), [VERIFICATION_STATUS.json](VERIFICATION_STATUS.json), [UNKNOWN.md](UNKNOWN.md) and [AGENTS.md](AGENTS.md).

Stage 8 extends the dependency and HII string inventories, proves one additional scoped GUID comparison output model, and supplies a tested unified regression harness. See [STAGE8.md](docs/STAGE8.md). Further work is possible in the current environment; full firmware recovery remains incomplete.

Stage 9 locates two PCD v7 databases (3985 records, 3141 distinct namespace/token keys), resolves the static SPD count and tests a restricted HOB payload model. See [STAGE9.md](docs/STAGE9.md). No complete new function equivalence, hardware validation or EC recovery.

Stage 10 adds verified AMD directory framing (including BIOS L2 directories) and provisional APCB candidates. See [STAGE10.md](docs/STAGE10.md) and [directory index](extraction/amd-directory-index.json). No authentication or whole-firmware equivalence claim.

Stage 11 structurally validates six APCB V3 copies and adds static fan diagnostics evidence. See [STAGE11.md](docs/STAGE11.md). No measured fan RPM path or hardware validation yet.

Stage 12 identifies a static diagnostic RPM acquisition chain with a standard EC byte-read backend and adds a directly differentially tested decoding model. Actual Yoga activation not verified. See [STAGE12.md](docs/STAGE12.md).

Stage 13 traces the diagnostic provider's platform identity gate; PSCN24WW fails its version-format model. See [STAGE13.md](docs/STAGE13.md) for conditional negative board compatibility evidence and limitations.

Stage 14 resolves the PMF hook rewrite and tests the original AML. The RPM slot is constant for the resolved hook. See [STAGE14.md](docs/STAGE14.md).

Stage 15 links the PEI and DXE SPD cache paths, tests the scoped selection model and identifies board ID token defaults. See [STAGE15.md](docs/STAGE15.md).

Stage 16 traces the Lenovo Other Mode hwmon read to the original WMAE. ACPICA returns no RPM object for its four tested request slots. See [STAGE16.md](docs/STAGE16.md).

Stage 17 locates the embedded PSEC24WW EC image and verifies two-channel fan reply ordering inside the EC. Host reachability and measured RPM remain open. See [STAGE17.md](docs/STAGE17.md).

Stage 18 maps the PMC2 fields in Lenovo AML and verifies the ECMD reply framing against the EC response. See [STAGE18.md](docs/STAGE18.md).

Stage 19 recovers the EC counter conversion and verifies every 16-bit input on both channels with independent 8051 emulation. See [STAGE19.md](docs/STAGE19.md).

Stage 20 begins systematic source reconstruction: [function registry](evidence/functions.json), shared host declarations, [new common EC helper](src/ec/common/code_pointer.c), strict host build and initial regression runner. All 16 registered exports link; 5 whole helpers are tested within explicitly limited scopes and 11 are partial models. No whole-firmware equivalence denominator or bootable image. See [STAGE20.md](docs/STAGE20.md).

Stage 21 reconstructs [eight common EC arithmetic helpers](src/ec/common/alu32.c), tested against original instructions in a finite R0..R7/A/CY projection. The registry now records 24 exports (13 whole helpers scoped tested, 11 partial models). See [STAGE21.md](docs/STAGE21.md). No target firmware build or whole-firmware equivalence claim.

For continuation in another environment, start with [docs/RESUME.md](docs/RESUME.md) and [firmware/HANDOFF_FILES.json](firmware/HANDOFF_FILES.json). The tested offline extractor recreates the FD from the exact original updater. The owner-supplied original updater is present in the repository root. Regenerate the FD and local inventories as needed.

Stage 22 adds [two EC compare helpers](src/ec/common/compare32.c), complete final PSW projection tests and all-input symbolic instruction-model checks, registry range/header digests and negative tests. The registry has 26 exports (15 whole helpers scoped tested, 11 partial models). See [STAGE22.md](docs/STAGE22.md). No full-function proof or target firmware build.

Stage 23 adds [three CODE/index helpers](src/ec/common/code_access.c), 2,113,536 scoped comparisons, and connected call-site candidates. Registry: 29 exports (18 scoped whole helpers, 11 partial models), 16 C files and three headers. See [STAGE23.md](docs/STAGE23.md). No target firmware build or whole-firmware equivalence claim.

Stage 24 starts target matching: licensed [EDK II memory routines](src/bios/libraries/edk2-repstr/UPSTREAM.json) assembled for X64 and IA32. 18 of 24 architecture-specific bodies match 1934 nonoverlapping occurrences (62077 bytes) in 458 PE images; 1126 also have historical direct-call seed evidence. See [STAGE24.md](docs/STAGE24.md). This is separate from the host C registry and is not whole-firmware equivalence.

Stage 25 hardens recovery-claim review, stage19 Ghidra TSV input validation, fail-fast UBSan and the historical SPD HOB regression. The unified runner has 29 tasks; five selected checks passed, 24 unselected. See [STAGE25.md](docs/STAGE25.md). No new recovered source bodies or semantic coverage.

Stage 26 follows the SPD cache read and fallback from the PEI caller. The [offline model](models/spd_cache_read.c) matches the first method's return byte, output buffer and synthetic service trace in 2,593 cases per build. See [STAGE26.md](docs/STAGE26.md) for the verification and remaining memory-init questions.

Stage 27: Reconstructs the PlatformSpdReadPei request callback and composes the two SPD reader models. Both builds match 1,944 direct and 48 composed cases per build. Registry: 31 exports. See [STAGE27.md](docs/STAGE27.md).

Stage 28: Traces the AMD memory-map HOB to CpuInstallEfiMemoryPei and the Stage1 reservation callback. Confirms matching PEI/DXE fallback memory-type tables and 400 selected instruction boundaries. See [STAGE28.md](docs/STAGE28.md).

Stage 29: Traces the AMD memory-map provider upstream through the AmdMemFp8StxPei PPI and APOB HOB. GNU and LLVM agree on 244 selected instruction boundaries. See [STAGE29.md](docs/STAGE29.md).

Stage 30: Runs REA 7.0.0 extraction against all 489 known PE images and 718 FFS records. Models the APOB address publication path with 6,624 comparisons per build. Registry: 32 exports. See [STAGE30.md](docs/STAGE30.md).

Stage 31: Recovers the APOB HOB lookup, instance selection, copies and memory-map provider output projection. Both builds match 3,888 cases per build. Registry: 33 exports. See [STAGE31.md](docs/STAGE31.md).

Stage 32: Recovers memory-map type conversion, gap merging, header packing and HOB requests. Both builds match 340 fixtures per build. Registry: 34 exports. See [STAGE32.md](docs/STAGE32.md).

Stage 33: Recovers memory-range ordering and selection, category arrays and the memory-type page-budget calculations, including composed map-builder/consumer fixtures. Registry: 36 exports. See [STAGE33.md](docs/STAGE33.md).

Stage 34: Recovers memory placement, resource descriptors and installation arguments, including the delegated 32 MiB reservation calculation. Both builds match 1,202 fixtures per build. Registry: 37 exports. See [STAGE34.md](docs/STAGE34.md).

Stage 35: Recovers Stage1 memory reservation, CPU identity gate, memory-type fallback and GUID HOB publication. Both builds match 2,880 direct and 30 composed fixtures per build. Registry: 38 exports. See [STAGE35.md](docs/STAGE35.md).

Stage 36: Recovers the APOB writer's ordered service and field projection. Both builds match 4,480 cases per build. Standalone Ghidra 12.2 works; REA static extraction works, but its native bridge remains socket-restricted. Unified regression: 36 passed, four skipped, zero failed. Registry: 39 exports. See [STAGE36.md](docs/STAGE36.md).

Stage 37: Recovers APOB GUID/allocation HOB helpers and composes the native PEI wrapper and clearing paths. Both builds match 732 direct and 96 composed cases per build. Registry: 41 exports. See [STAGE37.md](docs/STAGE37.md).

Stage 38: Identifies table-backed GetHobList and CreateHob and recovers their ordinary memory behavior in guarded arenas. Both builds match 216 create, five get and 480 composed cases per build. Registry: 43 exports. See [STAGE38.md](docs/STAGE38.md).

Stage 39: Recovers cold-entry PHIT initialization and composes it with the original HOB services and APOB publication path. Registry: 44 exports. See [STAGE39.md](docs/STAGE39.md).

Stage 40: Recovers InstallPeiMemory registration and ordinary page-copy migration, composed with memory-placement models. Registry: 46 exports. See [STAGE40.md](docs/STAGE40.md).

Stage 41: Recovers post-copy PHIT rewriting and allocation-HOB relocation with the native HOB scanner. Both builds match 144 PHIT, 252 relocation and 135 composed cases per build. Registry: 48 exports. See [STAGE41.md](docs/STAGE41.md).

Stage 42: Recovers allocation HOB reuse/creation and range splitting, including native CreateHob effects. Both builds match 192 record and 480 split cases per build. Registry: 50 exports. See [STAGE42.md](docs/STAGE42.md).

Stage 43: Recovers AllocatePages, first-fit fallback and the conventional-HOB merge helper. Both builds match 13 merge, 702 fallback and 462 public-service cases per build. Registry: 53 exports. See [STAGE43.md](docs/STAGE43.md).

Stage 44: Recovers FreePages and top-of-memory reclamation, composed with AllocatePages. Both builds match 276 reclaim, 3,056 free, 259 allocation/release and 189 unsuccessful allocation attempts per build. Registry: 55 exports. See [STAGE44.md](docs/STAGE44.md).

Stage 45: Recovers AllocatePool, raw/zeroed pool helpers and page allocation/release runtime wrappers. Both builds match 4,278 cases per build; all 122 new instruction starts were visited. The unified regression has 45 passes, four skips and zero failures. Registry: 60 exports. See [STAGE45.md](docs/STAGE45.md).

Stage 46: Recovers the aligned-page allocation caller using the native allocation/release wrappers, preserving the original request arithmetic and release order. Both builds match 867 cases per build; all 84 new instruction starts visited. Unified regression: 46 passed, four skipped, zero failed. Registry: 61 exports. See [STAGE46.md](docs/STAGE46.md).

Stage 47: Recovers GUID equality, inclusive HOB search and the list-head wrapper. Both builds match 906 cases per build; all 92 selected starts visited. Unified regression: 47 passed, four skipped, zero failed. Registry: 64 exports. See [STAGE47.md](docs/STAGE47.md).

Stage 48: Recovers AMD heap GUID HOB allocate/find/locate, exercising the original SoC copy/fill and Core service bodies. Both builds match 2,134 direct cases and 60 composed sequences per build; all 365 selected starts visited. Unified regression: 48 passed, four skipped, zero failed. Registry: 67 exports. See [STAGE48.md](docs/STAGE48.md).

Stage 49: Recovers the real heap get-or-allocate caller, preserving existing pointer reuse, fixed persistence and failure output/diagnostic request. Both builds match 1,019 direct and 36 reuse sequences per build; all 33 new starts visited. Unified regression: 49 passed, four skipped, zero failed. Registry: 68 exports. See [STAGE49.md](docs/STAGE49.md).

Stage 50: Recovers SCI2 creation and postprocessing slices plus index/address helpers. Both builds match 1,319 direct cases and 24 composed sequences per build. The provider-query middle path remains unresolved. Unified regression: 50 passed, four skipped, zero failed. Registry: 72 exports. See [STAGE50.md](docs/STAGE50.md).

Stage 51: Recovers APOB HOB lookup, forward record enumeration and unique selection. Both builds match 1,332 direct cases each; 338 of 341 selected starts were visited. Unified regression: 51 passed, four skipped, zero failed. Registry: 75 exports. See [STAGE51.md](docs/STAGE51.md).

Stage 52: Composes the complete ordinary SCI2 caller and recovered dependencies; both builds match 760 fixtures per build, including primary/legacy provider routes and guarded failure cases. External provider responses remain synthetic. Unified regression: 52 passed, four skipped, zero failed. Registry: 76 exports. See [STAGE52.md](docs/STAGE52.md).

Stage 53: Identifies the required CCX DEPEX dependency and tests two ordinary lookup/status slices in 294 fixtures per build. All 40 differential starts visited; 53 starts independently crosschecked. Unified regression: 53 passed, four skipped, zero failed. Registry: 78 exports. See [STAGE53.md](docs/STAGE53.md).

Stage 54: Recovers the ordinary native PEI lookup service and composes it with CCX consumers; 6,192 differential cases per build. Actual provider installation remains unresolved. Unified regression: 54 passed, four skipped, zero failed. Registry: 79 exports. See [STAGE54.md](docs/STAGE54.md).

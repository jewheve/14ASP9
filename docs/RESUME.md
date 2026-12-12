# Resume from main — active firmware-understanding handoff (Stage 57)

Repository: https://github.com/jewheve/14ASP9
Work directly on main. Read [AGENTS.md](../AGENTS.md), [RESEARCH_DIRECTION.md](RESEARCH_DIRECTION.md), [PROGRESS.md](../PROGRESS.md), COVERAGE.json, UNKNOWN.md, TOOLCHAIN.lock, EVIDENCE_INDEX.json, VERIFICATION_STATUS.json and the reports relevant to the selected subsystem. Respect the latest main HEAD. Preserve evidence, existing code and tests.

## Active handoff — Stage 57

Batch 7 adds [RAID provider and header paths](setup/STAGE57_RAID_PROVIDERS.md) and [the RAW layout loader, consumers and reproduction](setup/STAGE57_REA_LAYOUT.md). The [suite](../verification/stage57-batch7-suite.json) passed 69 checks, skipped nine and failed none. All 74 earlier records matched. Keep the seven new records provisional and Stage 57 open.

1. In `PE:decoded-main:e06440` use `python3 scripts/verify_stage56_setup.py --lookup function PE:decoded-main:e06440@0x115d0` and `python3 scripts/verify_stage56_setup.py --question Q:decoded-main:e59dbe`. Follow 0x1124e to 0x10f70, 0x1128f to 0xf628 and 0x2b4e2 to 0x2ab28. Compare result writers and pending or completed states. Trace which controller context persists across 0x25027 and the retries. Keep all I/O synthetic.
2. Trace 0x24747 to 0x9b80 and the size contributions to 0x24b3f. Bound the actual output counts separately from the 16-bit fixture domain. Follow +0x208 and +0x20c through validation after 0x21034, including the first unit at 0x5000 and the later sequence checks. Do not assume a shared physical store. Keep the older bound, slot reuse, 0x3418 and 0x3450 questions open.
3. Run `python3 scripts/query_stage57.py package HS:decoded-main:87a720 --limit 4`. Follow browser 0x2eb08 to 0x2db78 and Metro 0x330b0 to 0x320f8 for parsing and cache replacement. Bind one tag 13 or 14 to a token, language and caller. Check repeated notifications and any removal path. Keep both package records under their original FFS and stream.

## Previous handoff — batch 6

Start with [RAID disk selection, size and return paths](setup/STAGE57_RAID_SELECTION.md) and [REA HII checks and replay](setup/STAGE57_REA_HII.md). The [batch 6 suite](../verification/stage57-batch6-suite.json) passed 65 checks, skipped nine and failed none. The five new notes are provisional. Keep Stage 57 open and preserve the earlier reports, metrics and open IDs.

1. In PE:decoded-main:e06440, follow 0x1c69c to 0x115d0 and 0x1c6df to 0x2b540. Separate the modes, buffer pairs, lengths, retry conditions and result writers. Establish where the context word at +6 and the pointer at object +0x88 originate. Zero can occur without either call. Check whether the two output positions can actually supply the later input.
2. Run `python3 scripts/verify_stage56_setup.py --question Q:decoded-main:e59c97` and `python3 scripts/verify_stage56_setup.py --lookup function PE:decoded-main:e06440@0x1c344`. Trace later writers of S+0x338, S+0x34c and S+0x350 and the class field at T[i]+0x50 → +0x80. Compare recalculation before Apply with the next 0x173ec and any 0x1bfd call. Check reused slots separately from new allocations.
3. Find any dynamic source of 0x3418 or 0x3450. The former can copy a byte into V+3. Its static question is absent in this FormSet. Leave board visibility, device acceptance, persistence and replacement of working flags open. The two stream-only strings packages still need ownership evidence.

## Previous handoff — batch 5

Start with [RAID eligibility, record fields and display](setup/STAGE57_RAID_DECISIONS.md) and [REA spans and replay](setup/STAGE57_REA_RANGES.md). The two new reports and their negative tests are in the [combined suite](../verification/stage57-batch5-suite.json), with 61 passes, nine skips and no failures. The four annotations are provisional. Preserve the previous claims and open IDs.

1. In PE:decoded-main:e06440, follow the class pointer at 0x134ea and the conditional override at 0x1348b into 0xacdc. Establish which producer limits S+0x338 and S+0x350, and which caller restores the selected words. Compare the calls at 0x17647 and 0x17d22 against the one at 0x131d1.
2. Look up `python3 scripts/verify_stage56_setup.py --question Q:decoded-main:e5e8c1` and `python3 scripts/verify_stage56_setup.py --lookup function PE:decoded-main:e06440@0x23420`. Trace the output continuation at 0x24fdc and the separate input buffer at 0x21034. Check slot initialization before the two OR operations, the producer of S+0x31c and the consumer of the returned count. Do not assume that exported data reached a device or came back.
3. Keep the source of 0x3450, board visibility, the browser treatment of V+3 and the runtime slot lifetime open. Reuse the [range audit](../verification/stage57-rea-ranges.json) when comparing RVA and file coordinates. No new lifecycle evidence has been accepted.

**Batch 4 handoff retained for context.** Start with [RAID routing and cache fields](setup/STAGE57_RAID_ROUTING.md) and [REA source replay](setup/STAGE57_REA_REPLAY.md). In PE:decoded-main:e06440 follow the inner split at 0x1ee32 through 0x1e620 and 0x20900. Check the first readers of B+0x24 and B+0x26 and the two sources feeding G+0x44. Keep the origin of 0x3450, persistence and hardware acceptance open. Use `python3 scripts/verify_stage56_setup.py --question Q:decoded-main:e59dbe` and `python3 scripts/verify_stage56_setup.py --lookup function PE:decoded-main:e06440@0x197e8`. Three new scope notes are provisional. The expanded suite has 57 passes and nine skips. The separate historical CLI check still needs full extraction evidence.

**Batch 3 handoff retained for context.** Resume at the [RAID package review](setup/STAGE57_RAID_SELECTORS.md). Query `python3 scripts/verify_stage56_setup.py --question Q:decoded-main:e59ba9` and read `scope_reviews` alongside the historical decisions. The early File Explorer handler does not establish what the RAID object accepts. Review the latter's ExtractConfig and RouteConfig at RVAs `0x194f0` and `0x197e8` in `PE:decoded-main:e06440`. Trace the producer of `0x3450` and the action at `0x1af76` to the next consumer and status gate. Preserve the four open IDs and the distinction between working state and hardware effects. The [offline replay](setup/STAGE57_RAID_CONTROLLER_PROGRESS.md) documents the optional LLVM library switch and the nine outstanding skips.

Start with [Stage 57](STAGE57.md), [Stage 56 baseline](STAGE56.md), the [central setup database](../evidence/setup/README.md) and [carried open evidence](setup/UNKNOWN.md). Stage 56's analytical goals are incomplete; its open IDs, candidate classifications and historical tests remain unchanged. Stage 57 administrative commits: close Stage 56 at `e6310bad739e7633aa1c4cd955aa880d0633443f`, then open Stage 57 at `8702b40a99cbeecea16e8f06d0449d0cc46fd712`.

The pinned toolchain restore, full offline replay and first candidate-index batch are complete. Do not repeat extraction or broad scans without an explicit replay reason. The [tool report](../verification/stage57-tools.json), [coverage report](../verification/stage57-coverage.json) and [test report](../verification/stage57-tests.json) record versions, hashes and scoped outcomes. REA’s Ghidra socket failure is documented; direct Headless and the REA Seed Adapter were used instead.

Use the [Stage 57 evidence lookup](setup/STAGE57_REVIEW_WORKFLOW.md) to retrieve stop contexts or IFR condition relationships from published evidence with `scripts/review_stage57.py`. Use the [review priorities](setup/STAGE57_REVIEW_PRIORITIES.md) to select a module or FormSet and open its existing review packet.

Begin with the [63-packet queue](../evidence/setup/review-queue/index.json). The scan counted 1,831 unresolved instruction sites and 2,107 questions still lack scoped lifecycle evidence. Automated upload review rejected the opaque compressed unresolved-site and IFR-condition detail indexes, which were not re-encoded or retried; aggregate counts remain in the coverage report. Use `python3 scripts/query_stage57.py <key> <value>` to search the published indexes by module, function, RVA, GUID, protocol, variable, field, question, FormSet, PCD, consumer or unresolved reason. Resolve call identity and data flow at the published RVAs; do not treat a matching GUID, a VarStore declaration, an IFR condition, or a passing model as proof of runtime registration, UI visibility or hardware application.

Use `python3 scripts/verify_stage56_setup.py --metrics` for reproducible lifecycle baseline counts. Work from the 489-module catalog and existing extraction history. Preserve the current exact continuation sites from checkpoint 13: AcpiSupportDxe `0x4606`/`0xe36`, AodSmm `0x8100`/`0x7024`, plus the separate unresolved cloud, menu, variable and protocol paths in [Stage 56 checkpoint notes](setup/STAGE56_BATCH13.md) and [checkpoint 6](setup/STAGE56_BATCH6.md). Do not repeat old scans without a reproduction or verification purpose.

## Stage 56 preserved handoff

The [Stage 56 report](STAGE56.md), [setup database](../evidence/setup/README.md) and [open evidence](setup/UNKNOWN.md) preserve the baseline and all unresolved evidence. Stage 55 remains the engineering reference baseline. Every unresolved U55 record retains its original ID and evidence.

Checkpoint 13 follows the installed ACPI provider and OEM checkpoint. Continue at AcpiSupportDxe `0x4606` for subscribers and `0xe36` for publication. For AOD start from the verified APOB selection and AodSmm `0x7024`. [Latest paths](setup/STAGE56_BATCH13.md)

Checkpoint 12 verifies AOD SMM reads and submissions and the post-submit profile transformation. Continue at AodSmm `0x8100` for the platform descriptor, `0x7024` for the downstream common consumer, and look for the reader of `AodSetupStxLast`. [AOD SMM storage and profile](setup/STAGE56_BATCH12.md)

Checkpoint 11 verifies the Cloud dispatch and maintenance routes independently. At BdsDxe `0xad20`, bind the actual producer of the selected boot object. The exact title at `0x91d4`, the consent at `0x9507` and the independent cleanup caller at `0x1befa` are now pinned. [Cloud selection and removal](setup/STAGE56_BATCH11.md)

Checkpoint 10 binds the native CBS USB4 overrides to AmdSetup and their dependent PCD reads. For ordering start at AmdSocFp8StxKrkPei `0x57d`, CbsBasePeiSTX `0x801` and the separate FCH PBS writer. Follow the USB4 DXE consumer calls at `0x1a10` and `0x28cc`. [USB4 policy paths](setup/STAGE56_BATCH10.md)

Checkpoint 9 links BDS `0x2fda` to FrontPageDxe `0x1edc` for HII enrollment. For the root request trace the incoming device path beyond BDS `0x4926` and `0x91c9`. H2O SystemConfig shadow writes reach `0x7b3d`; continue at the question descriptor constructor and SetupUtility save route. [Enrollment and shadow buffers](setup/STAGE56_BATCH9.md)

Checkpoint 8 ties the Cloud dialog provider to BDS and corrects the IPv6 name at the shared startup/writer boundary. Continue from the selected HBLO producer, IPv6 `0xe958` and the post-restore consumers. For AOD continue from `0xe2ec`, the snapshot reader and private SMM callback dispatcher. [Proved edges](setup/STAGE56_BATCH8.md)

Checkpoint 7 locates three Cloud Recovery producers and a conditional BDS launch. The next checkpoint resolves the vendor service at BDS `0x95d9`. The dynamic display filter for the written Boot#### record remains open. IPv6 reaches native SetData and an attempted write. Continue its advanced converter at `0xe958` and its startup read at `0x76b0`. The Front Page root request remains a separate open producer. [Original paths and boundaries](setup/STAGE56_BATCH7.md)

Checkpoint 6 provides reusable raw p-code anchors and 193 call candidates. Start the remaining variable audit at unresolved service provenance and the exact Config Access members. For PXE resume at driver binding `0x28f8`, replay `0x1e98` and child installation `0x12b2`. For UMA resume at the descriptor producer and the provider members used by callback `0x1174`. For PMF follow the installed `$AE0` consumers after DXE `0x984`. For dialogs continue from browser selection of the eight registered handles. [Native decisions and replay](setup/STAGE56_BATCH6.md) · [Tool restoration](../verification/stage56-checkpoint6-tools.json)

Checkpoint 4 corrects the delayed RAID field to `Setup +0xe2`. The matched `SystemConfig` question is Power Up In Standby Support. The [raw p-code replay](setup/LIFECYCLE.md#raw-p-code-candidate-trace) keeps the old ID queryable as superseded. The other new results cover the PBS PEI migration, the FCH Type-C PCD projection, the PMF PEIM exact-success gate, and AOD second-read size validation. Continue from their last native edges and unresolved call sites. [Checkpoint 4](STAGE56.md#checkpoint-4--pei-migration-type-c-policy-and-storage-correction)

Checkpoint 5 links the camera and Modern Standby patches to their ACPI providers. Follow `U56-CAMERA-LIVE` and `U56-UPEP-LIVE` for board evidence. For the earlier network paths, continue IPv4 from the `SetData` slot of the form converter, and HTTP Boot from the `HTTP_BOOT_URI_LIST` reader and the driver binding that creates LoadFile children. The per-declaration and subsystem breakdown is available from `verify_stage56_setup.py --breakdown`. [Checkpoint 5](STAGE56.md#checkpoint-5--acpi-delivery-and-network-setup-routes)

Checkpoint 3 joined all 24 direct Stage 55 question records to the lifecycle and added six PBS DXE consumer paths. Use the [query and grouped candidate scanner](setup/LIFECYCLE.md), [current decisions](STAGE56.md#checkpoint-3--inherited-lifecycles-and-dxe-consumers), and [application inventory](../evidence/setup/app-interfaces.json).

Continue with the unsupported caller shapes in the candidate report and independent scoped consumers. In particular, the PBS D3 Cold fields now reach a table patch callback; follow the corresponding table selection and install result. The camera callback re-reads the selector; follow its guided table load through installation. Trace the distinct NVMe RAID and USB4 fields beyond the BDS defaults. Extend the same method to SystemConfig and Setup, then AmdSetup, AodSetupStx, PMF and the remaining stores. Preserve the actual aliases and boot phase at each join.

For interface producers, the direct Front Page and CBMR literal sweep is recorded. Continue the dynamic BDS option producers, allowed protocol callbacks and Lenovo service handoff from their exact last verified branches. Root dispatch, the RAID working-buffer transfer and board-specific outcomes remain in the open records. Power and thermal are part of the broader scope.

Keep extracted bytes and decompiler listings local. The pinned original updater is available in the repository and can be used with the extraction commands below. Preserve the conditional EC track and owner-reported assessments.

## Historical handoffs and reproduction instructions

The following technical handoffs record earlier objectives and unresolved paths. Their next-step suggestions are historical, not active instructions; use them when relevant to the current question. Existing extraction and validation commands remain useful.

## Stage 35 handoff: Stage1 reservation and tool readiness

Read [Stage 35](STAGE35.md). The source of the Stage1 memory-install reservation now has an offline C model linked to Stage 34 placement. It uses the pinned memory-type fallback and synthetic CPUID results. Continue the remaining ordinary initialization paths or the still-unresolved APOB producer. The local REA built-in UEFI and PE parsers work; its Ghidra provider is unavailable. See the readiness report before relying on a deep provider. Native service and hardware behavior remain outside the tests.

## Stage 34 handoff: PEI memory placement

Read [Stage 34](STAGE34.md). The consumer placement model composes the selected map with the memory-type budget, observes the exact resource HOB constructor under synthetic allocation, and records the final InstallPeiMemory arguments. The first platform-word PPI is statically registered by Stage1 and delegates to a matching chipset interface. Next examine the ordinary post-installation continuation and its data HOBs, or trace the still-unresolved producer of the APOB buffer. Keep actual platform service behavior, hardware data and bootability distinct from the bounded tests.

## Stage 33 handoff: PEI range selection and memory budget

Read [Stage 33](STAGE33.md). The consumer traverses the builder's output HOB, chooses the largest available range whose base is below 4 GiB, stores four categories, and derives a memory-type budget using the original boot-mode gate. The composed builder/consumer fixture tests pass. Next trace the remaining placement decisions between the selection slice at RVA `0x571` and the `InstallPeiMemory` call, distinguishing the synthetic service inputs from actual hardware data. The runtime APOB producer and physical memory training remain unresolved.

## Stage 32 handoff: AMD memory-map HOB builder

Read [Stage 32](STAGE32.md). The map builder converts source range types, fills gaps, merges selected available ranges and packs its header and records. Test both PCD flag values; the static default is 1 in both databases. Next trace the consumer's ordering and range selection in `CpuInstallEfiMemoryPei`.

## Stage 31 handoff: APOB memory-map provider

Read [Stage 31](STAGE31.md). The APOB HOB lookup and memory-map PPI slot now have a single connected host model. The caller tests its initially null record pointer when the provider returns. Next recover the map builder's 24-byte record normalization and output HOB, or continue tracing the still-unresolved producer and boot-time APOB data. Keep the finite fixture scope distinct from target firmware linkage.

## Stage 30 handoff: REA and APOB publication

Read [Stage 30](STAGE30.md). With the local REA runtime, `scripts/run_rea_uefi.py` reproduces the extraction and inspection reports in an absent directory. The independent directory checker identifies the statically declared APOB address. The C model covers only the stable-header publication branch. Next trace both writer gates, boot-time directory selection and the code that populates the APOB buffer. The live LPDDR5X linkage remains open.

## Stage 29 handoff: AMD memory-map source

Read [Stage 29](STAGE29.md). The map builder uses a PPI slot from AmdMemFp8StxPei, which selects an APOB entry with selectors 9 and 9 from instance 0. Next trace publication of its input HOB in the pinned PEI images and establish the source of the APOB address. Live training remains unverified.

## Stage 28 handoff: permanent PEI memory reservation

Read [Stage 28](STAGE28.md). Stage1 RVA `0x69c` derives a reservation from boot mode, CPUID and the `MemoryTypeInformation` variable or its PCD fallback. The memory installer consumes that output and HOB plus the AMD range map. Trace the inputs passed to the map builder in `AmdMemoryHobInfoPeim` toward the silicon initialization service. The platform SPD request and physical LPDDR5X training linkage remain open.

## Stage 27 handoff: platform SPD request

Read [Stage 27](STAGE27.md). The callback in `PlatformSpdReadPei` now models HOB record selection, both reader slots, and the result byte under synthetic platform services. `PlatformStage1Pei` builds a four-byte payload under the same HOB GUID, and `SaveSpdToRomDxe` checks the byte the callback sets. Determine HOB order, dispatch conditions and the consumer of the installed request interface before connecting this path to LPDDR5X initialization.

The [Stage 27 follow-up](STAGE27-SPD-MEMORY.md) checks the complete producer table in 865 cases per build and confirms that the four-byte Stage1 payload equals the full table's prefix. Follow the distinct `CpuInstallEfiMemoryPei` → `PlatformStage1Pei` PPI call to Stage1 RVA `0x69c` and trace its input provenance before making claims about physical memory initialization.

## Stage 26 handoff: SPD cache read path

Read [Stage 26](STAGE26.md). The real source-tree and claims checks passed on a full checkout. The first `SpdDataReadPei` method at RVA `0x282` now has an offline host model and a differential check in the unified runner. `PlatformSpdReadPei` can call it through the installed PPI and fall back to the second slot. Next trace the `PlatformSpdReadPei` callers and the consumer of its results along the memory-init path, and validate the two interface methods together with the service boundaries in scope. Whether this path participates in the laptop's physical LPDDR5X initialization remains open.

## Minimum input

Only one of the two original firmware files is required for the existing offline extraction pipeline:
- PSCN24WW updater: obtain the exact version from https://support.lenovo.com/us/en/downloads/ds570271 or use the owner's supplied local copy. The official support listing gives the same SHA-256 as firmware/SOURCES.json. Do not run the updater.
- Alternatively, use the exact already extracted WinPSCN24WW.fd and verify its SHA-256.

The owner-supplied `pscn24ww.exe` is now in the repository root. Verify its SHA-256 before extraction. Other binary/archive inputs may be regenerated or sourced separately using `firmware/HANDOFF_FILES.json`; entries alone do not imply available bytes. Keep newly extracted vendor bytes out of commits.

## Recreate the analysis inputs

From repository root, with the local original updater available:

    python3 scripts/extract_fd.py pscn24ww.exe ../WinPSCN24WW.fd
    python3 scripts/prepare_handoff.py ../WinPSCN24WW.fd ../work-inventory

If FD is already available, skip the first command after verifying its hash. The extractor uses Python 3 and the libarchive shared library; it extracts only the exact FD member into a new output file, validates both hashes and does not execute the original. It was actually tested on the original local updater and produced a byte-identical FD. Stage 15 added metadata-only archive listing and rechecked exact extraction. The inventory script requires GNU and, with --disassemble, LLVM objdump. The base inventory was reproduced in stage 14. The optional --disassemble batch is useful when regenerating the GNU/LLVM seed index.

Use docs/HANDOFF.md for the stage 7 inventory and docs/STAGE8.md for additional dependency/HII reports and regression commands. Stage 8 regression with the exact previous proof environment requires the pinned Z3 shared library; do not treat a different version or unavailable test as a verified match. REA is optional for this pipeline. The stage 7/8 archives are convenience copies of reports and code, not necessary prerequisites to regenerate the analysis; exact archive timestamps and compression need not be reproduced.

Keep extracted vendor binaries and generated local-only trees outside Git history. Do not commit private device dumps, proprietary images, secrets or credentials.

## Historical source reconstruction priority (retired)

At this earlier point, the next primary phase was systematic source reconstruction, integration, and verification. The following list records that historical plan; the active handoff above supersedes it.

The former checklist was:

1. Audit the existing reconstructed code and verification scripts.
2. Create a comprehensive machine-readable function recovery registry.
3. Separate complete reconstructions from partial behavioral models.
4. Establish reproducible build and unified regression infrastructure.
5. Continue BIOS and EC analysis module by module, converting verified findings into complete source implementations.
6. Preserve all existing evidence and validate migrated tests.

Use the known PE inventory, AML inventory, and PSEC24WW EC bank views as reconstruction inputs.

Continue unresolved technical investigations where they directly contribute to source reconstruction.

The former acceptance criterion was verified reconstructed implementation. The active acceptance gates are now in RESEARCH_DIRECTION.md.

Follow all mandatory requirements in AGENTS.md.

## Earlier technical work and unresolved paths

Stage 14 exercised Ghidra 12.2 and iASL on the original inventory. It resolved the static PMF `OPM7` to `APX7` rewrite and verified original AML outputs using AcpiExec with simulated SystemIO. Read `docs/STAGE14.md` for commands and exact evidence. Reuse local exports if available, and regenerate them out of the checkout if a reset cleared them.

Stage 15 linked the PEI and DXE SPD cache consumers and identified the board ID PCD tokens. The updater member report has no separate named EC image. The live memory initialization path remains open. Stage 16 verifies that the extracted WMAE returns no object for the pinned Linux Other Mode RPM read requests, even though its GUID appears in the DSDT. See docs/STAGE16.md. Resolve OEM/board conditions before interpreting telemetry. The known PMF hook emits a fixed RPM slot, and the generic diagnostic provider remains conditionally rejected by the PSCN24WW version-format gate. Stage 17 identifies the embedded PSEC24WW image and a two-channel tachometer read and reply path inside EC firmware. Recreate the local EC views with scripts/inventory_ec.py and use docs/STAGE17.md for the coordinates. Stage 18 mapped the second host channel in the DSDT and verified that the original ECMD treats the first response byte as a length. See docs/STAGE18.md. Stage 19 verified EC arithmetic using emu8051 after finding incorrect carry and borrow handling in the bundled Ghidra emulator. Verify live resource ownership and identify a compatible OS consumer, then establish the fan calibration and physical channel mapping. Update the evidence, verification, unknowns and progress on main after each stage.

## Stage 20 source reconstruction foundation

Read evidence/functions.json, include/recovered.h and docs/STAGE20.md. The registry covers the 16 C exports known at stage 20 and their binary provenance/scopes; legacy files remain in recovered/ for compatibility. Before further recovery, run scripts/check_source_tree.py and scripts/run_recovery_checks.py using the regenerated inventory and original FD. Use --help and provide pinned tool inputs where available; the runner is only partially exercised (3 selected checks passed). Integrate the remaining historical checks and do not mark skipped ones passed. Extend src/ with complete verified functions and update the registry and declarations. Do not silently promote models. Continue full module/bank analysis with the available tools and preserve detailed metadata. At Stage 20 the goal was source reconstruction, not fan investigation alone; that priority is superseded by the active handoff.

## Stage 21 common EC helpers

Read docs/STAGE21.md and the updated registry. There are now 24 exports, of which 13 are whole helpers tested within stated scopes. The new alu32.c implements eight original common CODE arithmetic helpers; the selected register/A/CY tests pass in both builds. The regression runner has 19 tasks (two selected checks passed in stage21). Continue the original call graph, remaining arithmetic/comparison/division helpers and target ABI, then connected module reconstruction. Full flags, stack and timing remain outside the tests. Do not treat host build success as target firmware buildability.

## Stage 22 continuation
Read docs/STAGE22.md. The registry schema v2 requires ordered range_sha256s for all declared ranges, header_files Git blobs, and nonempty ranges for whole helpers. Extend the registry rather than bypass the checks. Two new compare helpers cover R0..R7/A/B/PSW with finite C tests and independent symbolic instruction-model proof. The new regression tasks are stage22-compare, stage22-compare-proof, stage22-registry-negative; six of 22 tasks ran, not the full suite. C51 runtime identity is a hypothesis, not an exact match. In the tool-equipped environment prioritize comprehensive Ghidra bank-aware call/ABI metadata, compiler/runtime fingerprinting and target builds, ALIB namespace work, full regression and connected BIOS modules. Preserve existing scoped proof distinctions.

## Stage 23 continuation
Read docs/STAGE23.md. The three common CODE/index helpers and new registry entries pass projected-state checks; 29 exports now link in host builds and 30 declared original ranges have pinned digests. Five of 23 checks selected passed. The other environment should prioritize full bank-aware call/ABI graph and target compiler fingerprinting, complete BIOS PE inventories and connected firmware modules, AML namespace/ALIB and the full regression, rather than repeating these small offline helper checks. Keep vendor-derived decompiler listings local and do not imply target build or 99% equivalence.

## Stage 24 continuation
Read docs/STAGE24.md and src/bios/libraries/edk2-repstr/UPSTREAM.json. Rebuild the licensed memory library with scripts/match_edk2_memory.py and run tests/test_match_edk2_memory.py. 18 of 24 target bodies match 1934 occurrences in 458 PE images; six variants are unmatched references. This is a separate matching track from the host C registry. The stage7 seed index is optional and hash pinned; do not conflate a missing seed report with missing machine-byte matching. Prioritize actual compiler/runtime identification, public wrappers, linked BIOS modules, EC bank/ABI and complete connected implementation, then full regression. No target firmware image has been linked.

## Stage 25 continuation
Read docs/STAGE25.md. The 29-task unified runner now includes stage24 matching (requires --matching-seeds for the pinned report), independent matching checks, the historical HOB regression, claim gate and synthetic negative tests. The five selected checks passed; 24 others, including actual source-tree and full claim validation, were not selected. The C registry and 19 evidence files were reviewed through the connector; run the local gate on the full checkout. Any registry/evidence change requires explicit reviewed manifest updates, not a bypass. Use --ghidra-tsv-sha256 with a trusted actual TSV digest for stage19. No new Ghidra/AcpiExec replay or full target build. Continue actual matching of vendor-specific modules, EDK II wrappers/callers and EC bank-aware source with the tool-equipped environment.

## Stage 36 continuation

Read `docs/STAGE36.md`, the installer and the pinned manifest `evidence/analysis-tools-stage36.json`. If the workspace persists, reuse the verified extracted tools outside the checkout. Otherwise use `scripts/setup_analysis_tools.py` to restore them rootlessly. Cannot assume `rea doctor` success means the native bridge works: the actual Linux socket creation failed in this executor. Use the ordinary Ghidra batch workflow for native analysis where REA is blocked; preserve all raw listings locally. The complete APOB writer now has a bounded synthetic service projection with 4,480 fixtures per build, and its seven selected functions' boundaries agree with all three disassemblers. Prioritize the upstream APOB producer and remaining native PEI service integration, then target-compatible reconstruction as evidence permits. The recovery registry counts 39 C exports, not 39 complete original functions or target-linkable firmware.

## Stage 37 continuation

Read `docs/STAGE37.md` and `scripts/verify_apob_hob_build.py`. Both original HOB builders, descriptor-based wrappers and the zero helper are now integrated into the offline APOB writer comparison. Reuse Stage 36 tools directly. Pursue the PeiCore GetHobList/CreateHob implementations from its statically verified table, with ordinary bounded synthetic HOB memory. Source registry: 41 host exports, 23 partial models; not a target firmware image.

## Stage 38 continuation

Read `docs/STAGE38.md` and its two verification reports. PeiCore's `PEI SERV` table gives the two HOB service addresses and the original code copies the table template. Both service bodies are now linked into the existing synthetic APOB publication check, with exact bounded HOB arena comparisons. Continue original PHIT formation, safe ordinary memory-init integration and target source matching; use static REA extraction and standalone Ghidra, preserving auto-analysis misses and using table-backed discovery only with pinned evidence. The registry records 43 host exports; hardware and target firmware linkage are still open.

## Stage 39 continuation

Read `docs/STAGE39.md`. The cold-entry PHIT slice now initializes the guarded arena used by the prior PeiCore HOB and APOB chain models. Continue ordinary permanent-memory migration and runtime handoff integration from pinned evidence. There are 44 registered host exports; do not equate this count with whole-firmware coverage or target buildability.

## Stage 40 continuation

Read `docs/STAGE40.md`. Native InstallPeiMemory and the ordinary page-copy helper now have bounded verified projections, linking prior Stage 34 placement and Stage 39 PHIT construction. Continue post-copy ordinary allocation-HOB relocation and pointer updates; leave runtime stack/hardware behavior and source-matching gaps explicit. The registry has 46 host exports, not a whole firmware equivalence count.

## Stage 41 continuation

Read `docs/STAGE41.md`. Post-copy PHIT rewrite and allocation HOB base relocation are now linked to native interpreted Stage 40 registration/page-copy with guarded arenas. Continue ordinary allocation-HOB reuse/build and the remaining related private-state pointer updates from original evidence. The registry has 48 host exports, not a whole-firmware equivalence percentage.

## Stage 42 continuation

Read `docs/STAGE42.md`. Native type-2 allocation HOB creation/reuse and split projections now enter the native ordinary list and creation functions. Continue the table-backed AllocatePages service and its fallback selection/merge using bounded synthetic arenas. The registry records 50 host exports, not a whole-firmware equivalence count.

## Stage 43 continuation

Read `docs/STAGE43.md`. Table member AllocatePages, its first-fit free-range fallback and conventional-type HOB merge are now composed with original Stage 42 creation/reuse/split. Continue ordinary FreePages and top-of-memory reclamation, then related pool and runtime integration. The registry has 53 host exports, not a whole-firmware equivalence percentage or linked image.

## Stage 44 continuation

Read `docs/STAGE44.md`. Ordinary FreePages and top reclamation are verified in bounded arenas and composed with AllocatePages. Continue ordinary AllocatePool and related runtime helpers. The registry has 55 host exports, not a whole-firmware equivalence percentage or linked image.

## Stage 45 continuation

Read `docs/STAGE45.md`. Ordinary AllocatePool, raw/zeroed pool helpers, and native AllocatePages/FreePages wrappers are composed with original service instructions. Continue the aligned-page allocation caller at 0x09b05055, then the GUID HOB search/comparison path and other PEI runtime interfaces and callers. The registry has 60 host exports, not a whole-firmware equivalence percentage or linked image.

## Stage 46 continuation

Read `docs/STAGE46.md`. Aligned page allocation is composed with the original ordinary allocation and release services. Continue GUID HOB search and comparison. Registry: 61 host exports, not a linked image or whole-firmware equivalence percentage.

## Stage 47 continuation

Read `docs/STAGE47.md`. GUID equality, inclusive HOB lookup, and the list-head wrapper are verified in bounded fixtures with original GetHobList. Continue ordinary GUID HOB publication and in-module callers. Registry: 64 host exports, not a linked image or whole-firmware equivalence percentage.

## Stage 48 continuation

Read `docs/STAGE48.md`. Ordinary AMD heap GUID HOB allocate/find/locate are verified in bounded fixtures through the original SoC copy/fill and PeiCore service bodies. Continue the connected get-or-allocate caller at 0x09bd4b99 and related ordinary heap lifetime/consumer paths. Registry: 67 host exports, not a linked image or whole-firmware equivalence percentage.

## Stage 49 continuation

Read `docs/STAGE49.md`. The get-or-allocate wrapper has a guarded projection with actual heap service composition. Continue SCI2 ordinary GUID HOB publication and its table index/record processing. Registry: 68 host exports, not a linked image or whole-firmware equivalence percentage.

## Stage 50 continuation

Read `docs/STAGE50.md`. SCI2 ordinary GUID HOB creation and the later table processing slices are tested, with complete native index/address helpers. Continue the unresolved provider path beginning at call 0x09bd138d (callee 0x09bd2011) and subsequent provider responses; do not assume the synthetic input reproduces actual hardware state. Registry: 72 host exports, not a linked image or whole-firmware equivalence percentage.

## Stage 51 continuation

Read `docs/STAGE51.md`. Original APOB HOB lookup, forward record enumeration and unique instance selection are verified in ordinary synthetic memory. Continue the complete SCI2 caller with this recovered selection and explicitly bounded synthetic external provider responses. Registry: 75 host exports, not a linked image or whole-firmware equivalence percentage.

## Stage 52 continuation

Read `docs/STAGE52.md`. The complete SCI2 caller is composed with actual ordinary APOB and HOB services and explicit synthetic provider responses. Trace the actual provider interface installation and methods: the pinned 489-image scan finds the same GUID in AmdSocFp8StxKrkPei and AmdCcxZen5Pei, with two additional verified LocatePpi consumers, not a provider installation. Registry: 76 host exports, not a linked image or whole-firmware equivalence percentage.

## Stage 53 continuation

Read `docs/STAGE53.md`. The same PPI GUID is a required CCX DEPEX dependency and both additional CCX LocatePpi control-flow slices are tested. The actual external provider remains unidentified; continue with the original PEI core lookup service and a synthetic descriptor-list composition. Registry: 78 host exports, not a linked image or whole-firmware equivalence percentage.

## Stage 54 continuation

Read `docs/STAGE54.md`. The actual core LocatePpi service at slot +0x20 is identified and tested, including composition with both CCX callers. Continue ordinary provider-consumer analysis and trace descriptor-list provenance with explicit runtime-data unknowns; no actual provider installation has been found. Registry: 79 host exports (19 scoped whole helpers and 60 partial models), not a linked image or whole-firmware equivalence percentage.

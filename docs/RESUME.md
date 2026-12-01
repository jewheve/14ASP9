# Resume from main (cloud handoff, after stage 25)

Repository: https://github.com/jewheve/14ASP9
Work directly on main. Read AGENTS.md, PROGRESS.md, COVERAGE.json, UNKNOWN.md, TOOLCHAIN.lock, EVIDENCE_INDEX.json, VERIFICATION_STATUS.json and docs/STAGE12.md + docs/STAGE13.md + docs/STAGE14.md + docs/STAGE15.md + docs/STAGE16.md + docs/STAGE17.md + docs/STAGE18.md + docs/STAGE19.md + docs/STAGE20.md + docs/STAGE21.md + docs/STAGE22.md + docs/STAGE23.md + docs/STAGE24.md + docs/STAGE25.md before analysis. Respect the latest main HEAD, not a stale commit. Preserve evidence and existing tests.

## Stage 26 priority: SPD cache read path

1. On a full checkout of `main`, run `source-tree` and `stage25-claims` with [`scripts/run_recovery_checks.py`](../scripts/run_recovery_checks.py) and record both results. See [Stage 25](STAGE25.md) for the regression inputs and status.
2. Start with the first `SpdDataReadPei` interface method at RVA `0x282`. Use the [Stage 15 evidence](STAGE15.md) and the existing [record selection and address calculation model](../recovered/spd_cache_model.c). Trace the GUID HOB from `PlatformSpdReadPei` to the method, including its callers, service dependencies, matching and no-match behavior, and failure paths.
3. Reconstruct the method and compare its observable behavior with the original under documented offline test conditions. Record cases, outputs, side effects, and dependencies covered by the tests, and identify any unresolved parts. Whether this cache path is used to initialize the laptop's physical memory remains open.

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

## Mandatory continuation priority

This project has progressed beyond initial firmware discovery. The next primary phase is systematic source reconstruction, integration, and verification.

Before beginning another research stage:

1. Audit the existing reconstructed code and verification scripts.
2. Create a comprehensive machine-readable function recovery registry.
3. Separate complete reconstructions from partial behavioral models.
4. Establish reproducible build and unified regression infrastructure.
5. Continue BIOS and EC analysis module by module, converting verified findings into complete source implementations.
6. Preserve all existing evidence and validate migrated tests.

Use the known PE inventory, AML inventory, and PSEC24WW EC bank views as reconstruction inputs.

Continue unresolved technical investigations where they directly contribute to source reconstruction.

The main acceptance criterion is verified reconstructed implementation, not the number of reports, extracted modules, or completed research stages.

Follow all mandatory requirements in AGENTS.md.

## Next technical work

Stage 14 exercised Ghidra 12.2 and iASL on the original inventory. It resolved the static PMF `OPM7` to `APX7` rewrite and verified original AML outputs using AcpiExec with simulated SystemIO. Read `docs/STAGE14.md` for commands and exact evidence. Reuse local exports if available, and regenerate them out of the checkout if a reset cleared them.

Stage 15 linked the PEI and DXE SPD cache consumers and identified the board ID PCD tokens. The updater member report has no separate named EC image. The live memory initialization path remains open. Stage 16 verifies that the extracted WMAE returns no object for the pinned Linux Other Mode RPM read requests, even though its GUID appears in the DSDT. See docs/STAGE16.md. Resolve OEM/board conditions before interpreting telemetry. The known PMF hook emits a fixed RPM slot, and the generic diagnostic provider remains conditionally rejected by the PSCN24WW version-format gate. Stage 17 identifies the embedded PSEC24WW image and a two-channel tachometer read and reply path inside EC firmware. Recreate the local EC views with scripts/inventory_ec.py and use docs/STAGE17.md for the coordinates. Stage 18 mapped the second host channel in the DSDT and verified that the original ECMD treats the first response byte as a length. See docs/STAGE18.md. Stage 19 verified EC arithmetic using emu8051 after finding incorrect carry and borrow handling in the bundled Ghidra emulator. Verify live resource ownership and identify a compatible OS consumer, then establish the fan calibration and physical channel mapping. Update the evidence, verification, unknowns and progress on main after each stage.

## Stage 20 source reconstruction foundation

Read evidence/functions.json, include/recovered.h and docs/STAGE20.md. The registry covers the 16 C exports known at stage 20 and their binary provenance/scopes; legacy files remain in recovered/ for compatibility. Before further recovery, run scripts/check_source_tree.py and scripts/run_recovery_checks.py using the regenerated inventory and original FD. Use --help and provide pinned tool inputs where available; the runner is only partially exercised (3 selected checks passed). Integrate the remaining historical checks and do not mark skipped ones passed. Extend src/ with complete verified functions and update the registry and declarations. Do not silently promote models. Continue full module/bank analysis with the available tools and preserve detailed metadata. The current goal is source reconstruction, not fan investigation alone.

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

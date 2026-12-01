# Firmware Source Reconstruction — Mandatory Project Instructions

## 1. Primary objective

Reconstruct the BIOS and EC firmware source code of the Lenovo Yoga Pro 7 14ASP9 from the original PSCN24WW and embedded PSEC24WW firmware images.

The primary deliverable is a coherent, readable, buildable, independently reconstructed firmware source tree that preserves the original implementation as faithfully as the available binary evidence permits.

The target is at least 99% demonstrable functional equivalence across the original firmware, not merely similar high-level behavior.

Firmware extraction, disassembly, decompilation, inventories, reports, and isolated behavioral models are intermediate research artifacts, not the final deliverable.

Recover original algorithms, control flow, data structures, constants, interfaces, dependencies, state transitions, initialization sequences, error handling, side effects, and observable edge cases.

Do not simplify or redesign original behavior merely to produce cleaner code. Preserve verified original quirks and unusual behavior.

Never fabricate original identifiers, comments, file boundaries, types, or implementation details. Clearly identify inferred information.

Exact textual identity with unavailable original source code cannot be established.

## 2. Repository rules

Work directly on the latest main branch of:

https://github.com/jewheve/14ASP9

Before continuing, read AGENTS.md, docs/RESUME.md, PROGRESS.md, COVERAGE.json, UNKNOWN.md, TOOLCHAIN.lock, EVIDENCE_INDEX.json, VERIFICATION_STATUS.json, and relevant previous-stage reports.

Preserve existing history, evidence, recovered code, and tests. Do not discard previous work or restart the project unnecessarily.

Verify remote changes after committing them.

## 3. Source reconstruction architecture

Gradually organize the project into clearly separated areas:

- src/bios/: reconstructed BIOS implementation, organized by original module identity and firmware phase.
- src/ec/: reconstructed EC implementation, including common code, banked code, and verified shared interfaces.
- include/: recovered types, structures, constants, and interface declarations.
- models/: partial or simplified behavioral models.
- analysis/: disassembly metadata, function inventories, cross-references, and dependency graphs.
- evidence/: binary provenance and verification records.
- tests/: differential, regression, and equivalence tests.
- tools/: extraction, analysis, and verification utilities.
- build/: reproducible build configuration and linker definitions.

Migrate existing files incrementally. Preserve compatibility with existing verification scripts until their replacements have been tested.

Proposed source organization must not be presented as the original vendor directory structure without evidence.

Keep independent coreboot development separate from original firmware reconstruction.

## 4. Complete binary analysis

Maintain an exhaustive inventory of known BIOS modules and EC code regions.

Use Ghidra Headless, iASL, independent disassemblers, emulators, and other appropriate verified tools.

Analyze all known executable modules, not just a small selection of interesting functions.

Resolve instruction boundaries, function boundaries, indirect calls, cross-references, calling conventions, data structures, and module dependencies.

For EC firmware, account for code banking, interrupt vectors, memory spaces, shared state, and bank-switching behavior.

Preserve analyzer disagreements and investigate them. Never assume decompiler output is correct.

Record tool versions, configuration, input hashes, output hashes, and analysis failures.

## 5. Function-by-function reconstruction

Maintain a machine-readable registry of original and reconstructed functions.

Each function record must include, where applicable:

- Original module identity and SHA-256.
- Architecture, bank, address, and instruction ranges.
- Reconstructed source location.
- Original and inferred names, clearly distinguished.
- Calling convention, arguments, return values, and data types.
- Callers, callees, dependencies, and global state.
- Memory accesses and observable side effects.
- Known assumptions and unresolved behavior.
- Verification method, results, and recovery status.

Recover complete functions rather than only extracting their arithmetic expressions or output behavior.

Progressively recover complete modules, including their entry points and integration with other modules.

Never replace unresolved implementation with invented behavior or silently successful stubs.

## 6. Verification and equivalence

Verify reconstructed code against the original machine instructions whenever feasible.

Use differential execution, independent emulation, symbolic execution, formal verification, and instruction-level comparison as appropriate.

Test normal inputs, boundary conditions, error paths, integer widths, overflow, state transitions, memory effects, and calling conventions.

Preserve original behavior even when it appears inefficient or unusual.

Validate emulators and analysis tools against instruction specifications. Investigate conflicting results before accepting equivalence claims.

Use strict compiler warnings and fail-fast sanitizer configurations.

Distinguish clearly between:

- IDENTIFIED
- DISASSEMBLED
- DECOMPILED
- PARTIALLY_RECOVERED
- RECONSTRUCTED_UNVERIFIED
- TESTED_EQUIVALENT
- PROVEN_EQUIVALENT

Every equivalence claim must state its exact scope and assumptions.

Maintain a unified regression system covering all completed stages.

## 7. Buildability and integration

Develop reproducible build configurations for the reconstructed source.

Identify appropriate compiler families, target architectures, ABI requirements, optimization behavior, linker layouts, and firmware packaging requirements.

Track reconstructed modules that can compile, link, and reproduce their verified original behavior.

Compare normalized machine-code output where feasible, accounting for relocations, compiler differences, and other documented transformations.

Do not claim that isolated compilable models constitute a buildable BIOS or EC firmware.

## 8. Progress measurement

Maintain separate metrics for:

- Original firmware regions identified.
- Executable instruction coverage.
- Function discovery coverage.
- Source reconstruction coverage.
- Successfully compiled and linked modules.
- Differentially tested behavior.
- Formally verified behavior.
- Unresolved code and external dependencies.

Never interpret structural coverage, disassembly coverage, decompiled function counts, or test counts as whole-firmware functional equivalence.

A 99% equivalence claim requires a defined denominator, reproducible measurements, explicit assumptions, and documented remaining differences.

Unknown regions must not be silently excluded to inflate progress.

## 9. Work priorities

Prioritize the reconstruction of complete firmware subsystems over repeatedly collecting metadata.

Choose one connected firmware path as the primary reconstruction deliverable for each stage. Trace its entry point, callers, dependencies, failure paths, and observable side effects. Reconstruct the behavior supported by the original instructions in readable source and preserve verified quirks. Compare the reconstruction with the original offline wherever feasible, and record the inputs, observed state and effects, emulated dependencies, and behavior that still requires hardware evidence. Document any unresolved parts before claiming the path is complete. The 99% target remains a research objective until the full scope is defined and equivalence can be measured reproducibly.

Continue the board-specific fan RPM investigation, but do not allow this single subsystem to replace the broader BIOS and EC reconstruction objective.

Cover initialization, memory configuration, platform services, ACPI, device communication, EC scheduling, thermal behavior, and other firmware subsystems systematically.

At each stage, prioritize work that materially increases verified source reconstruction.

## 10. Safety, provenance, and publication

Preserve original firmware images and record stream-specific offsets and hashes.

Do not launch supplied vendor executables, install unreviewed dependencies, flash hardware, alter trust protections, or perform unverified hardware writes.

Keep extracted proprietary binaries and vendor-derived decompiler listings local.

Publish reconstructed material only when its redistribution rights permit it. Maintain clear provenance and licensing boundaries. Never imply that recovered code originated from private vendor servers.

Do not upload device secrets, credentials, or private hardware dumps.

## 11. Continuation requirements

Perform actual analysis, reconstruction, compilation, and verification rather than merely proposing plans.

Use available tools effectively and continue productive work within the available execution session.

When work is blocked, document the specific blocker and distinguish completed work from remaining work.

Update the function registry, build status, evidence, coverage, verification status, unknowns, progress, and resume documentation after each stage.

Do not declare the project complete merely because a research stage has finished.

## 12. Mandatory source-matching track

Keep host-side CPU/state models as verification references, not target source. Identify compiler-generated/runtime/library code separately from vendor-specific application logic. Prefer original-compatible licensed source when its compiled instruction bodies match, preserve exact upstream provenance and license, and record unmatched variants as references only. Recover original compiler/ABI/options and build for each original target; compare exact bytes and separately normalized instructions with explicit relocation assumptions. Maintain a distinct matching register/index for every occurrence, not inflated unique function or semantic coverage counts. Preserve original and inferred identifiers separately. Prioritize connected module entry points, callers, types, global data, error paths and linkage. Do not replace unresolved code with silently successful stubs or treat host models, counts of tests, or matching library copies as complete original source. Preserve full historical verification and require appropriate evidence for all recovery-status promotions.

## 13. Claim review gate

Run scripts/check_recovery_claims.py and the unified regression before promoting claims. evidence/recovery-claims.json pins the reviewed C registry blob and referenced evidence blobs; update it explicitly only after verifying changed claims, scopes, sources and relevant tests. Never bypass the gate by silently repinning a claim. The current gate intentionally rejects PROVEN_EQUIVALENT until a complete-proof verifier exists. A metadata match is not independent proof or human authentication. Keep the original range/source/header checks in check_source_tree.py as well. For stage19 supply a trusted TSV SHA-256 where available and preserve the exact 612-pair schedule. Track target matching separately from C host claims.
